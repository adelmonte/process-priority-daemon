mod config;
mod netlink;
mod process;

use config::{Candidate, Config};
use netlink::{Event, ProcConnector};
use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: process-priority-daemon [options]

  -c, --config PATH   config file (default /etc/process-priority/config.toml)
      --check         validate the config and exit
      --dry-run       show which running processes match, change nothing
      --once          apply rules to running processes once and exit
  -h, --help          show this help
  -V, --version       show the version

Signals: HUP reloads the config, TERM and INT exit.";

const POLL_FALLBACK: u64 = 5;

macro_rules! log {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}

enum Mode {
    Run,
    Check,
    DryRun,
    Once,
}

struct Daemon {
    path: PathBuf,
    cfg: Config,
    seen: HashMap<i32, (u64, String)>,
}

impl Daemon {
    fn evaluate(&mut self, pid: i32, dry_run: bool) {
        let Some(st) = process::stat(pid) else { return };
        if process::is_kernel_thread(&st) {
            return;
        }
        let Some(comm) = process::comm(pid) else { return };
        let key = (st.starttime, comm);
        if self.seen.get(&pid) == Some(&key) {
            return;
        }
        let comm = &key.1;
        let exe = process::exe(pid);
        let cmdline = if self.cfg.needs_cmdline() { process::cmdline(pid) } else { None };
        let cand = Candidate { comm, exe: exe.as_deref(), cmdline: cmdline.as_deref() };
        if let Some(t) = self.cfg.find(&cand) {
            if dry_run {
                println!("{pid:>8}  {comm:<16} {:<12} {}", t.name, t.settings);
            } else {
                match process::apply(pid, &t.settings) {
                    Ok(()) => {
                        if self.cfg.log_applied {
                            log!("{comm} ({pid}): {} -> {}", t.name, t.settings);
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(e) => log!("error: {comm} ({pid}): {} -> {}: {e}", t.name, t.settings),
                }
            }
        }
        self.seen.insert(pid, key);
    }

    fn rescan(&mut self, dry_run: bool) {
        let pids = process::pids();
        self.seen.retain(|p, _| pids.contains(p));
        let me = std::process::id() as i32;
        for pid in pids {
            if pid != me {
                self.evaluate(pid, dry_run);
            }
        }
    }

    fn reload(&mut self) {
        match Config::load(&self.path) {
            Ok(cfg) => {
                for w in &cfg.warnings {
                    log!("warning: {w}");
                }
                log!("reloaded {} ({} types)", self.path.display(), cfg.types.len());
                self.cfg = cfg;
                self.seen.clear();
                self.rescan(false);
            }
            Err(e) => log!("error: reload failed, keeping the old config:\n{e}"),
        }
    }
}

fn check_autogroup(cfg: &Config) {
    let ext = std::fs::read_to_string("/sys/kernel/sched_ext/state").map(|s| s.trim() == "enabled").unwrap_or(false);
    if ext {
        return;
    }
    let path = "/proc/sys/kernel/sched_autogroup_enabled";
    let on = std::fs::read_to_string(path).map(|s| s.trim() == "1").unwrap_or(false);
    if !on {
        return;
    }
    if cfg.disable_autogroup {
        match std::fs::write(path, "0") {
            Ok(()) => log!("disabled scheduler autogroup so nice values apply system-wide"),
            Err(e) => log!("warning: could not disable autogroup: {e}"),
        }
    } else {
        log!("warning: scheduler autogroup is on, so nice only orders processes within one session; set disable_autogroup = true to turn it off");
    }
}

fn signal_fd() -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGHUP, libc::SIGTERM, libc::SIGINT] {
            libc::sigaddset(&mut set, s);
        }
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(std::os::fd::OwnedFd::from_raw_fd(fd))
    }
}

fn read_signals(fd: i32) -> Vec<u32> {
    let mut out = Vec::new();
    loop {
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::signalfd_siginfo>();
        let n = unsafe { libc::read(fd, &mut info as *mut _ as *mut libc::c_void, size) };
        if n as usize != size {
            return out;
        }
        out.push(info.ssi_signo);
    }
}

fn run(mut d: Daemon) -> ExitCode {
    let sig = match signal_fd() {
        Ok(fd) => fd,
        Err(e) => {
            log!("error: signalfd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let conn = match ProcConnector::open() {
        Ok(c) => Some(c),
        Err(e) => {
            log!("warning: process events unavailable ({e}), polling every few seconds instead");
            None
        }
    };
    check_autogroup(&d.cfg);
    log!("watching processes with {} types from {}", d.cfg.types.len(), d.path.display());
    d.rescan(false);

    let mut buf = vec![0u8; 64 * 1024];
    let mut events = Vec::new();
    let mut last_scan = Instant::now();
    loop {
        let interval = match (&conn, d.cfg.rescan_interval) {
            (None, 0) => POLL_FALLBACK,
            (None, n) => n.min(POLL_FALLBACK),
            (Some(_), n) => n,
        };
        let timeout = if interval == 0 {
            -1
        } else {
            Duration::from_secs(interval).saturating_sub(last_scan.elapsed()).as_millis().min(i32::MAX as u128) as i32
        };
        let mut fds = vec![libc::pollfd { fd: sig.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        if let Some(c) = &conn {
            fds.push(libc::pollfd { fd: c.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log!("error: poll: {e}");
            return ExitCode::FAILURE;
        }

        if fds[0].revents & libc::POLLIN != 0 {
            for s in read_signals(sig.as_raw_fd()) {
                match s as i32 {
                    libc::SIGHUP => d.reload(),
                    _ => {
                        log!("exiting");
                        return ExitCode::SUCCESS;
                    }
                }
            }
        }

        if let Some(c) = &conn
            && fds[1].revents != 0
        {
            events.clear();
            let overflow = match c.drain(&mut buf, &mut events) {
                Ok(()) => false,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => true,
                Err(e) => {
                    log!("error: reading process events: {e}");
                    return ExitCode::FAILURE;
                }
            };
            for ev in events.drain(..) {
                match ev {
                    Event::Exec(pid) | Event::Comm(pid) => d.evaluate(pid, false),
                }
            }
            if overflow {
                log!("warning: process event queue overflowed, rescanning");
                d.rescan(false);
                last_scan = Instant::now();
            }
        }

        if interval != 0 && last_scan.elapsed() >= Duration::from_secs(interval) {
            d.rescan(false);
            last_scan = Instant::now();
        }
    }
}

fn main() -> ExitCode {
    let mut path = PathBuf::from(config::DEFAULT_PATH);
    let mut mode = Mode::Run;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-c" | "--config" => match args.next() {
                Some(p) => path = PathBuf::from(p),
                None => {
                    eprintln!("{a} needs a path\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "--check" => mode = Mode::Check,
            "--dry-run" => mode = Mode::DryRun,
            "--once" => mode = Mode::Once,
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("process-priority-daemon {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("unknown argument: {a}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    let cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    for w in &cfg.warnings {
        eprintln!("warning: {w}");
    }

    let mut d = Daemon { path, cfg, seen: HashMap::new() };
    match mode {
        Mode::Check => {
            println!("{}: ok", d.path.display());
            for t in &d.cfg.types {
                println!("  {:<16} {}", t.name, t.settings);
            }
            ExitCode::SUCCESS
        }
        Mode::DryRun => {
            d.rescan(true);
            ExitCode::SUCCESS
        }
        Mode::Once => {
            d.rescan(false);
            ExitCode::SUCCESS
        }
        Mode::Run => run(d),
    }
}
