use crate::config::Settings;
use std::fs;
use std::io;

const PF_KTHREAD: u64 = 0x0020_0000;

pub struct Stat {
    pub flags: u64,
    pub starttime: u64,
}

pub fn parse_stat(text: &str) -> Option<Stat> {
    let rest = &text[text.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    Some(Stat { flags: f.get(6)?.parse().ok()?, starttime: f.get(19)?.parse().ok()? })
}

pub fn stat(pid: i32) -> Option<Stat> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

pub fn is_kernel_thread(st: &Stat) -> bool {
    st.flags & PF_KTHREAD != 0
}

pub fn comm(pid: i32) -> Option<String> {
    let mut s = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    if s.ends_with('\n') {
        s.pop();
    }
    Some(s)
}

pub fn exe(pid: i32) -> Option<String> {
    let p = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = p.to_string_lossy();
    Some(s.strip_suffix(" (deleted)").unwrap_or(&s).to_string())
}

pub fn cmdline(pid: i32) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(&raw);
    Some(String::from_utf8_lossy(trimmed).replace('\0', " "))
}

pub fn pids() -> Vec<i32> {
    let Ok(dir) = fs::read_dir("/proc") else { return Vec::new() };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
}

fn tids(pid: i32) -> Vec<i32> {
    let Ok(dir) = fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
}

fn check(ret: i64) -> io::Result<()> {
    if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn apply_thread(tid: i32, s: &Settings) -> io::Result<()> {
    if let Some(sched) = s.sched {
        let (policy, prio) = sched.policy();
        let param = libc::sched_param { sched_priority: prio };
        check(unsafe { libc::sched_setscheduler(tid, policy, &param) } as i64)?;
    }
    if let Some(n) = s.nice {
        check(unsafe { libc::setpriority(libc::PRIO_PROCESS, tid as libc::id_t, n) } as i64)?;
    }
    if let Some(io) = s.ionice {
        check(unsafe { libc::syscall(libc::SYS_ioprio_set, 1, tid, io.raw()) })?;
    }
    Ok(())
}

pub fn apply(pid: i32, s: &Settings) -> io::Result<()> {
    let mut done: Vec<i32> = Vec::new();
    let mut first_err = None;
    for _ in 0..4 {
        let pending: Vec<i32> = tids(pid).into_iter().filter(|t| !done.contains(t)).collect();
        if pending.is_empty() {
            break;
        }
        for tid in pending {
            match apply_thread(tid, s) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
            done.push(tid);
        }
    }
    if done.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ESRCH));
    }
    if let Some(o) = s.oom_score_adj
        && let Err(e) = fs::write(format!("/proc/{pid}/oom_score_adj"), o.to_string())
        && e.kind() != io::ErrorKind::NotFound
    {
        first_err.get_or_insert(e);
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_odd_comm() {
        let line = "1234 (we ird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 7 1 0 98765 1000 50 18446744073709551615";
        let st = parse_stat(line).unwrap();
        assert_eq!(st.flags, 4194560);
        assert_eq!(st.starttime, 98765);
        assert!(!is_kernel_thread(&st));
    }

    #[test]
    fn reads_self() {
        let pid = std::process::id() as i32;
        assert!(stat(pid).is_some());
        assert!(comm(pid).is_some());
        assert!(pids().contains(&pid));
    }
}
