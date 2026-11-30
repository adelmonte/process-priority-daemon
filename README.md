# process-priority-daemon

A small Rust daemon that sets process priorities (nice, I/O priority, scheduler
policy, OOM score) from a TOML file. It replaces ananicy-cpp.

What's different from ananicy-cpp:

- **No polling.** It listens to the kernel's process events (the netlink proc
  connector), so a process gets its priorities the moment it execs. With a
  polling interval, short-lived processes like compilers usually finish before
  anything sees them.
- **Children inherit priorities.** Child processes keep their parent's
  priorities (the kernel handles this) unless they match a rule of their own.
- **Every thread is covered.** On Linux, nice, ionice and scheduler policy are
  per thread, so each thread of a matched process is set.
- **Long names match.** Names longer than the kernel's 15-character `comm` match
  by executable file name or by the truncated comm.
- **Manual changes stick.** A process is matched once per exec and is not
  re-applied afterwards, so a manual `renice` is left alone.
- **One readable config.** Rules are grouped by type, and the config is
  validated with clear errors (`--check`).
- **Autogroup check.** It warns when scheduler autogroup makes nice values only
  apply within a session, and can turn autogroup off. The check is skipped while
  a sched_ext scheduler is loaded.

There are no cgroups, no JSON rules and no rule database. Expect a few dozen
rules you actually care about.

## Install

Arch:

```sh
cd packaging && makepkg -si
```

From source:

```sh
cargo build --release
sudo install -Dm755 target/release/process-priority-daemon /usr/bin/process-priority-daemon
sudo install -Dm644 config.toml /etc/process-priority/config.toml
```

Run it as root under your init system's service manager. It runs in the
foreground and logs to stderr.

## Usage

```
process-priority-daemon [options]

  -c, --config PATH   config file (default /etc/process-priority/config.toml)
      --check         validate the config and exit
      --dry-run       show which running processes match, change nothing
      --once          apply rules to running processes once and exit
```

`SIGHUP` reloads the config and re-applies it to every running process. If the
new config is invalid, the old one stays in effect.

## Config

```toml
rescan_interval = 60      # seconds between safety-net scans; 0 disables
log_applied = false       # log each process a rule is applied to
disable_autogroup = false # turn off scheduler autogroup at startup

[types.audio]
nice = -11
names = ["pipewire", "pipewire-pulse", "wireplumber"]

[types.build]
nice = 15
ionice = "idle"
sched = "batch"
names = ["rustc", "cc1", "cc1plus"]
exes = ["/usr/bin/make"]
cmdlines = ["^python3? .*setup\\.py"]
```

Settings (all optional):

| Key             | Values                                                       |
|-----------------|--------------------------------------------------------------|
| `nice`          | `-20` to `19`                                                |
| `ionice`        | `"idle"`, `"best-effort[:0-7]"`, `"realtime[:0-7]"`          |
| `sched`         | `"other"`, `"batch"`, `"idle"`, `"fifo:1-99"`, `"rr:1-99"`   |
| `oom_score_adj` | `-1000` to `1000`                                            |

Matchers:

| Key        | Matches                                                       |
|------------|---------------------------------------------------------------|
| `names`    | the process name (`comm`) or the executable's file name       |
| `exes`     | the absolute executable path                                  |
| `cmdlines` | a regular expression tested against the full command line     |

A name or exe can belong to only one type. When several matchers could apply,
the precedence is: exe path, then executable file name, then comm, then
cmdline regex (in alphabetical order of type).

## License

GPL-3.0-or-later
