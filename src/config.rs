use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;

pub const DEFAULT_PATH: &str = "/etc/process-priority/config.toml";
pub const COMM_LEN: usize = 15;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_rescan")]
    rescan_interval: u64,
    #[serde(default)]
    log_applied: bool,
    #[serde(default)]
    disable_autogroup: bool,
    #[serde(default)]
    types: BTreeMap<String, RawType>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawType {
    nice: Option<i32>,
    ionice: Option<String>,
    sched: Option<String>,
    oom_score_adj: Option<i32>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    exes: Vec<String>,
    #[serde(default)]
    cmdlines: Vec<String>,
}

fn default_rescan() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoClass {
    Realtime,
    BestEffort,
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoPrio {
    pub class: IoClass,
    pub level: u8,
}

impl IoPrio {
    pub fn raw(self) -> i32 {
        let class = match self.class {
            IoClass::Realtime => 1,
            IoClass::BestEffort => 2,
            IoClass::Idle => 3,
        };
        (class << 13) | self.level as i32
    }
}

impl fmt::Display for IoPrio {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.class {
            IoClass::Realtime => write!(f, "realtime:{}", self.level),
            IoClass::BestEffort => write!(f, "best-effort:{}", self.level),
            IoClass::Idle => write!(f, "idle"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sched {
    Other,
    Batch,
    Idle,
    Fifo(i32),
    Rr(i32),
}

impl Sched {
    pub fn policy(self) -> (i32, i32) {
        match self {
            Sched::Other => (libc::SCHED_OTHER, 0),
            Sched::Batch => (libc::SCHED_BATCH, 0),
            Sched::Idle => (libc::SCHED_IDLE, 0),
            Sched::Fifo(p) => (libc::SCHED_FIFO, p),
            Sched::Rr(p) => (libc::SCHED_RR, p),
        }
    }
}

impl fmt::Display for Sched {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Sched::Other => write!(f, "other"),
            Sched::Batch => write!(f, "batch"),
            Sched::Idle => write!(f, "idle"),
            Sched::Fifo(p) => write!(f, "fifo:{p}"),
            Sched::Rr(p) => write!(f, "rr:{p}"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub nice: Option<i32>,
    pub ionice: Option<IoPrio>,
    pub sched: Option<Sched>,
    pub oom_score_adj: Option<i32>,
}

impl Settings {
    pub fn is_empty(&self) -> bool {
        *self == Settings::default()
    }
}

impl fmt::Display for Settings {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(n) = self.nice {
            parts.push(format!("nice {n}"));
        }
        if let Some(io) = self.ionice {
            parts.push(format!("ionice {io}"));
        }
        if let Some(s) = self.sched {
            parts.push(format!("sched {s}"));
        }
        if let Some(o) = self.oom_score_adj {
            parts.push(format!("oom_score_adj {o}"));
        }
        if parts.is_empty() {
            write!(f, "nothing")
        } else {
            write!(f, "{}", parts.join(", "))
        }
    }
}

pub struct Type {
    pub name: String,
    pub settings: Settings,
}

pub struct Config {
    pub rescan_interval: u64,
    pub log_applied: bool,
    pub disable_autogroup: bool,
    pub types: Vec<Type>,
    names: HashMap<String, usize>,
    exes: HashMap<String, usize>,
    cmdlines: Vec<(Regex, usize)>,
    pub warnings: Vec<String>,
}

pub struct Candidate<'a> {
    pub comm: &'a str,
    pub exe: Option<&'a str>,
    pub cmdline: Option<&'a str>,
}

fn parse_ionice(s: &str) -> Result<IoPrio, String> {
    let (class, level) = match s.split_once(':') {
        Some((c, l)) => (c, Some(l)),
        None => (s, None),
    };
    let class = match class {
        "realtime" | "rt" => IoClass::Realtime,
        "best-effort" | "be" => IoClass::BestEffort,
        "idle" => IoClass::Idle,
        _ => return Err(format!("unknown ionice class \"{class}\" (realtime, best-effort, idle)")),
    };
    let level = match (class, level) {
        (IoClass::Idle, Some(_)) => return Err("ionice idle takes no level".into()),
        (IoClass::Idle, None) => 0,
        (_, None) => 4,
        (_, Some(l)) => match l.parse::<u8>() {
            Ok(v) if v <= 7 => v,
            _ => return Err(format!("ionice level \"{l}\" must be 0-7")),
        },
    };
    Ok(IoPrio { class, level })
}

fn parse_sched(s: &str) -> Result<Sched, String> {
    let (policy, prio) = match s.split_once(':') {
        Some((p, v)) => (p, Some(v)),
        None => (s, None),
    };
    let rt_prio = |v: Option<&str>| -> Result<i32, String> {
        match v.map(str::parse::<i32>) {
            Some(Ok(p)) if (1..=99).contains(&p) => Ok(p),
            _ => Err(format!("sched \"{s}\" needs a priority 1-99, e.g. \"{policy}:10\"")),
        }
    };
    let no_prio = |sched: Sched| -> Result<Sched, String> {
        match prio {
            Some(_) => Err(format!("sched \"{policy}\" takes no priority")),
            None => Ok(sched),
        }
    };
    match policy {
        "other" | "normal" => no_prio(Sched::Other),
        "batch" => no_prio(Sched::Batch),
        "idle" => no_prio(Sched::Idle),
        "fifo" => Ok(Sched::Fifo(rt_prio(prio)?)),
        "rr" => Ok(Sched::Rr(rt_prio(prio)?)),
        _ => Err(format!("unknown sched policy \"{policy}\" (other, batch, idle, fifo, rr)")),
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut cfg = Config {
            rescan_interval: raw.rescan_interval,
            log_applied: raw.log_applied,
            disable_autogroup: raw.disable_autogroup,
            types: Vec::new(),
            names: HashMap::new(),
            exes: HashMap::new(),
            cmdlines: Vec::new(),
            warnings: Vec::new(),
        };
        let mut errors = Vec::new();

        for (tname, t) in raw.types {
            let idx = cfg.types.len();
            let mut err = |msg: String| errors.push(format!("[types.{tname}]: {msg}"));
            let mut settings = Settings { nice: t.nice, oom_score_adj: t.oom_score_adj, ..Default::default() };
            if let Some(n) = t.nice
                && !(-20..=19).contains(&n)
            {
                err(format!("nice {n} must be -20 to 19"));
            }
            if let Some(o) = t.oom_score_adj
                && !(-1000..=1000).contains(&o)
            {
                err(format!("oom_score_adj {o} must be -1000 to 1000"));
            }
            match t.ionice.as_deref().map(parse_ionice) {
                Some(Ok(io)) => settings.ionice = Some(io),
                Some(Err(e)) => err(e),
                None => {}
            }
            match t.sched.as_deref().map(parse_sched) {
                Some(Ok(s)) => settings.sched = Some(s),
                Some(Err(e)) => err(e),
                None => {}
            }
            for name in t.names {
                if name.is_empty() {
                    err("empty name".into());
                } else if let Some(&other) = cfg.names.get(&name) {
                    err(format!("name \"{name}\" is already in [types.{}]", cfg.types[other].name));
                } else {
                    cfg.names.insert(name, idx);
                }
            }
            for exe in t.exes {
                if !exe.starts_with('/') {
                    err(format!("exe \"{exe}\" must be an absolute path"));
                } else if let Some(&other) = cfg.exes.get(&exe) {
                    err(format!("exe \"{exe}\" is already in [types.{}]", cfg.types[other].name));
                } else {
                    cfg.exes.insert(exe, idx);
                }
            }
            for pat in t.cmdlines {
                match Regex::new(&pat) {
                    Ok(re) => cfg.cmdlines.push((re, idx)),
                    Err(e) => err(format!("cmdline regex \"{pat}\": {e}")),
                }
            }
            if settings.is_empty() {
                cfg.warnings.push(format!("[types.{tname}] sets nothing"));
            }
            cfg.types.push(Type { name: tname, settings });
        }

        for (i, t) in cfg.types.iter().enumerate() {
            let used = cfg.names.values().any(|&x| x == i) || cfg.exes.values().any(|&x| x == i) || cfg.cmdlines.iter().any(|(_, x)| *x == i);
            if !used {
                cfg.warnings.push(format!("[types.{}] matches no processes (no names, exes or cmdlines)", t.name));
            }
        }

        if errors.is_empty() { Ok(cfg) } else { Err(errors.join("\n")) }
    }

    pub fn needs_cmdline(&self) -> bool {
        !self.cmdlines.is_empty()
    }

    pub fn find(&self, c: &Candidate) -> Option<&Type> {
        if let Some(exe) = c.exe {
            if let Some(&i) = self.exes.get(exe) {
                return Some(&self.types[i]);
            }
            if let Some(base) = exe.rsplit('/').next()
                && let Some(&i) = self.names.get(base)
            {
                return Some(&self.types[i]);
            }
        }
        if let Some(&i) = self.names.get(c.comm) {
            return Some(&self.types[i]);
        }
        if c.comm.len() == COMM_LEN
            && let Some((_, &i)) = self.names.iter().find(|(n, _)| n.len() > COMM_LEN && n.as_bytes().starts_with(c.comm.as_bytes()))
        {
            return Some(&self.types[i]);
        }
        if let Some(cmd) = c.cmdline {
            for (re, i) in &self.cmdlines {
                if re.is_match(cmd) {
                    return Some(&self.types[*i]);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[types.audio]
nice = -11
names = ["pipewire", "wireplumber"]

[types.build]
nice = 15
ionice = "idle"
sched = "batch"
names = ["rustc", "rust-analyzer-proc-macro-srv"]
exes = ["/usr/bin/make"]
cmdlines = ["^python3? .*setup\\.py"]
"#;

    fn cand<'a>(comm: &'a str, exe: Option<&'a str>, cmdline: Option<&'a str>) -> Candidate<'a> {
        Candidate { comm, exe, cmdline }
    }

    #[test]
    fn parses_sample() {
        let cfg = Config::parse(SAMPLE).unwrap();
        assert_eq!(cfg.types.len(), 2);
        assert_eq!(cfg.rescan_interval, 60);
        let b = &cfg.types[1];
        assert_eq!(b.settings.ionice, Some(IoPrio { class: IoClass::Idle, level: 0 }));
        assert_eq!(b.settings.sched, Some(Sched::Batch));
        assert!(cfg.warnings.is_empty());
    }

    #[test]
    fn matches() {
        let cfg = Config::parse(SAMPLE).unwrap();
        let name = |c: Candidate| cfg.find(&c).map(|t| t.name.clone());
        assert_eq!(name(cand("pipewire", None, None)).as_deref(), Some("audio"));
        assert_eq!(name(cand("rust-analyzer-p", None, None)).as_deref(), Some("build"));
        assert_eq!(name(cand("weird", Some("/usr/bin/rustc"), None)).as_deref(), Some("build"));
        assert_eq!(name(cand("gmake", Some("/usr/bin/make"), None)).as_deref(), Some("build"));
        assert_eq!(name(cand("python3", None, Some("python3 ./setup.py build"))).as_deref(), Some("build"));
        assert_eq!(name(cand("pipewire-pul", None, None)), None);
        assert_eq!(name(cand("bash", Some("/usr/bin/bash"), Some("bash"))), None);
    }

    #[test]
    fn rejects_bad_values() {
        assert!(Config::parse("[types.a]\nnice = 30\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nionice = \"be:9\"\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nionice = \"idle:3\"\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nsched = \"fifo\"\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nsched = \"batch:3\"\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nnice = 1\nnames=[\"x\"]\n[types.b]\nnice = 2\nnames=[\"x\"]").is_err());
        assert!(Config::parse("[types.a]\nnice = 1\nbogus = 1").is_err());
        assert!(Config::parse("[types.a]\nnice = 1\nexes = [\"rel\"]").is_err());
    }

    #[test]
    fn ionice_and_sched_forms() {
        assert_eq!(parse_ionice("be").unwrap(), IoPrio { class: IoClass::BestEffort, level: 4 });
        assert_eq!(parse_ionice("realtime:2").unwrap().raw(), (1 << 13) | 2);
        assert_eq!(parse_sched("rr:10").unwrap(), Sched::Rr(10));
        assert!(parse_sched("rr:0").is_err());
    }

    #[test]
    fn warns_on_empty_types() {
        let cfg = Config::parse("[types.a]\nnames = [\"x\"]\n[types.b]\nnice = 3").unwrap();
        assert_eq!(cfg.warnings.len(), 2);
    }
}
