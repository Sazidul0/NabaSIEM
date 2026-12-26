use crate::sys;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// What to watch on the machine itself, besides its logs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Monitor {
    /// Every program that starts, who started it, and its fingerprint.
    pub programs: bool,
    /// Which program talks to which address, and which one opens a port.
    pub connections: bool,
    /// Changes to important files.
    pub integrity: bool,
    /// Accounts, administrators, open ports, software, and what starts by itself.
    pub inventory: bool,
    /// Files and folders for `integrity`. Empty = a list that suits this system.
    pub paths: Vec<String>,
    pub ignore: Vec<String>,
    /// Lists of settings to check, besides the agent's own. Written like checks/linux.yml.
    pub check_files: Vec<String>,
}
impl Monitor {
    pub fn any(&self) -> bool {
        self.programs || self.connections || self.integrity || self.inventory
    }
}

/// Whether settings that a group of machines shares are taken from the server.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Central {
    pub allow: bool,
    /// The server may only name files below these folders.
    pub within: Vec<String>,
}
impl Default for Central {
    fn default() -> Self {
        Self { allow: false, within: sys::LOGS.iter().map(|l| l.to_string()).collect() }
    }
}

/// What people may have done to this machine from the console. Nothing by default.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Response {
    /// Names of measures, or "all" for every one but collect_file and collect_memory,
    /// which can hold private data.
    pub allow: Vec<String>,
    /// Holds the list of measures and the files taken out of use.
    pub dir: PathBuf,
    /// Larger files are neither copied nor taken away.
    pub max_file_mb: u64,
    /// Of the memory of one program, at most this much is copied.
    pub max_memory_mb: u64,
}
impl Default for Response {
    fn default() -> Self {
        Self { allow: vec![], dir: sys::RESPOND.into(), max_file_mb: 64, max_memory_mb: 512 }
    }
}
impl Response {
    pub fn verbs(&self) -> Vec<&'static str> {
        let all = self.allow.iter().any(|a| a == "all");
        let here = |v: &str| cfg!(feature = "dfir") || !crate::respond::FORENSIC.contains(&v);
        crate::respond::VERBS.into_iter().filter(|v| here(v) && (self.allow.iter().any(|a| a == v) || (all && !matches!(*v, "collect_file" | "collect_memory")))).collect()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address of the server, such as https://siem.example.com:7443
    pub server: String,
    /// A file that holds only the token of this machine, with the role 'agent'.
    pub token_file: PathBuf,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
    /// Send the token and logs unencrypted. Never needed for a server on this machine.
    pub allow_insecure_http: bool,
    /// Name of this machine. Empty = ask the system.
    pub host: String,
    /// Read the systemd journal. Linux only.
    pub journal: bool,
    /// Windows event logs to read, by their full names.
    pub event_logs: Vec<String>,
    pub monitor: Monitor,
    pub respond: Response,
    pub central: Central,
    /// Files to follow. * and ** work.
    pub files: Vec<String>,
    pub exclude: Vec<String>,
    /// Files in which an indented line continues the one before, such as stack traces.
    pub join_indented: Vec<String>,
    /// Follow a file that is a symbolic link. Off, because anyone who can write to a
    /// log folder could otherwise make the agent send a file only it can read.
    pub follow_links: bool,
    /// On the very first start, also send what the files already hold.
    pub read_existing: bool,
    pub state_dir: PathBuf,
    /// Largest amount kept on disk while the server cannot be reached.
    pub buffer_mb: u64,
    /// Never fill the disk beyond this point.
    pub min_free_mb: u64,
    /// Number of the shared settings in use, and what is wrong with them.
    #[serde(skip)]
    pub central_id: String,
    #[serde(skip)]
    pub central_trouble: String,
    #[serde(skip)]
    pub journalctl: PathBuf,
    /// The folder of the settings file.
    #[serde(skip)]
    pub home: PathBuf,
    /// Time between looks for new, renamed and deleted files.
    #[serde(skip)]
    pub scan: std::time::Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: String::new(),
            token_file: sys::TOKEN.into(),
            ca_file: None,
            allow_insecure_http: false,
            host: String::new(),
            journal: false,
            event_logs: vec![],
            monitor: Monitor::default(),
            respond: Response::default(),
            central: Central::default(),
            central_id: String::new(),
            central_trouble: String::new(),
            files: vec![],
            exclude: vec![],
            join_indented: vec![],
            follow_links: false,
            read_existing: false,
            state_dir: sys::STATE.into(),
            buffer_mb: 256,
            min_free_mb: 500,
            journalctl: "/usr/bin/journalctl".into(),
            home: PathBuf::new(),
            scan: std::time::Duration::from_secs(5),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut c: Self = yaml_serde::from_str(&text).with_context(|| format!("in {}", path.display()))?;
        c.check()?;
        c.home = path.parent().unwrap_or(Path::new("")).into();
        Ok(c)
    }

    pub fn check(&mut self) -> Result<()> {
        let uri: ureq::http::Uri = self.server.parse().ok().context("'server' must look like https://siem.example.com:7443")?;
        let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
        let here = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") if here || self.allow_insecure_http => {}
            Some("http") => bail!("'server' uses http, so anyone on the way could read the token and the logs. Use https"),
            _ => bail!("'server' must start with https://"),
        }
        if host.is_empty() || uri.authority().is_some_and(|a| a.as_str().contains('@')) || !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            bail!("'server' must be only a name or address and a port, such as https://siem.example.com:7443");
        }
        self.server = self.server.trim_end_matches('/').to_string();

        if self.host.is_empty() {
            self.host = sys::hostname();
        }
        if self.host.is_empty() || self.host.starts_with("localhost") || self.host.len() > 255 || self.host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("this machine calls itself '{}'. Set 'host' to a name that no other machine has", self.host);
        }
        if !self.journal && self.files.is_empty() && self.event_logs.is_empty() && !self.monitor.any() && !self.central.allow {
            bail!("nothing to collect. List some 'files', or switch on 'journal', 'event_logs' or something under 'monitor'");
        }
        if cfg!(windows) && self.journal {
            bail!("'journal' exists only on Linux. Use 'event_logs'");
        }
        if !cfg!(windows) && !self.event_logs.is_empty() {
            bail!("'event_logs' exists only on Windows. Use 'journal'");
        }
        if let Some(a) = self.respond.allow.iter().find(|a| *a != "all" && !crate::respond::VERBS.contains(&a.as_str())) {
            bail!("'{a}' under 'respond' is not something the agent can do. It knows {}", crate::respond::VERBS.join(", "));
        }
        if let Some(f) = self.central.within.iter().find(|f| !Path::new(f).is_absolute() || f.contains(['*', '?', '['])) {
            bail!("'{f}' under 'central.within' must be the full path of a folder");
        }
        self.event_logs.sort();
        self.event_logs.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        for p in self.files.iter().chain(&self.exclude).chain(&self.join_indented).chain(&self.monitor.paths).chain(&self.monitor.ignore) {
            glob::Pattern::new(p).with_context(|| format!("'{p}' is not a usable pattern"))?;
            if !Path::new(p).is_absolute() && !p.starts_with("**") {
                bail!("'{p}' must be a full path");
            }
        }
        self.buffer_mb = self.buffer_mb.max(10);
        Ok(())
    }

    /// What decides which files are read. Saved with the read positions.
    pub fn scope(&self) -> Vec<String> {
        let links = self.follow_links.then(|| "@links".to_string());
        self.files.iter().cloned().chain(self.exclude.iter().map(|x| format!("!{x}"))).chain(links).collect()
    }

    /// The copy that systemd hands over, in a place only this service can read.
    fn handed(&self) -> Option<PathBuf> {
        std::env::var_os("CREDENTIALS_DIRECTORY").map(|d| Path::new(&d).join("token")).filter(|f| f.is_file())
    }

    /// systemd makes its copy when the service starts. When the original beside the settings
    /// was replaced since then, only a new start brings the new one.
    #[cfg(unix)]
    pub fn token_replaced(&self) -> bool {
        self.handed().is_some_and(|copy| newer(&self.home.join("token"), &copy))
    }
    #[cfg(not(unix))]
    pub fn token_replaced(&self) -> bool {
        false
    }

    /// Reads the token each time it is needed, so a new one works without a restart.
    pub fn token(&self) -> Result<String> {
        let handed = self.handed();
        let f = handed.as_ref().unwrap_or(&self.token_file);
        if let Some(why) = sys::exposed(f).with_context(|| format!("reading the token file {}", f.display()))? {
            bail!("{why}");
        }
        let t = std::fs::read_to_string(f).with_context(|| format!("reading the token file {}", f.display()))?.trim().to_string();
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_graphic()) {
            bail!("{} must hold one token and nothing else", f.display());
        }
        Ok(t)
    }
}

/// By the time of the last change of any kind, which nobody sets back by moving a file there.
#[cfg(unix)]
fn newer(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let at = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.ctime(), m.ctime_nsec()));
    matches!((at(a), at(b)), (Some(a), Some(b)) if a > b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_new_token_is_noticed_even_if_its_file_is_old() {
        let d = tempfile::tempdir().unwrap();
        let (old, copy, new) = (d.path().join("old"), d.path().join("copy"), d.path().join("new"));
        let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&old, "1").unwrap();
        std::fs::write(&new, "2").unwrap();
        pause();
        std::fs::write(&copy, "1").unwrap();
        assert!(!newer(&old, &copy) && !newer(&d.path().join("missing"), &copy));
        pause();
        std::fs::rename(&new, &old).unwrap();
        assert!(newer(&old, &copy));
    }

    /// People copy these files and trust what they say.
    #[test]
    fn the_examples_are_understood_and_name_every_measure() {
        for (here, text) in [(!cfg!(windows), include_str!("../../agent.example.yml")), (cfg!(windows), include_str!("../../agent.windows.example.yml"))] {
            let words: Vec<&str> = text.split_whitespace().collect();
            let missing: Vec<_> = crate::respond::VERBS.iter().filter(|v| !words.contains(v)).collect();
            assert!(missing.is_empty(), "{missing:?}");
            let mut c: Config = yaml_serde::from_str(text).unwrap();
            assert!(c.respond.verbs().is_empty(), "nothing may be done to a machine by default");
            // Paths of the other system are not full paths here.
            assert!(!here || c.check().is_ok(), "{:?}", c.check());
        }
    }
}
