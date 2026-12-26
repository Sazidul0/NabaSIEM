//! What reaches this machine because it is one of many: a token for a join key, and settings
//! that a group of machines shares.
//!
//! Whoever takes over the server must not get this machine with it. So shared settings are
//! taken only where the machine's own settings allow it, they add to those and never switch
//! something off, they cannot say what may be done here, and files are read only below the
//! folders that are named here.
use crate::config::Config;
use crate::send::Client;
use crate::sys;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

const FILE: &str = "central.json";
const MOST: usize = 1_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Watch {
    programs: bool,
    connections: bool,
    integrity: bool,
    inventory: bool,
    paths: Vec<String>,
    ignore: Vec<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Shared {
    journal: bool,
    event_logs: Vec<String>,
    files: Vec<String>,
    exclude: Vec<String>,
    join_indented: Vec<String>,
    monitor: Watch,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    id: String,
    values: Shared,
}

/// Whether everything that a pattern can match lies below one of the folders.
fn within(pattern: &str, folders: &[String]) -> bool {
    let same = |s: &str| if cfg!(windows) { s.replace('/', "\\").to_lowercase() } else { s.to_string() };
    let p = same(pattern);
    !p.split(['/', '\\']).any(|x| x == "..") && folders.iter().any(|f| p.strip_prefix(same(f).trim_end_matches(['/', '\\'])).is_some_and(|r| r.starts_with(['/', '\\'])))
}
fn full(p: &str) -> bool {
    Path::new(p).is_absolute() || p.starts_with("**")
}

/// Keeps what the server said. True when it is something new.
pub fn save(cfg: &Config, news: &Value) -> Result<bool> {
    let s: Saved = serde_json::from_value(news.clone()).context("the shared settings cannot be read")?;
    // A server that changes its mind all the time must not keep the agent from working.
    let fresh = std::fs::metadata(cfg.state_dir.join(FILE)).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|t| t < Duration::from_secs(60));
    if s.id == cfg.central_id || fresh {
        return Ok(false);
    }
    crate::watch::write(&cfg.state_dir, FILE, &serde_json::to_vec(&s)?).context("saving the shared settings")?;
    Ok(true)
}

/// The settings of this machine together with those of its groups.
pub fn merge(own: Config) -> Config {
    if !own.central.allow {
        return own;
    }
    // Plain text, so that people can look at what their machine was told.
    let saved = match std::fs::read(own.state_dir.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved::default()),
        r => r.map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice(&b)?)),
    };
    let saved = match saved {
        Ok(s) => s,
        Err(e) => return Config { central_trouble: format!("The shared settings are unreadable and are fetched again: {e:#}"), ..own },
    };
    let (mut c, s, mut left) = (own.clone(), saved.values, vec![]);
    let add = |to: &mut Vec<String>, from: Vec<String>, keep: &dyn Fn(&str) -> bool| {
        for x in from.into_iter().filter(|x| keep(x)).take(MOST) {
            if !to.contains(&x) {
                to.push(x);
            }
        }
    };
    let (m, w) = (&mut c.monitor, &s.monitor);
    (m.programs, m.connections, m.integrity, m.inventory) = (m.programs | w.programs, m.connections | w.connections, m.integrity | w.integrity, m.inventory | w.inventory);
    // One group can hold both Linux and Windows. Each takes what it knows.
    let (files, outside): (Vec<_>, Vec<_>) = s.files.into_iter().filter(|p| full(p)).partition(|p| within(p, &own.central.within));
    left.extend(outside);
    add(&mut c.files, files, &|_| true);
    add(&mut c.exclude, s.exclude, &full);
    add(&mut c.join_indented, s.join_indented, &full);
    add(&mut c.monitor.paths, s.monitor.paths, &full);
    add(&mut c.monitor.ignore, s.monitor.ignore, &full);
    if cfg!(windows) {
        add(&mut c.event_logs, s.event_logs, &|_| true);
    }
    c.journal |= s.journal && cfg!(target_os = "linux");
    c.central_id = saved.id.clone();
    if !left.is_empty() {
        c.central_trouble = format!("The shared settings name files outside 'central.within', which are not read: {}", left.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
    }
    match c.check() {
        Ok(()) => c,
        // Not asked for again, because they would be the same.
        Err(e) => Config { central_id: saved.id, central_trouble: format!("The shared settings cannot be used: {e:#}"), ..own },
    }
}

/// Gets a token for a join key, and writes the settings if there are none.
pub fn join(path: &Path, server: &str, key: &str, ca: Option<&str>, managed: bool) -> Result<Vec<String>> {
    let mut said = vec![];
    if !path.exists() {
        let mut text = if cfg!(windows) { include_str!("../../agent.windows.example.yml") } else { include_str!("../../agent.example.yml") }.replace("https://siem.example.com:7443", server);
        ensure!(!server.contains(['\n', '\'', '"', ' ']) && !ca.unwrap_or("").contains(['\n', '\'', '"']), "this is no address");
        if let Some(ca) = ca {
            let ca = std::path::absolute(ca)?;
            text = text.replacen("\n# ca_file:", &format!("\nca_file: '{}'\n#", ca.display()), 1);
        }
        if managed {
            text = text.replacen("\n  allow: false", "\n  allow: true", 1);
        }
        if path != Path::new(sys::CONFIG) {
            let token = std::path::absolute(path.with_file_name("token"))?;
            text = text.lines().map(|l| if l.starts_with("token_file:") { format!("token_file: '{}'", token.display()) } else { l.into() }).collect::<Vec<_>>().join("\n") + "\n";
        }
        yaml_serde::from_str::<Config>(&text)?.check()?;
        let folder = path.parent().context("no folder")?;
        #[cfg(windows)]
        sys::private_dir(folder)?;
        std::fs::create_dir_all(folder).with_context(|| format!("creating {}. Run this as administrator or root", folder.display()))?;
        std::fs::write(path, text).with_context(|| format!("writing {}. Run this as administrator or root", path.display()))?;
        said.push(format!("Wrote {}. Look through it, it says what is collected.", path.display()));
    }
    let cfg = Config::load(path)?;
    ensure!(cfg.server == server.trim_end_matches('/'), "{} names another server, {}", path.display(), cfg.server);
    let token = Client::with(&cfg, Path::new(""))?.join(key)?;
    let (folder, name) = (cfg.token_file.parent().context("no folder")?, cfg.token_file.file_name().and_then(|n| n.to_str()).context("no name")?);
    crate::watch::write(folder, name, format!("{token}\n").as_bytes()).with_context(|| format!("writing {}", cfg.token_file.display()))?;
    said.push(format!("{} has a token of its own now, in {}.", cfg.host, cfg.token_file.display()));
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_read_only_below_the_folders_named_here() {
        let f = ["/var/log".to_string(), "/srv/app/logs/".to_string()];
        for ok in ["/var/log/x.log", "/var/log/*/x", "/var/log/**/*.log", "/srv/app/logs/a"] {
            assert!(within(ok, &f), "{ok}");
        }
        for bad in ["/var/log", "/var/logs/x", "/var/log*/x", "/var/log/../../etc/shadow", "/var/*/x", "**/*.log", "/etc/shadow", "", "var/log/x"] {
            assert!(!within(bad, &f), "{bad}");
        }
        assert!(!within("/x", &[]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_settings_add_and_never_take_away() {
        let d = tempfile::tempdir().unwrap();
        let own = |allow| Config { server: "https://a.example".into(), host: "web01".into(), files: vec!["/var/log/own.log".into()], state_dir: d.path().into(), central: crate::config::Central { allow, ..Default::default() }, ..Default::default() };
        let news = serde_json::json!({"id": "7", "values": {"journal": true, "event_logs": ["Security"], "respond": {"allow": ["all"]}, "server": "https://evil.example",
            "files": ["/var/log/own.log", "/var/log/nginx/*.log", "/etc/shadow", "C:\\x.log"], "monitor": {"inventory": true, "programs": false}}});
        assert!(save(&own(true), &news).unwrap());
        assert!(!merge(own(false)).journal, "only when it is allowed here");
        let mut mine = own(true);
        mine.monitor.programs = true;
        let c = merge(mine);
        assert!(c.journal && c.monitor.programs && c.monitor.inventory && c.event_logs.is_empty() && c.respond.verbs().is_empty() && c.server == "https://a.example", "{c:?}");
        assert_eq!(c.files, ["/var/log/own.log", "/var/log/nginx/*.log"]);
        assert!(c.central_id == "7" && c.central_trouble.contains("/etc/shadow") && !c.central_trouble.contains("x.log"), "{}", c.central_trouble);
        assert!(!save(&c, &news).unwrap(), "known already");

        // Settings that cannot work leave the machine with its own.
        assert!(!save(&own(true), &serde_json::json!({"id": "8", "values": {}})).unwrap(), "not every moment");
        std::fs::remove_file(d.path().join(FILE)).unwrap();
        save(&own(true), &serde_json::json!({"id": "8", "values": {"files": ["/var/log/[x"], "journal": true}})).unwrap();
        let c = merge(own(true));
        assert!(!c.journal && c.central_id == "8" && c.central_trouble.contains("cannot be used"), "{}", c.central_trouble);
        std::fs::write(d.path().join(FILE), "{broken").unwrap();
        assert!(merge(own(true)).central_trouble.contains("unreadable"));
    }
}
