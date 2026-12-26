//! Many machines at once: a key with which they join on their own, and settings they share.
//!
//! A join key is good for a short time and a few machines. Each machine gets a token of its
//! own for it, so a key that leaks later is worth nothing, and nobody can take the place of
//! a machine that is there already.
//!
//! Shared settings only say what to collect and watch. An agent takes them only when the
//! settings on its machine allow that. They can switch something on but never off, and the
//! agent has no way to be told by them what may be done to its machine.
use crate::audit;
use crate::store::{self, Role};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS join_keys(hash TEXT PRIMARY KEY, tenant TEXT NOT NULL, made_by TEXT NOT NULL, expires INTEGER NOT NULL, machines INTEGER NOT NULL) WITHOUT ROWID;
";
const HOUR_MS: i64 = 3_600_000;

pub fn join_key(c: &Connection, tenant: &str, by: &str, hours: i64, machines: i64) -> Result<String> {
    ensure!((1..=24 * 30).contains(&hours), "a join key is good for 1 to 720 hours");
    ensure!((1..=10_000).contains(&machines), "a join key is good for 1 to 10000 machines");
    ensure!(store::is_name(tenant), "'{tenant}' cannot be the name of a customer");
    let (key, now) = (store::new_secret().replacen("naba_", "nabaj_", 1), crate::model::now_ms());
    c.execute("DELETE FROM join_keys WHERE expires<?1 OR machines<1", [now])?;
    c.execute("INSERT INTO join_keys VALUES(?1,?2,?3,?4,?5)", params![crate::auth::hash(&key), tenant, by, now + hours * HOUR_MS, machines])?;
    audit::record(c, tenant, by, "join_key.created", json!({"hours": hours, "machines": machines}))?;
    Ok(key)
}

pub fn end_join_keys(c: &Connection, tenant: &str, by: &str) -> Result<usize> {
    let n = c.execute("DELETE FROM join_keys WHERE tenant=?1", [tenant])?;
    if n > 0 {
        audit::record(c, tenant, by, "join_key.ended", json!({"keys": n}))?;
    }
    Ok(n)
}

pub enum Joined {
    Token(String),
    /// Unknown, used up or too old. Nobody is told which.
    BadKey,
    No(String),
}

/// Gives a machine a token of its own.
pub fn join(c: &Connection, key: &str, host: &str, ip: &str) -> Result<Joined> {
    let (hash, now) = (crate::auth::hash(key), crate::model::now_ms());
    let Some((tenant, by)) = c.query_row("SELECT tenant,made_by FROM join_keys WHERE hash=?1 AND expires>?2 AND machines>0", params![hash, now], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).optional()? else {
        return Ok(Joined::BadKey);
    };
    let full = host.trim().to_lowercase();
    // A long name counts by its first part, as everywhere else.
    let name = if full.len() > 64 { full.split('.').next().unwrap_or("").to_string() } else { full.clone() };
    if !store::is_name(&name) || store::is_reserved(&name) || name == crate::agents::SERVER {
        return Ok(Joined::No(format!("a machine called '{}' cannot join by itself. Give it another name with 'host' in its settings", crate::respond::clean(host, 100))));
    }
    let known: Vec<(String, bool, bool)> = c
        .prepare("SELECT t.name, t.revoked IS NULL AND t.expires>?2, EXISTS(SELECT 1 FROM token_use u WHERE u.tenant=t.tenant AND u.name=t.name) OR EXISTS(SELECT 1 FROM agents a WHERE a.tenant=t.tenant AND a.name=t.name) FROM tokens t WHERE t.tenant=?1 AND t.role='agent'")?
        .query_map(params![tenant, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let own: Vec<_> = known.iter().filter(|k| store::belongs(&k.0, &full)).collect();
    if own.is_empty() {
        let other: Option<String> = c.query_row("SELECT role FROM tokens WHERE tenant=?1 AND name=?2 COLLATE NOCASE", [&tenant, &name], |r| r.get(0)).optional()?;
        if let Some(role) = other {
            return Ok(Joined::No(format!("there is a token with the name {name} and the role {role} already. Give this machine another name with 'host' in its settings, or make a token for it by hand")));
        }
    }
    // Otherwise whoever has a key could throw out any machine and speak in its name.
    if own.iter().any(|k| k.1 && k.2) {
        return Ok(Joined::No(format!("{full} is known here already. If it was set up anew, first run on the server: nabasiem token revoke {tenant} {}", own[0].0)));
    }
    let token = match own.first() {
        Some(k) => store::renew_token(c, &tenant, &k.0, None)?.context("the token is gone")?.0,
        None => store::create_token(c, &tenant, &name, Role::Agent, Role::Agent.usual_days())?,
    };
    // A machine that never got the answer asks again, which costs nothing.
    if !own.iter().any(|k| k.1) {
        c.execute("UPDATE join_keys SET machines=machines-1 WHERE hash=?1", [&hash])?;
    }
    audit::record(c, &tenant, "join key", "machine.joined", json!({"host": full, "address": ip, "key_from": by}))?;
    Ok(Joined::Token(token))
}

/// What the agent takes from here. The same words as in its own settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Watch {
    pub programs: bool,
    pub connections: bool,
    pub integrity: bool,
    pub inventory: bool,
    pub paths: Vec<String>,
    pub ignore: Vec<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Shared {
    pub journal: bool,
    pub event_logs: Vec<String>,
    pub files: Vec<String>,
    pub exclude: Vec<String>,
    pub join_indented: Vec<String>,
    pub monitor: Watch,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    /// Empty = every customer.
    #[serde(default)]
    tenant: String,
    /// Names of machines. * stands for anything, ? for one letter.
    machines: Vec<String>,
    #[serde(default)]
    settings: Shared,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Groups {
    groups: Vec<Group>,
}

fn read(path: &Path) -> Result<Vec<Group>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let g: Groups = yaml_serde::from_str(&text).with_context(|| format!("in {}", path.display()))?;
    for (i, a) in g.groups.iter().enumerate() {
        ensure!(!a.name.is_empty() && a.name.len() <= 40 && !a.name.chars().any(char::is_control), "each group in {} needs a short name", path.display());
        ensure!(!g.groups[..i].iter().any(|b| b.name == a.name), "two groups in {} are called '{}'", path.display(), a.name);
        ensure!(!a.machines.is_empty(), "the group '{}' in {} has no 'machines'. Use [\"*\"] for all", a.name, path.display());
        let s = &a.settings;
        for p in [&s.files, &s.exclude, &s.join_indented, &s.monitor.paths, &s.monitor.ignore].into_iter().flatten() {
            let full = p.starts_with('/') || p.starts_with("**") || p.as_bytes().get(1..3) == Some(b":\\");
            ensure!(full && !p.split(['/', '\\']).any(|x| x == ".."), "'{p}' in the group '{}' must be a full path without ..", a.name);
        }
        ensure!([&s.files, &s.exclude, &s.join_indented, &s.event_logs, &s.monitor.paths, &s.monitor.ignore].iter().all(|l| l.len() <= 200), "the group '{}' has a list with more than 200 entries", a.name);
    }
    Ok(g.groups)
}

/// Whether a name fits a pattern with * and ?.
pub(crate) fn fits(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.to_lowercase().chars().collect(), name.to_lowercase().chars().collect());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == '?' || p[i] == n[j]) {
            (i, j) = (i + 1, j + 1);
        } else if let Some((s, from)) = star {
            star = Some((s, from + 1));
            (i, j) = (s + 1, from + 1);
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// The groups of machines. The file is read again when it changes.
#[derive(Default)]
pub struct Fleet {
    path: PathBuf,
    now: Mutex<Now>,
}
#[derive(Default)]
struct Now {
    groups: Arc<Vec<Group>>,
    looked: Option<Instant>,
    stamp: Option<SystemTime>,
}
impl Fleet {
    pub fn open(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Ok(Self::default());
        }
        let stamp = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        Ok(Self { path: path.into(), now: Mutex::new(Now { groups: Arc::new(read(path)?), looked: Some(Instant::now()), stamp }) })
    }

    fn groups(&self, trouble: impl Fn(String)) -> Arc<Vec<Group>> {
        let mut n = self.now.lock().unwrap_or_else(|p| p.into_inner());
        if !self.path.as_os_str().is_empty() && n.looked.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            n.looked = Some(Instant::now());
            let stamp = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
            if stamp != n.stamp {
                n.stamp = stamp;
                match read(&self.path) {
                    Ok(g) => n.groups = Arc::new(g),
                    Err(e) => {
                        // The names of its groups are nobody else's business.
                        eprintln!("the shared settings for agents cannot be used: {e:#}");
                        trouble("the shared settings for agents cannot be used, so the ones from before stay. The log of the server says why".into())
                    }
                }
            }
        }
        n.groups.clone()
    }

    /// Everything that the groups of a machine say together, and a number for it. No number
    /// means that there is nothing.
    pub fn of(&self, tenant: &str, host: &str, trouble: impl Fn(String)) -> (String, Shared, Vec<String>) {
        let (mut all, mut names) = (Shared::default(), vec![]);
        for g in self.groups(trouble).iter().filter(|g| g.tenant.is_empty() || g.tenant == tenant) {
            if !g.machines.iter().any(|m| fits(m, host) || host.split_once('.').is_some_and(|(short, _)| fits(m, short))) {
                continue;
            }
            names.push(g.name.clone());
            let (s, m, w) = (&g.settings, &mut all.monitor, &g.settings.monitor);
            (m.programs, m.connections, m.integrity, m.inventory) = (m.programs | w.programs, m.connections | w.connections, m.integrity | w.integrity, m.inventory | w.inventory);
            all.journal |= s.journal;
            for (to, from) in [(&mut m.paths, &w.paths), (&mut m.ignore, &w.ignore), (&mut all.event_logs, &s.event_logs), (&mut all.files, &s.files), (&mut all.exclude, &s.exclude), (&mut all.join_indented, &s.join_indented)] {
                for x in from.iter().filter(|x| !to.contains(x)).cloned().collect::<Vec<_>>() {
                    to.push(x);
                }
            }
        }
        let id = if all == Shared::default() { String::new() } else { crate::model::sha256_hex(&[&json!(all).to_string()])[..16].to_string() };
        (id, all, names)
    }

    /// What to tell an agent that says which settings it has, if there is something new.
    pub fn news(&self, tenant: &str, host: &str, has: &str, trouble: impl Fn(String)) -> Option<Value> {
        let (id, all, _) = self.of(tenant, host, trouble);
        (id != has).then(|| json!({"id": id, "values": all}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_lets_new_machines_join_and_none_be_replaced() {
        let d = tempfile::tempdir().unwrap();
        let c = store::open(d.path()).unwrap();
        let key = join_key(&c, "acme", "mia", 1, 2).unwrap();
        let ask = |key: &str, host: &str| match join(&c, key, host, "10.0.0.5").unwrap() { Joined::Token(t) => t, Joined::BadKey => "bad".into(), Joined::No(w) => w };
        let first = ask(&key, "Web01.example.com");
        assert_eq!(store::identify(&c, &crate::auth::hash(&first)).unwrap().map(|i| (i.tenant, i.name, i.role)), Some(("acme".into(), "web01.example.com".into(), Role::Agent)));
        let again = ask(&key, "web01.example.com");
        assert!(again.starts_with("naba_") && again != first, "the answer was lost, so it asks again");
        c.execute("INSERT INTO token_use VALUES('acme','web01.example.com',1)", []).unwrap();
        assert!(ask(&key, "web01").contains("known here already"), "not even under its short name");
        store::revoke_token(&c, "acme", "web01.example.com").unwrap();
        for bad in ["", "nabasiem-server", "a b", "web/01", &"x".repeat(70)] {
            assert!(ask(&key, bad).contains("cannot join"), "{bad}");
        }
        assert!(ask(&key, "web01").starts_with("naba_"), "set up anew");
        assert_eq!((ask(&key, "web02"), ask("nabaj_x", "web02"), ask("", "web02")), ("bad".into(), "bad".into(), "bad".into()), "two machines were allowed");
        let key = join_key(&c, "acme", "mia", 1, 1).unwrap();
        c.execute("UPDATE join_keys SET expires=1", []).unwrap();
        assert_eq!(ask(&key, "web03"), "bad", "too late");
        let key = join_key(&c, "acme", "mia", 1, 1).unwrap();
        assert_eq!((end_join_keys(&c, "acme", "mia").unwrap(), ask(&key, "web03")), (1, "bad".into()));
        assert!(join_key(&c, "acme", "mia", 0, 1).is_err() && join_key(&c, "acme", "mia", 1, 0).is_err() && join_key(&c, "a b", "mia", 1, 1).is_err());
    }

    #[test]
    fn groups_add_up_and_a_broken_file_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("agents.yml");
        std::fs::write(&f, "groups:\n  - { name: all, machines: ['*'], settings: { journal: true, monitor: { programs: true } } }\n  - { name: web, tenant: acme, machines: ['web??'], settings: { files: [/var/log/nginx/*.log], monitor: { inventory: true } } }\n").unwrap();
        let fleet = Fleet::open(&f).unwrap();
        let no = |t: String| panic!("{t}");
        let (id, all, names) = fleet.of("acme", "WEB01.example.com", no);
        assert!(all.journal && all.monitor.programs && all.monitor.inventory && all.files == ["/var/log/nginx/*.log"] && names == ["all", "web"]);
        assert!(fleet.news("acme", "web01", &id, no).is_none() && fleet.news("acme", "web01", "", no).is_some());
        assert_eq!(fleet.of("other", "web01", no).2, ["all"]);
        assert_eq!(fleet.of("acme", "web001", no).2, ["all"]);
        std::fs::write(&f, "groups: [{ name: x, machines: [], settings: {} }]").unwrap();
        fleet.now.lock().unwrap().looked = None;
        fleet.now.lock().unwrap().stamp = None;
        let said = std::cell::RefCell::new(String::new());
        assert_eq!(fleet.of("acme", "web01", |t| *said.borrow_mut() = t).0, id);
        assert!(said.borrow().contains("the ones from before stay") && !said.borrow().contains("machines"));
        for bad in ["groups: [{name: a, machines: ['*'], settings: {files: [/var/log/../../etc/shadow]}}]", "groups: [{name: a, machines: ['*'], settings: {respond: {allow: [all]}}}]", "groups: [{name: a, machines: ['*'], settings: {files: [x.log]}}]"] {
            std::fs::write(&f, bad).unwrap();
            assert!(Fleet::open(&f).is_err(), "{bad}");
        }
        assert_eq!(Fleet::default().of("acme", "web01", no).0, "");
        assert!(fits("a*b*c", "aXXbYYc") && !fits("a*b*c", "aXXbYY") && fits("*", "") && !fits("?", "") && fits("**", "x"));
    }
}
