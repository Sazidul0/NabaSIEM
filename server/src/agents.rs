//! Keeps track of the agents that send logs. An agent that goes quiet is a
//! warning: the machine may be down, or someone switched the agent off.
use crate::fleet::Fleet;
use crate::model::sha256_hex;
use crate::pipeline::Stats;
use crate::respond::{self, Desk};
use crate::store::{self, Identity};
use crate::wal::{AppendError, Batch, Wal};
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Spellings of one machine's name that one token may bring along.
const MAX_HOSTS_PER_TOKEN: i64 = 20;
/// Tokens used for the wrong machine that are remembered at once, and how long nothing new is said.
const MAX_FOREIGN: usize = 1_000;
const TOLD_MS: i64 = 3_600_000;
/// When more than this many go quiet together, one warning covers them all. The
/// cause is then the network or a power cut, not each machine.
const TOGETHER: usize = 5;
const CLOCK_SKEW_MS: i64 = 60_000;
/// A problem of an agent becomes an alert after this long, and is over once it was gone for `OVER_MS`.
const LASTING_MS: i64 = 5 * 60_000;
const OVER_MS: i64 = 3_600_000;
const HOUR_MS: i64 = 3_600_000;
/// Only who has been sending for this long is missed.
const REGULAR_MS: i64 = 24 * HOUR_MS;
const MAX_SENDERS: i64 = 10_000;
/// Tokens are announced this many days before they expire.
const EXPIRY_DAYS: [i64; 2] = [30, 7];
/// Problems of the server that are told one by one.
const MAX_TROUBLES: usize = 20;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Heartbeat {
    pub host: String,
    pub version: String,
    pub os: String,
    /// The agent's own clock, to notice when it is wrong.
    pub now: i64,
    pub files: u32,
    pub lines_sent: u64,
    pub waiting_batches: u64,
    pub waiting_bytes: u64,
    pub problems: Vec<String>,
    /// Set in the last message of an orderly stop.
    pub stopping: bool,
    /// Only tests the connection. Nothing is recorded.
    pub probe: bool,
    /// Whether it takes settings from here, and the number of those it has.
    pub central: bool,
    pub settings: String,
    /// Kept by the server: since when each problem lasts.
    pub lasting: BTreeMap<String, Lasting>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Lasting {
    since: i64,
    last: i64,
    told: bool,
}

impl Heartbeat {
    /// What the agent says, and what its report shows. `at` is when it arrived.
    fn troubles(&self, at: i64) -> Vec<String> {
        let mut all = self.problems.clone();
        let skew = self.now - at;
        if self.now > 0 && skew.abs() > CLOCK_SKEW_MS {
            all.push(format!("Its clock is {} s {}", skew.abs() / 1000, if skew > 0 { "ahead" } else { "behind" }));
        }
        all
    }
    /// Carries on from the report before, and returns the problems that have lasted long
    /// enough for somebody to be told. Each is told once.
    fn age(&mut self, before: BTreeMap<String, Lasting>, at: i64) -> Vec<String> {
        self.lasting = before.into_iter().filter(|(_, l)| (at - l.last).abs() < OVER_MS).take(100).collect();
        let mut tell = vec![];
        for p in self.troubles(at) {
            // Numbers change from one report to the next. The problem is the same.
            let mut topic: String = p.chars().filter(|c| !c.is_ascii_digit()).take(120).collect();
            topic.truncate(topic.trim_end().len());
            let l = self.lasting.entry(topic).or_insert(Lasting { since: at, last: at, told: false });
            l.last = at;
            if !l.told && at - l.since >= LASTING_MS {
                l.told = true;
                tell.push(p);
            }
        }
        tell
    }
}

/// Shown as the place where events of the server itself come from. Nobody else may use it.
pub const SERVER: &str = "nabasiem-server";
/// The sender of what the server writes itself. No token can have this name.
pub const SELF: &str = "system";

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

struct Seen {
    at: i64,
    beat: Heartbeat,
}

/// Holds reports in memory and writes them together, so a thousand agents do not
/// cost a thousand disk flushes a minute.
#[derive(Default)]
pub struct Board {
    /// By tenant and token, and then by machine.
    seen: Mutex<HashMap<(String, String), HashMap<String, Seen>>>,
    /// Tenant and token, and the machine that it was wrongly used for.
    foreign: Mutex<BTreeMap<(String, String), String>>,
    /// Addresses that tried one unknown token after the other.
    knocks: Mutex<BTreeSet<IpAddr>>,
    /// When each token was last used.
    used: Mutex<HashMap<(String, String), i64>>,
}

impl Board {
    pub fn knock(&self, ip: IpAddr) {
        let mut k = self.knocks.lock().unwrap_or_else(|p| p.into_inner());
        if k.len() < MAX_FOREIGN {
            k.insert(ip);
        }
    }
    pub fn used(&self, who: &Identity) {
        self.used.lock().unwrap_or_else(|p| p.into_inner()).insert((who.tenant.clone(), who.name.clone()), crate::model::now_ms());
    }
    /// Someone used the token of one machine to speak for another.
    pub fn foreign(&self, who: &Identity, host: &str) {
        let mut f = self.foreign.lock().unwrap();
        if f.len() < MAX_FOREIGN {
            f.entry((who.tenant.clone(), who.name.clone())).or_insert_with(|| clean(host, 255));
        }
    }
    pub fn note(&self, who: &Identity, mut b: Heartbeat, now: i64) -> Result<()> {
        (b.host, b.version, b.os) = (clean(&b.host, 255), clean(&b.version, 40), clean(&b.os, 80));
        b.settings = clean(&b.settings, 40);
        b.problems = b.problems.iter().take(20).map(|p| clean(p, 300)).collect();
        b.lasting.clear();
        if b.host.is_empty() {
            bail!("the heartbeat names no host");
        }
        if !b.probe {
            let mut all = self.seen.lock().unwrap();
            let own = all.entry((who.tenant.clone(), who.name.clone())).or_default();
            if own.len() as i64 >= MAX_HOSTS_PER_TOKEN && !own.contains_key(&b.host) {
                bail!("this token already speaks for {MAX_HOSTS_PER_TOKEN} machines");
            }
            own.insert(b.host.clone(), Seen { at: now, beat: b });
        }
        Ok(())
    }
}

pub(crate) fn event(kind: &str, name: &str, host: Option<&str>, message: String) -> String {
    let mut v = json!({"nabasiem_agent": kind, "agent": name, "message": message});
    if let Some(h) = host {
        v["host"] = h.into();
    }
    crate::parse::wrap("", SERVER, 0, &v.to_string())
}

/// Puts events of the server itself in with all others. The same words with the same stamp count once.
pub(crate) fn say(wal: &Wal, tenant: &str, lines: &[String], stamp: i64) -> Result<(), AppendError> {
    let batch_id = sha256_hex(&[&lines.join("\n"), &stamp.to_string()]);
    wal.append_blocking(&Batch { tenant: tenant.into(), batch_id, received: crate::model::now_ms(), sender: SELF.into(), lines: lines.to_vec() })
}

pub struct Watch {
    db: Connection,
    board: Arc<Board>,
    desk: Arc<Desk>,
    wal: Wal,
    silent_ms: i64,
    started: i64,
    /// When the misuse of a token was last reported.
    told: HashMap<(String, String), i64>,
    stats: Arc<Stats>,
    /// Where the disk is looked at, and whether it was reported as nearly full.
    disk: PathBuf,
    low: bool,
    /// How long a sender may be quiet, and when that was last looked at. 0 = as long as it likes.
    quiet_ms: i64,
    counted: i64,
    /// Senders heard since they were last written down.
    heard: HashMap<(String, String), i64>,
    /// When the ends of all tokens were last looked at.
    expiry: i64,
}

impl Watch {
    pub fn open(data_dir: &Path, board: Arc<Board>, desk: Arc<Desk>, wal: Wal, silent_secs: i64, now: i64) -> Result<Self> {
        Ok(Self {
            db: store::open(data_dir)?,
            board, desk, wal,
            silent_ms: silent_secs.max(60) * 1000,
            started: now,
            told: Default::default(),
            stats: Default::default(),
            disk: data_dir.into(),
            low: false,
            quiet_ms: 0,
            counted: 0,
            heard: Default::default(),
            expiry: 0,
        })
    }
    /// Reports senders that have been quiet for this many hours. 0 = none.
    pub fn quiet_after(mut self, hours: i64) -> Self {
        self.quiet_ms = hours.clamp(0, 24 * 365) * HOUR_MS;
        self
    }
    /// Passes on what went wrong in the server itself.
    pub fn with_stats(mut self, stats: Arc<Stats>) -> Self {
        self.stats = stats;
        self
    }

    /// Saves new reports and raises an event for each agent that changed state.
    /// The events take the normal path, so rules decide what they mean.
    pub fn step(&mut self, now: i64) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.desk.save(&tx)?;
        respond::expire(&tx, now)?;
        tx.commit()?;
        let mut news: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.report_foreign(now);
        self.report_knocks(now)?;
        self.report_limits(now)?;
        self.report_troubles(now)?;
        self.report_expiring(now)?;
        self.report_quiet(now)?;
        let some = !self.board.seen.lock().unwrap().is_empty();
        if some {
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Taken only now, so that reports are not lost while the database is busy.
            let seen = std::mem::take(&mut *self.board.seen.lock().unwrap());
            for ((tenant, name), hosts) in seen {
                let mut n: i64 = tx.prepare_cached("SELECT COUNT(*) FROM agents WHERE tenant=?1 AND name=?2")?.query_row([&tenant, &name], |r| r.get(0))?;
                for (host, mut s) in hosts {
                    let (before, report): (Option<String>, String) = tx
                        .prepare_cached("SELECT state,report FROM agents WHERE tenant=?1 AND name=?2 AND host=?3")?
                        .query_row([&tenant, &name, &host], |r| Ok((Some(r.get(0)?), r.get(1)?)))
                        .optional()?
                        .unwrap_or_default();
                    if before.is_none() {
                        if n >= MAX_HOSTS_PER_TOKEN {
                            if n == MAX_HOSTS_PER_TOKEN {
                                eprintln!("agent '{host}' not listed: token '{name}' already covers {n} machines");
                            }
                            n = MAX_HOSTS_PER_TOKEN + 1;
                            continue;
                        }
                        n += 1;
                    }
                    let state = if s.beat.stopping { "stopped" } else { "ok" };
                    let mut say = |kind, text: &str| news.entry(tenant.clone()).or_default().push(event(kind, &name, Some(&host), format!("The agent on {host} {text}")));
                    match (before.as_deref(), state) {
                        (Some("ok") | None, "stopped") => say("stopped", "was stopped in an orderly way"),
                        (Some("silent"), "ok") => say("back", "is reporting again"),
                        _ => {}
                    }
                    let last: Heartbeat = serde_json::from_str(&report).unwrap_or_default();
                    for p in s.beat.age(last.lasting, s.at) {
                        say("problem", &format!("has a problem that lasts: {p}"));
                    }
                    tx.prepare_cached(
                        "INSERT INTO agents VALUES(?1,?2,?3,?4,?4,?5,?6) ON CONFLICT DO UPDATE SET last_seen=?4,state=?5,report=?6")?
                        .execute(params![tenant, name, host, s.at, state, serde_json::to_string(&s.beat)?])?;
                }
            }
            tx.commit()?;
        }
        for (tenant, lines) in news {
            // Informative only, so a full log may drop them. Warnings below may not.
            let _ = self.send(&tenant, &lines, now);
        }

        // After a server restart every agent looks quiet. Give them the full time again.
        let limit = now - self.silent_ms;
        if self.started > limit {
            return Ok(());
        }
        let quiet: Vec<(String, String, String, i64, String)> = self
            .db
            .prepare_cached(
                "SELECT a.tenant,a.name,a.host,a.last_seen,a.state FROM agents a JOIN tokens t ON t.tenant=a.tenant AND t.name=a.name
                 WHERE a.state<>'silent' AND a.last_seen<?1 AND t.revoked IS NULL ORDER BY a.tenant,a.host")?
            .query_map([limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for group in quiet.chunk_by(|a, b| a.0 == b.0) {
            let lines: Vec<String> = if group.len() > TOGETHER {
                // Every name is written down. One machine that was switched off on purpose may hide among many.
                group.chunks(50).map(|part| {
                    let names: Vec<&str> = part.iter().map(|a| a.2.as_str()).collect();
                    event("silent", "", None, format!("{} agents stopped reporting at about the same time: {}", group.len(), names.join(", ")))
                }).collect()
            } else {
                group.iter().map(|(_, name, host, last, state)| {
                    let when = chrono::DateTime::from_timestamp_millis(*last).unwrap_or_default().format("%Y-%m-%d %H:%M UTC");
                    let how = if state == "stopped" { "It was stopped in an orderly way and has not come back" } else { "It gave no notice" };
                    event("silent", name, Some(host), format!("No sign of life from the agent on {host} since {when}. {how}"))
                }).collect()
            };
            // Send first. After a crash in between, the same batch name counts once.
            if self.send(&group[0].0, &lines, group.iter().map(|a| a.3).max().unwrap_or(0)).is_err() {
                continue;
            }
            for (tenant, name, host, last, _) in group {
                self.db
                    .prepare_cached("UPDATE agents SET state='silent' WHERE tenant=?1 AND name=?2 AND host=?3 AND last_seen=?4")?
                    .execute(params![tenant, name, host, last])?;
            }
        }
        Ok(())
    }

    /// A wrong token is a mistake made while installing, or a stolen token.
    fn report_foreign(&mut self, now: i64) {
        self.told.retain(|_, at| (now - *at).abs() < TOLD_MS);
        let all = std::mem::take(&mut *self.board.foreign.lock().unwrap());
        for ((tenant, name), host) in all {
            let key = (tenant.clone(), name.clone());
            if self.told.contains_key(&key) {
                continue;
            }
            let own = name.strip_prefix("agent-").unwrap_or(&name);
            let line = event("foreign", &name, Some(own), format!("The token of {own} was used to speak for {host}, and was refused. Someone may have copied it"));
            match self.send(&tenant, &[line], now) {
                Ok(()) => drop(self.told.insert(key, now)),
                // The log is full. Say it later.
                Err(_) => drop(self.board.foreign.lock().unwrap().entry(key).or_insert(host)),
            }
        }
    }

    /// A token that runs out silences a machine, or locks out the people who approve.
    fn report_expiring(&mut self, now: i64) -> Result<()> {
        const KEY: &str = "expiry_looked_at";
        if (now - self.expiry).abs() < HOUR_MS {
            return Ok(());
        }
        let before: i64 = self.db.query_row("SELECT value FROM meta WHERE key=?1", [KEY], |r| r.get::<_, String>(0)).optional()?.and_then(|v| v.parse().ok()).unwrap_or(0);
        let all: Vec<(String, String, i64)> = self
            .db
            .prepare_cached("SELECT tenant,name,expires FROM tokens WHERE revoked IS NULL AND expires>?1 AND expires<=?2 ORDER BY tenant,expires,name")?
            .query_map([now, now + EXPIRY_DAYS[0] * 24 * HOUR_MS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        // Each is told when it passes one of the marks, so nobody hears it every hour.
        let due: Vec<_> = all.into_iter().filter(|t| EXPIRY_DAYS.iter().map(|d| t.2 - d * 24 * HOUR_MS).any(|mark| mark > before && mark <= now)).collect();
        for group in due.chunk_by(|a, b| a.0 == b.0) {
            let lines: Vec<String> = group.chunks(50).map(|part| {
                let names: Vec<String> = part.iter().map(|t| format!("{} ({})", t.1, chrono::DateTime::from_timestamp_millis(t.2).unwrap_or_default().format("%Y-%m-%d"))).collect();
                event("expiring", "", Some(SERVER), format!("These tokens expire soon, and whoever uses them is then refused. Renew them with 'nabasiem token renew': {}", names.join(", ")))
            }).collect();
            if self.send(&group[0].0, &lines, now).is_err() {
                return Ok(());
            }
        }
        self.db.execute("INSERT INTO meta VALUES(?1,?2) ON CONFLICT DO UPDATE SET value=?2", params![KEY, now.to_string()])?;
        self.expiry = now;
        Ok(())
    }

    /// A firewall whose logs stop coming is as blind as an agent that was switched off.
    fn report_quiet(&mut self, now: i64) -> Result<()> {
        self.heard.extend(self.wal.quota.heard().into_iter().filter(|(who, _)| who.1 != crate::quota::OTHERS));
        if (now - self.counted).abs() < 60_000 {
            return Ok(());
        }
        self.counted = now;
        let pause = if self.quiet_ms > 0 { self.quiet_ms } else { REGULAR_MS };
        let mut back: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let used = std::mem::take(&mut *self.board.used.lock().unwrap_or_else(|p| p.into_inner()));
        // A firewall that no longer fetches the block list lets through what was approved to be blocked.
        for (who, at) in &used {
            if self.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 AND role='firewall')")?.query_row([&who.0, &who.1], |r| r.get(0))? {
                self.heard.insert(who.clone(), *at);
            }
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for ((tenant, name), at) in &self.heard {
            let agent: bool = tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 AND role='agent')")?.query_row([tenant, name], |r| r.get(0))?;
            if agent {
                continue;
            }
            let was: Option<bool> = tx.prepare_cached("SELECT quiet FROM senders WHERE tenant=?1 AND name=?2")?.query_row([tenant, name], |r| r.get(0)).optional()?;
            if was == Some(true) {
                back.entry(tenant.clone()).or_default().push(event("back", name, None, format!("{name} is back")));
            }
            // After a long pause it has to prove anew that it sends regularly.
            tx.prepare_cached(
                "INSERT INTO senders SELECT ?1,?2,?3,?3,0 WHERE ?5 OR (SELECT COUNT(*) FROM senders WHERE tenant=?1)<?6
                 ON CONFLICT DO UPDATE SET first=CASE WHEN ?3-last>?4 THEN ?3 ELSE first END, last=MAX(last,?3), quiet=0")?
                .execute(params![tenant, name, at, pause, was.is_some(), MAX_SENDERS])?;
        }
        for ((tenant, name), at) in &used {
            tx.prepare_cached("INSERT INTO token_use VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET last=?3")?.execute(params![tenant, name, at])?;
        }
        tx.execute("DELETE FROM senders WHERE last<?1", [now - 90 * 24 * HOUR_MS])?;
        tx.commit()?;
        self.heard.clear();
        for (tenant, lines) in back {
            let _ = self.send(&tenant, &lines, now);
        }
        // While the server was off, nobody could send. Give everyone a while to come back.
        if self.quiet_ms == 0 || now - self.started < HOUR_MS {
            return Ok(());
        }
        let quiet: Vec<(String, String, i64)> = self
            .db
            .prepare_cached(
                "SELECT s.tenant,s.name,s.last FROM senders s LEFT JOIN tokens t ON t.tenant=s.tenant AND t.name=s.name
                 WHERE s.quiet=0 AND s.last<?1 AND s.last-s.first>=?2 AND (t.name IS NULL OR (t.role<>'agent' AND t.revoked IS NULL AND t.expires>?3)) ORDER BY s.tenant,s.name")?
            .query_map([now - self.quiet_ms, REGULAR_MS, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for group in quiet.chunk_by(|a, b| a.0 == b.0) {
            let lines: Vec<String> = if group.len() > TOGETHER {
                group.chunks(50).map(|part| {
                    let names: Vec<&str> = part.iter().map(|s| s.1.as_str()).collect();
                    event("quiet", "", None, format!("{} senders have gone quiet: {}", group.len(), names.join(", ")))
                }).collect()
            } else {
                group.iter().map(|(_, name, last)| {
                    let when = chrono::DateTime::from_timestamp_millis(*last).unwrap_or_default().format("%Y-%m-%d %H:%M UTC");
                    event("quiet", name, None, format!("Nothing was heard from {name} since {when}. Before that it sent events, or fetched the block list, regularly"))
                }).collect()
            };
            if self.send(&group[0].0, &lines, group.iter().map(|s| s.2).max().unwrap_or(0)).is_err() {
                continue;
            }
            for (tenant, name, last) in group {
                self.db.prepare_cached("UPDATE senders SET quiet=1 WHERE tenant=?1 AND name=?2 AND last=?3")?.execute(params![tenant, name, last])?;
            }
        }
        Ok(())
    }

    /// Somebody guesses tokens, or a machine goes on with one that was taken back.
    fn report_knocks(&mut self, now: i64) -> Result<()> {
        let new: Vec<IpAddr> = std::mem::take(&mut *self.board.knocks.lock().unwrap_or_else(|p| p.into_inner())).into_iter()
            .filter(|ip| self.told.insert(("-".into(), ip.to_string()), now).is_none()).take(MAX_TROUBLES).collect();
        let lines: Vec<String> = new.iter().map(|ip| {
            let text = format!("Someone at {ip} tried unknown, expired or revoked tokens again and again. It may be a machine whose token was taken back, or someone who guesses");
            crate::parse::wrap("", SERVER, 0, &json!({"nabasiem_agent": "guessing", "host": SERVER, "src_ip": ip.to_string(), "message": text}).to_string())
        }).collect();
        self.tell_all(&lines, now)
    }

    fn tell_all(&self, lines: &[String], now: i64) -> Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let tenants: Vec<String> = self.db.prepare_cached("SELECT name FROM tenants UNION SELECT tenant FROM tokens")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for t in tenants {
            // If even that finds no room, it is at least in the server's own log.
            let _ = self.send(&t, lines, now);
        }
        Ok(())
    }

    /// A server that lost something says so to everyone who relies on it.
    fn report_troubles(&mut self, now: i64) -> Result<()> {
        let (free, least) = (crate::wal::free(&self.disk).unwrap_or(u64::MAX), self.wal.keeps_free());
        if free < least.saturating_mul(3) && !std::mem::replace(&mut self.low, true) {
            self.stats.trouble(format!("The disk of the server is nearly full: {} MB are left. At {} MB no more events are taken in", free >> 20, least >> 20));
        } else if free > least.saturating_mul(4) {
            self.low = false;
        }
        let mut all = std::mem::take(&mut *self.stats.troubles.lock().unwrap_or_else(|p| p.into_inner()));
        if all.is_empty() {
            return Ok(());
        }
        let line = |t: &str| event("server_problem", "", Some(SERVER), clean(t, 1_000));
        let mut own: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        all.retain(|(tenant, t)| {
            if !tenant.is_empty() {
                own.entry(tenant.clone()).or_default().push(line(t));
            }
            tenant.is_empty()
        });
        for (tenant, mut lines) in own {
            lines.truncate(MAX_TROUBLES);
            let _ = self.send(&tenant, &lines, now);
        }
        let more = all.len().saturating_sub(MAX_TROUBLES);
        all.truncate(MAX_TROUBLES);
        let mut lines: Vec<String> = all.iter().map(|t| line(&t.1)).collect();
        if more > 0 {
            lines.push(line(&format!("{more} more problems are in the log of the server")));
        }
        self.tell_all(&lines, now)
    }

    /// From now on this sender's events are missing, and someone has to know.
    fn report_limits(&self, now: i64) -> Result<()> {
        for (tenant, name) in self.wal.quota.news() {
            let agent: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 AND role='agent')", [&tenant, &name], |r| r.get(0))?;
            let host = agent.then(|| name.strip_prefix("agent-").unwrap_or(&name));
            let line = event("over_limit", &name, host, format!("{name} has sent as much as one sender may send in a day. Nothing more is taken from it until midnight UTC"));
            if self.send(&tenant, &[line], now).is_err() {
                eprintln!("'{name}' of '{tenant}' reached its daily limit (max_sender_gb_per_day)");
            }
        }
        Ok(())
    }

    fn send(&self, tenant: &str, lines: &[String], stamp: i64) -> Result<(), AppendError> {
        say(&self.wal, tenant, lines, stamp)
    }

    pub fn run(mut self, stop: Arc<AtomicBool>) -> Result<()> {
        let (mut last, mut looked) = (0, 0);
        let (mut was, mut since) = (crate::model::now_ms(), Instant::now());
        while !stop.load(Ordering::Relaxed) {
            self.stats.watch.beat();
            let now = crate::model::now_ms();
            // Someone set the clock, or the machine slept. That is no reason to call every agent silent.
            if (now - was - since.elapsed().as_millis() as i64).abs() > CLOCK_SKEW_MS {
                self.started = now;
            }
            (was, since) = (now, Instant::now());
            if (now - looked).abs() >= 1_000 {
                self.desk.refresh(&self.db)?;
                looked = now;
            }
            if (now - last).abs() >= 5_000 {
                crate::store::patient("the watch over agents", self.step(now))?;
                last = now;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        crate::store::patient("the watch over agents", self.step(crate::model::now_ms())).map(|_| ())
    }
}

/// For the console. Agents whose token was revoked are gone on purpose.
/// Whether a version such as 0.9.2 comes before another. What cannot be read does not.
fn older(a: &str, b: &str) -> bool {
    let read = |v: &str| v.split('.').map(|n| n.parse::<u32>().ok()).collect::<Option<Vec<_>>>();
    matches!((read(a), read(b)), (Some(a), Some(b)) if a < b)
}

pub fn list(c: &Connection, tenant: &str, fleet: &Fleet, silent_secs: i64, now: i64) -> Result<Vec<Value>> {
    let mut st = c.prepare_cached(
        "SELECT a.name,a.host,a.first_seen,a.last_seen,a.state,a.report,t.expires FROM agents a JOIN tokens t ON t.tenant=a.tenant AND t.name=a.name
         WHERE a.tenant=?1 AND t.revoked IS NULL ORDER BY a.host,a.name")?;
    let rows = st
        .query_map([tenant], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, i64>(6)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .map(|(name, host, first, last, state, report, expires)| {
            let b: Heartbeat = serde_json::from_str(&report).unwrap_or_default();
            let mut problems = b.troubles(last);
            if expires - now < 14 * 86_400_000 {
                problems.push(if expires <= now { "Its token has expired".into() } else { "Its token expires within 14 days".to_string() });
            }
            let state = match state.as_str() {
                "ok" if now - last > silent_secs.max(60) * 1000 => "silent",
                "ok" if !problems.is_empty() => "problem",
                s => s,
            };
            let (id, _, groups) = fleet.of(tenant, &host, |_| {});
            // What the machine does about the settings that wait for it here.
            let shared = match () { _ if id == b.settings => "same", _ if !b.central => "refused", _ => "waiting" };
            let old = older(&b.version, env!("CARGO_PKG_VERSION"));
            json!({"groups": groups, "shared": shared, "old": old, "name": name, "host": host, "version": b.version, "os": b.os, "first_seen": first, "last_seen": last, "state": state,
                "files": b.files, "lines_sent": b.lines_sent, "waiting_batches": b.waiting_batches, "waiting_bytes": b.waiting_bytes, "problems": problems})
        })
        .collect())
}
