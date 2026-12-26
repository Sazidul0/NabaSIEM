//! Carries approved measures beyond our own agents: a list of blocked addresses and names
//! that firewalls fetch, and signed calls to a company's own automation, which can reach
//! what we have no agent for, such as a directory, a cloud service or a switch.
//!
//! Both are treated like an agent called '@name': they get orders, and an order counts as
//! done only when somebody took it.
use crate::config::{Config, Hook, Policy, Reach};
use crate::model::{now_ms, Entity};
use crate::pipeline::Stats;
use crate::respond::{self, clean, Outcomes};
use crate::store::{self, Identity, Role};
use crate::{audit, policy};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The block list, as the one who carries out an order.
pub const LIST: &str = "@firewalls";
/// What the list can do, and what a call may be asked to do.
const LISTED: [&str; 2] = ["block_ip", "block_domain"];
const CALLED: [&str; 4] = ["block_ip", "block_domain", "disable_user", "isolate_host"];
/// Some firewalls keep their old list when a new one is empty. These stand for nobody (RFC 5737, 3849, 2606).
const NOBODY: [&str; 3] = ["192.0.2.1", "2001:db8::1", "blocked.invalid"];
/// Name servers that whole companies depend on. Attackers like to name them.
const NEEDED: [&str; 10] = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "2606:4700:4700::1111", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"];

/// Whether this is somebody else's system and not a machine.
pub fn outside(host: &str) -> bool {
    host.starts_with('@')
}
/// For people.
pub fn called(host: &str) -> String {
    match host.strip_prefix('@') {
        Some("firewalls") => "the block list for firewalls".into(),
        Some(name) => format!("'{name}'"),
        None => host.into(),
    }
}

impl Reach {
    /// Everybody who can do this for a tenant beyond the agents.
    pub fn who(&self, tenant: &str, verb: &str) -> Vec<String> {
        let list = (self.block_list && LISTED.contains(&verb)).then(|| LIST.to_string());
        list.into_iter().chain(self.hooks.iter().filter(|h| h.tenant == tenant && h.does.iter().any(|d| d == verb)).map(|h| format!("@{}", h.name))).collect()
    }
    pub fn check(&self) -> Result<()> {
        for (i, h) in self.hooks.iter().enumerate() {
            let n = &h.name;
            if n.is_empty() || n == "firewalls" || !n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') || self.hooks[..i].iter().any(|o| &o.name == n) {
                bail!("every entry of 'reach.hooks' needs a name of its own, of small letters, digits and '-', other than 'firewalls'");
            }
            if !crate::config::safe(&h.url) {
                bail!("the 'url' of '{n}' in 'reach.hooks' must start with https://. Only one inside your own network may use http://");
            }
            if h.key_file.as_os_str().is_empty() || h.tenant.is_empty() {
                bail!("'{n}' in 'reach.hooks' needs a 'key_file' and a 'tenant'");
            }
            if h.does.is_empty() || h.does.iter().any(|d| !CALLED.contains(&d.as_str())) {
                bail!("'does' of '{n}' in 'reach.hooks' must name some of: {}", CALLED.join(", "));
            }
        }
        Ok(())
    }
}

/// A name as other systems understand it. Names come from logs, so anything may stand there.
fn domain(v: &str) -> Option<String> {
    let v = v.trim_end_matches('.').to_lowercase();
    let part = |p: &str| !p.is_empty() && p.len() < 64 && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    (v.len() < 254 && v.contains('.') && v.split('.').all(part) && v.parse::<IpAddr>().is_err()).then_some(v)
}
fn address(v: &str) -> Option<IpAddr> {
    v.parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

/// Why this must not go to others, whoever asks. It would reach further than one machine.
pub fn refusal(cfg: &Policy, target: &Entity) -> Option<String> {
    let v = &target.value;
    match target.kind.as_str() {
        "ip" => {
            let Some(a) = address(v) else { return Some(format!("{v} is no address")) };
            if NEEDED.iter().any(|n| address(n) == Some(a)) {
                return Some(format!("{v} is a public name server that many depend on"));
            }
            cfg.shared_entities.iter().any(|s| s.kind == "ip" && address(&s.value) == Some(a)).then(|| format!("{v} is on the list of shared addresses (correlation.shared_entities)"))
        }
        "domain" => domain(v).is_none().then(|| format!("'{}' is no complete name", clean(v, 100))),
        // Whatever takes this may be a small script. Nothing that means something to a shell gets there.
        _ => (!v.chars().all(|c| c.is_alphanumeric() || " ._-@\\+".contains(c)) || v.starts_with('-') || v.chars().count() > 256).then(|| format!("'{}' has characters that are not passed on to other systems", clean(v, 100))),
    }
}

struct Entry {
    order: i64,
    action: i64,
    incident: i64,
    kind: String,
    value: String,
    state: String,
    since: i64,
    until: Option<i64>,
}
/// What is on the list now: approved, not over, and not taken back.
fn entries(c: &Connection, tenant: &str, now: i64) -> Result<Vec<Entry>> {
    let rows = c
        .prepare_cached(
            "SELECT o.id,o.action_id,o.incident_id,a.kind,a.target,o.state,COALESCE(o.finished,o.created),o.minutes FROM orders o JOIN actions a ON a.id=o.action_id
             WHERE o.host=?2 AND o.tenant=?1 AND o.undo_of IS NULL AND (o.state='open' AND o.expires>?3 OR o.state='done' AND (o.minutes=0 OR o.finished+o.minutes*60000>?3)) ORDER BY o.id DESC LIMIT 50000")?
        .query_map(params![tenant, LIST, now], |r| {
            let (since, minutes): (i64, i64) = (r.get(6)?, r.get(7)?);
            Ok(Entry { order: r.get(0)?, action: r.get(1)?, incident: r.get(2)?, kind: r.get(3)?, value: r.get(4)?, state: r.get(5)?, since, until: (minutes > 0).then_some(since + minutes * 60_000) })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The list as a firewall reads it, one entry a line, and the orders that it carries out with it.
/// None = there is no such list.
pub fn list(c: &Connection, cfg: &Policy, tenant: &str, what: &str, now: i64) -> Result<Option<(String, Vec<i64>)>> {
    let of = |e: &Entry| -> Option<String> {
        let a = || address(&e.value).filter(|_| e.kind == "ip");
        match what {
            "addresses" => a().map(|a| a.to_string()),
            "addresses4" => a().filter(IpAddr::is_ipv4).map(|a| a.to_string()),
            "addresses6" => a().filter(IpAddr::is_ipv6).map(|a| a.to_string()),
            _ => domain(&e.value).filter(|_| e.kind == "domain"),
        }
    };
    let nobody = match what {
        "addresses" | "addresses4" => NOBODY[0],
        "addresses6" => NOBODY[1],
        "domains" => NOBODY[2],
        _ => return Ok(None),
    };
    if !cfg.reach.block_list {
        return Ok(None);
    }
    let (mut lines, mut taken) = (std::collections::BTreeSet::new(), vec![]);
    for e in entries(c, tenant, now)? {
        // The settings may have changed since it was approved.
        let target = Entity::new(&e.kind, &e.value);
        if let Some(l) = of(&e).filter(|_| policy::refusal(cfg, if e.kind == "ip" { "block_ip" } else { "block_domain" }, &target, &[LIST.into()]).is_none()) {
            lines.insert(l);
            if e.state == "open" {
                taken.push(e.order);
            }
        }
    }
    if lines.is_empty() {
        lines.insert(nobody.into());
    }
    Ok(Some((lines.into_iter().collect::<Vec<_>>().join("\n") + "\n", taken)))
}
/// A firewall has these now.
pub fn taken(c: &Connection, who: &Identity, orders: &[i64]) -> Result<()> {
    let done: Vec<Outcomes> = orders.iter().map(|id| Outcomes { id: *id, state: "done".into(), text: format!("{} fetched it", who.name) }).collect();
    done.chunks(100).try_for_each(|d| respond::record(c, &key(&who.tenant, LIST), d))
}
fn key(tenant: &str, host: &str) -> (String, String, String) {
    (tenant.into(), host.into(), host.into())
}

/// Takes an entry off the list. There is nobody to wait for: at the next fetch it is gone.
pub fn unlist(c: &Connection, tenant: &str, order: i64, state: &str, text: &str) -> Result<()> {
    respond::record(c, &key(tenant, LIST), &[Outcomes { id: order, state: state.into(), text: text.into() }])
}
/// Entries whose time is up.
pub fn expire(c: &Connection, now: i64) -> Result<()> {
    let over: Vec<(i64, String)> = c
        .prepare_cached("SELECT id,tenant FROM orders WHERE host=?1 AND state='done' AND undo_of IS NULL AND minutes>0 AND finished+minutes*60000<=?2")?
        .query_map(params![LIST, now], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    over.iter().try_for_each(|(id, tenant)| unlist(c, tenant, *id, "ended", "Its time was up, so it is off the list"))
}

/// How the calls to one system go.
#[derive(Clone, Default)]
pub struct Health {
    pub good: i64,
    pub problem: String,
}
/// For the console: the list, who fetches it, and the other systems.
pub fn overview(c: &Connection, cfg: &Config, stats: &Stats, tenant: &str, now: i64) -> Result<Value> {
    let on = cfg.reach.block_list;
    let list: Vec<Value> = entries(c, tenant, now)?.into_iter().filter(|_| on)
        .map(|e| json!({"kind": e.kind, "value": e.value, "since": e.since, "until": e.until, "incident": e.incident, "action": e.action, "taken": e.state == "done"})).collect();
    let firewalls: Vec<Value> = c
        .prepare_cached("SELECT t.name,u.last FROM tokens t LEFT JOIN token_use u ON u.tenant=t.tenant AND u.name=t.name WHERE t.tenant=?1 AND t.role='firewall' AND t.revoked IS NULL AND t.expires>?2 ORDER BY t.name")?
        .query_map(params![tenant, now], |r| Ok(json!({"name": r.get::<_, String>(0)?, "last": r.get::<_, Option<i64>>(1)?})))?
        .collect::<rusqlite::Result<_>>()?;
    let health = stats.reach.lock().unwrap_or_else(|p| p.into_inner());
    let hooks: Vec<Value> = cfg.reach.hooks.iter().filter(|h| h.tenant == tenant).map(|h| {
        let s = health.get(&h.name).cloned().unwrap_or_default();
        json!({"name": h.name, "does": h.does, "good": s.good, "problem": s.problem})
    }).collect();
    Ok(json!({"on": on, "list": list, "firewalls": firewalls, "hooks": hooks}))
}
pub type Healths = Mutex<HashMap<String, Health>>;

/// Hands approved measures to one of the company's own systems.
pub struct Caller {
    db: Connection,
    cfg: Config,
    hook: Hook,
    http: ureq::Agent,
    stats: Arc<Stats>,
    /// Orders that did not work: when to try again, and how often it was tried.
    later: HashMap<i64, (Instant, u32)>,
}
struct Call {
    order: i64,
    verb: String,
    minutes: i64,
    undo_of: Option<i64>,
    created: i64,
    target: Entity,
    approvals: String,
    incident: i64,
}
enum Reply {
    Done(String),
    No(String),
    Later(String),
}

impl Caller {
    pub fn all(cfg: &Config, stats: &Arc<Stats>) -> Result<Vec<Self>> {
        cfg.reach.hooks.iter().map(|h| Self::open(cfg, h, stats)).collect()
    }
    fn open(cfg: &Config, hook: &Hook, stats: &Arc<Stats>) -> Result<Self> {
        let http = crate::notify::client(cfg.reach.ca_file.as_deref(), Duration::from_secs(30), 0)?;
        Ok(Self { db: store::open(&cfg.data_dir)?, cfg: cfg.clone(), hook: hook.clone(), http, stats: stats.clone(), later: HashMap::new() })
    }
    fn me(&self) -> String {
        format!("@{}", self.hook.name)
    }

    /// One call, if there is something to do. True = look again at once.
    pub fn step(&mut self, now: i64) -> Result<bool> {
        self.end_what_is_over(now)?;
        let all: Vec<Call> = self.db
            .prepare_cached("SELECT o.id,o.verb,o.minutes,o.undo_of,o.created,a.kind,a.target,a.approvals,o.incident_id FROM orders o JOIN actions a ON a.id=o.action_id
                 WHERE o.state='open' AND o.tenant=?1 AND o.agent=?2 AND o.host=?2 AND o.expires>?3 ORDER BY o.id LIMIT 1000")?
            .query_map(params![self.hook.tenant, self.me(), now], |r| {
                Ok(Call { order: r.get(0)?, verb: r.get(1)?, minutes: r.get(2)?, undo_of: r.get(3)?, created: r.get(4)?, target: Entity { kind: r.get(5)?, value: r.get(6)? }, approvals: r.get(7)?, incident: r.get(8)? })
            })?
            .collect::<rusqlite::Result<_>>()?;
        self.later.retain(|id, _| all.iter().any(|c| c.order == *id));
        let Some(call) = all.into_iter().find(|c| self.later.get(&c.order).is_none_or(|l| l.0 <= Instant::now())) else { return Ok(false) };
        crate::cluster::confirmed_here()?;
        let reply = self.ask(&call)?;
        let (state, text) = match reply {
            Reply::Done(t) => ("done", t),
            Reply::No(t) => ("failed", t),
            Reply::Later(why) => {
                let tries = self.later.get(&call.order).map_or(0, |l| l.1) + 1;
                self.later.insert(call.order, (Instant::now() + Duration::from_secs((5u64 << tries.min(6)).min(300)), tries));
                self.db.execute("UPDATE orders SET text=?2 WHERE id=?1 AND state='open'", params![call.order, format!("No success yet: {why}")])?;
                self.health(Some(why), now);
                return Ok(true);
            }
        };
        self.health((state == "failed").then(|| text.clone()), now);
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut news = vec![Outcomes { id: call.order, state: state.into(), text: text.clone() }];
        if let Some(first) = call.undo_of.filter(|_| state == "done") {
            let over: bool = tx.query_row("SELECT minutes>0 AND finished+minutes*60000<=?2 FROM orders WHERE id=?1", params![first, now], |r| r.get(0))?;
            news.push(Outcomes { id: first, state: if over { "ended" } else { "undone" }.into(), text });
        }
        respond::record(&tx, &key(&self.hook.tenant, &format!("@{}", self.hook.name)), &news)?;
        tx.commit()?;
        Ok(true)
    }

    /// Whoever carries it out need not keep the time. When it is up, this server calls again.
    fn end_what_is_over(&mut self, now: i64) -> Result<()> {
        let me = self.me();
        let due = "SELECT id,action_id,incident_id FROM orders o WHERE o.host=?1 AND o.tenant=?2 AND o.state='done' AND o.undo_of IS NULL AND o.minutes>0 AND o.finished+o.minutes*60000<=?3
            AND NOT EXISTS(SELECT 1 FROM orders u WHERE u.undo_of=o.id AND (u.state='open' OR u.created>?3-3600000)) LIMIT 100";
        let read = |c: &Connection| -> Result<Vec<(i64, i64, i64)>> { Ok(c.prepare_cached(due)?.query_map(params![me, self.hook.tenant, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?) };
        if read(&self.db)?.is_empty() {
            return Ok(());
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let all = read(&tx)?;
        for (id, action, incident) in all {
            respond::order(&tx, &self.cfg.policy, &self.hook.tenant, action, incident, &me, &me, "undo", &json!({"order": id}), 0, Some(id))?;
            audit::record(&tx, &self.hook.tenant, "policy", "action.undo", json!({"id": action, "incident": incident, "hosts": [me], "note": "its time is up"}))?;
        }
        Ok(tx.commit()?)
    }

    fn ask(&self, call: &Call) -> Result<Reply> {
        // What is being undone has its own name. The number of an order never comes twice, so it can be told from a repeat.
        let action = if call.verb == "undo" {
            self.db.query_row("SELECT verb FROM orders WHERE id=?1", [call.undo_of], |r| r.get(0)).optional()?.unwrap_or_default()
        } else {
            call.verb.clone()
        };
        let body = json!({"id": call.order, "action": action, "undo": call.undo_of.is_some(), "undo_of": call.undo_of, "target": call.target, "incident": call.incident, "tenant": self.hook.tenant,
            "approved_by": serde_json::from_str::<Value>(&call.approvals).unwrap_or_default(), "until": (call.minutes > 0).then_some(call.created + call.minutes * 60_000)}).to_string();
        match self.post(&body) {
            Ok(r) => Ok(r),
            Err(e) => Ok(Reply::Later(clean(&format!("{e:#}"), 300))),
        }
    }
    fn post(&self, body: &str) -> Result<Reply> {
        // Read each time, so that a new key needs no restart.
        let key = std::fs::read_to_string(&self.hook.key_file).with_context(|| format!("reading {}", self.hook.key_file.display()))?;
        let key = key.trim();
        ensure!(key.len() >= 32, "{} must hold a secret of at least 32 characters", self.hook.key_file.display());
        let time = (now_ms() / 1000).to_string();
        let mut res = self.http.post(&self.hook.url).config().http_status_as_error(false).build()
            .header("content-type", "application/json").header("x-nabasiem-time", &time).header("x-nabasiem-signature", &sign(key, &time, body))
            .send(body)?;
        let said = res.body_mut().with_config().limit(1 << 16).read_to_string().unwrap_or_default();
        let text = serde_json::from_str::<Value>(&said).ok().and_then(|v| v["text"].as_str().map(|t| clean(t, 300))).unwrap_or_default();
        Ok(match res.status().as_u16() {
            200..=299 => Reply::Done(text),
            c @ (408 | 425 | 429 | 500..=599) => Reply::Later(format!("the answer was {c} {text}").trim_end().into()),
            c => Reply::No(format!("The answer was {c} {text}").trim_end().into()),
        })
    }
    fn health(&self, problem: Option<String>, now: i64) {
        let mut all = self.stats.reach.lock().unwrap_or_else(|p| p.into_inner());
        let h = all.entry(self.hook.name.clone()).or_default();
        match problem {
            Some(p) => h.problem = p,
            None => *h = Health { good: now, problem: String::new() },
        }
    }

    pub fn run(mut self, stop: Arc<AtomicBool>) {
        while !stop.load(Ordering::Relaxed) {
            match self.step(now_ms()) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => eprintln!("calling '{}': {e:#}", self.hook.name),
            }
            std::thread::sleep(Duration::from_millis(1000));
        }
    }
}

/// The receiver works this out, too, and refuses what does not fit or is older than some minutes.
pub fn sign(key: &str, time: &str, body: &str) -> String {
    use aws_lc_rs::hmac;
    let k = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    format!("sha256={}", hex::encode(hmac::sign(&k, format!("{time}.{body}").as_bytes())))
}

/// May this token read the list?
pub fn reads(r: Role) -> bool {
    r == Role::Firewall || r.person()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_a_firewall_understands_gets_on_the_list() {
        for good in ["evil.example", "a_b.evil-1.example.", "xn--bcher-kva.example"] {
            assert!(domain(good).is_some(), "{good}");
        }
        for bad in ["com", "", "evil.example\n10.0.0.0/8", "*.example", "evil..example", "203.0.113.9", "bücher.example", "a b.example", "#x.example"] {
            assert!(domain(bad).is_none(), "{bad:?}");
        }
        let p = Policy { shared_entities: vec![Entity::new("ip", "198.51.100.1")], ..Default::default() };
        let no = |k: &str, v: &str| refusal(&p, &Entity::new(k, v));
        assert!(no("ip", "8.8.8.8").is_some() && no("ip", "::ffff:8.8.8.8").is_some() && no("ip", "198.51.100.1").is_some() && no("ip", "203.0.113.9").is_none());
        assert!(no("user", "mia@corp.example").is_none() && no("user", "CORP\\mia").is_none() && no("user", "Müller").is_none());
        for v in ["x$(id)", "a;b", "a`b`", "-rf", "a\nb", "a'b", "a\"b", "a|b"] {
            assert!(no("user", v).is_some(), "{v}");
        }
    }

    /// Worked out with: printf '1700000000.{}' | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef
    #[test]
    fn a_signature_can_be_checked_by_others() {
        assert_eq!(sign("0123456789abcdef0123456789abcdef", "1700000000", "{}"), "sha256=417adf36b901772f658597a76d329694e335e65fc0849d7715c3ca33406309b5");
    }
}
