//! The daily work of people: whose incident it is, what they noted, and what need not be told
//! again.
//!
//! An exception is always about one rule and something certain, such as a machine, says why it
//! is there and ends by itself. It hides the alert and nothing else: the event is stored and
//! found as before, and what was hidden is counted.
use crate::audit;
use crate::model::{now_ms, user_entity, Event};
use crate::parse::{get_str, Parsers};
use crate::policy::Outcome;
use crate::respond::clean;
use crate::store::{self, Identity, Role};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS exceptions(id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL, about TEXT NOT NULL,
  reason TEXT NOT NULL, made_by TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, ended INTEGER, hidden INTEGER NOT NULL DEFAULT 0, last INTEGER);
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL, time INTEGER NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS comments_of ON comments(incident_id);
CREATE TABLE IF NOT EXISTS owners(incident_id INTEGER PRIMARY KEY, name TEXT NOT NULL);
";
const DAY_MS: i64 = 86_400_000;
const MOST_EXCEPTIONS: i64 = 1000;
const MOST_COMMENTS: i64 = 500;
/// Alerts that are looked at to say what an exception would have hidden.
const TRIED: i64 = 200;

type About = BTreeMap<String, String>;
/// The rules that look at many events together, with the fields that these have in common.
pub type Groups = HashMap<String, Vec<String>>;

/// What an event says about each kind of thing.
fn values(ev: &Event, kind: &str) -> Vec<String> {
    match kind {
        "host" => ev.host.iter().cloned().collect(),
        // Anybody can type in the name of an account that is excepted.
        "user" if ev.only_claims_user() => vec![],
        "user" => ev.user.iter().cloned().chain(ev.user.as_deref().and_then(|u| user_entity(u, ev.host.as_deref())).map(|e| e.value)).collect(),
        "ip" => [&ev.src_ip, &ev.dst_ip].into_iter().flatten().cloned().collect(),
        "hash" => ev.hash.iter().cloned().collect(),
        "domain" => ev.domain.iter().cloned().collect(),
        "process" => ev.process.iter().cloned().collect(),
        _ => vec![],
    }
}
/// The value of a field that a rule groups by.
fn field(ev: &Event, name: &str) -> Option<String> {
    match name {
        "naba.host" => ev.host.clone(),
        "naba.user" => ev.user.clone().filter(|_| !ev.only_claims_user()),
        "naba.src_ip" => ev.src_ip.clone(),
        "naba.dst_ip" => ev.dst_ip.clone(),
        "naba.domain" => ev.domain.clone(),
        "naba.process" => ev.process.clone(),
        _ => get_str(&ev.fields, name),
    }
}
fn network(s: &str) -> Option<(IpAddr, u32)> {
    let (ip, bits) = s.split_once('/')?;
    let (ip, bits) = (ip.parse::<IpAddr>().ok()?, bits.parse().ok()?);
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}
fn inside(ip: &str, (net, bits): (IpAddr, u32)) -> bool {
    match (ip.trim().parse().map(|i: IpAddr| i.to_canonical()), net) {
        (Ok(IpAddr::V4(a)), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).checked_shr(32 - bits).unwrap_or(0) == 0,
        (Ok(IpAddr::V6(a)), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).checked_shr(128 - bits).unwrap_or(0) == 0,
        _ => false,
    }
}
fn same(kind: &str, wanted: &str, found: &str) -> bool {
    match (kind, network(wanted)) {
        ("ip", Some(n)) => inside(found, n),
        ("ip", None) => found.trim().parse::<IpAddr>().is_ok_and(|f| wanted.parse::<IpAddr>().is_ok_and(|w| w == f.to_canonical())),
        // Two files on Linux may differ in capital letters only.
        ("process", _) if !found.contains('\\') => crate::fleet::fits(wanted, found) && (wanted.contains(['*', '?']) || wanted == found),
        _ => crate::fleet::fits(wanted, found),
    }
}
fn holds(about: &About, ev: &Event) -> bool {
    !about.is_empty() && about.iter().all(|(k, w)| values(ev, k).iter().any(|v| same(k, w, v)))
}
/// For a rule that counts, only what it counts by is certain. The last event may name
/// something harmless while the others do not.
fn holds_for_all<'a>(about: &About, group: impl Iterator<Item = (&'a str, &'a str)> + Clone) -> bool {
    let kind_of = |f: &str| match f.trim_start_matches("naba.").to_lowercase() {
        f if f.contains("ip") => "ip",
        f if f.contains("user") => "user",
        f if f.contains("host") || f.contains("computer") => "host",
        f if f.contains("domain") => "domain",
        f if f.contains("process") || f.contains("image") => "process",
        f if f.contains("hash") => "hash",
        _ => "",
    };
    !about.is_empty() && about.iter().all(|(k, w)| group.clone().any(|(f, v)| kind_of(f) == k && same(k, w, v)))
}

/// The exceptions in force.
#[derive(Default)]
pub struct Exceptions(HashMap<(String, String), Vec<(i64, About)>>);
impl Exceptions {
    pub fn load(c: &Connection, now: i64) -> Result<Self> {
        let mut out = Self::default();
        let mut st = c.prepare_cached("SELECT id,tenant,rule_id,about FROM exceptions WHERE ended IS NULL AND expires>?1")?;
        let rows = st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?)))?;
        for r in rows {
            let (id, tenant, rule, about) = r?;
            out.0.entry((tenant, rule)).or_default().push((id, serde_json::from_str(&about)?));
        }
        Ok(out)
    }
    /// The exception that hides this, if there is one.
    pub fn find(&self, ev: &Event, hit: &crate::detect::Hit, counts: bool) -> Option<i64> {
        if self.0.is_empty() {
            return None;
        }
        let all = self.0.get(&(ev.tenant.clone(), hit.rule_id.clone()))?;
        let group = hit.group.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        all.iter().find(|(_, a)| if counts { holds_for_all(a, group.clone()) } else { holds(a, ev) }).map(|x| x.0)
    }
}
/// Whether somebody decided not to hear of this again. For alerts that do not come from the detector.
pub fn hidden(c: &Connection, ev: &Event, hit: &crate::detect::Hit) -> Result<bool> {
    let now = crate::model::now_ms();
    let Some(x) = Exceptions::load(c, now)?.find(ev, hit, false) else { return Ok(false) };
    count(c, x, 1, now)?;
    Ok(true)
}
pub fn count(c: &Connection, id: i64, n: i64, now: i64) -> Result<()> {
    c.prepare_cached("UPDATE exceptions SET hidden=hidden+?2, last=?3 WHERE id=?1")?.execute([id, n, now])?;
    Ok(())
}

fn month() -> i64 {
    30
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The alert that need not be told again.
    pub alert: i64,
    pub about: About,
    #[serde(default)]
    pub reason: String,
    #[serde(default = "month")]
    pub days: i64,
    /// Only say what it would hide.
    #[serde(default, rename = "try")]
    pub only_try: bool,
}
#[derive(Debug)]
pub struct Plan {
    rule_id: String,
    title: String,
    about: About,
    reason: String,
    days: i64,
    pub says: String,
}

fn check_about(about: &About) -> std::result::Result<About, String> {
    let mut out = About::new();
    for (k, v) in about {
        let v = clean(v.trim(), 500);
        if !["host", "user", "ip", "hash", "domain", "process"].contains(&k.as_str()) {
            return Err(format!("'{}' cannot be part of an exception", clean(k, 40)));
        }
        if k == "ip" {
            let wide = |n: (IpAddr, u32)| n.1 < if n.0.is_ipv4() { 16 } else { 48 };
            match network(&v) {
                Some(n) if wide(n) => return Err(format!("the network {v} is too big for an exception")),
                None if v.parse::<IpAddr>().is_err() => return Err(format!("'{v}' is no address and no network")),
                _ => {}
            }
        } else if v.chars().filter(|c| !matches!(c, '*' | '?')).count() < if v.contains(['*', '?']) { 4 } else { 1 } {
            return Err(format!("'{v}' fits too much"));
        }
        out.insert(k.clone(), v);
    }
    if out.is_empty() {
        return Err("say what the exception is about, such as a machine or an account".into());
    }
    Ok(out)
}

/// Looks at what an exception would do. The first answer is what went wrong.
pub fn plan(c: &Connection, parsers: &Parsers, groups: &Groups, who: &Identity, ask: &Ask) -> Result<std::result::Result<Plan, String>> {
    let about = match check_about(&ask.about) {
        Ok(a) => a,
        Err(e) => return Ok(Err(e)),
    };
    let reason = clean(ask.reason.trim(), 500);
    if !ask.only_try && reason.chars().count() < 5 {
        return Ok(Err("say why, so that others understand it later".into()));
    }
    if !(1..=365).contains(&ask.days) {
        return Ok(Err("an exception lasts 1 to 365 days".into()));
    }
    let row: Option<(String, String, String)> = c
        .query_row("SELECT rule_id,title,evidence FROM alerts WHERE id=?1 AND tenant=?2", params![ask.alert, who.tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let Some((rule_id, title, evidence)) = row else { return Ok(Err("there is no such alert".into())) };
    // A silent agent may be a notebook that is taken home. That is so for this one machine only.
    if rule_id.starts_with(crate::notify::OWN_RULES.trim_end_matches('%')) && about.get("host").is_none_or(|h| h.contains(['*', '?'])) {
        return Ok(Err("a problem of the server or its agents can only be excepted for one machine".into()));
    }
    let by = groups.get(&rule_id);
    if by.is_some_and(|b| b.is_empty()) {
        return Ok(Err("this rule looks at many events together that have nothing in common. Change the rule instead".into()));
    }
    let fits = |ev: &Event| match by {
        None => holds(&about, ev),
        Some(fields) => {
            let g: Vec<(&str, String)> = fields.iter().filter_map(|f| Some((f.as_str(), field(ev, f)?))).collect();
            holds_for_all(&about, g.iter().map(|(k, v)| (*k, v.as_str())))
        }
    };
    let ids: Vec<String> = serde_json::from_str(&evidence)?;
    if !store::events_by_id(c, parsers, &who.tenant, &ids)?.iter().any(&fits) {
        let hint = by.map_or(String::new(), |b| format!(". This rule counts events by {}, so only that can be excepted", b.iter().map(|f| f.trim_start_matches("naba.").replace('_', " ")).collect::<Vec<_>>().join(" and ")));
        return Ok(Err(format!("this does not fit the alert itself{hint}")));
    }
    let past: Vec<String> = c
        .prepare_cached("SELECT evidence FROM alerts WHERE tenant=?1 AND rule_id=?2 AND created>=?3 ORDER BY id DESC LIMIT ?4")?
        .query_map(params![who.tenant, rule_id, now_ms() - 30 * DAY_MS, TRIED], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut ids: Vec<String> = past.iter().filter_map(|e| serde_json::from_str::<Vec<String>>(e).ok()?.into_iter().last()).collect();
    ids.sort();
    ids.dedup();
    let old = store::events_by_id(c, parsers, &who.tenant, &ids)?;
    let n = old.iter().filter(|e| fits(e)).count();
    let says = format!("It would have hidden {n} of the last {} alerts of this rule", old.len());
    Ok(Ok(Plan { rule_id, title, about, reason, days: ask.days, says }))
}

pub fn except(c: &Connection, who: &Identity, p: &Plan) -> Result<Outcome> {
    let (now, about) = (now_ms(), serde_json::to_string(&p.about)?);
    let (all, twin): (i64, i64) = c.query_row(
        "SELECT COUNT(*),COALESCE(SUM(rule_id=?2 AND about=?3),0) FROM exceptions WHERE tenant=?1 AND ended IS NULL AND expires>?4", params![who.tenant, p.rule_id, about, now], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if twin > 0 {
        return Ok(Outcome::Refused("there is such an exception already".into()));
    }
    if all >= MOST_EXCEPTIONS {
        return Ok(Outcome::Refused(format!("there are {MOST_EXCEPTIONS} exceptions already. End some first")));
    }
    c.execute("INSERT INTO exceptions(tenant,rule_id,title,about,reason,made_by,created,expires) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![who.tenant, p.rule_id, p.title, about, p.reason, who.name, now, now + p.days * DAY_MS])?;
    let id = c.last_insert_rowid();
    audit::record(c, &who.tenant, &who.name, "exception.made", json!({"exception": id, "rule": p.rule_id, "title": p.title, "about": p.about, "reason": p.reason, "days": p.days}))?;
    Ok(Outcome::Done(format!("from now on this is not told again for {} days. {}", p.days, p.says)))
}
pub fn end_exception(c: &Connection, who: &Identity, id: i64) -> Result<Outcome> {
    if c.execute("UPDATE exceptions SET ended=?3 WHERE id=?1 AND tenant=?2 AND ended IS NULL AND expires>?3", params![id, who.tenant, now_ms()])? == 0 {
        return Ok(Outcome::NotFound);
    }
    audit::record(c, &who.tenant, &who.name, "exception.ended", json!({"exception": id}))?;
    Ok(Outcome::Done("this is told again from now on".into()))
}
/// Those in force, and those that ended in the last three months.
pub fn exceptions(c: &Connection, tenant: &str, now: i64) -> Result<Vec<Value>> {
    let v = c
        .prepare_cached("SELECT id,rule_id,title,about,reason,made_by,created,MIN(expires,COALESCE(ended,expires)) til,hidden,last FROM exceptions WHERE tenant=?1 AND til>?2-90*86400000 ORDER BY til<=?2, id DESC LIMIT 2000")?
        .query_map(params![tenant, now], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "rule_id": r.get::<_, String>(1)?, "title": r.get::<_, String>(2)?, "about": crate::api::js(r, 3)?, "reason": r.get::<_, String>(4)?,
                "by": r.get::<_, String>(5)?, "created": r.get::<_, i64>(6)?, "until": r.get::<_, i64>(7)?, "on": r.get::<_, i64>(7)? > now, "hidden": r.get::<_, i64>(8)?, "last": r.get::<_, Option<i64>>(9)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// The incident that this one is part of by now.
fn living(c: &Connection, tenant: &str, mut id: i64) -> Result<Option<i64>> {
    for _ in 0..100 {
        match c.query_row("SELECT merged_into FROM incidents WHERE id=?1 AND tenant=?2", params![id, tenant], |r| r.get::<_, Option<i64>>(0)).optional()? {
            None => return Ok(None),
            Some(None) => return Ok(Some(id)),
            Some(Some(into)) => id = into,
        }
    }
    Ok(None)
}
/// Notes stay as they were written. Others have worked with them.
pub fn comment(c: &Connection, who: &Identity, incident: i64, text: &str) -> Result<Outcome> {
    let text: String = text.trim().chars().filter(|c| *c == '\n' || !c.is_control()).take(4000).collect();
    let Some(id) = living(c, &who.tenant, incident)? else { return Ok(Outcome::NotFound) };
    if text.is_empty() {
        return Ok(Outcome::Refused("the note is empty".into()));
    }
    if c.query_row("SELECT COUNT(*) FROM comments WHERE incident_id=?1", [id], |r| r.get::<_, i64>(0))? >= MOST_COMMENTS {
        return Ok(Outcome::Refused(format!("this incident has {MOST_COMMENTS} notes already")));
    }
    c.execute("INSERT INTO comments(tenant,incident_id,time,author,text) VALUES(?1,?2,?3,?4,?5)", params![who.tenant, id, now_ms(), who.name, text])?;
    audit::record(c, &who.tenant, &who.name, "incident.note", json!({"incident": id, "note": c.last_insert_rowid()}))?;
    Ok(Outcome::Done("noted".into()))
}
pub fn comments(c: &Connection, incident: i64) -> Result<Vec<Value>> {
    let v = c.prepare_cached("SELECT time,author,text FROM comments WHERE incident_id=?1 ORDER BY id")?
        .query_map([incident], |r| Ok(json!({"time": r.get::<_, i64>(0)?, "by": r.get::<_, String>(1)?, "text": r.get::<_, String>(2)?})))?.collect::<rusqlite::Result<_>>()?;
    Ok(v)
}
pub fn owner(c: &Connection, incident: i64) -> Result<Option<String>> {
    Ok(c.prepare_cached("SELECT name FROM owners WHERE incident_id=?1")?.query_row([incident], |r| r.get(0)).optional()?)
}
/// Those who can work on incidents.
pub fn people(c: &Connection, tenant: &str, now: i64) -> Result<Vec<String>> {
    let v = c.prepare_cached("SELECT name FROM tokens WHERE tenant=?1 AND role IN(?3,?4) AND revoked IS NULL AND expires>?2 UNION SELECT name FROM sessions WHERE tenant=?1 AND expires>?2 ORDER BY 1 LIMIT 1000")?
        .query_map(params![tenant, now, Role::Analyst.as_str(), Role::Approver.as_str()], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    Ok(v)
}
/// Gives an incident to somebody, or to nobody.
pub fn give(c: &Connection, who: &Identity, incident: i64, name: &str) -> Result<Outcome> {
    let Some(id) = living(c, &who.tenant, incident)? else { return Ok(Outcome::NotFound) };
    if !name.is_empty() && name != who.name && !people(c, &who.tenant, now_ms())?.iter().any(|p| p == name) {
        return Ok(Outcome::Refused(format!("'{}' has no access here", clean(name, 100))));
    }
    let was = owner(c, id)?;
    if was.as_deref().unwrap_or("") == name {
        return Ok(Outcome::Done("nothing changed".into()));
    }
    if name.is_empty() {
        c.execute("DELETE FROM owners WHERE incident_id=?1", [id])?;
    } else {
        c.execute("INSERT INTO owners VALUES(?1,?2) ON CONFLICT DO UPDATE SET name=excluded.name", params![id, name])?;
    }
    audit::record(c, &who.tenant, &who.name, "incident.owner", json!({"incident": id, "from": was, "to": name}))?;
    Ok(Outcome::Done(if name.is_empty() { "nobody works on this now".into() } else { format!("{name} works on this now") }))
}
/// When two incidents become one, its notes come along, and somebody who worked on either stays.
pub fn join(c: &Connection, into: i64, from: i64) -> Result<()> {
    c.execute("UPDATE comments SET incident_id=?1 WHERE incident_id=?2", [into, from])?;
    c.execute("INSERT OR IGNORE INTO owners SELECT ?1,name FROM owners WHERE incident_id=?2", [into, from])?;
    c.execute("DELETE FROM owners WHERE incident_id=?1", [from])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn about(v: &[(&str, &str)]) -> About {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn an_exception_holds_for_what_it_names_and_nothing_else() {
        let ev = |host: &str, user: &str, ip: &str| Event { host: Some(host.into()), user: Some(user.into()), src_ip: Some(ip.into()), process: Some("/opt/scan/run".into()), ..Default::default() };
        let e = ev("web01", "root", "10.1.2.3");
        for a in [&[("host", "WEB01")][..], &[("host", "web*"), ("ip", "10.1.2.0/24")], &[("user", "root@web01")], &[("ip", "10.1.2.3")], &[("process", "/opt/scan/*")]] {
            assert!(holds(&about(a), &e), "{a:?}");
        }
        for a in [&[][..], &[("host", "web")], &[("host", "web01"), ("user", "ana")], &[("ip", "10.1.3.0/24")], &[("process", "/OPT/scan/run")], &[("hash", "ab")]] {
            assert!(!holds(&about(a), &e), "{a:?}");
        }
        let typed = Event { class_uid: 3002, outcome: Some("failure".into()), ..e };
        assert!(!holds(&about(&[("user", "root")]), &typed), "a name that somebody typed in proves nothing");
        assert!(holds_for_all(&about(&[("ip", "10.1.2.3")]), [("naba.src_ip", "10.1.2.3")].into_iter()));
        assert!(!holds_for_all(&about(&[("ip", "10.1.2.3"), ("host", "web01")]), [("naba.src_ip", "10.1.2.3")].into_iter()), "the machine of the last event is not that of all");
        assert!(inside("fe80::1", network("fe80::/64").unwrap()) && !inside("fe81::1", network("fe80::/64").unwrap()) && inside("::ffff:10.1.2.3", network("10.1.0.0/16").unwrap()));
    }

    #[test]
    fn an_exception_that_fits_too_much_is_refused() {
        for a in [&[][..], &[("host", "*")], &[("host", "a*")], &[("ip", "0.0.0.0/0")], &[("ip", "10.0.0.0/8")], &[("ip", "web")], &[("ip", "10.0.0.0/99")], &[("message", "x")], &[("user", "")]] {
            assert!(check_about(&about(a)).is_err(), "{a:?}");
        }
        assert!(check_about(&about(&[("host", "db"), ("ip", "10.1.0.0/16")])).is_ok());
    }
}
