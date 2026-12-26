//! More facts for the model, if it wants them.
//!
//! An agent that queries logs on its own needs many turns, and a small model asks for
//! the wrong things. So code works out what could be asked and has the answers ready.
//! The model only picks some of them from a list. It cannot write a query, name a
//! machine outside the incident or ask for something that has no answer.
use crate::brief::{alike, estimate_tokens, Brief};
use crate::forensics::Clue;
use crate::investigate::{describe, odd_place, Case};
use crate::model::{is_external_ip, Entity, Level};
use crate::parse::Parsers;
use crate::search::base_name;
use crate::store;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};

/// For one answer.
pub const TOKENS: usize = 350;
const MAX_OFFERS: usize = 12;
const MINUTE: i64 = 60_000;
/// Added when the lines that were put together are not quite the same.
const SIMILAR: &str = " (and similar)";
/// Looked at for one answer. The busiest machines record this in a minute.
const MAX_EVENTS: i64 = 600;

#[derive(Clone, Debug)]
pub struct Found {
    pub time: i64,
    pub host: String,
    pub text: String,
    pub count: usize,
    pub event: Option<String>,
}
#[derive(Clone, Debug)]
pub struct Offer {
    pub ask: String,
    pub rows: Vec<Found>,
}

struct Desk<'a> {
    c: &'a Connection,
    parsers: &'a Parsers,
    tenant: &'a str,
    tid: i64,
    /// Events the model has already.
    known: BTreeSet<&'a String>,
}

/// How much something says about an intruder, before it is known how often it happens.
fn weight(kind: &str, text: &str) -> i32 {
    match kind {
        "account" => 6,
        "change" => 5,
        "login" if text.contains("failed") => 2,
        "login" => 5,
        "connection" | "program" => 3,
        "file" | "software" => 2,
        _ => 0,
    }
}

impl Desk<'_> {
    fn ids(&self, sql: &str, args: impl rusqlite::Params) -> Result<Vec<String>> {
        Ok(self.c.prepare_cached(sql)?.query_map(args, |r| Ok(format!("{}-{}", r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?.collect::<rusqlite::Result<_>>()?)
    }
    /// Describes events, similar ones together, and keeps the most telling ones that fit.
    fn tell(&self, mut ids: Vec<String>) -> Result<Vec<Found>> {
        ids.sort();
        ids.dedup();
        let mut all: BTreeMap<(String, String), (i32, Found)> = BTreeMap::new();
        for e in store::events_by_id(self.c, self.parsers, self.tenant, &ids)?.into_iter().filter(|e| !self.known.contains(&e.id)) {
            let (kind, text) = describe(&e);
            let w = weight(kind, &text);
            if w == 0 || text.is_empty() {
                continue;
            }
            let host = e.host.clone().unwrap_or_default().to_lowercase();
            let x = all.entry((host.clone(), alike(&text))).or_insert((w, Found { time: e.time, host, text: text.clone(), count: 0, event: Some(e.id) }));
            x.1.count += 1;
            if x.1.text != text && !x.1.text.ends_with(SIMILAR) {
                x.1.text = x.1.text.chars().take(150).collect::<String>() + SIMILAR;
            }
        }
        let mut all: Vec<(i32, Found)> = all.into_values().map(|(w, f)| {
            (w * 2 + if f.count == 1 { 1 } else if f.count > 20 { -3 } else { 0 }, f)
        }).collect();
        all.sort_by_key(|(w, f)| (-w, f.time));
        Ok(fitting(all.into_iter().map(|x| x.1)))
    }
}

/// As many as one answer has room for, in the order of time.
fn fitting(all: impl Iterator<Item = Found>) -> Vec<Found> {
    let mut room = TOKENS;
    let mut out: Vec<Found> = all.map(|mut f| {
        f.text = f.text.chars().take(170).collect();
        f
    }).take_while(|f| {
        let cost = estimate_tokens(&f.text) + 14;
        let fits = cost <= room;
        room = room.saturating_sub(cost);
        fits
    }).collect();
    out.sort_by_key(|f| f.time);
    out
}

/// What could be asked about this incident and has an answer. `unseen` are observations
/// that did not fit into the case file.
pub fn offers(c: &Connection, parsers: &Parsers, tenant: &str, incident: i64, case: &Case, brief: &Brief, unseen: &[(String, Clue)]) -> Result<Vec<Offer>> {
    let d = Desk { c, parsers, tenant, tid: store::tenant_id(c, tenant)?.unwrap_or(-1), known: brief.evidence.values().collect() };
    let entities: Vec<Entity> = c
        .prepare_cached("SELECT kind,value FROM incident_entities WHERE incident_id=?1 AND tenant=?2 ORDER BY linking DESC,kind,value LIMIT 60")?
        .query_map(params![incident, tenant], |r| Ok(Entity { kind: r.get(0)?, value: r.get(1)? }))?
        .collect::<rusqlite::Result<_>>()?;
    let of = |kind: &'static str, n: usize| entities.iter().filter(move |e| e.kind == kind).take(n);
    let clock = |t: i64| chrono::DateTime::from_timestamp_millis(t).unwrap_or_default().format("%H:%M").to_string();
    const WINDOW: &str = "SELECT block,idx FROM events WHERE tid=?1 AND host=?2 AND time BETWEEN ?3 AND ?4 ORDER BY time LIMIT ?5";
    let mut out = Vec::new();
    let mut offer = |ask: String, rows: Vec<Found>| {
        if !rows.is_empty() {
            out.push(Offer { ask, rows });
        }
    };
    for h in of("host", 3) {
        let alerts = || case.timeline.iter().filter(|m| m.kind == "alert" && m.host.eq_ignore_ascii_case(&h.value));
        let Some(first) = alerts().map(|m| m.time).min() else { continue };
        let worst = alerts().max_by_key(|m| (m.level, std::cmp::Reverse(m.time))).map_or(first, |m| m.time);
        offer(format!("what else happened on {} within 10 minutes of the worst alert ({})", h.value, clock(worst)), d.tell(d.ids(WINDOW, params![d.tid, h.value, worst - 10 * MINUTE, worst + 10 * MINUTE, MAX_EVENTS])?)?);
        offer(format!("what happened on {} in the hour before the first alert ({})", h.value, clock(first)), d.tell(d.ids(WINDOW, params![d.tid, h.value, first - 60 * MINUTE, first - 1, MAX_EVENTS])?)?);
    }
    let mut named = BTreeSet::new();
    for p in case.processes.iter().filter(|p| (p.alerted || odd_place(&p.image).is_some()) && p.pid > 1 && named.insert((&p.host, &p.image))).take(3) {
        let mut ids = d.ids("SELECT block,idx FROM events WHERE tid=?1 AND host=?2 AND pid=?3 AND time BETWEEN ?4 AND ?5 ORDER BY time LIMIT ?6", params![d.tid, p.host, p.pid, p.start - 1500, p.end.unwrap_or(p.until).min(p.until), MAX_EVENTS])?;
        // And what it started, with all that this started in turn.
        ids.extend(d.ids("WITH RECURSIVE t(pid,start,block,idx,deep) AS (SELECT pid,start,block,idx,1 FROM procs WHERE tid=?1 AND host=?2 AND ppid=?3 AND start>=?4 AND start<?5
             UNION SELECT q.pid,q.start,q.block,q.idx,t.deep+1 FROM procs q JOIN t ON q.tid=?1 AND q.host=?2 AND q.ppid=t.pid AND q.start>=t.start AND q.start<t.start+86400000 WHERE t.deep<4)
             SELECT block,idx FROM t LIMIT ?6", params![d.tid, p.host, p.pid, p.start, p.until, MAX_EVENTS])?);
        offer(format!("everything that {} (process {}) did and started on {}", base_name(&p.image), p.pid, p.host), d.tell(ids)?);
    }
    for ip in of("ip", 20).filter(|e| is_external_ip(&e.value)).take(3) {
        let rows: Vec<Found> = c
            .prepare_cached("SELECT COALESCE(host,'?'),class_uid,COALESCE(outcome,''),COUNT(*),MIN(time),MAX(time) FROM (SELECT host,class_uid,outcome,time FROM events WHERE tid=?1 AND src_ip=?2 UNION ALL SELECT host,class_uid,outcome,time FROM events WHERE tid=?1 AND dst_ip=?2 LIMIT 100000) GROUP BY 1,2,3 ORDER BY 4 DESC LIMIT 12")?
            .query_map(params![d.tid, ip.value], |r| {
                let (host, class, outcome, n, first, last): (String, u32, String, i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
                let what = match class { 3002 => "sign-ins", 4001 => "connections", 4002 => "web requests", _ => "other records" };
                Ok(Found { time: first, text: format!("{n} {what} {outcome} between {} and {}", day(first), day(last)), host, count: 1, event: None })
            })?
            .collect::<rusqlite::Result<_>>()?;
        offer(format!("every contact of any machine with {}", ip.value), fitting(rows.into_iter()));
    }
    for u in of("user", 2) {
        let name = crate::search::base_user(&u.value).to_lowercase();
        let rows: Vec<Found> = c
            .prepare_cached("SELECT host,first,last,hours FROM sightings WHERE tid=?1 AND kind='user' AND value IN (?2,?3) ORDER BY last DESC LIMIT 15")?
            .query_map(params![d.tid, name, u.value.to_lowercase()], |r| {
                let (host, first, last, hours): (String, i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
                Ok(Found { time: first, text: format!("{name} was active here in {hours} different hours, first on {}, last on {}", day(first), day(last)), host, count: 1, event: None })
            })?
            .collect::<rusqlite::Result<_>>()?;
        offer(format!("where and since when the account {} is active", u.value), fitting(rows.into_iter()));
    }
    let files: Vec<(String, String, i64, String, String)> = c
        .prepare_cached("SELECT host,name,received,summary,clues FROM evidence_of WHERE incident_id=?1 AND tenant=?2 AND kind='file' ORDER BY id DESC LIMIT 3")?
        .query_map(params![incident, tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (host, name, time, summary, _) in files {
        let v: serde_json::Value = serde_json::from_str(&summary).unwrap_or_default();
        let list = |k: &str| v[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>();
        let mut rows = vec![format!("{}, {} bytes{}", v["kind"].as_str().unwrap_or("data"), v["size"], if v["packed"].is_string() { ", packed" } else { "" })];
        rows.extend(list("can").into_iter().chain(list("decoded").into_iter().map(|d| format!("hidden by encoding: {d}"))).chain(list("words").into_iter().take(12)));
        offer(format!("what is in the file {name}"), fitting(rows.into_iter().map(|text| Found { time, host: host.clone(), text, count: 1, event: None })));
    }
    let mut parts: BTreeMap<(&str, &str), Vec<&Clue>> = BTreeMap::new();
    for (host, clue) in unseen {
        parts.entry((host, &clue.part)).or_default().push(clue);
    }
    let mut parts: Vec<_> = parts.into_iter().collect();
    parts.sort_by_key(|(_, c)| std::cmp::Reverse(c.iter().map(|c| c.level).max().unwrap_or(Level::Low)));
    for ((host, part), clues) in parts.into_iter().take(4) {
        offer(format!("{} more observations about {part} on {host}", clues.len()), fitting(clues.into_iter().map(|c| Found { time: 0, host: host.into(), text: format!("{}: {}", c.level.as_str(), c.text), count: 1, event: None })));
    }
    out.truncate(MAX_OFFERS);
    Ok(out)
}

fn day(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default().format("%m-%d %H:%M").to_string()
}
