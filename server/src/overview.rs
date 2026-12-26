//! The state of things in numbers: for people as a page, for monitoring programs as text.
use crate::api::App;
use crate::model::now_ms;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::atomic::Ordering::Relaxed;

const DAY_MS: i64 = 86_400_000;
/// More alerts than this are not counted one by one.
const MOST_ALERTS: i64 = 200_000;
/// The steps of an attack in their usual order, as ATT&CK names them.
const TACTICS: &[&str] = &["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];

/// What a rule's tag stands for: a step of an attack or a technique.
fn tag(t: &str) -> Option<String> {
    let t = t.to_lowercase().replace('_', "-");
    let t = t.strip_prefix("attack.")?;
    let technique = t.strip_prefix('t').is_some_and(|n| n.len() >= 4 && n.chars().all(|c| c.is_ascii_digit() || c == '.'));
    if technique { Some(t.to_uppercase()) } else { TACTICS.contains(&t).then(|| t.to_string()) }
}

/// Only the step.
pub fn tactic(t: &str) -> Option<String> {
    tag(t).filter(|t| TACTICS.contains(&t.as_str()))
}

#[derive(Default)]
struct Tally {
    alerts: i64,
    incidents: BTreeSet<i64>,
    rules: BTreeSet<String>,
}

pub fn page(c: &Connection, tags: &BTreeMap<String, usize>, tenant: &str, days: i64) -> Result<Value> {
    let today = now_ms() / DAY_MS;
    let first = today - days + 1;
    let from = first * DAY_MS;
    let mut line: BTreeMap<i64, Value> = (first..=today).map(|d| (d, json!({"day": d * DAY_MS, "events": 0, "alerts": 0, "grave": 0, "medium": 0, "low": 0, "tokens": 0}))).collect();
    let mut add = |day: i64, what: &str, n: i64| if let Some(d) = line.get_mut(&day) {
        d[what] = (d[what].as_i64().unwrap_or(0) + n).into();
    };
    let mut st = c.prepare_cached("SELECT day,events FROM daily WHERE tid=(SELECT id FROM tenants WHERE name=?1) AND day>=?2")?;
    for r in st.query_map(params![tenant, first], |r| Ok((r.get(0)?, r.get(1)?)))? {
        let (d, n) = r?;
        add(d, "events", n);
    }
    let mut st = c.prepare_cached("SELECT created/86400000,SUM(in_tokens+out_tokens) FROM (SELECT created,in_tokens,out_tokens FROM verdicts WHERE tenant=?1 AND created>=?2 UNION ALL SELECT created,in_tokens,out_tokens FROM studies WHERE tenant=?1 AND created>=?2) GROUP BY 1")?;
    for r in st.query_map(params![tenant, from], |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?)))? {
        let (d, n) = r?;
        add(d, "tokens", n.unwrap_or(0));
    }
    let (mut outcomes, mut times) = (BTreeMap::<String, i64>::new(), vec![]);
    let mut state: HashMap<i64, Option<String>> = HashMap::new();
    let mut st = c.prepare_cached("SELECT id,created,MAX(score,final_score),disposition,updated,status FROM incidents WHERE tenant=?1 AND status<>'merged' AND (created>=?2 OR updated>=?2)")?;
    for r in st.query_map(params![tenant, from], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, i64>(4)?, r.get::<_, String>(5)?)))? {
        let (id, created, score, outcome, updated, status) = r?;
        let done = outcome.filter(|_| status == "closed");
        add(created / DAY_MS, if score >= 70 { "grave" } else if score >= 40 { "medium" } else { "low" }, 1);
        if let Some(o) = done.as_ref().filter(|_| updated >= from) {
            *outcomes.entry(o.clone()).or_default() += 1;
            times.push(updated - created);
        }
        state.insert(id, done);
    }
    times.sort_unstable();
    let (mut steps, mut techniques, mut rules) = (HashMap::<String, Tally>::new(), HashMap::<String, Tally>::new(), HashMap::<String, (String, Tally)>::new());
    let mut st = c.prepare_cached("SELECT a.rule_id,a.title,a.tags,i.id,a.created FROM alerts a JOIN incidents i ON i.id=a.incident_id WHERE a.tenant=?1 AND a.created>=?2 ORDER BY a.created DESC LIMIT ?3")?;
    let mut n = 0;
    for r in st.query_map(params![tenant, from, MOST_ALERTS], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)))? {
        let (rule, title, all, incident, created) = r?;
        n += 1;
        add(created / DAY_MS, "alerts", 1);
        for t in serde_json::from_str::<Vec<String>>(&all).unwrap_or_default().iter().filter_map(|t| tag(t)) {
            let e = if t.starts_with('T') { &mut techniques } else { &mut steps }.entry(t).or_default();
            e.alerts += 1;
            e.incidents.insert(incident);
            if e.rules.len() < 5 {
                e.rules.insert(title.clone());
            }
        }
        let e = &mut rules.entry(rule).or_insert_with(|| (title, Tally::default())).1;
        e.alerts += 1;
        e.incidents.insert(incident);
    }
    let known: BTreeMap<String, usize> = tags.iter().filter_map(|(t, n)| Some((tag(t)?, *n))).fold(BTreeMap::new(), |mut m, (t, n)| {
        *m.entry(t).or_default() += n;
        m
    });
    let none = Tally::default();
    let tactics: Vec<Value> = TACTICS.iter().map(|t| (t, steps.get(*t).unwrap_or(&none), known.get(*t).copied().unwrap_or(0))).filter(|(_, s, n)| *n > 0 || s.alerts > 0)
        .map(|(t, s, n)| json!({"name": t.replace('-', " "), "rules": n, "alerts": s.alerts, "incidents": s.incidents.len()})).collect();
    let mut techniques: Vec<_> = techniques.into_iter().collect();
    techniques.sort_by_key(|(t, s)| (std::cmp::Reverse((s.incidents.len(), s.alerts)), t.clone()));
    let mut rules: Vec<_> = rules.into_iter().collect();
    rules.sort_by_key(|(r, (_, s))| (std::cmp::Reverse(s.alerts), r.clone()));
    let wrong = |s: &Tally| s.incidents.iter().filter(|i| matches!(state.get(i), Some(Some(o)) if o != "true_positive")).count();
    let machines: Vec<Value> = c
        .prepare_cached("SELECT e.value,COUNT(*),MAX(MAX(i.score,i.final_score)) top FROM incident_entities e JOIN incidents i ON i.id=e.incident_id WHERE i.tenant=?1 AND i.status='open' AND e.kind='host' GROUP BY 1 ORDER BY top DESC,2 DESC,1 LIMIT 10")?
        .query_map([tenant], |r| Ok(json!({"host": r.get::<_, String>(0)?, "incidents": r.get::<_, i64>(1)?, "score": r.get::<_, i64>(2)?})))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({
        "days": line.into_values().collect::<Vec<_>>(),
        "tactics": tactics,
        "techniques": techniques.iter().take(15).map(|(t, s)| json!({"id": t, "alerts": s.alerts, "incidents": s.incidents.len(), "rules": s.rules})).collect::<Vec<_>>(),
        "covered": known.keys().filter(|t| t.starts_with('T')).count(),
        "noisy": rules.iter().take(10).map(|(r, (title, s))| json!({"rule_id": r, "title": title, "alerts": s.alerts, "incidents": s.incidents.len(), "harmless": wrong(s)})).collect::<Vec<_>>(),
        "machines": machines,
        "outcomes": outcomes,
        // Half of the incidents were decided faster than this.
        "median_ms": times.get(times.len() / 2),
        "cut": n >= MOST_ALERTS,
    }))
}

/// In the text form that Prometheus and others read.
pub fn metrics(c: &Connection, a: &App, tenant: &str) -> Result<String> {
    let now = now_ms();
    let one = |sql: &str, at: i64| c.query_row(sql, params![tenant, at], |r| r.get::<_, i64>(0));
    let agents = crate::agents::list(c, tenant, &a.fleet, a.cfg.agent_silent_secs, now)?;
    let well = (agents.iter().filter(|a| a["state"] == "ok").count(), agents.len());
    let newest = a.stats.newest.load(Relaxed);
    let sources = a.stats.sources.lock().unwrap_or_else(|p| p.into_inner()).iter().filter(|((t, _), s)| t == tenant && !s["problem"].is_null() && s["problem"] != "").count();
    let all: [(&str, &str, &str, i64); 15] = [
        ("events_total", "counter", "Events stored since the start", a.stats.events.load(Relaxed) as i64),
        ("crashed_lines_total", "counter", "Lines that crashed a parser or a rule since the start", a.stats.crashed_lines.load(Relaxed) as i64),
        ("duplicate_batches_total", "counter", "Batches that were sent twice since the start", a.stats.duplicate_batches.load(Relaxed) as i64),
        ("newest_event_age_seconds", "gauge", "Time since the newest event arrived, or -1", if newest > 0 { (now - newest).max(0) / 1000 } else { -1 }),
        ("backlog_bytes", "gauge", "Data that arrived and is not stored yet", (a.wal.backlog_mb() as i64) << 20),
        ("disk_free_bytes", "gauge", "Free space where the data is", crate::wal::free(&a.cfg.data_dir).map_or(-1, |f| f.min(i64::MAX as u64) as i64)),
        ("disk_full", "gauge", "1 when no more events are taken", i64::from(!a.wal.has_room())),
        ("stuck_parts", "gauge", "Parts of the server that hang", a.stats.stuck().len() as i64),
        ("skipped_rules", "gauge", "Rules that could not be used", a.stats.skipped_rules.load(Relaxed) as i64),
        ("agents", "gauge", "Known agents", well.1 as i64),
        ("agents_with_problems", "gauge", "Agents that are silent or report a problem", (well.1 - well.0) as i64),
        ("sources_with_problems", "gauge", "Cloud services that cannot be asked", sources as i64),
        ("open_incidents", "gauge", "Open incidents", one("SELECT COUNT(*) FROM incidents WHERE tenant=?1 AND status='open' AND ?2=?2", 0)?),
        ("pending_approvals", "gauge", "Measures that wait for a decision", one("SELECT COUNT(*) FROM actions WHERE tenant=?1 AND status='pending' AND expires_at>?2", now)?),
        ("ai_tokens_today", "gauge", "Tokens used by the model today", one("SELECT (SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM verdicts WHERE tenant=?1 AND created>=?2)+(SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM studies WHERE tenant=?1 AND created>=?2)", now / DAY_MS * DAY_MS)?),
    ];
    let mut out = String::new();
    for (name, kind, help, v) in all {
        let _ = writeln!(out, "# HELP nabasiem_{name} {help}\n# TYPE nabasiem_{name} {kind}\nnabasiem_{name} {v}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn tags_are_understood_in_both_spellings() {
        let all = ["attack.initial_access", "attack.initial-access", "attack.t1110.001", "attack.g0016", "attack.s0002", "cve.2021.44228", "attack.tomorrow"];
        assert_eq!(all.map(super::tag), [Some("initial-access".into()), Some("initial-access".into()), Some("T1110.001".into()), None, None, None, None]);
    }
}
