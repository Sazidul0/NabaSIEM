//! What agents found out about the settings of their machines, explained and added up: per
//! machine, per setting, and per requirement of a standard. The agents hold the same lists,
//! so only results travel.
use crate::respond::clean;
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::LazyLock;

/// Results older than this are not counted any more.
const GONE: i64 = 30 * 86_400_000;
/// Names of machines that are listed for one setting.
const NAMED: usize = 50;

#[derive(Deserialize)]
struct Topic {
    name: String,
    maps: BTreeMap<String, Vec<String>>,
}
#[derive(Deserialize, Serialize, Clone, Default)]
#[serde(default)]
struct Check {
    id: String,
    title: String,
    topic: String,
    level: String,
    why: String,
    fix: String,
}
#[derive(Deserialize)]
struct List {
    topics: BTreeMap<String, Topic>,
    checks: Vec<Check>,
}
struct Catalog {
    topics: BTreeMap<String, Topic>,
    checks: BTreeMap<String, Check>,
}
static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    let mut all = Catalog { topics: BTreeMap::new(), checks: BTreeMap::new() };
    for text in [include_str!("../../checks/linux.yml"), include_str!("../../checks/windows.yml")] {
        let l: List = yaml_serde::from_str(text).expect("our own checks are tested");
        all.topics.extend(l.topics);
        all.checks.extend(l.checks.into_iter().map(|c| (c.id.clone(), c)));
    }
    all
});

fn weight(level: &str) -> i64 {
    match level {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

/// One result: what was checked, how it ended and what was found.
struct Row {
    check: Check,
    state: &'static str,
    found: String,
}
/// Results of one machine. An agent may send anything, also about checks that nobody knows.
fn rows(data: &str) -> Vec<Row> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(data) else { return vec![] };
    m.into_iter().filter_map(|(id, v)| {
        let s = |k: &str| clean(v[k].as_str().unwrap_or(""), 500);
        let result = v.as_str().or(v["result"].as_str())?;
        let check = match CATALOG.checks.get(&id) {
            Some(c) => c.clone(),
            // From a list that the administrator of that machine wrote.
            None if v.is_object() => Check { id: clean(&id, 80), title: s("title"), topic: s("topic"), level: s("level"), why: s("why"), fix: s("fix") },
            None => return None,
        };
        let (state, found) = match result.split_once(": ") {
            Some(("fail", f)) => ("fail", clean(f, 400)),
            Some(("unknown", f)) => ("unknown", clean(f, 400)),
            _ if result == "pass" => ("pass", String::new()),
            _ => return None,
        };
        Some(Row { check, state, found })
    }).collect()
}
/// How many of a hundred points a machine has. Grave settings count three times as much as small ones.
fn score(rows: &[Row]) -> Option<i64> {
    let sum = |s: &str| rows.iter().filter(|r| r.state == s).map(|r| weight(&r.check.level)).sum::<i64>();
    let (good, bad) = (sum("pass"), sum("fail"));
    (good + bad > 0).then(|| 100 * good / (good + bad))
}

pub fn of_host(c: &Connection, tid: i64, host: &str) -> Result<Value> {
    let Some((data, time)) = c.query_row("SELECT data,time FROM inventory WHERE tid=?1 AND host=?2 AND part='checks'", params![tid, host], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).optional()? else { return Ok(Value::Null) };
    let mut all = rows(&data);
    let order = |r: &Row| (["fail", "unknown", "pass"].iter().position(|s| *s == r.state), -weight(&r.check.level));
    all.sort_by_key(order);
    let list: Vec<Value> = all.iter().map(|r| {
        let mut v = json!(r.check);
        v["topic"] = CATALOG.topics.get(&r.check.topic).map_or(r.check.topic.as_str(), |t| &t.name).into();
        (v["state"], v["found"]) = (r.state.into(), r.found.clone().into());
        v
    }).collect();
    Ok(json!({"time": time, "score": score(&all), "list": list}))
}

#[derive(Default)]
struct Sum {
    check: Check,
    pass: i64,
    unknown: i64,
    fail: BTreeSet<String>,
}
struct Overview {
    checks: BTreeMap<String, Sum>,
    machines: Vec<(String, Option<i64>, i64)>,
}
fn add_up(c: &Connection, tid: i64, now: i64) -> Result<Overview> {
    let mut o = Overview { checks: BTreeMap::new(), machines: vec![] };
    let mut st = c.prepare_cached("SELECT host,data FROM inventory WHERE part='checks' AND tid=?1 AND time>?2")?;
    let mut found = st.query(params![tid, now - GONE])?;
    while let Some(r) = found.next()? {
        let (host, all) = (r.get::<_, String>(0)?, rows(r.get_ref(1)?.as_str()?));
        o.machines.push((host.clone(), score(&all), all.iter().filter(|r| r.state == "fail" && r.check.level == "high").count() as i64));
        for r in all {
            let s = o.checks.entry(r.check.id.clone()).or_default();
            match r.state {
                "pass" => s.pass += 1,
                "fail" => {
                    s.fail.insert(host.clone());
                }
                _ => s.unknown += 1,
            }
            s.check = r.check;
        }
    }
    o.machines.sort_by_key(|m| (m.1.unwrap_or(101), -m.2, m.0.clone()));
    Ok(o)
}

pub fn overview(c: &Connection, tid: i64, now: i64) -> Result<Value> {
    let o = add_up(c, tid, now)?;
    let mut checks: Vec<&Sum> = o.checks.values().collect();
    checks.sort_by_key(|s| (s.fail.is_empty(), -weight(&s.check.level), -(s.fail.len() as i64), s.check.id.clone()));
    let checks: Vec<Value> = checks.iter().map(|s| {
        let mut v = json!(s.check);
        v["topic"] = CATALOG.topics.get(&s.check.topic).map_or(s.check.topic.as_str(), |t| &t.name).into();
        (v["pass"], v["fail"], v["unknown"]) = (s.pass.into(), s.fail.len().into(), s.unknown.into());
        v["hosts"] = s.fail.iter().take(NAMED).cloned().collect();
        v
    }).collect();
    let machines: Vec<Value> = o.machines.iter().take(5000).map(|(h, s, g)| json!({"host": h, "score": s, "grave": g})).collect();
    let mean = o.machines.iter().filter_map(|m| m.1).sum::<i64>().checked_div(o.machines.iter().filter(|m| m.1.is_some()).count() as i64);
    Ok(json!({"checks": checks, "machines": machines, "score": mean, "standards": standards()}))
}

pub fn standards() -> Vec<&'static str> {
    CATALOG.topics.values().flat_map(|t| t.maps.keys()).map(String::as_str).collect::<BTreeSet<_>>().into_iter().collect()
}

/// What the machines show about one standard, to hand to whoever checks it. None = there is no such standard.
pub fn report(c: &Connection, tid: i64, tenant: &str, standard: &str, facts: &[String], now: i64) -> Result<Option<String>> {
    if !standards().contains(&standard) {
        return Ok(None);
    }
    let o = add_up(c, tid, now)?;
    let mut by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (key, t) in &CATALOG.topics {
        for r in t.maps.get(standard).into_iter().flatten() {
            by.entry(r).or_default().insert(key);
        }
    }
    let day = chrono::DateTime::from_timestamp_millis(now).unwrap_or_default().format("%Y-%m-%d %H:%M UTC");
    let mut out = format!("# {standard}: settings of the machines\n\n{}, {day}. Machines that reported within 30 days: {}.\n\nThis helps to prepare for an examination. It is no proof that a requirement is met: \
        each one asks for more than settings, such as rules, training and people who are responsible.\n\n", clean(tenant, 100), o.machines.len());
    if !facts.is_empty() {
        out.push_str("## What this server adds\n\n");
        for f in facts {
            writeln!(out, "- {f}")?;
        }
        out.push('\n');
    }
    for (requirement, topics) in by {
        let checks: Vec<&Sum> = o.checks.values().filter(|s| topics.contains(s.check.topic.as_str())).collect();
        let (pass, fail) = checks.iter().fold((0, 0), |(p, f), s| (p + s.pass, f + s.fail.len() as i64));
        let names: Vec<&str> = topics.iter().filter_map(|t| CATALOG.topics.get(*t)).map(|t| t.name.as_str()).collect();
        writeln!(out, "## {requirement} ({})\n", names.join(", "))?;
        if pass + fail == 0 {
            out.push_str("No machine was checked for this.\n\n");
            continue;
        }
        writeln!(out, "{pass} of {} results are good.\n", pass + fail)?;
        if fail > 0 {
            out.push_str("| Setting | Weight | Good | To do | Machines to repair |\n|---|---|---|---|---|\n");
            for s in checks.iter().filter(|s| !s.fail.is_empty()) {
                let some: Vec<String> = s.fail.iter().take(20).map(|h| clean(h, 80).replace('|', "/")).collect();
                let more = if s.fail.len() > some.len() { format!(" and {} more", s.fail.len() - some.len()) } else { String::new() };
                writeln!(out, "| {} | {} | {} | {} | {}{more} |", s.check.title.replace('|', "/"), s.check.level, s.pass, s.fail.len(), some.join(", "))?;
            }
            out.push('\n');
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_explained_and_added_up() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::store::open(d.path()).unwrap();
        let put = |host: &str, time: i64, v: Value| assert_eq!(c.execute("INSERT INTO inventory VALUES(1,?1,'checks',?2,?3)", params![host, time, v.to_string()]).unwrap(), 1);
        let now = 100 * 86_400_000;
        // One high and one low: three points of four.
        put("a", now, json!({"ssh-root": "pass", "ssh-tries": "fail: maxauthtries is 9", "ssh-keys": "unknown: x", "made-up": "fail: y", "odd": 7, "ours": {"result": "fail: z", "title": "Ours|<b>", "level": "high", "fix": "do"}}));
        put("b", now, json!({"ssh-root": "fail: permitrootlogin is yes", "win-uac": "nonsense"}));
        put("old", now - GONE - 1, json!({"ssh-root": "fail: x"}));
        let a = of_host(&c, 1, "a").unwrap();
        assert_eq!((&a["score"], a["list"].as_array().unwrap().len()), (&json!(42), 4), "{a}");
        assert_eq!((&a["list"][0]["title"], &a["list"][1]["found"], &a["list"][1]["topic"]), (&json!("Ours|<b>"), &json!("maxauthtries is 9"), &json!("Remote access")));
        assert!(of_host(&c, 1, "x").unwrap().is_null() && of_host(&c, 2, "a").unwrap().is_null());
        let o = overview(&c, 1, now).unwrap();
        assert_eq!((&o["score"], &o["machines"][0], &o["machines"][1]["host"]), (&json!(21), &json!({"host": "b", "score": 0, "grave": 1}), &json!("a")));
        let root = o["checks"].as_array().unwrap().iter().find(|c| c["id"] == "ssh-root").unwrap();
        assert_eq!((&root["pass"], &root["fail"], &root["hosts"]), (&json!(1), &json!(1), &json!(["b"])));
        let r = report(&c, 1, "t", "PCI DSS 4.0", &["Events are kept for 365 days".into()], now).unwrap().unwrap();
        assert!(r.contains("## 8.3.1 (Remote access)\n\n1 of 3 results are good") && r.contains("| Root cannot sign in over SSH with a password | high | 1 | 1 | b |") && r.contains("- Events are kept") && r.contains("No machine was checked"), "{r}");
        assert!(report(&c, 1, "t", "PCI", &[], now).unwrap().is_none());
        assert_eq!(standards(), ["GDPR", "HIPAA", "ISO 27001", "NIST CSF 2.0", "PCI DSS 4.0"]);
    }

    #[test]
    fn every_check_says_why_and_what_to_do() {
        assert!(CATALOG.checks.len() > 70);
        for c in CATALOG.checks.values() {
            assert!(CATALOG.topics.contains_key(&c.topic) && !c.title.is_empty() && !c.why.is_empty() && !c.fix.is_empty(), "{}", c.id);
        }
    }
}
