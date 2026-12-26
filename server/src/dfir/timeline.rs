//! One line of time from everything that is known: live events, alerts, the recorded
//! state, traces from examinations, old logs, and what people did about it.
use super::deep::{self, day};
use crate::brief::sanitize;
use crate::investigate::{describe, Case};
use crate::model::Level;
use crate::parse::{wrap, Parsers};
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufReader;
use std::path::Path;

/// More than anyone reads. An export says when it was reached.
const MAX: usize = 200_000;

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub time: i64,
    pub host: String,
    /// alert, log, old log, state, examination or response
    pub source: &'static str,
    /// What the time means, such as "last run".
    pub what: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// The same happened again, so many times until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub again: Option<(i64, i64)>,
    /// The event or the piece of evidence that it comes from.
    #[serde(rename = "ref")]
    pub origin: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub host: String,
    pub source: String,
    /// Words that must all be there.
    pub q: String,
}
impl Filter {
    fn wants(&self, e: &Entry) -> bool {
        self.from.is_none_or(|t| e.time >= t) && self.to.is_none_or(|t| e.time <= t) && (self.host.is_empty() || self.host.eq_ignore_ascii_case(&e.host)) && (self.source.is_empty() || self.source.split(',').any(|s| s == e.source))
            && (self.q.is_empty() || {
                let t = format!("{} {}", e.what, e.text).to_lowercase();
                self.q.to_lowercase().split_whitespace().all(|w| t.contains(w))
            })
    }
}

struct Line<'a> {
    all: Vec<Entry>,
    filter: &'a Filter,
    /// Lines with the same time, machine and text are one.
    seen: std::collections::HashSet<u64>,
}
impl Line<'_> {
    fn add(&mut self, time: i64, host: &str, source: &'static str, what: &str, text: String, level: Option<Level>, origin: &str) {
        // Before 1990 a date is a default or was made up, and says nothing.
        if time < 631_152_000_000 || self.all.len() >= MAX {
            return;
        }
        let e = Entry { time, host: host.to_lowercase(), source, what: what.into(), text: sanitize(&text), level, again: None, origin: origin.into() };
        if self.filter.wants(&e) && self.seen.insert(crate::filter::hash(&format!("{time}\0{}\0{what}\0{}", e.host, e.text))) {
            self.all.push(e);
        }
    }
}
impl Entry {
    /// For programs that know only one time for each entry.
    fn message(&self) -> String {
        self.again.map_or(self.text.clone(), |(n, until)| format!("{} ({n} times until {})", self.text, day(until)))
    }
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map_or(&[], |a| a.as_slice())
}
fn at(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}

/// `shelf` is the folder with the evidence. The first picture and the last examination
/// of each machine count: they are closest to what happened.
pub fn build(c: &Connection, parsers: &Parsers, shelf: &Path, tenant: &str, incident: i64, case: &Case, filter: &Filter) -> Result<Vec<Entry>> {
    let mut l = Line { all: Vec::new(), filter, seen: Default::default() };
    for m in &case.timeline {
        let (source, what) = if m.kind == "alert" { ("alert", "alert") } else { ("log", m.kind) };
        let n = l.all.len();
        l.add(m.time, &m.host, source, what, m.text.clone(), m.level, m.event.as_deref().unwrap_or(""));
        if let Some(e) = l.all.get_mut(n).filter(|_| m.count > 1) {
            e.again = Some((m.count, m.until));
        }
    }
    let shelved: Vec<(i64, String, String, String)> = c
        .prepare_cached("SELECT id,host,kind,sha256 FROM evidence_of WHERE incident_id=?1 AND tenant=?2 AND kind IN ('snapshot','examination') AND json_extract(summary,'$.removed') IS NULL ORDER BY id")?
        .query_map(params![incident, tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut use_of: BTreeMap<(String, String), (i64, String)> = BTreeMap::new();
    for (id, host, kind, sha) in shelved {
        match kind.as_str() {
            "snapshot" => drop(use_of.entry((host, kind)).or_insert((id, sha))),
            _ => drop(use_of.insert((host, kind), (id, sha))),
        }
    }
    for ((host, kind), (id, sha)) in use_of {
        let origin = format!("evidence {id}");
        let mut read = || -> Result<()> {
            let from = super::unpack(&shelf.join(format!("{sha}.zst")))?;
            let from = BufReader::new(std::io::Read::take(from, super::MAX_READ));
            if kind == "snapshot" {
                state(&mut l, &super::json_from(from)?, &host, &origin);
            } else {
                examination(&mut l, parsers, from, &host, &origin)?;
            }
            Ok(())
        };
        if let Err(e) = read() {
            // Everything else is still true. A backup without evidence, for example, brings back only what was read from it.
            eprintln!("evidence {id} cannot be read: {e:#}");
            let when = c.query_row("SELECT received FROM exhibits WHERE id=?1", [id], |r| r.get(0))?;
            l.add(when, &host, "state", "evidence missing", format!("The {kind} handed in then (evidence {id}) is missing or damaged on the server, so nothing from it is shown here"), None, &origin);
        }
    }
    let mut st = c.prepare_cached(
        "SELECT o.host,o.verb,o.state,o.text,COALESCE(o.finished,o.created),a.target,a.approvals,o.undo_of FROM orders o JOIN actions a ON a.id=o.action_id WHERE o.incident_id=?1 AND o.tenant=?2 ORDER BY o.id")?;
    let mut rows = st.query(params![incident, tenant])?;
    while let Some(r) = rows.next()? {
        let by: Vec<String> = serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default();
        let verb: String = r.get(1)?;
        l.add(r.get(4)?, &r.get::<_, String>(0)?, "response", &r.get::<_, String>(2)?, format!("{} {}, approved by {}. {}", verb.replace('_', " "), r.get::<_, String>(5)?, by.join(" and "), r.get::<_, String>(3)?), None, "");
    }
    l.all.sort_by(|a, b| (a.time, &a.host, &a.text).cmp(&(b.time, &b.host, &b.text)));
    Ok(l.all)
}

fn state(l: &mut Line, v: &Value, host: &str, origin: &str) {
    let p = &v["parts"];
    let since = at(v, "since");
    for x in list(p, "processes").iter().filter(|x| at(x, "start") >= since) {
        l.add(at(x, "start"), host, "state", "program started", format!("{} (process {}, as {})", if text(x, "cmdline").is_empty() { text(x, "image") } else { text(x, "cmdline") }, x["pid"], text(x, "user")), None, origin);
    }
    for f in list(p, "changed_files").iter().chain(list(p, "temp_files")) {
        l.add(at(f, "changed"), host, "state", "file changed", text(f, "path").into(), None, origin);
        // The contents may be older than the moment the file got here.
        if at(f, "touched") > at(f, "changed") + 60_000 {
            l.add(at(f, "touched"), host, "state", "file copied, renamed or rights changed", text(f, "path").into(), None, origin);
        }
    }
    for (_, s) in p["sign_ins"].as_object().into_iter().flatten() {
        for x in list(s, "last") {
            l.add(at(x, "time"), host, "state", if text(x, "what").is_empty() { "sign-in" } else { text(x, "what") }, format!("{} {}", text(x, "user"), if text(x, "from").is_empty() { String::new() } else { format!("from {}", text(x, "from")) }), None, origin);
        }
    }
}

fn examination(l: &mut Line, parsers: &Parsers, from: impl std::io::BufRead, host: &str, origin: &str) -> Result<()> {
    let (mut offset, mut taken, mut since) = (0, 0, 0);
    deep::rows(from, &mut |v, _| {
        if v["examination"].is_i64() {
            (offset, taken, since) = (at(v, "utc_offset"), at(v, "taken"), at(v, "since"));
        }
        let mut add = |time: i64, what: &str, text: String| l.add(time, host, "examination", what, text, None, origin);
        match text(v, "in") {
            "ran" => {
                let p = text(v, "program");
                if p.is_empty() {
                    return;
                }
                let mut times: Vec<i64> = list(v, "times").iter().filter_map(Value::as_i64).chain([at(v, "last")]).filter(|t| *t > 0).collect();
                times.sort();
                times.dedup();
                times.iter().for_each(|t| add(*t, "program ran", format!("{p} ({})", text(v, "source"))));
                add(at(v, "seen"), "program first seen", format!("{p} ({})", text(v, "source")));
                if times.is_empty() {
                    add(at(v, "file_changed"), "program file changed", format!("{p} ({})", text(v, "source")));
                }
            }
            "changes" => {
                let what: Vec<&str> = list(v, "what").iter().filter_map(Value::as_str).collect();
                add(at(v, "last"), "file changed", format!("{}: {}", text(v, "path"), what.join(", ")));
            }
            "downloads" => add(at(v, "touched"), "downloaded", format!("{} from {}", text(v, "path"), text(v, "from"))),
            "dates" => add(at(v, "real"), "file made", format!("{}, although it shows an earlier date", text(v, "path"))),
            "remote" => add(at(v, "last"), "remote desktop", format!("{} connected to {}", text(v, "account"), text(v, "to"))),
            "startup" | "packages" if at(v, "touched") >= since => add(at(v, "touched"), "file changed", format!("{} ({})", text(v, "path"), if text(v, "in") == "startup" { text(v, "place") } else { text(v, "what") })),
            "memory" if at(v, "start") >= since && (!list(v, "code").is_empty() || !list(v, "altered").is_empty()) => add(at(v, "start"), "program started", format!("{} (process {}), with code in memory that no file holds", text(v, "image"), v["pid"])),
            "logs" => {
                let e = parsers.parse("examination", String::new(), taken, &wrap(host, text(v, "source"), offset as i32, text(v, "line")));
                let (kind, t) = describe(&e);
                // What nobody has a parser for is shown as it is.
                let t = if t.is_empty() || kind == "change" && e.message.is_none() { crate::parse::plain(&e.raw).to_string() } else { t };
                l.add(e.time, host, "old log", kind, t, None, origin);
            }
            _ => {}
        }
    })?;
    Ok(())
}

/// How many there are of each source.
pub fn counts(all: &[Entry]) -> Value {
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    all.iter().for_each(|e| *n.entry(e.source).or_default() += 1);
    json!(n)
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S%.3f+00:00").to_string()
}

/// One JSON object per line, with the names that Timesketch asks for.
pub fn jsonl(all: &[Entry]) -> String {
    all.iter().map(|e| json!({"message": e.message(), "datetime": iso(e.time), "timestamp": e.time * 1000, "timestamp_desc": e.what, "host": e.host, "source": e.source, "level": e.level, "reference": e.origin}).to_string() + "\n").collect()
}
/// The same as a table.
pub fn csv(all: &[Entry]) -> String {
    let cell = |s: &str| {
        // A spreadsheet would run a cell that starts like a formula.
        let s = if s.starts_with(['=', '+', '-', '@', '\t']) { format!("'{s}") } else { s.to_string() };
        format!("\"{}\"", s.replace('"', "\"\""))
    };
    let mut out = "message,datetime,timestamp,timestamp_desc,host,source,level,reference\r\n".to_string();
    for e in all {
        out += &format!("{},{},{},{},{},{},{},{}\r\n", cell(&e.message()), iso(e.time), e.time * 1000, cell(&e.what), cell(&e.host), e.source, e.level.map_or("", |l| l.as_str()), cell(&e.origin));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traces_of_all_kinds_stand_in_one_line_of_time() {
        let f = Filter::default();
        let mut l = Line { all: vec![], filter: &f, seen: Default::default() };
        let parsers = Parsers::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../parsers")).unwrap();
        let t = [
            json!({"examination": 1, "taken": 1_766_000_000_000i64, "since": 1_760_000_000_000i64}),
            json!({"in": "ran", "source": "prefetch", "program": "C:\\x.exe", "times": [1_765_000_000_000i64, 1_765_000_100_000i64], "last": 1_765_000_100_000i64}),
            json!({"in": "logs", "source": "/var/log/auth.log", "line": "<38>1 2025-12-10T03:01:00Z web01 sshd 77 - - Accepted password for root from 203.0.113.9 port 45 ssh2"}),
            json!({"in": "startup", "path": "/etc/rc.local", "place": "start of the machine", "touched": 5}),
            json!({"in": "downloads", "path": "C:\\y.exe", "from": "=cmd|' /C calc'!A0", "touched": 1_765_000_200_000i64}),
        ].iter().map(|v| format!("{v}\n")).collect::<String>();
        examination(&mut l, &parsers, t.as_bytes(), "WEB01", "evidence 3").unwrap();
        let mut all = l.all;
        assert_eq!(all.len(), 4, "{all:#?}");
        assert!(all.iter().any(|e| e.source == "old log" && e.text.contains("root signed in from 203.0.113.9") && e.time == 1_765_335_660_000), "{all:#?}");
        all[0].text = "=1+1\"x".into();
        let c = csv(&all);
        assert!(c.contains("\"'=1+1\"\"x\",2025-12-06T") && c.lines().count() == 5, "{c}");
        assert!(jsonl(&all).lines().all(|l| serde_json::from_str::<Value>(l).unwrap()["timestamp_desc"].is_string()));
        let only = Filter { q: "X.EXE ran".into(), from: Some(1_765_000_050_000), ..Default::default() };
        assert_eq!(all.iter().filter(|e| only.wants(e)).count(), 1);
    }
}
