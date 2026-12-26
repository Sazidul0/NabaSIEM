//! The deep examination: traces of what happened before anyone looked. It may take
//! minutes, so it runs at the lowest priority, each part has a limit of time and
//! size, and the answer is written while it is found instead of kept in memory.
//!
//! The answer is one JSON object per line: a head, rows ({"in": part, …}), a line
//! after each part ({"part": …, "rows": …, "ms": …, "short": why it is incomplete}),
//! and an end. An answer without an end was cut off.
use super::yara;
use crate::sys::{self, Meta};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "deep_linux.rs"]
pub mod parts;
#[cfg(windows)]
#[path = "deep_windows.rs"]
mod parts;

/// Rows of one part, except for logs.
const MAX_ROWS: usize = 4_000;
pub const MAX_LINES: usize = 60_000;
/// Of the whole answer, before it is packed.
const MAX_BYTES: u64 = 48 << 20;
const DAY: i64 = 86_400_000;

/// Name, longest time in seconds, and what reads it.
type Part = (&'static str, u64, fn(&mut Deep) -> Result<(), String>);

/// What the server may ask for. There is no place here for a path or a command.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Ask {
    /// Look at what happened after this time, in ms.
    pub since: i64,
    /// The server has the logs from here on already.
    pub logs_until: i64,
    /// Rules to look for, as text.
    pub yara: String,
}

pub struct Deep<'a> {
    out: &'a mut dyn Write,
    pub since: i64,
    pub logs_until: i64,
    rules: Option<yara::Rules>,
    part: &'static str,
    rows: usize,
    bytes: u64,
    until: Instant,
    stop: &'a AtomicBool,
    short: Option<String>,
    broken: Option<io::Error>,
    /// Files that stood out in one part, for the parts after it.
    pub odd: BTreeSet<PathBuf>,
}

#[derive(Debug, Default)]
pub struct Done {
    pub rows: usize,
    pub short: usize,
    pub bytes: u64,
}

impl Deep<'_> {
    fn write(&mut self, v: &Value) {
        let mut l = v.to_string();
        l.push('\n');
        self.bytes += l.len() as u64;
        if self.broken.is_none() {
            self.broken = self.out.write_all(l.as_bytes()).err();
        }
    }
    /// Adds a finding. False when this part is to end.
    pub fn row(&mut self, mut v: Value) -> bool {
        let max = if self.part == "logs" { MAX_LINES } else { MAX_ROWS };
        if self.rows >= max || self.bytes >= MAX_BYTES {
            self.incomplete(format!("only the first {} are listed", self.rows));
            return false;
        }
        v["in"] = self.part.into();
        self.write(&v);
        self.rows += 1;
        self.broken.is_none()
    }
    /// Says why something is missing. The first reason counts.
    pub fn incomplete(&mut self, why: String) {
        self.short.get_or_insert(why);
    }
    pub fn late(&mut self) -> bool {
        let stop = self.stop.load(Ordering::Relaxed);
        let late = stop || self.broken.is_some() || Instant::now() > self.until;
        if late {
            self.incomplete(if stop { "the agent was stopped" } else { "there was not enough time" }.into());
        }
        late
    }
    /// Gives the second half of a part its share, whatever the first one took.
    pub fn at_least(&mut self, secs: u64) {
        self.until = self.until.max(Instant::now() + Duration::from_secs(secs));
    }
    pub fn scan_memory(&mut self, v: &mut Value, b: &[u8]) {
        if let Some(hits) = self.rules.as_ref().map(|r| r.scan(b)).filter(|h| !h.is_empty()) {
            v["yara"] = hits.into();
        }
    }
}

/// Goes through folders without following links.
pub fn walk(deep: &mut Deep, roots: Vec<PathBuf>, depth: usize, limit: usize, take: impl Fn(&Path, &Meta) -> bool) -> Vec<(PathBuf, Meta)> {
    let (mut out, mut todo, mut n) = (Vec::new(), roots.into_iter().map(|r| (r, 0)).collect::<Vec<_>>(), 0);
    while let Some((dir, d)) = todo.pop() {
        if deep.late() {
            break;
        }
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = e.path();
            let Ok(m) = sys::meta_at(&path, false) else { continue };
            n += 1;
            if n > limit {
                deep.incomplete(format!("only the first {limit} files were looked at"));
                return out;
            }
            if !m.is_file && !m.is_link && e.file_type().is_ok_and(|t| t.is_dir()) {
                if d < depth {
                    todo.push((path, d + 1));
                }
            } else if take(&path, &m) {
                out.push((path, m));
            }
        }
    }
    out
}

/// Looks for the given rules in files that stood out.
fn scan_files(deep: &mut Deep) -> Result<(), String> {
    let Some(rules) = deep.rules.take() else { return Ok(()) };
    let mut files = std::mem::take(&mut deep.odd);
    files.extend(parts::worth_scanning(deep.since));
    let mut n = 0;
    for p in files {
        if deep.late() {
            deep.incomplete(format!("{n} files were scanned before the time was up"));
            break;
        }
        let Some(b) = small_file(&p) else { continue };
        n += 1;
        let hits = rules.scan(&b);
        if !hits.is_empty() && !deep.row(json!({"path": p.to_string_lossy(), "size": b.len(), "yara": hits})) {
            break;
        }
    }
    Ok(())
}

/// The contents of an ordinary file of no more than 32 MB.
pub fn small_file(p: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let f = sys::open_log(p, false).ok()?;
    let m = sys::meta(&f).ok()?;
    if !m.is_file || m.len == 0 || m.len > 32 << 20 {
        return None;
    }
    let mut b = Vec::with_capacity(m.len as usize);
    f.take(32 << 20).read_to_end(&mut b).ok()?;
    Some(b)
}

pub fn examine(host: &str, ask: &Ask, out: &mut dyn Write, stop: &AtomicBool) -> anyhow::Result<Done> {
    sys::step_back();
    let (now, began) = (sys::now_ms(), Instant::now());
    let rules = (!ask.yara.trim().is_empty()).then(|| yara::Rules::new(&ask.yara));
    let (rules, no_rules) = match rules {
        None => (None, None),
        Some(Ok(r)) => (Some(r), None),
        Some(Err(e)) => (None, Some(e)),
    };
    let since = if ask.since > 0 { ask.since.max(now - 400 * DAY) } else { now - 30 * DAY };
    let mut deep = Deep { out, since, logs_until: if ask.logs_until > 0 { ask.logs_until } else { now }, rules, part: "", rows: 0, bytes: 0, until: began, stop, short: None, broken: None, odd: BTreeSet::new() };
    deep.write(&json!({"examination": 1, "host": host, "os": sys::os_name(), "system": std::env::consts::OS, "agent": env!("CARGO_PKG_VERSION"), "taken": now, "since": since, "utc_offset": sys::utc_offset()}));
    let mut done = Done::default();
    let last: Part = ("yara", 90, scan_files);
    for (name, secs, read) in parts::ORDER.iter().chain(std::iter::once(&last)) {
        if *name == "yara" && ask.yara.trim().is_empty() || stop.load(Ordering::Relaxed) {
            continue;
        }
        let start = Instant::now();
        (deep.part, deep.rows, deep.short, deep.until) = (name, 0, None, start + Duration::from_secs(*secs));
        if let ("yara", Some(e)) = (*name, &no_rules) {
            deep.incomplete(e.clone());
        }
        // One damaged record must not cost the rest.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&mut deep))).unwrap_or_else(|_| Err("an error in the agent".into()));
        if let Err(e) = r {
            deep.incomplete(e);
        }
        done.rows += deep.rows;
        done.short += deep.short.is_some() as usize;
        let mut v = json!({"part": name, "rows": deep.rows, "ms": start.elapsed().as_millis() as u64});
        if let Some(s) = deep.short.take() {
            v["short"] = s.into();
        }
        deep.write(&v);
        if let Some(e) = deep.broken.take() {
            return Err(e.into());
        }
    }
    anyhow::ensure!(!stop.load(Ordering::Relaxed), "the agent was stopped");
    deep.write(&json!({"end": true, "rows": done.rows, "took_ms": began.elapsed().as_millis() as u64}));
    done.bytes = deep.bytes;
    deep.broken.map_or(Ok(done), |e| Err(e.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine_is_examined_within_the_limits() {
        let mut out = Vec::new();
        let ask = Ask { since: sys::now_ms() - DAY, logs_until: 0, yara: String::new() };
        let began = Instant::now();
        // On a thread of its own, because it takes a low priority for good.
        let d = std::thread::scope(|s| s.spawn(|| examine("here", &ask, &mut out, &AtomicBool::new(false))).join().unwrap()).unwrap();
        let lines: Vec<Value> = out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
        assert_eq!((&lines[0]["examination"], &lines.last().unwrap()["end"], d.bytes), (&json!(1), &json!(true), out.len() as u64));
        let parts: Vec<&Value> = lines.iter().filter(|l| l["part"].is_string()).collect();
        assert_eq!(parts.len(), parts::ORDER.len());
        assert_eq!(parts.iter().map(|p| p["rows"].as_u64().unwrap()).sum::<u64>() as usize, d.rows);
        println!("{:?}, {} bytes", began.elapsed(), d.bytes);
        parts.iter().for_each(|p| println!("{p}"));
        if let Ok(f) = std::env::var("EXAMINATION") {
            std::fs::write(f, &out).unwrap();
        }
    }

    #[test]
    fn a_full_part_ends_and_says_so() {
        let (mut out, stop) = (Vec::new(), AtomicBool::new(false));
        let mut d = Deep { out: &mut out, since: 0, logs_until: 0, rules: None, part: "x", rows: MAX_ROWS - 1, bytes: 0, until: Instant::now() + Duration::from_secs(60), stop: &stop, short: None, broken: None, odd: BTreeSet::new() };
        assert!(d.row(json!({"a": 1})) && !d.row(json!({"a": 2})) && !d.late());
        assert_eq!(d.short.as_deref(), Some("only the first 4000 are listed"));
        stop.store(true, Ordering::Relaxed);
        assert!(d.late());
        assert_eq!(String::from_utf8(out).unwrap(), "{\"a\":1,\"in\":\"x\"}\n");
    }
}
