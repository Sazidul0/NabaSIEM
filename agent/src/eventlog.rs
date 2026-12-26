//! Reads Windows event logs. What is hard about it is the same on every system and
//! tested there: logs that do not exist yet, were cleared, or wrapped around while
//! nobody was reading. The calls to Windows itself are in eventlog_windows.rs.
use crate::batch::SELF;
use crate::feed::{Feed, Item};
use crate::status::Status;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const AT_ONCE: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    Oldest,
    After(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fail {
    /// There is no log with this name.
    Missing,
    Denied,
    /// The entry we want to continue after is no longer there.
    Lost,
    Other(String),
}

pub struct Raw {
    /// The entry, or why Windows cannot show it. A power cut can leave such entries behind.
    pub xml: Result<String, String>,
    /// The place after this entry. May be empty, except for the last one and next to one that
    /// cannot be shown.
    pub place: String,
}

pub trait Log {
    fn open(&mut self, name: &str, from: &Place) -> Result<(), Fail>;
    /// The place after the newest entry. None when the log is empty.
    fn newest(&mut self, name: &str) -> Result<Option<String>, Fail>;
    /// Up to `max` entries. Waits a moment when there are none.
    fn next(&mut self, max: usize) -> Result<Vec<Raw>, Fail>;
}

/// A name that ends in "?" may be absent, such as Sysmon where it is not installed.
pub fn wanted(name: &str) -> (&str, bool) {
    name.strip_suffix('?').map_or((name, true), |n| (n, false))
}

/// Entries that Windows has and cannot show.
#[derive(Default)]
struct Odd {
    /// Where the last one was met that is to be tried again.
    before: Option<Place>,
    /// How many were left out since the last number that was seen.
    missing: u64,
}

pub struct Reader<'a, L: Log> {
    pub log: L,
    pub name: String,
    pub needed: bool,
    pub feed: &'a Feed,
    pub status: &'a Status,
    pub stop: &'a AtomicBool,
    /// How long to wait before trying a log again that cannot be read.
    pub patience: Duration,
}

impl<L: Log> Reader<'_, L> {
    fn send(&self, path: String, lines: Vec<String>, place: Option<&str>) -> bool {
        self.feed.send(Item { path, lines, place: place.map(|p| (self.name.clone(), p.to_string())), done: None }, self.stop)
    }
    fn lost(&self, text: String) -> bool {
        let note = json!({"nabasiem_agent": "lines_lost", "path": self.name, "message": text}).to_string();
        self.send(SELF.into(), vec![note], None)
    }
    fn wait(&self) {
        let until = Instant::now() + self.patience;
        while Instant::now() < until && !self.stop.load(Ordering::Relaxed) {
            crate::status::alive();
            std::thread::sleep(self.patience.min(Duration::from_millis(100)));
        }
    }

    /// `saved` is where we were last time.
    pub fn run(&mut self, saved: Option<String>, read_existing: bool) {
        let topic = format!("eventlog {}", self.name);
        let mut place = saved.map(Place::After).or(read_existing.then_some(Place::Oldest));
        let mut last_number: Option<u64> = None;
        let mut odd = Odd::default();
        while !self.stop.load(Ordering::Relaxed) {
            let name = self.name.clone();
            let from = match &place {
                Some(p) => Ok(p.clone()),
                // Note where "now" is before anything else. A restart before the first
                // new entry would otherwise skip what was written in between.
                None => self.log.newest(&name).map(|p| p.map_or(Place::Oldest, Place::After)),
            };
            let opened = from.and_then(|p| {
                self.log.open(&name, &p)?;
                Ok(p)
            });
            let why = match opened {
                Ok(p) => {
                    self.status.clear(&topic);
                    if let (None, Place::After(b)) = (&place, &p) {
                        if !self.send(name.clone(), vec![], Some(b)) {
                            return;
                        }
                    }
                    place = Some(p);
                    match self.read(place.as_mut().unwrap(), &mut last_number, &mut odd) {
                        Some(f) => f,
                        None => return,
                    }
                }
                Err(e) => e,
            };
            match why {
                Fail::Lost => {
                    if !self.lost(format!("The event log {name} was cleared or overwritten before the agent had read all of it")) {
                        return;
                    }
                    // Whatever it holds now came later than our place.
                    place = Some(Place::Oldest);
                    last_number = None;
                    continue;
                }
                Fail::Missing => {
                    if self.needed {
                        self.status.set(&topic, format!("There is no event log named {name} on this machine"));
                    }
                    // Once it appears, everything in it is new.
                    place = Some(Place::Oldest);
                }
                Fail::Denied => self.status.set(&topic, format!("The agent may not read the event log {name}. It has to run as a service or as administrator")),
                Fail::Other(e) => self.status.set(&topic, format!("The event log {name} cannot be read: {e}")),
            }
            self.wait();
        }
    }

    /// Reads until something fails. None when the agent is stopping.
    fn read(&mut self, place: &mut Place, last: &mut Option<u64>, odd: &mut Odd) -> Option<Fail> {
        while !self.stop.load(Ordering::Relaxed) {
            crate::status::alive();
            let batch = match self.log.next(AT_ONCE) {
                Ok(b) => b,
                Err(e) => return Some(e),
            };
            if batch.is_empty() {
                continue;
            }
            let mut lines = Vec::with_capacity(batch.len());
            let (mut end, mut why, mut skipped, mut reason) = (None, None, 0, "");
            for r in &batch {
                let xml = match &r.xml {
                    Ok(x) => x,
                    // Perhaps only for now, so it is tried once more. But the rest of the log
                    // must not wait for one entry for ever.
                    Err(e) if skipped == 0 && odd.before.as_ref() != Some(end.as_ref().unwrap_or(place)) => {
                        odd.before = Some(end.clone().unwrap_or(place.clone()));
                        why = Some(e.clone());
                        break;
                    }
                    Err(e) => {
                        (skipped, odd.missing, reason) = (skipped + 1, odd.missing + 1, e.as_str());
                        end = Some(Place::After(r.place.clone()));
                        continue;
                    }
                };
                end = Some(Place::After(r.place.clone()));
                let Some(v) = to_json(xml) else {
                    // Better an entry nobody can sort than none at all.
                    lines.push(xml.replace(['\r', '\n'], " "));
                    continue;
                };
                let system = &v["Event"]["System"];
                // Entries forwarded from other machines carry the numbers of those.
                let own = system["Channel"].as_str().is_some_and(|c| c.eq_ignore_ascii_case(&self.name));
                if let Some(n) = system["EventRecordID"].as_u64().filter(|_| own) {
                    if let Some(gap) = last.and_then(|l| n.checked_sub(l + 1 + odd.missing)).filter(|g| *g > 0) {
                        if !self.lost(format!("{gap} entries of the event log {} were overwritten before the agent could read them", self.name)) {
                            return None;
                        }
                    }
                    (*last, odd.missing) = (Some(n), 0);
                }
                lines.push(v.to_string());
            }
            if skipped > 0 && !self.lost(format!("{skipped} entries of the event log {} are missing here, because Windows cannot show them ({reason}). Reading goes on after them", self.name)) {
                return None;
            }
            if let Some(Place::After(end)) = end {
                if !self.send(self.name.clone(), lines, Some(&end)) {
                    return None;
                }
                *place = Place::After(end);
            }
            if let Some(e) = why {
                return Some(Fail::Other(e));
            }
        }
        None
    }
}

/// An entry as JSON, in the layout that common tools for these logs use.
pub fn to_json(xml: &str) -> Option<Value> {
    if let Ok(d) = roxmltree::Document::parse(xml) {
        return Some(shape(&d));
    }
    // Some programs log characters that XML does not allow.
    let clean = without_forbidden(xml);
    roxmltree::Document::parse(&clean).ok().map(|d| shape(&d))
}

fn without_forbidden(xml: &str) -> String {
    let ok = |c: char| matches!(c, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..);
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find("&#") {
        out.extend(rest[..i].chars().map(|c| if ok(c) { c } else { '\u{fffd}' }));
        let number = &rest[i + 2..];
        let Some(end) = number.find(';').filter(|e| *e < 10) else {
            out.push_str("&amp;#");
            rest = number;
            continue;
        };
        let n = &number[..end];
        let c = n.strip_prefix(['x', 'X']).map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32).filter(|c| ok(*c));
        match c {
            Some(_) => out.push_str(&rest[i..i + 3 + end]),
            None => out.push('\u{fffd}'),
        }
        rest = &number[end + 1..];
    }
    out.extend(rest.chars().map(|c| if ok(c) { c } else { '\u{fffd}' }));
    out
}

fn shape(d: &roxmltree::Document) -> Value {
    let root = d.root_element();
    json!({ root.tag_name().name(): element(root, 0) })
}

fn element(n: roxmltree::Node, depth: usize) -> Value {
    let text = n.text().map(str::trim).unwrap_or("");
    let mut m = Map::new();
    let mut unnamed: Vec<Value> = Vec::new();
    if depth < 16 {
        for c in n.children().filter(|c| c.is_element()) {
            let tag = c.tag_name().name();
            if tag == "Data" && !c.children().any(|x| x.is_element()) {
                let v = Value::from(c.text().unwrap_or("").trim());
                match c.attribute("Name") {
                    Some(name) => add(&mut m, name, v),
                    None => unnamed.push(v),
                }
            } else {
                add(&mut m, tag, element(c, depth + 1));
            }
        }
    }
    if !unnamed.is_empty() {
        let v = if unnamed.len() == 1 { unnamed.remove(0) } else { Value::Array(unnamed) };
        add(&mut m, "Data", v);
    }
    let marks: Map<String, Value> = n.attributes().map(|a| (a.name().to_string(), a.value().into())).collect();
    if !marks.is_empty() {
        m.insert("#attributes".into(), Value::Object(marks));
    }
    if m.is_empty() {
        // The server compares these as numbers.
        return text.parse::<u64>().ok().filter(|n| n.to_string() == text).map_or_else(|| text.into(), Value::from);
    }
    if !text.is_empty() {
        m.insert("#text".into(), text.into());
    }
    Value::Object(m)
}

/// The same name twice becomes a list.
fn add(m: &mut Map<String, Value>, name: &str, v: Value) {
    match m.get_mut(name) {
        None => drop(m.insert(name.into(), v)),
        Some(Value::Array(a)) => a.push(v),
        Some(old) => *old = Value::Array(vec![old.take(), v]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const LOGON: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4624</EventID><Version>2</Version><Level>0</Level><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-22T09:00:00.1234567Z'/><EventRecordID>7</EventRecordID><Correlation/><Execution ProcessID='700' ThreadID='1'/><Channel>Security</Channel><Computer>pc1.corp.example</Computer><Security/></System><EventData><Data Name='TargetUserName'>ann</Data><Data Name='IpAddress'>203.0.113.9</Data><Data Name='LogonType'>10</Data><Data Name='Empty'></Data></EventData></Event>"#;

    #[test]
    fn entries_become_the_usual_json() {
        let v = to_json(LOGON).unwrap();
        let s = &v["Event"]["System"];
        assert_eq!((s["EventID"].as_u64(), s["Channel"].as_str(), s["Computer"].as_str()), (Some(4624), Some("Security"), Some("pc1.corp.example")));
        assert_eq!(s["TimeCreated"]["#attributes"]["SystemTime"], "2026-12-22T09:00:00.1234567Z");
        assert_eq!(s["Provider"]["#attributes"]["Name"], "Microsoft-Windows-Security-Auditing");
        assert_eq!(v["Event"]["EventData"], json!({"TargetUserName": "ann", "IpAddress": "203.0.113.9", "LogonType": "10", "Empty": ""}));
        // Older programs: values without names, an event number with qualifiers, own structures.
        let v = to_json("<Event><System><EventID Qualifiers='16384'>7045</EventID></System><EventData><Data>one</Data><Data>two</Data><Binary>00FF</Binary></EventData></Event>").unwrap();
        assert_eq!(v["Event"]["System"]["EventID"], json!({"#attributes": {"Qualifiers": "16384"}, "#text": "7045"}));
        assert_eq!(v["Event"]["EventData"], json!({"Data": ["one", "two"], "Binary": "00FF"}));
        let v = to_json("<Event><UserData><LogFileCleared xmlns='x'><SubjectUserName>eve</SubjectUserName></LogFileCleared></UserData></Event>").unwrap();
        assert_eq!(v["Event"]["UserData"]["LogFileCleared"]["SubjectUserName"], "eve");
        // Leading zeros matter, so this stays text.
        assert_eq!(to_json("<E><a>007</a></E>").unwrap()["E"]["a"], "007");
    }

    #[test]
    fn forbidden_characters_do_not_cost_the_entry() {
        for (bad, good) in [("a&#x0;b", "a\u{fffd}b"), ("a\u{1}b", "a\u{fffd}b"), ("a&#x41;&#7;b", "aA\u{fffd}b"), ("5 &# 6", "5 &# 6"), ("&#xD800;", "\u{fffd}")] {
            let v = to_json(&format!("<E><Data Name='x'>{bad}</Data></E>")).unwrap_or_else(|| panic!("{bad}"));
            assert_eq!(v["E"]["x"], good);
        }
        assert!(to_json("<E><Data>").is_none());
    }

    /// Behaves like Windows does: numbered entries, a limited size, and clearing.
    #[derive(Default)]
    struct Store {
        exists: bool,
        entries: Vec<u64>,
        /// Those that cannot be shown.
        odd: Vec<u64>,
        /// What the next call answers instead.
        trouble: Vec<Fail>,
    }
    struct Fake {
        store: Arc<Mutex<Store>>,
        at: u64,
    }
    impl Log for Fake {
        fn open(&mut self, _: &str, from: &Place) -> Result<(), Fail> {
            let mut s = self.store.lock().unwrap();
            if let Some(f) = s.trouble.pop() {
                return Err(f);
            }
            if !s.exists {
                return Err(Fail::Missing);
            }
            self.at = match from {
                Place::Oldest => 0,
                Place::After(p) => p.parse().unwrap(),
            };
            if self.at > 0 && !s.entries.contains(&self.at) { Err(Fail::Lost) } else { Ok(()) }
        }
        fn newest(&mut self, _: &str) -> Result<Option<String>, Fail> {
            let s = self.store.lock().unwrap();
            if s.exists { Ok(s.entries.last().map(u64::to_string)) } else { Err(Fail::Missing) }
        }
        fn next(&mut self, max: usize) -> Result<Vec<Raw>, Fail> {
            let s = self.store.lock().unwrap();
            let new: Vec<u64> = s.entries.iter().copied().filter(|e| *e > self.at).take(max).collect();
            let odd = s.odd.clone();
            drop(s);
            if new.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.at = new.last().copied().unwrap_or(self.at);
            Ok(new.iter().map(|n| Raw { xml: if odd.contains(n) { Err("damaged".into()) } else { Ok(format!("<Event><System><EventRecordID>{n}</EventRecordID><Channel>Security</Channel></System></Event>")) }, place: n.to_string() }).collect())
        }
    }

    /// Runs the reader until it is quiet. Returns what it sent, and its last place.
    fn read(store: &Arc<Mutex<Store>>, saved: Option<&str>, existing: bool, needed: bool, mut meanwhile: impl FnMut(&Status)) -> (Vec<String>, Option<String>) {
        let ((feed, rx), status, stop) = (Feed::new(1000), Status::default(), AtomicBool::new(false));
        std::thread::scope(|s| {
            s.spawn(|| {
                let log = Fake { store: store.clone(), at: 0 };
                Reader { log, name: "Security".into(), needed, feed: &feed, status: &status, stop: &stop, patience: Duration::from_millis(5) }.run(saved.map(String::from), existing)
            });
            std::thread::sleep(Duration::from_millis(80));
            meanwhile(&status);
            std::thread::sleep(Duration::from_millis(80));
            stop.store(true, Ordering::Relaxed);
        });
        let (mut lines, mut place) = (vec![], None);
        for i in rx.try_iter() {
            lines.extend(i.lines.iter().map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["message"].as_str().map_or_else(|| v["Event"]["System"]["EventRecordID"].to_string(), String::from)
            }));
            place = i.place.map(|p| p.1).or(place);
        }
        (lines, place)
    }
    fn store(entries: &[u64]) -> Arc<Mutex<Store>> {
        Arc::new(Mutex::new(Store { exists: true, entries: entries.to_vec(), ..Default::default() }))
    }

    #[test]
    fn reading_starts_now_and_continues_where_it_was() {
        let s = store(&[1, 2, 3]);
        // The place is known even though nothing new was written.
        assert_eq!(read(&s, None, false, true, |_| {}), (vec![], Some("3".into())));
        s.lock().unwrap().entries.extend([4, 5]);
        assert_eq!(read(&s, Some("3"), false, true, |_| s.lock().unwrap().entries.push(6)), (vec!["4".into(), "5".into(), "6".into()], Some("6".into())));
        assert_eq!(read(&s, None, true, true, |_| {}).0.len(), 6);
        // An empty log has no place yet. The first entry must still arrive.
        let s = store(&[]);
        assert_eq!(read(&s, None, false, true, |_| s.lock().unwrap().entries.push(1)).0, ["1"]);
    }

    #[test]
    fn a_cleared_or_overwritten_log_is_reported_and_read_on() {
        let s = store(&[90, 91]);
        let (lines, place) = read(&s, Some("50"), false, true, |_| {});
        assert!(lines[0].contains("cleared or overwritten") && lines[1..] == ["90", "91"] && place.as_deref() == Some("91"), "{lines:?}");
        // Entries vanish while we read.
        let (lines, _) = read(&s, Some("91"), false, true, |_| s.lock().unwrap().entries.extend([92, 99]));
        assert!(lines[0] == "92" || lines[0].starts_with("6 entries"), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("6 entries")) && lines.last().unwrap() == "99", "{lines:?}");
    }

    #[test]
    fn an_entry_that_cannot_be_shown_does_not_hold_up_the_rest() {
        let s = store(&[1, 2, 3, 4, 5, 6, 7, 8]);
        s.lock().unwrap().odd = vec![1, 4, 5, 8];
        let (lines, place) = read(&s, None, true, true, |_| {});
        let numbers: Vec<_> = lines.iter().filter(|l| l.len() == 1).cloned().collect();
        assert_eq!((numbers.join(""), place.as_deref()), ("2367".into(), Some("8")), "{lines:?}");
        assert!(lines.iter().filter(|l| l.contains("cannot show")).count() == 1 && lines[0].starts_with("4 entries"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("overwritten")), "{lines:?}");
        // One that can be shown at the second try is not lost.
        s.lock().unwrap().odd = vec![3];
        let (lines, _) = read(&s, Some("2"), false, true, |_| ());
        assert!(lines[0].contains("cannot show") && lines[1] == "4");
        let store2 = s.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2));
            store2.lock().unwrap().odd.clear();
        });
        s.lock().unwrap().trouble = vec![Fail::Other("busy".into())];
        let (lines, _) = read(&s, Some("2"), false, true, |_| ());
        t.join().unwrap();
        assert_eq!(lines, ["3", "4", "5", "6", "7", "8"]);
        // A real gap behind it is still told.
        *s.lock().unwrap() = Store { exists: true, entries: vec![1, 2, 6], odd: vec![2], ..Default::default() };
        let (lines, _) = read(&s, None, true, true, |_| {});
        assert!(lines.iter().any(|l| l.starts_with("3 entries")) && lines.last().unwrap() == "6", "{lines:?}");
    }

    #[test]
    fn a_missing_log_is_a_problem_only_when_it_is_needed() {
        let s = store(&[]);
        s.lock().unwrap().exists = false;
        for needed in [true, false] {
            s.lock().unwrap().exists = false;
            s.lock().unwrap().entries.clear();
            let (lines, _) = read(&s, None, false, needed, |st| {
                assert_eq!(st.list().len(), needed as usize);
                // Installed later. All that it wrote since then counts.
                *s.lock().unwrap() = Store { exists: true, entries: vec![1, 2], ..Default::default() };
            });
            assert_eq!(lines, ["1", "2"]);
        }
        // Passing trouble does not lose the place.
        s.lock().unwrap().trouble = vec![Fail::Other("busy".into()), Fail::Denied];
        assert_eq!(read(&s, Some("1"), false, true, |st| assert!(st.list().is_empty())).0, ["2"]);
    }
}
