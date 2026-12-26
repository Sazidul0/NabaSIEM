//! Who started whom. Every event names the program behind it, and every program
//! that did something has a record on the server, up to the first one.
use crate::feed::{cut, Event};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

/// Starts of the same program by the same program, per minute, before they are only counted.
const SAME_START: u32 = 120;
/// Beyond that, a command that was not seen in this minute is still reported, up to this
/// many. Otherwise a hundred harmless starts would hide the one that matters.
const NEW_COMMANDS: u32 = 1_000;
/// Connections per minute before they are only counted, of one program and of all together.
const CONNECTIONS_EACH: u32 = 1_000;
const CONNECTIONS: u32 = 5_000;
const ACTS: usize = 50_000;
const FORGET_CONNECTION: i64 = 600_000;
const LONG_LIFE: i64 = 5_000;
const MAX_TEXT: usize = 32 * 1024;
/// Anybody can start thousands of programs with long commands and long paths. An event shows
/// the text in full, and the table keeps this much of it, or little once all of it is too much.
const KEPT: usize = 4096;
const LITTLE: usize = 256;
const ALL_TEXT: usize = if cfg!(test) { 1 << 20 } else { 32 << 20 };
/// Programs that ended, and are kept because something below them still runs.
const ANCESTORS: usize = if cfg!(test) { 2_000 } else { 20_000 };
/// Different pairs of program and parent that are counted at a time.
const PAIRS: usize = 50_000;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Program {
    pub pid: u32,
    pub ppid: u32,
    /// Start time in ms since 1970.
    pub start: i64,
    pub image: String,
    pub cmdline: String,
    pub user: String,
    /// Who logged in, when that is not the user it runs as.
    pub login: String,
    pub cwd: String,
    pub sha256: Option<String>,
    /// The name its maker gave it. Shows renamed tools on Windows.
    pub original: String,
    pub container: String,
    /// It sees other files under the path of its program than the rest of the machine.
    pub other_view: bool,
}

/// Starts of one program by another within a minute.
#[derive(Default)]
struct Starts {
    image: String,
    parent: String,
    all: u32,
    told: u32,
    commands: HashSet<u64>,
    /// New commands that were not reported.
    unseen: u32,
}

struct Entry {
    p: Program,
    /// When the process began, before it may have replaced itself.
    born: i64,
    parent: Option<u64>,
    /// A copy of its parent that never started a program of its own.
    copy: bool,
    sent: bool,
    ended: bool,
}

/// The system gives start times in steps of up to 16 ms.
fn same(a: i64, b: i64) -> bool {
    (a - b).abs() < 50
}

type Look = Box<dyn FnMut(u32) -> Option<Program> + Send>;

pub struct Programs {
    all: HashMap<u64, Entry>,
    live: HashMap<u32, u64>,
    next: u64,
    /// Asks the system about a program that is not in the table.
    look: Look,
    starts: HashMap<u64, Starts>,
    connections: HashMap<(u64, IpAddr, u16, bool), i64>,
    this_minute: u32,
    each: HashMap<u64, u32>,
    acts: HashSet<(u64, u64)>,
    acts_lost: u32,
    minute: i64,
    /// Bytes of text in the table, and how many entries were left when it was last cleared.
    text: usize,
    left: usize,
    /// Nobody else knows it, so nobody can make two different things look the same.
    key: RandomState,
    /// Off when another source already reports program starts.
    pub quiet_starts: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Net {
    Connect { worked: bool },
    Accept,
    Listen,
}

impl Programs {
    pub fn new(look: Look) -> Self {
        Self {
            all: HashMap::new(), live: HashMap::new(), next: 0, look, starts: HashMap::new(), connections: HashMap::new(), this_minute: 0,
            each: HashMap::new(), acts_lost: 0, acts: HashSet::new(), minute: 0, text: 0, left: 0, key: RandomState::new(), quiet_starts: false,
        }
    }

    fn insert(&mut self, mut p: Program, copy: bool) -> u64 {
        self.shorten(&mut p);
        self.put(p, copy)
    }
    fn shorten(&mut self, p: &mut Program) {
        let most = if self.text < ALL_TEXT { KEPT } else { LITTLE };
        for t in [&mut p.cmdline, &mut p.cwd, &mut p.image] {
            if t.len() > most {
                *t = cut(t, most).into();
            }
            self.text += t.len();
        }
    }
    fn put(&mut self, p: Program, copy: bool) -> u64 {
        let id = self.next;
        self.next += 1;
        // The number may have belonged to a program whose end was missed.
        if let Some(old) = self.live.insert(p.pid, id).and_then(|o| self.all.get_mut(&o)) {
            old.ended = true;
        }
        let parent = self.live.get(&p.ppid).copied().filter(|x| *x != id);
        self.all.insert(id, Entry { born: p.start, p, parent, copy, sent: false, ended: false });
        id
    }

    /// Was already running when the agent started.
    pub fn known(&mut self, p: Program) {
        if self.live.get(&p.pid).is_none_or(|i| !same(self.all[i].born, p.start)) {
            self.insert(p, false);
        }
    }
    /// Fills in parents once everything that runs is known.
    pub fn connect_parents(&mut self) {
        let found: Vec<_> = self.all.iter().filter(|(_, e)| e.parent.is_none()).filter_map(|(i, e)| Some((*i, *self.live.get(&e.p.ppid)?))).collect();
        for (i, parent) in found.into_iter().filter(|(a, b)| a != b) {
            // A parent is never younger. Otherwise the number was used again.
            if self.all[&parent].p.start <= self.all[&i].p.start {
                self.all.get_mut(&i).unwrap().parent = Some(parent);
            }
        }
    }
    /// Records of all programs that began after `t` but not before the system did.
    pub fn since(&mut self, t: i64, boot: i64) -> Vec<String> {
        let mut out = Vec::new();
        let mut new: Vec<(i64, u64)> = self.all.iter().filter(|(_, e)| !e.sent && e.born > t.max(boot) && !e.p.image.starts_with('[')).map(|(i, e)| (e.born, *i)).collect();
        new.sort();
        for (_, id) in new {
            if let Some(a) = self.above(id) {
                self.record(a, &mut out);
            }
            if !std::mem::replace(&mut self.all.get_mut(&id).unwrap().sent, true) {
                out.push(self.describe("process_start", id).line());
            }
        }
        out
    }
    pub fn has(&self, pid: u32) -> bool {
        self.live.contains_key(&pid)
    }
    pub fn pids(&self) -> Vec<(u32, i64)> {
        self.live.iter().map(|(p, i)| (*p, self.all[i].born)).collect()
    }
    pub fn get(&self, pid: u32) -> Option<&Program> {
        self.live.get(&pid).map(|i| &self.all[i].p)
    }

    /// Whether one of these, or something that it started, is behind this program.
    pub fn below(&self, pid: u32, images: &[&str]) -> bool {
        let mut at = self.live.get(&pid).copied();
        for _ in 0..64 {
            let Some(e) = at.and_then(|i| self.all.get(&i)) else { return false };
            if images.contains(&e.p.image.as_str()) && !e.p.other_view {
                return true;
            }
            at = e.parent;
        }
        false
    }

    fn find(&mut self, pid: u32) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        if let Some(i) = self.live.get(&pid) {
            return Some(*i);
        }
        let p = (self.look)(pid)?;
        if p.ppid != 0 && p.ppid != pid && !self.live.contains_key(&p.ppid) && self.live.len() < 100_000 {
            self.find(p.ppid);
        }
        Some(self.insert(p, false))
    }

    /// A program made a copy of itself, usually to start another one.
    pub fn copied(&mut self, parent: u32, pid: u32, start: i64) {
        let Some(from) = self.find(parent) else { return };
        self.skip_gone(from);
        let p = Program { pid, ppid: parent, start, ..self.all[&from].p.clone() };
        self.insert(p, true);
    }

    /// A copy that is gone and was never shown is no ancestor that anybody misses.
    fn skip_gone(&mut self, id: u64) {
        while let Some(c) = self.all[&id].parent.and_then(|up| self.all.get(&up)).filter(|c| c.copy && c.ended && !c.sent) {
            let up = c.parent;
            self.all.get_mut(&id).unwrap().parent = up;
        }
    }

    /// The nearest ancestor worth showing. A mere copy is skipped, because it is
    /// the same program as its own parent.
    fn above(&self, id: u64) -> Option<u64> {
        let mut at = self.all.get(&id)?.parent;
        for _ in 0..64 {
            let e = self.all.get(&at?)?;
            if !e.copy || e.sent {
                return at;
            }
            at = e.parent;
        }
        None
    }

    fn describe(&self, kind: &str, id: u64) -> Event {
        let e = &self.all[&id];
        let p = &e.p;
        let mut v = Event::new(kind, p.start).with("Image", p.image.as_str()).with("CommandLine", cut(&p.cmdline, MAX_TEXT)).with("CurrentDirectory", p.cwd.as_str())
            .with("User", p.user.as_str()).with("LoginUser", p.login.as_str()).with("ProcessId", p.pid).with("sha256", p.sha256.clone())
            .with("OriginalFileName", p.original.as_str()).with("Container", p.container.as_str()).with("OtherView", p.other_view.then_some(true));
        if cfg!(windows) {
            v = v.with("Hashes", p.sha256.as_ref().map(|h| format!("SHA256={}", h.to_uppercase())));
        }
        if let Some(q) = self.above(id).map(|i| &self.all[&i].p) {
            v = v.with("ParentProcessId", q.pid).with("ParentImage", q.image.as_str()).with("ParentCommandLine", cut(&q.cmdline, 4096));
        }
        v
    }

    /// Makes sure the server has a record of this program and those above it.
    fn record(&mut self, id: u64, out: &mut Vec<String>) {
        let mut missing = vec![];
        let mut at = Some(id);
        while let Some(i) = at.filter(|i| !self.all[i].sent && missing.len() < 64) {
            missing.push(i);
            at = self.above(i);
        }
        for i in missing.into_iter().rev() {
            self.all.get_mut(&i).unwrap().sent = true;
            if !self.quiet_starts {
                out.push(self.describe("process_seen", i).line());
            }
        }
    }

    /// A program started. `p.ppid` may be 0 when only the copy before it is known.
    pub fn started(&mut self, mut p: Program, now: i64, out: &mut Vec<String>) {
        self.tick(now, out);
        let before = self.live.get(&p.pid).copied().filter(|i| same(self.all[i].born, p.start));
        let parent = match before {
            // The copy was made by the parent and now becomes the new program.
            Some(b) if self.all[&b].copy => self.all[&b].parent,
            Some(b) => self.above(b),
            None => self.find(p.ppid),
        };
        p.ppid = parent.and_then(|i| self.all.get(&i)).map_or(p.ppid, |e| e.p.pid);
        let born = p.start;
        match before {
            // The copy stays in the table until nothing below it runs any more. It may have
            // copies of its own that still are to become programs, as in `(sleep 1; ls) & exec cat`.
            Some(b) if self.all[&b].copy => {}
            // It replaced itself under the same number. Only the time tells the two apart.
            Some(_) => p.start = now,
            None => {}
        }
        let id = self.put(p, false);
        let e = self.all.get_mut(&id).unwrap();
        (e.parent, e.born) = (parent, born);
        self.tell(id, now, out);
        let mut p = std::mem::take(&mut self.all.get_mut(&id).unwrap().p);
        self.shorten(&mut p);
        self.all.get_mut(&id).unwrap().p = p;
    }

    /// Reports a start, unless there are too many of the same.
    fn tell(&mut self, id: u64, now: i64, out: &mut Vec<String>) {
        let above = self.above(id);
        let (image, parent) = (&self.all[&id].p.image, above.map_or("", |i| &self.all[&i].p.image));
        let (pair, command) = (self.key.hash_one((image, parent)), self.key.hash_one(&self.all[&id].p.cmdline));
        if self.starts.len() >= PAIRS {
            self.flush(now, out);
        }
        let (image, parent) = (&self.all[&id].p.image, above.map_or("", |i| &self.all[&i].p.image));
        let n = self.starts.entry(pair).or_insert_with(|| Starts { image: cut(image, LITTLE).into(), parent: cut(parent, LITTLE).into(), ..Default::default() });
        n.all += 1;
        let new = n.commands.len() < NEW_COMMANDS as usize && n.commands.insert(command);
        if self.quiet_starts || !(n.all <= SAME_START || new) {
            n.unseen += !n.commands.contains(&command) as u32;
            return;
        }
        n.told += 1;
        if let Some(a) = above {
            self.record(a, out);
        }
        self.all.get_mut(&id).unwrap().sent = true;
        out.push(self.describe("process_start", id).line());
    }

    pub fn ended(&mut self, pid: u32, now: i64, code: Option<i64>, out: &mut Vec<String>) {
        let Some(id) = self.live.remove(&pid) else { return };
        let e = self.all.get_mut(&id).unwrap();
        e.ended = true;
        if e.sent && !self.quiet_starts && now - e.p.start >= LONG_LIFE {
            out.push(Event::new("process_end", now).with("Image", e.p.image.as_str()).with("User", e.p.user.as_str()).with("ProcessId", pid).with("ExitCode", code).line());
        }
        if self.all.len() > 2 * self.live.len().max(self.left) + 2_000 {
            self.prune();
        }
    }

    /// Ended programs stay only while something below them still runs. A program that starts
    /// itself again and again, and ends each time, would otherwise leave a chain without end.
    fn prune(&mut self) {
        self.all.keys().copied().collect::<Vec<_>>().into_iter().for_each(|i| self.skip_gone(i));
        let mut keep: HashSet<u64> = HashSet::new();
        for far in [64, 8, 1] {
            keep = self.live.values().copied().collect();
            for id in self.live.values() {
                let mut at = self.all.get(id).and_then(|e| e.parent);
                for _ in 0..far {
                    let Some(i) = at else { break };
                    keep.insert(i);
                    at = self.all.get(&i).and_then(|e| e.parent);
                }
            }
            if keep.len() <= self.live.len() + ANCESTORS {
                break;
            }
        }
        self.all.retain(|i, _| keep.contains(i));
        self.left = self.all.len();
        self.text = self.all.values().map(|e| e.p.cmdline.len() + e.p.cwd.len() + e.p.image.len()).sum();
        self.connections.retain(|k, _| keep.contains(&k.0));
        self.acts.retain(|k| keep.contains(&k.0));
    }

    /// An event done by a program, with the program named in it.
    pub fn act(&mut self, kind: &str, pid: u32, now: i64, out: &mut Vec<String>) -> Event {
        let mut v = Event::new(kind, now).with("ProcessId", pid);
        if let Some(id) = self.find(pid) {
            self.record(id, out);
            let p = &self.all[&id].p;
            v = v.with("Image", p.image.as_str()).with("User", p.user.as_str()).with("Container", p.container.as_str());
        }
        v
    }
    /// Like `act`, but the same thing by the same program is reported once a minute.
    pub fn act_once(&mut self, kind: &str, what: &str, pid: u32, now: i64, out: &mut Vec<String>) -> Option<Event> {
        self.tick(now, out);
        let id = self.find(pid).unwrap_or(u64::MAX);
        if self.acts.len() >= ACTS {
            self.acts_lost += 1;
            return None;
        }
        self.acts.insert((id, self.key.hash_one((kind, what)))).then(|| self.act(kind, pid, now, out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn net(&mut self, what: Net, protocol: &str, pid: u32, local: (IpAddr, u16), remote: (IpAddr, u16), now: i64, out: &mut Vec<String>) {
        self.tick(now, out);
        let (kind, port) = match what {
            Net::Connect { .. } => ("connect", remote.1),
            Net::Accept => ("accept", local.1),
            Net::Listen => ("listen", local.1),
        };
        let id = self.find(pid);
        let key = (id.unwrap_or(u64::MAX), if what == Net::Listen { local.0 } else { remote.0 }, port, matches!(what, Net::Connect { .. }));
        if self.connections.get(&key).is_some_and(|t| now - t < FORGET_CONNECTION) {
            return;
        }
        let own = self.each.entry(id.unwrap_or(u64::MAX)).or_default();
        *own += 1;
        if *own > CONNECTIONS_EACH {
            return;
        }
        self.this_minute += 1;
        if self.this_minute > CONNECTIONS {
            return;
        }
        self.connections.insert(key, now);
        let mut v = self.act(kind, pid, now, out).with("Protocol", protocol);
        // The source is always the side that began.
        let ((a, ap), (b, bp)) = if what == Net::Accept { (remote, local) } else { (local, remote) };
        if what == Net::Listen {
            v = v.with("SourceIp", a.to_string()).with("SourcePort", ap).with("Public", !a.is_loopback());
        } else {
            v = v.with("Initiated", if what == Net::Accept { "false" } else { "true" }).with("DestinationIp", b.to_string()).with("DestinationPort", bp);
            if !a.is_unspecified() {
                v = v.with("SourceIp", a.to_string());
            }
            if ap != 0 {
                v = v.with("SourcePort", ap);
            }
            if what == (Net::Connect { worked: false }) {
                v = v.with("Connected", false);
            }
        }
        out.push(v.line());
    }

    /// Once a minute, says how much was left out.
    pub fn tick(&mut self, now: i64, out: &mut Vec<String>) {
        if (now - self.minute).abs() >= 60_000 {
            self.flush(now, out);
        }
    }
    pub fn flush(&mut self, now: i64, out: &mut Vec<String>) {
        self.minute = now;
        for (_, n) in self.starts.drain().filter(|(_, n)| n.all > n.told && !self.quiet_starts) {
            let (image, parent) = (&n.image, &n.parent);
            let more = n.all - n.told;
            let new = if n.unseen > 0 { format!(", {} of them with commands that are not listed", n.unseen) } else { String::new() };
            out.push(Event::new("repeated", now).with("Image", image.as_str()).with("ParentImage", parent.as_str()).with("Count", more).with("LeftOut", (n.unseen > 0).then_some(true))
                .with("message", format!("{image} was started {more} more times within a minute by {}{new}", if parent.is_empty() { "an unknown program" } else { parent })).line());
        }
        let mut left_out = |image: &str, n: u32, what: &str| {
            let by = if image.is_empty() { String::new() } else { format!(" by {image}") };
            out.push(Event::new("repeated", now).with("Image", image).with("Count", n).with("LeftOut", true).with("message", format!("{n} more {what}{by} within a minute were not listed one by one")).line());
        };
        for (id, n) in std::mem::take(&mut self.each).into_iter().filter(|(_, n)| *n > CONNECTIONS_EACH) {
            left_out(self.all.get(&id).map_or("", |e| &e.p.image), n - CONNECTIONS_EACH, "connections");
        }
        let over = std::mem::take(&mut self.this_minute).saturating_sub(CONNECTIONS);
        if over > 0 {
            left_out("", over, "connections");
        }
        let lost = std::mem::take(&mut self.acts_lost);
        if lost > 0 {
            left_out("", lost, "changes");
        }
        self.acts.clear();
        self.connections.retain(|_, t| now - *t < FORGET_CONNECTION);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn p(pid: u32, ppid: u32, start: i64, image: &str) -> Program {
        Program { pid, ppid, start, image: image.into(), cmdline: image.into(), user: "u".into(), ..Default::default() }
    }
    fn table() -> Programs {
        let mut t = Programs::new(Box::new(|_| None));
        t.known(p(1, 0, 0, "/init"));
        t.known(p(10, 1, 5, "/sshd"));
        t.known(p(20, 10, 9, "/bash"));
        t.connect_parents();
        t
    }
    fn short(out: &mut Vec<String>) -> Vec<String> {
        out.drain(..).map(|l| {
            let v: Value = serde_json::from_str(&l).unwrap();
            format!("{} {} {}<{}", v["nabasiem_event"].as_str().unwrap(), v["ProcessId"], v["Image"].as_str().unwrap_or("-"), v["ParentProcessId"])
        }).collect()
    }

    #[test]
    fn a_start_brings_its_ancestors_once() {
        let (mut t, mut out) = (table(), vec![]);
        t.copied(20, 30, 1000);
        // The copy makes a second copy, which starts the program.
        t.copied(30, 31, 1001);
        t.started(p(31, 0, 1001, "/curl"), 1002, &mut out);
        assert_eq!(short(&mut out), ["process_seen 1 /init<null", "process_seen 10 /sshd<1", "process_seen 20 /bash<10", "process_start 31 /curl<20"]);
        t.copied(20, 32, 1010);
        t.started(p(32, 0, 1010, "/ls"), 1011, &mut out);
        assert_eq!(short(&mut out), ["process_start 32 /ls<20"]);
        // The parent is gone, and its number is used again. The child keeps its real parent.
        t.copied(32, 40, 1020);
        t.ended(32, 1021, Some(0), &mut out);
        t.started(p(32, 1, 1022, "/other"), 1022, &mut out);
        out.clear();
        t.started(p(40, 0, 1020, "/late"), 1023, &mut out);
        let v: Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!((v["ParentImage"].as_str(), v["ParentProcessId"].as_u64()), (Some("/ls"), Some(32)));
    }

    /// What a shell does for `(sleep 1; ls) & exec cat`: the copy of a copy starts later.
    #[test]
    fn a_copy_may_start_its_program_after_the_one_it_came_from() {
        let (mut t, mut out) = (table(), vec![]);
        t.copied(20, 30, 1000);
        t.copied(30, 31, 1001);
        t.started(p(30, 0, 1000, "/cat"), 1002, &mut out);
        t.started(p(31, 0, 1001, "/ls"), 1003, &mut out);
        assert_eq!(short(&mut out)[3..], ["process_start 30 /cat<20", "process_start 31 /ls<20"]);
        for i in 0..20_000 {
            t.copied(20, 100, 2000 + i * 10);
            t.copied(100, 101, 2001 + i * 10);
            t.started(p(100, 0, 2000 + i * 10, "/a"), 2002 + i * 10, &mut out);
            t.ended(100, 2003 + i * 10, None, &mut out);
            t.started(p(101, 0, 2001 + i * 10, "/b"), 2004 + i * 10, &mut out);
            t.ended(101, 2005 + i * 10, None, &mut out);
        }
        assert!(t.all.len() < 3000, "{} are kept", t.all.len());
    }

    /// Bytes that the table holds, without what the parts of it need themselves.
    fn text(t: &Programs) -> usize {
        t.all.values().map(|e| [&e.p.cmdline, &e.p.cwd, &e.p.image].iter().map(|s| s.capacity()).sum::<usize>()).sum::<usize>()
    }

    #[test]
    fn long_commands_are_shown_and_not_kept() {
        let (mut t, mut out) = (table(), vec![]);
        let long = format!("/x {}END", "a".repeat(30_000));
        t.started(Program { cmdline: long.clone(), ..p(30, 20, 1000, "/x") }, 1001, &mut out);
        assert!(out.pop().unwrap().contains("aEND"), "the event has all of it");
        assert_eq!(t.get(30).unwrap().cmdline.len(), KEPT);
        // Thousands of copies that only sleep, and as many with a long command of their own.
        for i in 0..5_000 {
            t.copied(30, 1000 + i, 2000);
            t.started(Program { cmdline: format!("{i}{long}"), cwd: "/d".repeat(2_000), ..p(10_000 + i, 20, 3000, "/y") }, 3000, &mut out);
            out.clear();
        }
        assert_eq!(t.live.len(), 10_004);
        assert!(text(&t) < ALL_TEXT + 10_004 * 3 * LITTLE, "{} bytes", text(&t));
        // Once they are gone there is room again.
        (0..5_000).for_each(|i| { t.ended(1000 + i, 4000, None, &mut out); t.ended(10_000 + i, 4000, None, &mut out) });
        t.prune();
        assert!(t.text < 20_000 && t.text == t.all.values().map(|e| e.p.cmdline.len() + e.p.cwd.len() + e.p.image.len()).sum::<usize>(), "{}", t.text);
    }

    /// `f() { f & }; f` leaves one program running and any number of dead ancestors.
    #[test]
    fn a_chain_of_programs_that_end_does_not_grow_for_ever() {
        for replaced in [false, true] {
            let (mut t, mut out) = (table(), vec![]);
            let mut last = 20;
            for i in 0..30_000u32 {
                let pid = 100 + i % 1_000;
                t.copied(last, pid, 1000 + i as i64);
                if replaced {
                    t.started(p(pid, 0, 1000 + i as i64, "/again"), 1000 + i as i64, &mut out);
                }
                if last != 20 {
                    t.ended(last, 1001 + i as i64, None, &mut out);
                }
                out.clear();
                last = pid;
            }
            assert!(t.all.len() < 5_000, "{} are kept, replaced {replaced}", t.all.len());
            t.copied(last, 5000, 90_000);
            t.started(p(5000, 0, 90_000, "/curl"), 90_001, &mut out);
            let v: Value = serde_json::from_str(out.last().unwrap()).unwrap();
            assert_eq!(v["ParentImage"], if replaced { "/again" } else { "/bash" }, "it still has the parent that people know");
        }
    }

    #[test]
    fn programs_from_while_the_agent_was_off() {
        let mut t = table();
        t.known(p(50, 20, 900, "/implant"));
        t.known(p(51, 50, 901, "/child"));
        t.known(p(2, 0, 950, "[kworker]"));
        t.connect_parents();
        assert_eq!(short(&mut t.since(500, 0)), ["process_seen 1 /init<null", "process_seen 10 /sshd<1", "process_seen 20 /bash<10", "process_start 50 /implant<20", "process_start 51 /child<50"]);
        assert!(t.since(500, 0).is_empty());
    }

    #[test]
    fn a_program_that_replaces_itself_keeps_its_parent() {
        let (mut t, mut out) = (table(), vec![]);
        t.copied(20, 30, 1000);
        t.started(p(30, 0, 1000, "/env"), 1001, &mut out);
        out.clear();
        t.started(p(30, 0, 1000, "/python"), 1005, &mut out);
        assert_eq!(short(&mut out), ["process_start 30 /python<20"]);
        // What it does now is done by the new program.
        let v = t.act("trace", 30, 1006, &mut out).line();
        assert!(v.contains("/python") && out.is_empty(), "{v} {out:?}");
    }

    #[test]
    fn a_copy_that_acts_gets_a_record() {
        let (mut t, mut out) = (table(), vec![]);
        t.copied(20, 30, 1000);
        t.net(Net::Connect { worked: true }, "tcp", 30, ("10.0.0.1".parse().unwrap(), 5), ("1.2.3.4".parse().unwrap(), 443), 1001, &mut out);
        assert_eq!(short(&mut out), ["process_seen 1 /init<null", "process_seen 10 /sshd<1", "process_seen 20 /bash<10", "process_seen 30 /bash<20", "connect 30 /bash<null"]);
        // The same again says nothing new for ten minutes.
        for later in [2000, 500_000] {
            t.net(Net::Connect { worked: true }, "tcp", 30, ("10.0.0.1".parse().unwrap(), 6), ("1.2.3.4".parse().unwrap(), 443), later, &mut out);
            assert!(out.is_empty());
        }
        t.net(Net::Connect { worked: false }, "tcp", 30, ("10.0.0.1".parse().unwrap(), 7), ("1.2.3.4".parse().unwrap(), 443), 700_000, &mut out);
        assert!(out.len() == 1 && out[0].contains(r#""Connected":false"#));
    }

    #[test]
    fn floods_are_counted_and_other_programs_still_seen() {
        let (mut t, mut out) = (table(), vec![]);
        t.tick(1_000_000, &mut out);
        for i in 0..5000 {
            t.copied(20, 1000 + i, 1_000_001);
            t.started(p(1000 + i, 0, 1_000_001, "/spam"), 1_000_002, &mut out);
            t.ended(1000 + i, 1_000_003, None, &mut out);
        }
        assert_eq!(out.len() as u32, 3 + SAME_START);
        out.clear();
        t.copied(20, 9000, 1_000_005);
        t.started(p(9000, 0, 1_000_005, "/evil"), 1_000_006, &mut out);
        assert_eq!(short(&mut out), ["process_start 9000 /evil<20"]);
        t.tick(1_060_000, &mut out);
        assert!(out.len() == 1 && out[0].contains(&format!("{} more times", 5000 - SAME_START)), "{out:?}");
        assert!(t.all.len() < 3000, "{}", t.all.len());
    }

    #[test]
    fn unknown_programs_are_looked_up_with_their_parents() {
        let mut t = Programs::new(Box::new(|pid| (pid < 100).then(|| p(pid, pid / 2, pid as i64, &format!("/p{pid}")))));
        let mut out = vec![];
        let v = t.act("trace", 9, 5000, &mut out).line();
        assert!(v.contains("/p9"));
        assert_eq!(short(&mut out), ["process_seen 1 /p1<null", "process_seen 2 /p2<1", "process_seen 4 /p4<2", "process_seen 9 /p9<4"]);
        // Already gone and never seen: the event still goes out, without a name.
        assert!(!t.act("trace", 500, 5000, &mut out).line().contains("Image") && out.is_empty());
    }

    #[test]
    fn harmless_starts_do_not_hide_the_one_that_matters() {
        let mut t = table();
        let mut out = vec![];
        t.known(p(10, 1, 0, "/bin/bash"));
        for i in 0..5_000u32 {
            t.started(Program { cmdline: "curl http://intranet/health".into(), ..p(1000 + i, 10, 1000 + i as i64, "/usr/bin/curl") }, 1000 + i as i64, &mut out);
        }
        out.clear();
        t.started(Program { cmdline: "curl http://203.0.113.9/x -o /tmp/x".into(), ..p(9000, 10, 7000, "/usr/bin/curl") }, 7000, &mut out);
        assert!(out.len() == 1 && out[0].contains("203.0.113.9"), "{out:?}");
        out.clear();
        t.flush(61_000, &mut out);
        assert!(out.len() == 1 && !out[0].contains("LeftOut"), "all of its commands are known: {out:?}");
        out.clear();
        // Commands that all differ, until even those are too many.
        for i in 0..3_000u32 {
            t.started(Program { cmdline: format!("curl {i}"), ..p(10_000 + i, 10, 62_000 + i as i64, "/usr/bin/curl") }, 62_000, &mut out);
        }
        assert_eq!(out.len() as u32, NEW_COMMANDS);
        out.clear();
        t.flush(130_000, &mut out);
        assert!(out.len() == 1 && out[0].contains("\"LeftOut\":true"), "{out:?}");
    }

    #[test]
    fn one_program_with_many_connections_does_not_hide_those_of_others() {
        let mut t = table();
        let mut out = vec![];
        t.known(p(40, 1, 0, "/usr/bin/scan"));
        t.known(p(41, 1, 0, "/usr/bin/other"));
        let mut to = |pid: u32, n: u32, out: &mut Vec<String>| t.net(Net::Connect { worked: true }, "tcp", pid, ("10.0.0.5".parse().unwrap(), 1), (IpAddr::from(n.to_be_bytes()), 443), 1000, out);
        (0..9_000).for_each(|n| to(40, 0x0a00_0000 + n, &mut out));
        out.clear();
        to(41, 0xcb00_7109, &mut out);
        assert!(out.iter().any(|l| l.contains("203.0.113.9")), "{out:?}");
        out.clear();
        t.flush(61_000, &mut out);
        assert!(out.len() == 1 && out[0].contains("8000 more connections by /usr/bin/scan") && out[0].contains("LeftOut"), "{out:?}");
    }
}
