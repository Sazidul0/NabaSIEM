//! One node at work. A single thread owns the rules of `core`. Everything that happens comes to
//! it as an event: letters from other nodes, a flush of the disk, something to write.
use super::core::{Core, Do, Id, Key, Member, Msg};
use super::disk::{Files, Job, Label, State};
use crate::wal::{seg_path, Pos};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc::UnboundedSender, oneshot, watch};

const TICK: u64 = 25;
/// Size of a part. In test builds parts are small, so that the tests see them come and go as a
/// server does in weeks.
const PART: u64 = if cfg!(debug_assertions) { 1 << 20 } else { 64 << 20 };
/// Bytes read from the log for one letter.
const LETTER: u64 = 512 << 10;
/// What was written last stays in memory, because the others ask for it a moment later.
const REMEMBER: usize = if cfg!(debug_assertions) { 2 << 20 } else { 32 << 20 };
/// More than this is never on its way to a majority. Whoever wants to write more waits.
const WAITING: usize = 64 << 20;
/// Parts that are kept for a node that is away. After more than that it takes a copy.
const FOR_OTHERS: u64 = 16;

/// Milliseconds since this machine started. It goes on while the machine sleeps, and nobody
/// can set it.
pub fn clock() -> u64 {
    #[cfg(target_os = "linux")]
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    #[cfg(not(target_os = "linux"))]
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

/// Hears that everything up to here is safe on a majority, or why not.
pub type Told = Box<dyn FnOnce(Result<Pos, String>) + Send>;

pub enum Event {
    /// There is a line to this node now. Letters for it go in there.
    Met(Id, u64, UnboundedSender<Msg>),
    Gone(Id, u64),
    /// Its machine said at this time that no server runs there.
    Refused(Key, u64),
    /// It opened a line to us. What still comes from an older one does not count.
    Called(Id, u64),
    Heard(Id, u64, Msg),
    Written(Pos, u64),
    /// Records for the log. With `must` they wait when nothing can be written for a moment.
    Append { data: Vec<u8>, must: bool, told: Told },
    /// Everything that was appended before this.
    Confirm(Told),
    /// The cluster has this number, as somebody said who belongs to it.
    Join(String),
    /// The copy of the database is complete.
    Whole,
    /// Whether the database of this node has everything.
    Ready(bool),
    /// The oldest part that this node itself still needs.
    Needs(u64),
    /// Somebody is about to need the log from this part on. It is kept until this time.
    Hold(u64, u64),
    /// The log begins again with this part, because a copy holds everything before it.
    Copied(u64, oneshot::Sender<()>),
    /// These keys may not be members.
    Banned(Vec<Key>),
    HandOver(oneshot::Sender<bool>),
    Status(oneshot::Sender<Value>),
}

/// How things are, for everybody else in this program.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct View {
    pub term: u64,
    pub leader: Option<Id>,
    pub leads: bool,
    /// Whoever leads begins its work with everything up to here.
    pub begin: Pos,
    pub cluster: Option<String>,
    /// This process has to start anew, for this reason.
    pub over: Option<String>,
}

pub struct Node {
    tx: Sender<Event>,
    pub me: Member,
    pub view: watch::Receiver<View>,
    /// How far the log is on a majority and on this disk. Nobody reads further.
    pub safe: Arc<Mutex<Pos>>,
    pub writing: Arc<AtomicU64>,
    /// Until when nobody else can lead.
    office: Arc<AtomicU64>,
    /// When its thread last went round.
    beat: Arc<AtomicU64>,
    /// When it last heard the leader that it follows. 0 = it follows nobody.
    heard: Arc<AtomicU64>,
}

/// What the settings say about each node.
pub type Known = HashMap<Key, (String, bool)>;

impl Node {
    /// `state` is what this node remembers of itself.
    /// Of the disk, `least` bytes should stay free.
    pub fn start(data: &Path, key: Key, known: Known, state: State, label: Label, patience: u64, least: u64) -> Result<Arc<Self>> {
        let me = Member { id: Id { key, disk: state.disk }, witness: known.get(&key).is_some_and(|k| k.1) };
        let files = Files::open(data)?;
        if let Some(at) = label.damaged {
            // What is cut off here comes back from the others. Without others it would be gone.
            anyhow::ensure!(!files.only(me)?, "part {} of the log is damaged at byte {}, and no other node has it. Bring back a backup, or make a single server of what is left with 'nabasiem cluster alone'", at.segment, at.offset);
        }
        let (parts, lost) = files.scan(true, label.damaged, |p| p.members == [me])?;
        let mut state = state;
        if let Some(l) = lost {
            eprintln!("The end of the log is missing here. The others have it, and it is fetched again");
            state.kept.floor = state.kept.floor.max(Some(l));
            state.save(data)?;
        }
        if label.damaged.is_some() {
            Label { damaged: None, ..label }.save(data)?;
        }
        // What the database was once built from was confirmed.
        let end = parts.last().map_or(Pos::default(), |p| p.end());
        let first = parts.first().map_or(Pos::default(), |p| Pos { segment: p.n, offset: 0 });
        let commit = if label.through <= end { first.max(label.through) } else { first };
        let mut core = Core::new(me, state.kept.clone(), parts, commit, patience, rand::random(), PART, clock());
        core.lame = label.copying;
        // It has no database that would have to catch up first.
        core.ready = me.witness;

        let (tx, rx) = channel();
        let (view_tx, view) = watch::channel(View { term: core.term(), cluster: state.cluster.clone(), ..Default::default() });
        let (jobs, todo) = channel();
        let back = tx.clone();
        std::thread::Builder::new().name("log".into()).spawn(move || files.run(todo, |p, cuts| drop(back.send(Event::Written(p, cuts)))))?;
        let node = Arc::new(Self { tx, me, view, safe: Arc::new(Mutex::new(commit)), writing: Arc::new(AtomicU64::new(end.segment)), office: Default::default(), beat: Arc::new(AtomicU64::new(clock())), heard: Default::default() });
        let mut work = Work {
            core, state, known, data: data.into(), jobs, rx, view: view_tx, safe: node.safe.clone(), writing: node.writing.clone(), office: node.office.clone(), beat: node.beat.clone(), heard: node.heard.clone(),
            lines: HashMap::new(), callers: HashMap::new(), cache: VecDeque::new(), cached: 0, file: None, cuts: 0, waiting: VecDeque::new(), open: 0, held: VecDeque::new(), needs: if me.witness { u64::MAX } else { 0 }, least, holds: vec![], banned: vec![], copying: label.copying, copied: None,
        };
        std::thread::Builder::new().name("node".into()).spawn(move || {
            // Whatever went wrong here, nobody may go on as if this node were well.
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work.run())).is_err() {
                eprintln!("an error in the program, described above, ends this node");
                std::process::exit(1);
            }
        })?;
        Ok(node)
    }
    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
    }
    /// Whether its thread still goes round.
    pub fn alive(&self) -> bool {
        clock().saturating_sub(self.beat.load(Ordering::Relaxed)) < 60_000
    }
    pub fn heard(&self) -> u64 {
        self.heard.load(Ordering::Acquire)
    }
    /// Whether this node leads and nobody else can by now.
    pub fn in_office(&self) -> bool {
        clock() < self.office.load(Ordering::Acquire)
    }
    pub fn append(&self, data: Vec<u8>, must: bool, told: impl FnOnce(Result<Pos, String>) + Send + 'static) {
        self.send(Event::Append { data, must, told: Box::new(told) });
    }
    pub fn copied(&self, base: u64) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.send(Event::Copied(base, tx));
        rx.blocking_recv().context("the node has stopped")
    }
}

struct Work {
    core: Core,
    state: State,
    known: Known,
    data: PathBuf,
    jobs: Sender<Job>,
    rx: Receiver<Event>,
    view: watch::Sender<View>,
    safe: Arc<Mutex<Pos>>,
    writing: Arc<AtomicU64>,
    office: Arc<AtomicU64>,
    beat: Arc<AtomicU64>,
    heard: Arc<AtomicU64>,
    lines: HashMap<Id, (u64, UnboundedSender<Msg>)>,
    callers: HashMap<Key, (Id, u64)>,
    /// The end of the log, as it was written.
    cache: VecDeque<(Pos, Arc<Vec<u8>>)>,
    cached: usize,
    file: Option<(u64, File)>,
    cuts: u64,
    /// Who waits for which place, in order, and how much that is.
    waiting: VecDeque<(Pos, usize, Told)>,
    open: usize,
    /// What has to wait while this node hands over, in order. Without data somebody only asks
    /// whether everything before is safe.
    held: VecDeque<(Vec<u8>, Told)>,
    /// A witness has no database, and needs nothing itself.
    needs: u64,
    least: u64,
    holds: Vec<(u64, u64)>,
    banned: Vec<Key>,
    copying: bool,
    /// When the leader began to send a copy.
    copied: Option<u64>,
}

impl Work {
    fn run(&mut self) {
        let (mut tick, mut tidy) = (0u64, 0u64);
        loop {
            let first = match self.rx.recv_timeout(Duration::from_millis(tick.saturating_sub(clock()).min(TICK))) {
                Ok(e) => Some(e),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            self.core.clock(clock());
            // It goes round many times in a second, so a long pause has a reason outside.
            let still = clock().saturating_sub(self.beat.swap(clock(), Ordering::Relaxed));
            if still > 1000 {
                eprintln!("This node stood still for {still} ms. If that happens often, its machine or disk has too much to do, or it was asleep");
            }
            self.take(first);
            let now = clock();
            if now >= tick {
                tick = now + TICK;
                let out = self.core.tick(now);
                self.act(out);
            }
            if now >= tidy {
                tidy = now + 1000;
                self.tidy();
            }
            self.pump();
            self.forget();
            self.publish();
        }
    }

    /// What came in together goes to the disk and to the others together.
    fn take(&mut self, first: Option<Event>) {
        let (mut next, mut group, mut tells, mut n) = (first, vec![], vec![], 0);
        while let Some(e) = next {
            match e {
                Event::Append { data, must, told } if self.core.leads() && !self.core.hands_over() && self.held.is_empty() && (must || self.open + group.len() < WAITING) => {
                    group.extend_from_slice(&data);
                    tells.push(told);
                }
                Event::Append { data, must: true, told } if self.core.leads() => self.held.push_back((data, told)),
                Event::Append { told, .. } => told(Err(if self.core.leads() { "busy" } else { "this node does not lead" }.into())),
                e => {
                    self.append(&mut group, &mut tells);
                    self.event(e);
                }
            }
            n += 1;
            next = if n < 1024 && group.len() < 4 << 20 { self.rx.try_recv().ok() } else { None };
        }
        self.append(&mut group, &mut tells);
        while self.core.leads() && !self.core.hands_over() {
            let Some((mut data, told)) = self.held.pop_front() else { break };
            if data.is_empty() {
                self.waiting.push_back((self.core.end(), 0, told));
            } else {
                self.append(&mut data, &mut vec![told]);
            }
        }
    }

    fn append(&mut self, group: &mut Vec<u8>, tells: &mut Vec<Told>) {
        if tells.is_empty() {
            return;
        }
        let (data, tells) = (std::mem::take(group), std::mem::take(tells));
        let (n, mut out) = (data.len(), vec![]);
        match self.core.append(data, &mut out) {
            Some(at) => {
                self.open += n;
                self.waiting.push_back((at, n, Box::new(move |r| tells.into_iter().for_each(|t| t(r.clone())))));
            }
            None => tells.into_iter().for_each(|t| t(Err("this node does not lead".into()))),
        }
        self.act(out);
    }

    fn event(&mut self, e: Event) {
        let mut out = vec![];
        match e {
            Event::Met(id, serial, line) => {
                self.lines.retain(|i, _| i.key != id.key);
                self.lines.insert(id, (serial, line));
                self.core.met(id);
                // At once, so that both know where they are.
                if self.core.leads() {
                    out.push(Do::Send(id, self.core.sign(id)));
                }
            }
            Event::Gone(id, serial) => {
                if self.lines.get(&id).is_some_and(|l| l.0 == serial) {
                    self.lines.remove(&id);
                    self.core.gone(id);
                }
            }
            Event::Refused(key, at) => {
                if let Some(l) = self.core.leader.filter(|l| l.key == key) {
                    self.core.dead(l, at);
                }
            }
            Event::Called(id, serial) => drop(self.callers.insert(id.key, (id, serial))),
            Event::Heard(id, serial, m) => {
                if self.callers.get(&id.key) == Some(&(id, serial)) {
                    out = self.core.hear(id, m);
                }
            }
            Event::Written(p, cuts) => {
                if cuts == self.cuts {
                    out = self.core.written(p);
                }
            }
            Event::Append { .. } => unreachable!("done before"),
            Event::Confirm(told) => {
                if self.core.leads() && !self.held.is_empty() {
                    // Something that came before is not even in the log yet.
                    self.held.push_back((vec![], told));
                } else if self.core.leads() {
                    self.waiting.push_back((self.core.end(), 0, told));
                } else {
                    told(Err("this node does not lead".into()));
                }
            }
            Event::Join(number) => {
                if self.state.cluster.is_none() {
                    self.state.cluster = Some(number);
                    self.save();
                }
            }
            Event::Whole => (self.core.lame, self.copying) = (false, false),
            Event::Ready(r) => self.core.ready = r,
            Event::Needs(n) => self.needs = n,
            Event::Hold(part, until) => self.holds.push((part, until)),
            Event::Copied(base, told) => {
                out = self.core.copied(base);
                self.copied = Some(clock());
                self.act(std::mem::take(&mut out));
                let _ = told.send(());
            }
            Event::Banned(b) => self.banned = b,
            Event::HandOver(told) => {
                let _ = told.send(self.core.hand_over(&mut out));
            }
            Event::Status(told) => drop(told.send(self.status())),
        }
        self.act(out);
    }

    fn save(&mut self) {
        self.state.kept = self.core.kept.clone();
        if let Err(e) = self.state.save(&self.data) {
            eprintln!("This node cannot remember how it voted, and ends: {e:#}");
            std::process::exit(1);
        }
    }
    fn over(&self, why: &str) {
        self.view.send_if_modified(|v| {
            v.leads = false;
            v.over.is_none() && v.over.replace(why.into()).is_none()
        });
    }

    fn act(&mut self, all: Vec<Do>) {
        for d in all {
            match d {
                Do::Save => self.save(),
                Do::Send(to, m) => {
                    if let Some((_, l)) = self.lines.get(&to) {
                        let _ = l.send(m);
                    }
                }
                Do::CutOff(at) => {
                    self.cuts += 1;
                    self.file = None;
                    while let Some((p, b)) = self.cache.back().filter(|(p, b)| p.segment > at.segment || p.segment == at.segment && p.offset + b.len() as u64 > at.offset).cloned() {
                        self.cache.pop_back();
                        self.cached -= b.len();
                        if p.segment == at.segment && p.offset < at.offset {
                            let b = b[..(at.offset - p.offset) as usize].to_vec();
                            self.cached += b.len();
                            self.cache.push_back((p, Arc::new(b)));
                        }
                    }
                    let mut safe = self.safe.lock().unwrap_or_else(|p| p.into_inner());
                    *safe = (*safe).min(at);
                    let _ = self.jobs.send(Job::Cut(at));
                }
                Do::Write(at, data) => {
                    self.cached += data.len();
                    self.cache.push_back((at, data.clone()));
                    self.writing.store(at.segment, Ordering::Relaxed);
                    let _ = self.jobs.send(Job::Write(at, data));
                }
                Do::Commit(_) => {}
                Do::Won => {
                    let begin = self.core.end();
                    println!("This node leads the cluster now (term {})", self.core.term());
                    self.view.send_modify(|v| (v.leads, v.begin) = (true, begin));
                }
                Do::Lost => {
                    println!("This node does not lead the cluster any more");
                    self.over("another node leads, or no majority answers any more");
                    let unsure = "another node takes over, and nobody knows yet whether this was kept";
                    self.waiting.drain(..).map(|w| w.2).chain(self.held.drain(..).map(|h| h.1)).for_each(|t| t(Err(unsure.into())));
                }
                Do::Copy(_, base) if self.core.me.witness => {
                    let out = self.core.copied(base);
                    self.act(out);
                }
                Do::Copy(..) => {
                    // While a copy is on its way, the leader may still ask for one. But not for long.
                    if !self.copying || self.copied.is_some_and(|t| clock() - t > 10_000) {
                        self.copying = true;
                        println!("The others do not have the log any more from where this node stopped. It takes a copy of the database");
                        let mut l = Label::load(&self.data).ok().flatten().unwrap_or_default();
                        l.copying = true;
                        if let Err(e) = l.save(&self.data) {
                            eprintln!("{e:#}");
                            std::process::exit(1);
                        }
                        self.over("it needs a copy");
                    }
                }
                Do::Forget => {
                    eprintln!("The disk of this node lost something that was safe there. From now on the others count it as a new node");
                    self.state.disk = rand::random();
                    (self.core.kept.vote, self.core.kept.floor) = (None, None);
                    self.save();
                    self.over("it comes back as a new node");
                }
            }
        }
        let safe = self.core.commit.min(self.core.durable());
        let mut now = self.safe.lock().unwrap_or_else(|p| p.into_inner());
        *now = (*now).max(safe);
        drop(now);
        while self.waiting.front().is_some_and(|w| w.0 <= self.core.commit) {
            let (at, n, told) = self.waiting.pop_front().expect("looked just now");
            self.open -= n;
            told(Ok(at));
        }
    }

    /// Sends the others what they lack.
    fn pump(&mut self) {
        if !self.core.leads() {
            return;
        }
        for id in self.lines.keys().copied().collect::<Vec<_>>() {
            loop {
                let (cache, file, dir) = (&self.cache, &mut self.file, self.data.join("wal"));
                let Some(m) = self.core.next_for(id, LETTER, |at, most| read(cache, file, &dir, at, most)) else { break };
                self.act(vec![Do::Send(id, m)]);
            }
        }
    }
    /// Keeps only the newest in memory, whether this node leads or not.
    fn forget(&mut self) {
        while self.cached > REMEMBER {
            // Only what is on the disk can be read from there.
            let safe = self.core.durable();
            if self.cache.front().is_none_or(|(p, b)| Pos { offset: p.offset + b.len() as u64, ..*p } > safe) {
                break;
            }
            self.cached -= self.cache.pop_front().map_or(0, |c| c.1.len());
        }
    }

    /// Once a second: who may come in or has to go, and which parts nobody needs any more.
    fn tidy(&mut self) {
        let mut out = vec![];
        if self.core.leads() {
            let may = |id: Id| self.known.get(&id.key).filter(|_| !self.banned.contains(&id.key)).map(|k| Member { id, witness: k.1 });
            let out_with = self.core.members().iter().find(|m| self.banned.contains(&m.id.key)).map(|b| self.core.members().iter().filter(|m| m.id != b.id).copied().collect());
            if let Some(m) = out_with.or_else(|| self.core.next_members(may)) {
                let names: Vec<_> = m.iter().map(|m| self.name(m.id)).collect();
                if self.core.change(m, &mut out) {
                    println!("The cluster consists of {} now", names.join(", "));
                }
            }
        }
        let last = self.core.end().segment;
        let keep = self.core.wanted().min(self.core.keep().max(last.saturating_sub(FOR_OTHERS)));
        self.holds.retain(|h| h.1 > clock());
        let keep = self.holds.iter().map(|h| h.0).fold(keep, u64::min);
        if !crate::backup::held(&self.data.join("wal")) {
            // A witness keeps what a server lacks that is away, because it may be the only one that
            // has it. But if its disk ran full, those that are left would lose their majority.
            let tight = self.core.me.witness && crate::wal::free(&self.data).is_some_and(|n| n < self.least);
            let old = self.core.prune(self.needs.min(keep), tight);
            if tight && !old.is_empty() {
                eprintln!("The disk is almost full (min_free_mb), so this witness forgets the log up to part {}. A node that is away and lacks it has to wait for the other servers", old[old.len() - 1]);
            }
            if !old.is_empty() {
                let _ = self.jobs.send(Job::Remove(old));
            }
        }
        self.act(out);
    }

    fn publish(&mut self) {
        self.office.store(self.core.in_office().filter(|_| !self.core.hands_over()).unwrap_or(0), Ordering::Release);
        let (term, leader) = (self.core.term(), self.core.leader);
        // Only after `safe`, which holds what the leader said in the same letter.
        self.heard.store(self.core.heard().filter(|_| leader.is_some_and(|l| l != self.me())).unwrap_or(0), Ordering::Release);
        let cluster = self.state.cluster.clone();
        self.view.send_if_modified(|v| {
            let new = View { term, leader, cluster, ..v.clone() };
            let changed = new != *v;
            *v = new;
            changed
        });
    }

    fn name(&self, id: Id) -> String {
        self.known.get(&id.key).map_or(format!("{id:?}"), |k| k.0.clone())
    }
    fn status(&self) -> Value {
        let now = clock();
        // The members, and whoever waits to become one. Not the disk that a node had before.
        let nodes: Vec<Value> = self.core.members().iter().map(|m| m.id).chain(self.core.peers.keys().copied().filter(|i| self.lines.contains_key(i) && !self.core.members().iter().any(|m| m.id == *i)))
            .map(|id| {
                let p = self.core.peers.get(&id);
                let me = id == self.me();
                json!({"name": self.name(id), "id": id, "me": me, "member": self.core.members().iter().any(|m| m.id == id), "witness": self.known.get(&id.key).is_some_and(|k| k.1),
                    "leads": self.core.leader == Some(id), "line": me || self.lines.contains_key(&id), "ready": if me { self.core.ready } else { p.is_some_and(|p| p.ready) },
                    "has": if me { Some(self.core.durable()) } else { p.map(|p| p.matched) }, "heard_ms": p.map(|p| now.saturating_sub(p.heard))})
            }).collect();
        json!({"cluster": self.state.cluster, "me": self.name(self.me()), "term": self.core.term(), "leader": self.core.leader.map(|l| self.name(l)), "leads": self.core.leads(),
            "in_office": self.core.in_office().is_some_and(|t| t > now), "confirmed": self.core.commit, "end": self.core.end(), "first": self.core.parts.first().map(|p| p.n), "in_memory": self.cached, "nodes": nodes})
    }
    fn me(&self) -> Id {
        self.core.me.id
    }
}

/// From memory, or else from the file.
fn read(cache: &VecDeque<(Pos, Arc<Vec<u8>>)>, file: &mut Option<(u64, File)>, dir: &Path, at: Pos, most: u64) -> Option<Arc<Vec<u8>>> {
    let i = cache.partition_point(|(p, _)| *p <= at).checked_sub(1);
    if let Some((p, b)) = i.map(|i| &cache[i]).filter(|(p, b)| p.segment == at.segment && at.offset < p.offset + b.len() as u64) {
        let from = (at.offset - p.offset) as usize;
        if from == 0 && b.len() as u64 <= most {
            return Some(b.clone());
        }
        return Some(Arc::new(b[from..b.len().min(from + most as usize)].to_vec()));
    }
    // Never further than to where the memory begins again: the file may not have that yet.
    let most = cache.front().filter(|(p, _)| p.segment == at.segment && p.offset > at.offset).map_or(most, |(p, _)| most.min(p.offset - at.offset));
    if file.as_ref().is_none_or(|f| f.0 != at.segment) {
        *file = Some((at.segment, File::open(seg_path(dir, at.segment)).ok()?));
    }
    let mut b = vec![0; most as usize];
    if let Err(e) = file.as_ref()?.1.read_exact_at(&mut b, at.offset) {
        static SAID: AtomicU64 = AtomicU64::new(0);
        if clock().saturating_sub(SAID.swap(clock(), Ordering::Relaxed)) > 10_000 {
            eprintln!("Part {} of the log cannot be read at byte {}: {e}", at.segment, at.offset);
        }
        *file = None;
        return None;
    }
    Some(Arc::new(b))
}

#[cfg(test)]
mod tests {
    use super::super::core::cases::{all_have, id, leader};
    use super::*;

    /// A leader of three that everybody follows, without disk and lines.
    fn work(remember: &Path) -> (Work, Receiver<Job>) {
        let ((jobs, todo), (_, rx)) = (channel(), channel());
        let mut core = leader(&[1, 2, 3]);
        all_have(&mut core, 3001);
        let w = Work {
            core, state: State::new(None), known: HashMap::new(), data: remember.into(), jobs, rx, view: watch::channel(View::default()).0, safe: Default::default(), writing: Default::default(), office: Default::default(), beat: Default::default(), heard: Default::default(),
            lines: HashMap::new(), callers: HashMap::new(), cache: VecDeque::new(), cached: 0, file: None, cuts: 0, waiting: VecDeque::new(), open: 0, held: VecDeque::new(), needs: 0, least: 0, holds: vec![], banned: vec![], copying: false, copied: None,
        };
        (w, todo)
    }
    type Said = Arc<Mutex<Vec<(&'static str, Result<Pos, String>)>>>;
    fn told(said: &Said, who: &'static str) -> Told {
        let said = said.clone();
        Box::new(move |r| said.lock().unwrap().push((who, r)))
    }

    #[test]
    fn nothing_is_called_safe_while_something_before_it_waits() {
        for falls in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let ((mut w, _todo), said) = (work(d.path()), Said::default());
            let had = w.core.end();
            if !falls {
                // The heir lacks something, so it is not told to take over yet.
                w.core.append(vec![1; 9], &mut vec![]);
            }
            assert!(w.core.hand_over(&mut vec![]));
            // Somebody approves a measure while this node hands over, and whoever carries it out
            // asks whether that is safe.
            w.take(Some(Event::Append { data: vec![1; 9], must: true, told: told(&said, "approved") }));
            w.take(Some(Event::Confirm(told(&said, "carried out"))));
            w.act(vec![]);
            assert!(said.lock().unwrap().is_empty(), "{said:?}");
            if falls {
                let out = w.core.hear(id(2), Msg::Say { term: 9, pre: false, yes: false });
                w.act(out);
                assert!(said.lock().unwrap().iter().all(|s| s.1.is_err()));
            } else {
                // Nobody took over, so it goes on.
                w.core.clock(3900);
                for i in [2, 3] {
                    w.core.hear(id(i), Msg::Got { term: w.core.term(), upto: had, ready: true, echo: 3900 });
                }
                w.core.tick(4100);
                assert!(w.core.leads() && !w.core.hands_over());
                w.take(None);
                assert!(said.lock().unwrap().is_empty(), "{said:?}");
                all_have(&mut w.core, 4101);
                w.act(vec![]);
                assert!(said.lock().unwrap().iter().all(|s| s.1 == Ok(w.core.end())));
            }
            assert_eq!(said.lock().unwrap().iter().map(|s| s.0).collect::<Vec<_>>(), ["approved", "carried out"]);
        }
    }

    #[test]
    fn a_witness_forgets_what_nobody_needs_and_more_when_its_disk_is_full() {
        let d = tempfile::tempdir().unwrap();
        let (mut w, todo) = work(d.path());
        for _ in 0..40 {
            w.core.append(vec![1; 1 << 20], &mut vec![]);
            all_have(&mut w.core, 3002);
        }
        (w.core.me.witness, w.needs) = (true, u64::MAX);
        let last = w.core.end().segment;
        // Node 3 is away, and nobody else may have what it lacks.
        w.core.peers.get_mut(&id(3)).unwrap().matched = Pos { segment: 2, offset: 0 };
        w.core.gone(id(3));
        w.tidy();
        assert_eq!(w.core.parts[0].n, 2);
        w.least = u64::MAX;
        w.tidy();
        assert_eq!(w.core.parts[0].n, last - FOR_OTHERS);
        assert!(todo.try_iter().any(|j| matches!(j, Job::Remove(old) if old.len() > 10)));
    }
}
