//! Who leads, and what is safe. These are the rules of Raft (Ongaro and Ousterhout, 2014) for a
//! log of files that is the same on every node, byte for byte.
//!
//! There is no clock, no network and no disk in here. What happened comes in, and what has to
//! be done comes out as a list, in order. So a test can play thousands of bad days with it.
//!
//! A place in the log is a part (one file) and a byte in it. Each part begins with a head that
//! names the term it belongs to and the members of the cluster. A new leader always begins a new
//! part, and only the leader of a term writes parts of that term. So two parts with the same
//! number and term have the same contents, up to the length of the shorter one.
use crate::wal::Pos;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The public key of a node.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(pub [u8; 32]);
/// A node, and the disk it has. Whoever loses its disk forgets how it voted and what it
/// confirmed. So with a new disk it is somebody else, and nobody counts on the old one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id {
    pub key: Key,
    pub disk: u64,
}
impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{:x}", hex::encode(&self.key.0[..3]), self.disk)
    }
}
impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}{:016x}", self.key, self.disk)
    }
}
impl std::str::FromStr for Id {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        let (key, disk) = s.split_at_checked(64).ok_or_else(|| anyhow::anyhow!("'{s}' is too short for a node"))?;
        Ok(Self { key: key.parse()?, disk: u64::from_str_radix(disk, 16)? })
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self}")
    }
}
impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}
impl std::str::FromStr for Key {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        let b = hex::decode(s.trim()).ok().and_then(|b| b.try_into().ok());
        b.map(Self).ok_or_else(|| anyhow::anyhow!("'{s}' is no key of a node. It has 64 characters, and 'nabasiem cluster key' prints it"))
    }
}
macro_rules! as_text {
    ($($t:ty),*) => {$(
        impl Serialize for $t {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}
as_text!(Key, Id);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Member {
    pub id: Id,
    /// Votes and keeps the log, but has no database and never serves anybody.
    pub witness: bool,
}

/// One file of the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub n: u64,
    pub term: u64,
    /// Who belongs to the cluster from here on.
    pub members: Vec<Member>,
    /// The term and the length of the part before this one.
    #[serde(default)]
    pub before: Option<(u64, u64)>,
    #[serde(skip)]
    pub len: u64,
}
impl Part {
    pub fn end(&self) -> Pos {
        Pos { segment: self.n, offset: self.len }
    }
    fn spot(&self) -> Spot {
        Spot { n: self.n, term: self.term, len: self.len }
    }
    /// The first record of the file.
    pub fn head(&self) -> Vec<u8> {
        let mut b = vec![HEAD];
        serde_json::to_writer(&mut b, self).expect("numbers and keys");
        crate::wal::record(&b)
    }
}
/// First byte of a record that begins a part. Batches begin with a brace.
pub const HEAD: u8 = b'H';

/// A part as others name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spot {
    pub n: u64,
    pub term: u64,
    pub len: u64,
}
/// How new a log is. The later term wins, then the longer log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Mark {
    pub term: u64,
    pub pos: Pos,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Msg {
    /// Will you vote for me? With `pre`, it is only a question, and nobody's term changes.
    Ask { term: u64, pre: bool, handed: bool, last: Mark },
    Say { term: u64, pre: bool, yes: bool },
    /// The log goes on here. Without data it is a sign of life.
    More {
        term: u64,
        at: Pos,
        part: u64,
        /// At the start of a part: what its head says.
        head: Option<Part>,
        commit: Pos,
        /// The leader's clock. It comes back with the answer.
        now: u64,
        /// The oldest part that some member still lacks.
        keep: u64,
        #[serde(skip)]
        data: Arc<Vec<u8>>,
    },
    /// Everything up to here is on my disk and the same as yours.
    Got { term: u64, upto: Pos, ready: bool, echo: u64 },
    /// That does not fit. This is what I have. `base` is the part my log begins with, and `had`
    /// how far I once confirmed something, as far as I know.
    Have { term: u64, parts: Vec<Spot>, base: u64, had: Pos, echo: u64 },
    /// Our logs have nothing in common any more. Take a copy. Everything before the part `base` is
    /// confirmed, so whoever keeps only the log can begin there.
    Copy { term: u64, base: u64 },
    /// You confirmed something that you do not have any more. Come back as somebody else.
    Forget { term: u64 },
    /// Take over now.
    Lead { term: u64 },
}
impl Msg {
    /// The time of the leader counts from when a letter really leaves.
    pub fn leaves(&mut self, at: u64) {
        if let Msg::More { now, .. } = self {
            *now = at;
        }
    }
    fn term(&self) -> u64 {
        match self {
            Msg::Ask { term, .. } | Msg::Say { term, .. } | Msg::More { term, .. } | Msg::Got { term, .. } | Msg::Have { term, .. } | Msg::Copy { term, .. } | Msg::Forget { term } | Msg::Lead { term } => *term,
        }
    }
}

/// What has to be done, in this order.
#[derive(Clone, Debug, PartialEq)]
pub enum Do {
    /// `kept` must be on disk before anything that comes after this.
    Save,
    Send(Id, Msg),
    /// Nothing of the log from here on counts.
    CutOff(Pos),
    Write(Pos, Arc<Vec<u8>>),
    /// Up to here, nothing can be lost any more.
    Commit(Pos),
    /// This node leads, and everything that was ever confirmed is in its log.
    Won,
    /// It led and does not any more. What it did alone since is void.
    Lost,
    /// The leader says that this node needs a copy of everything. A log alone may begin with this part.
    Copy(Id, u64),
    /// The disk lost what it had already said was safe. The node goes on with a new number.
    Forget,
}

/// What a node must never forget, or two could win the same election.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    pub term: u64,
    pub vote: Option<Id>,
    /// This node once confirmed everything up to here, and does not have all of it any more: it
    /// takes a copy, or found damage in its log. Whoever wants its vote must have that much.
    pub floor: Option<Mark>,
    /// The log begins with this part, because a copy holds everything before it.
    pub base: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Role {
    Follower,
    Asking { pre: bool, yes: BTreeSet<Id> },
    Leader,
}

#[derive(Clone, Debug)]
pub struct Peer {
    /// What it confirmed.
    pub matched: Pos,
    /// How far it was sent. None = first ask what it has.
    pub sent: Option<Pos>,
    /// Where it is, as far as it said. What was sent beyond this is on its way.
    at: Pos,
    /// When the leader sent what this node answered last. From then on, for a while, it
    /// follows nobody else.
    pub heard: u64,
    pub ready: bool,
    asked: u64,
    /// How many bytes may be on their way to it.
    window: u64,
}
impl Peer {
    fn new(now: u64) -> Self {
        Self { matched: Pos::default(), sent: None, at: Pos::default(), heard: now, ready: false, asked: 0, window: 1 << 20 }
    }
    /// It answered something that was sent at `echo`. Signs of life wait behind everything that
    /// is on its way, so a slow line must never hold more than it carries in a moment.
    fn answered(&mut self, echo: u64, now: u64, patience: u64) {
        let echo = echo.min(now);
        self.heard = self.heard.max(echo);
        if echo > 0 {
            self.window = if now - echo > patience / 8 { (self.window / 2).max(WINDOW / 64) } else { (self.window + self.window / 4).min(WINDOW) };
        }
    }
}

pub struct Core {
    pub me: Member,
    pub kept: Kept,
    pub parts: Vec<Part>,
    pub commit: Pos,
    pub role: Role,
    pub leader: Option<Id>,
    /// Whether this node could serve, as far as its data goes.
    pub ready: bool,
    /// Its copy of the database is not finished. It votes, because its log is real, but nobody
    /// could work with what it has.
    pub lame: bool,
    pub peers: BTreeMap<Id, Peer>,
    /// What is on the own disk.
    durable: Pos,
    /// How far the log is known to be that of the leader.
    same: Pos,
    now: u64,
    /// When the leader was last heard, and what its clock said.
    heard: Option<u64>,
    echo: u64,
    /// When this node last asked for votes.
    asked: u64,
    /// The oldest part that some member still lacks, as the leader said.
    keep: u64,
    due: u64,
    beat: u64,
    /// Without a word from the leader for this long, others look for a new one.
    pub patience: u64,
    dice: u64,
    /// Since when it hands over to whom, and whether that one was told.
    handing: Option<(u64, Id, bool)>,
    part_bytes: u64,
    /// Who is connected, member or not.
    links: BTreeSet<Id>,
}

/// The most bytes on their way to one node.
const WINDOW: u64 = 16 << 20;

impl Core {
    #[allow(clippy::too_many_arguments)]
    pub fn new(me: Member, kept: Kept, parts: Vec<Part>, commit: Pos, patience: u64, dice: u64, part_bytes: u64, now: u64) -> Self {
        let durable = parts.last().map_or(Pos::default(), Part::end);
        let mut c = Self {
            me, kept, parts, commit, role: Role::Follower, leader: None, ready: false, lame: false, peers: BTreeMap::new(), durable, same: Pos::default(), now, heard: Some(now), echo: 0, asked: now, keep: 0, due: 0, beat: 0, links: BTreeSet::new(),
            patience, dice: dice | 1, handing: None, part_bytes,
        };
        // `heard` begins now, because this node may have promised something just before it stopped.
        c.wait();
        if c.members() == [me] {
            // Alone, there is nobody to wait for.
            c.due = now;
        }
        c
    }
    pub fn term(&self) -> u64 {
        self.kept.term
    }
    pub fn members(&self) -> &[Member] {
        self.parts.last().map_or(&[], |p| &p.members)
    }
    pub fn leads(&self) -> bool {
        self.role == Role::Leader
    }
    pub fn end(&self) -> Pos {
        self.parts.last().map_or(Pos::default(), Part::end)
    }
    pub fn durable(&self) -> Pos {
        self.durable
    }
    /// When the leader last wrote.
    pub fn heard(&self) -> Option<u64> {
        self.heard
    }
    /// Until when nobody else can lead. Up to then, what this leader knows is the latest.
    pub fn in_office(&self) -> Option<u64> {
        if !self.leads() || self.handing.is_some_and(|h| h.2) || self.commit.segment < self.parts.last()?.n && !self.settled() {
            return None;
        }
        let mut all: Vec<u64> = self.members().iter().map(|m| if m.id == self.me.id { self.now } else { self.peers.get(&m.id).map_or(0, |p| p.heard) }).collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        all.get(self.majority() - 1).map(|t| t + self.patience * 3 / 4)
    }
    fn last(&self) -> Mark {
        self.parts.last().map_or(Mark::default(), |p| Mark { term: p.term, pos: p.end() })
    }
    fn part(&self, n: u64) -> Option<&Part> {
        let first = self.parts.first()?.n;
        self.parts.get(n.checked_sub(first)? as usize)
    }
    fn majority(&self) -> usize {
        self.members().len() / 2 + 1
    }
    fn is_member(&self, id: Id) -> bool {
        self.members().iter().any(|m| m.id == id)
    }
    fn others(&self) -> Vec<Id> {
        self.members().iter().map(|m| m.id).filter(|i| *i != self.me.id).collect()
    }
    /// Another time to wait on each node, so that they do not all ask at once.
    fn wait(&mut self) {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 7;
        self.dice ^= self.dice << 17;
        // A witness lets those go first who can serve.
        let first = if self.me.witness { self.patience * 2 } else { self.patience };
        self.due = self.now + first + self.dice % self.patience.max(1);
    }
    /// What is on its disk holds at least what this node ever confirmed.
    fn whole(&mut self, out: &mut Vec<Do>) -> bool {
        let safe = Mark { term: self.part(self.durable.segment).map_or(0, |p| p.term), pos: self.durable };
        if self.kept.floor.is_some_and(|f| safe >= f) {
            self.kept.floor = None;
            out.push(Do::Save);
        }
        self.kept.floor.is_none() && !self.parts.is_empty()
    }
    /// How new the log of somebody must be to get the vote of this node.
    fn newest(&self) -> Mark {
        self.last().max(self.kept.floor.unwrap_or_default())
    }

    /// Takes over a newer term. Whoever led or asked in an older one stops.
    fn newer(&mut self, term: u64, out: &mut Vec<Do>) {
        if term > self.kept.term {
            (self.kept.term, self.kept.vote) = (term, None);
            out.push(Do::Save);
            self.step_back(out);
        }
    }
    fn step_back(&mut self, out: &mut Vec<Do>) {
        if self.leads() {
            out.push(Do::Lost);
        }
        self.role = Role::Follower;
        // `heard` stays. The leader of the older term counts on it that this node waits.
        (self.leader, self.same, self.handing, self.echo) = (None, Pos::default(), None, 0);
        self.wait();
    }

    /// Before anything else happens. A node that slept must not believe that its old promises
    /// are new, or its new ones old.
    pub fn clock(&mut self, now: u64) {
        self.now = self.now.max(now);
    }
    pub fn tick(&mut self, now: u64) -> Vec<Do> {
        self.clock(now);
        let mut out = vec![];
        if self.leads() {
            let near = self.others().iter().filter(|i| self.peers.get(i).is_some_and(|p| self.now.saturating_sub(p.heard) <= self.patience * 3 / 4)).count() + self.is_member(self.me.id) as usize;
            if near < self.majority() {
                // Others may have a new leader already. Whoever asks here must not hear old things.
                self.step_back(&mut out);
                return out;
            }
            if let Some((_, _, told)) = self.handing.filter(|(since, ..)| self.now - since > self.patience) {
                self.handing = None;
                if told {
                    // The other may still win at any time, without waiting for its turn.
                    self.step_back(&mut out);
                    return out;
                }
            }
            if self.me.witness || !self.is_member(self.me.id) {
                self.hand_over(&mut out);
            }
            if self.now >= self.beat {
                self.beat_all(&mut out);
            }
        } else if self.now >= self.due {
            self.campaign(true, false, &mut out);
        }
        out
    }

    /// Asks to become the leader. First whether that has a chance at all (`pre`), so that a node
    /// that was cut off does not disturb a cluster that works.
    fn campaign(&mut self, pre: bool, handed: bool, out: &mut Vec<Do>) {
        self.wait();
        if !self.whole(out) || !self.is_member(self.me.id) || self.lame {
            return;
        }
        if !pre {
            (self.kept.term, self.kept.vote) = (self.kept.term + 1, Some(self.me.id));
            out.push(Do::Save);
        }
        // Somebody else may win this very term, and its clock has nothing to do with the last one.
        (self.leader, self.same, self.heard, self.echo, self.asked) = (None, Pos::default(), None, 0, self.now);
        self.role = Role::Asking { pre, yes: [self.me.id].into() };
        let (term, last) = (self.kept.term + pre as u64, self.last());
        for id in self.others() {
            out.push(Do::Send(id, Msg::Ask { term, pre, handed, last }));
        }
        self.count(out);
    }
    fn count(&mut self, out: &mut Vec<Do>) {
        let Role::Asking { pre, yes } = &self.role else { return };
        if yes.iter().filter(|i| self.is_member(**i)).count() < self.majority() {
            return;
        }
        if *pre {
            return self.campaign(false, false, out);
        }
        self.role = Role::Leader;
        self.leader = Some(self.me.id);
        self.peers = self.others().into_iter().chain(self.links.iter().copied()).map(|id| (id, Peer::new(self.asked))).collect();
        // What came before counts as confirmed only together with something of the own term.
        let members = self.members().to_vec();
        self.begin(members, out);
        out.push(Do::Won);
        self.beat_all(out);
        self.settle(out);
    }

    /// Begins a new part.
    fn begin(&mut self, members: Vec<Member>, out: &mut Vec<Do>) {
        let last = self.parts.last();
        let mut p = Part { n: last.map_or(1, |p| p.n + 1), term: self.kept.term, members, before: last.map(|p| (p.term, p.len)), len: 0 };
        let head = p.head();
        p.len = head.len() as u64;
        out.push(Do::Write(Pos { segment: p.n, offset: 0 }, Arc::new(head)));
        self.parts.push(p);
    }
    /// Writes to the log. Gives the place behind it.
    pub fn append(&mut self, data: Vec<u8>, out: &mut Vec<Do>) -> Option<Pos> {
        if !self.leads() || self.handing.is_some() {
            return None;
        }
        if self.parts.last()?.len >= self.part_bytes {
            let members = self.members().to_vec();
            self.begin(members, out);
        }
        let p = self.parts.last_mut()?;
        let at = p.end();
        p.len += data.len() as u64;
        out.push(Do::Write(at, Arc::new(data)));
        Some(self.end())
    }
    /// Whether the last change of the members is confirmed, and the leader knows what is.
    pub fn settled(&self) -> bool {
        let since = self.parts.iter().rev().take_while(|p| p.term == self.kept.term && p.members == self.members()).last();
        self.leads() && since.is_some_and(|p| self.commit.segment >= p.n)
    }
    /// Takes one node in, or out. Two at once could make two majorities that do not know of each other.
    pub fn change(&mut self, members: Vec<Member>, out: &mut Vec<Do>) -> bool {
        let old: BTreeSet<Id> = self.members().iter().map(|m| m.id).collect();
        let new: BTreeSet<Id> = members.iter().map(|m| m.id).collect();
        if !self.settled() || self.handing.is_some() || new.is_empty() || old.symmetric_difference(&new).count() > 1 {
            return false;
        }
        // Who is left must be able to go on. A dead node has to leave before one that lives.
        let near = |m: &&Member| m.id == self.me.id || self.links.contains(&m.id) && self.peers.get(&m.id).is_some_and(|p| p.matched >= self.commit && self.now.saturating_sub(p.heard) <= self.patience / 2);
        if members.iter().filter(near).count() <= members.len() / 2 {
            return false;
        }
        for id in &new {
            self.peers.entry(*id).or_insert(Peer::new(self.now));
        }
        self.peers.remove(&self.me.id);
        self.begin(members, out);
        true
    }

    /// A node that has connected. It may not be a member yet.
    pub fn met(&mut self, id: Id) {
        if id == self.me.id {
            return;
        }
        self.links.retain(|l| l.key != id.key);
        self.links.insert(id);
        let members: Vec<Id> = self.members().iter().map(|m| m.id).collect();
        self.peers.retain(|p, _| p.key != id.key || *p == id || members.contains(p));
        if self.leads() {
            let p = self.peers.entry(id).or_insert(Peer::new(self.now));
            (p.sent, p.asked) = (None, 0);
        }
    }

    /// The machine of this node said, when it was called at `called`, that no server runs there.
    /// If it led, somebody else is needed now, and it cannot be in office any more.
    pub fn dead(&mut self, id: Id, called: u64) {
        if self.leader == Some(id) && !self.leads() && self.heard.is_none_or(|h| h < called) {
            (self.leader, self.heard) = (None, None);
            let quick = self.patience / 10;
            self.wait();
            self.due = self.now + self.due % quick.max(1) + if self.me.witness { quick } else { 0 };
        }
    }
    /// The connection to this node is down.
    pub fn gone(&mut self, id: Id) {
        self.links.remove(&id);
        if let Some(p) = self.peers.get_mut(&id) {
            p.sent = None;
        }
    }

    fn beat_all(&mut self, out: &mut Vec<Do>) {
        self.beat = self.now + (self.patience / 8).max(1);
        for id in self.peers.keys().copied().collect::<Vec<_>>() {
            let m = self.sign(id);
            out.push(Do::Send(id, m));
        }
    }
    /// A sign of life. It names a place that the other should have.
    pub fn sign(&self, to: Id) -> Msg {
        let at = self.peers.get(&to).and_then(|p| p.sent).unwrap_or(self.end());
        self.more(at, Arc::default())
    }
    fn more(&self, at: Pos, data: Arc<Vec<u8>>) -> Msg {
        let part = self.part(at.segment);
        let head = part.filter(|_| at.offset == 0).cloned();
        Msg::More { term: self.kept.term, at, part: part.map_or(0, |p| p.term), head, commit: self.commit, now: self.now, keep: self.keep(), data }
    }
    /// What to send next to this node, if there is anything and it keeps up. `read` gives at most
    /// so many bytes from a place in the log.
    pub fn next_for(&mut self, id: Id, most: u64, read: impl FnOnce(Pos, u64) -> Option<Arc<Vec<u8>>>) -> Option<Msg> {
        let (sent, there, window) = self.peers.get(&id).and_then(|p| Some((p.sent?, p.at, p.window)))?;
        let mut at = sent;
        if self.part(at.segment)?.len == at.offset && self.part(at.segment + 1).is_some() {
            at = Pos { segment: at.segment + 1, offset: 0 };
        }
        let long = self.part(at.segment)?.len - at.offset;
        let open: u64 = self.parts.iter().filter(|p| p.n >= there.segment && p.n <= at.segment)
            .map(|p| (if p.n == at.segment { at.offset } else { p.len }).saturating_sub(if p.n == there.segment { there.offset } else { 0 })).sum();
        if !self.leads() || long == 0 || open > window {
            return None;
        }
        let data = read(at, long.min(most)).filter(|d| !d.is_empty())?;
        let m = self.more(at, data.clone());
        self.peers.get_mut(&id)?.sent = Some(Pos { offset: at.offset + data.len() as u64, ..at });
        Some(m)
    }

    /// Something is on the own disk now.
    pub fn written(&mut self, upto: Pos) -> Vec<Do> {
        self.durable = self.durable.max(upto).min(self.end());
        let mut out = vec![];
        if self.leads() {
            self.settle(&mut out);
        } else if let Some(l) = self.leader {
            self.whole(&mut out);
            out.push(Do::Send(l, self.got()));
        }
        out
    }
    fn got(&self) -> Msg {
        Msg::Got { term: self.kept.term, upto: self.durable.min(self.same), ready: self.ready && self.kept.floor.is_none(), echo: self.echo }
    }
    /// Finds what a majority has on disk.
    fn settle(&mut self, out: &mut Vec<Do>) {
        let mut all: Vec<Pos> = self.members().iter().map(|m| if m.id == self.me.id { self.durable } else { self.peers.get(&m.id).map_or(Pos::default(), |p| p.matched) }).collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        let Some(c) = all.get(self.majority() - 1).copied() else { return };
        // Only something of the own term confirms, and with it all that came before. An older part
        // that a majority has can still be replaced by a node that never saw it (Raft, figure 8).
        if c > self.commit && self.part(c.segment).is_some_and(|p| p.term == self.kept.term) {
            self.commit = c;
            out.push(Do::Commit(c));
        }
    }

    /// Lets another node take over, if one can. Until that is done or failed, nothing new is
    /// written, so that the other can catch up.
    pub fn hand_over(&mut self, out: &mut Vec<Do>) -> bool {
        if !self.leads() || self.handing.is_some() {
            return self.leads();
        }
        let fit = |m: &&Member| !m.witness && m.id != self.me.id && self.peers.get(&m.id).is_some_and(|p| p.ready && p.sent.is_some() && self.now.saturating_sub(p.heard) <= self.patience / 2);
        let Some(m) = self.members().iter().filter(fit).max_by_key(|m| self.peers[&m.id].matched) else { return false };
        self.handing = Some((self.now, m.id, false));
        self.tell_heir(out);
        true
    }
    fn tell_heir(&mut self, out: &mut Vec<Do>) {
        let end = self.end();
        if let Some((_, to, told @ false)) = &mut self.handing {
            if self.peers.get(to).is_some_and(|p| p.matched == end) {
                *told = true;
                out.push(Do::Send(*to, Msg::Lead { term: self.kept.term }));
            }
        }
    }
    pub fn hands_over(&self) -> bool {
        self.handing.is_some()
    }

    pub fn hear(&mut self, from: Id, m: Msg) -> Vec<Do> {
        let mut out = vec![];
        let (term, here) = (m.term(), self.now);
        // Whoever hears a leader does not help others to replace it.
        let led = self.leads() || self.heard.is_some_and(|h| self.now - h < self.patience);
        match m {
            Msg::Ask { pre, handed, last, .. } => {
                if led && !handed {
                    out.push(Do::Send(from, Msg::Say { term: self.kept.term, pre, yes: false }));
                    return out;
                }
                if !pre {
                    self.newer(term, &mut out);
                }
                let free = pre || self.kept.vote.is_none_or(|v| v == from) && !self.leads();
                let yes = term >= self.kept.term + pre as u64 && free && last >= self.newest();
                if yes && !pre {
                    self.kept.vote = Some(from);
                    out.push(Do::Save);
                    self.wait();
                }
                out.push(Do::Send(from, Msg::Say { term: if yes { term } else { self.kept.term }, pre, yes }));
            }
            Msg::Say { pre, yes, .. } => {
                if !yes {
                    self.newer(term, &mut out);
                }
                let mine = term == self.kept.term + pre as u64;
                if let Role::Asking { pre: p, yes: all } = &mut self.role {
                    if yes && mine && *p == pre {
                        all.insert(from);
                        self.count(&mut out);
                    }
                }
            }
            Msg::More { at, part, head, commit, now, keep, data, .. } => {
                if term < self.kept.term {
                    // An old leader. The newer term tells it.
                    out.push(Do::Send(from, Msg::Say { term: self.kept.term, pre: false, yes: false }));
                    return out;
                }
                self.newer(term, &mut out);
                if self.leads() {
                    return out;
                }
                self.role = Role::Follower;
                self.leader = Some(from);
                (self.heard, self.echo) = (Some(self.now), self.echo.max(now));
                self.keep = keep;
                self.wait();
                if !self.fits(at, part, head, &data, &mut out) {
                    let base = self.kept.base.unwrap_or(1);
                    out.push(Do::Send(from, Msg::Have { term, parts: self.parts.iter().map(Part::spot).collect(), base, had: self.newest().pos, echo: self.echo }));
                    return out;
                }
                self.same = self.same.max(Pos { offset: at.offset + data.len() as u64, ..at });
                let c = commit.min(self.same);
                if c > self.commit {
                    self.commit = c;
                    out.push(Do::Commit(c));
                }
                // What was written now is confirmed when it is on disk.
                if !out.iter().any(|o| matches!(o, Do::Write(..))) {
                    out.push(Do::Send(from, self.got()));
                }
            }
            Msg::Got { upto, ready, echo, .. } => {
                self.newer(term, &mut out);
                let end = self.end();
                // After a new line somebody who has everything never says what it lacks.
                let next = Some(upto.min(end)).filter(|u| self.part(u.segment).is_some());
                if let Some(p) = self.peers.get_mut(&from).filter(|_| term == self.kept.term && self.role == Role::Leader) {
                    p.answered(echo, here, self.patience);
                    p.ready = ready;
                    p.matched = p.matched.max(upto.min(end));
                    p.at = p.at.max(p.matched);
                    p.sent = p.sent.map(|s| s.max(p.matched)).or(next);
                    self.settle(&mut out);
                    self.tell_heir(&mut out);
                }
            }
            Msg::Have { parts, base, had, echo, .. } => {
                self.newer(term, &mut out);
                if !self.leads() || term != self.kept.term || !self.peers.contains_key(&from) {
                    return out;
                }
                let common = parts.iter().rev().find_map(|s| self.part(s.n).filter(|p| p.term == s.term).map(|p| Pos { segment: s.n, offset: s.len.min(p.len) }));
                // It has no log yet. What came before its base was confirmed when it took its copy.
                let fresh = || self.part(base).filter(|_| parts.is_empty()).map(|_| Pos { segment: base, offset: 0 });
                // Or it ends where the log here begins, which the head of the first part says.
                let joins = || self.parts.first().filter(|f| f.before.is_some_and(|(term, len)| parts.iter().any(|s| s.n + 1 == f.n && s.term == term && s.len >= len))).map(|f| Pos { segment: f.n, offset: 0 });
                let (at, now) = (common.or_else(joins).or_else(fresh), self.now);
                if let Some(p) = self.peers.get_mut(&from) {
                    p.answered(echo, here, self.patience);
                    (p.sent, p.at) = (at, at.unwrap_or_default());
                    // A disk that lost something without knowing it cannot be trusted with anything else.
                    let lost = p.matched > had;
                    p.matched = p.matched.min(p.at);
                    if lost {
                        out.push(Do::Send(from, Msg::Forget { term: self.kept.term }));
                    } else if !self.me.witness && at.is_none() && (p.asked == 0 || now - p.asked > 1000) {
                        p.asked = now.max(1);
                        out.push(Do::Send(from, Msg::Copy { term: self.kept.term, base: self.commit.segment }));
                    }
                }
            }
            Msg::Forget { .. } => {
                if term == self.kept.term && self.leader == Some(from) {
                    out.push(Do::Forget);
                }
            }
            Msg::Copy { base, .. } => {
                if term == self.kept.term && self.leader == Some(from) {
                    out.push(Do::Copy(from, base));
                }
            }
            Msg::Lead { .. } => {
                if term == self.kept.term && self.leader == Some(from) && !self.me.witness {
                    self.campaign(false, true, &mut out);
                }
            }
        }
        out
    }

    /// Takes in a piece of the leader's log if it fits to what is here. What is here and
    /// contradicts the leader was never confirmed, and goes.
    fn fits(&mut self, at: Pos, term: u64, head: Option<Part>, data: &Arc<Vec<u8>>, out: &mut Vec<Do>) -> bool {
        if self.part(at.segment).is_some_and(|p| p.term != term) {
            self.cut_off(Pos { segment: at.segment, offset: 0 }, out);
        }
        if let Some(p) = self.part(at.segment) {
            if at.offset > p.len {
                return false;
            }
            let known = (p.len - at.offset) as usize;
            if known < data.len() {
                let (from, new) = (p.end(), if known == 0 { data.clone() } else { Arc::new(data[known..].to_vec()) });
                if self.parts.last().is_some_and(|l| l.n > at.segment) {
                    // Somebody went on from here without having all of it.
                    self.cut_off(from, out);
                }
                self.parts.last_mut().expect("found just now").len += new.len() as u64;
                out.push(Do::Write(from, new));
            }
            return true;
        }
        let Some(head) = head.filter(|_| !data.is_empty()) else { return false };
        let before = head.before.map(|(term, len)| Spot { n: at.segment - 1, term, len });
        match (self.parts.last().map(Part::spot), before) {
            (None, _) => {
                if at.segment != self.kept.base.unwrap_or(1) {
                    return false;
                }
            }
            (Some(mine), Some(b)) => {
                if mine.n != b.n || mine.term != b.term || mine.len < b.len {
                    if mine.n == b.n && mine.term != b.term {
                        self.cut_off(Pos { segment: b.n, offset: 0 }, out);
                    }
                    return false;
                }
                if mine.len > b.len {
                    self.cut_off(Pos { segment: b.n, offset: b.len }, out);
                }
            }
            (Some(_), None) => return false,
        }
        self.parts.push(Part { n: at.segment, term, len: data.len() as u64, ..head });
        out.push(Do::Write(at, data.clone()));
        true
    }
    fn cut_off(&mut self, at: Pos, out: &mut Vec<Do>) {
        assert!(at >= self.commit, "the leader wants to take back what was confirmed: {at:?} is before {:?}", self.commit);
        self.parts.retain(|p| p.n < at.segment || p.n == at.segment && at.offset > 0);
        if let Some(p) = self.parts.last_mut().filter(|p| p.n == at.segment) {
            p.len = p.len.min(at.offset);
        }
        self.durable = self.durable.min(self.end());
        out.push(Do::CutOff(at));
    }

    /// Forgets parts that every place that needs them has moved past. If the room is `tight`, a
    /// witness also forgets what somebody still lacks who is away.
    pub fn prune(&mut self, before: u64, tight: bool) -> Vec<u64> {
        // Never before something newer is on this disk. What is confirmed can still be on its way
        // there, and after a power cut nothing at all would be left.
        let before = before.min(self.commit.segment).min(self.durable.segment).min(self.parts.last().map_or(0, |p| p.n));
        // A witness has no database, so nobody could get from it what it forgot.
        let before = if self.me.witness && !tight { before.min(self.keep()) } else { before };
        let old = self.parts.iter().filter(|p| p.n < before).map(|p| p.n).collect();
        self.parts.retain(|p| p.n >= before);
        old
    }
    /// The oldest part that some member still lacks, whether it is there or not.
    pub fn keep(&self) -> u64 {
        if !self.leads() {
            return self.keep;
        }
        self.others().iter().map(|i| self.peers.get(i).map_or(0, |p| p.matched.segment)).min().unwrap_or(u64::MAX)
    }
    /// The oldest part that a node still has to read which is there, member or not.
    pub fn wanted(&self) -> u64 {
        self.peers.iter().filter(|(i, p)| self.links.contains(i) && self.now.saturating_sub(p.heard) <= self.patience).map(|(_, p)| p.at.segment).min().unwrap_or(u64::MAX)
    }
    /// The log begins again with this part, because a copy will hold everything before it.
    pub fn copied(&mut self, base: u64) -> Vec<Do> {
        let had = Some(self.newest()).filter(|m| *m > Mark::default());
        self.parts.clear();
        (self.durable, self.same, self.commit) = (Pos::default(), Pos::default(), Pos { segment: base, offset: 0 });
        (self.kept.base, self.kept.floor) = (Some(base), had);
        vec![Do::Save, Do::CutOff(Pos::default())]
    }
    /// Which change of the members is due: whoever has everything comes in, and the disk that a
    /// node had before goes out first. Only nodes that `may` be members count.
    pub fn next_members(&self, may: impl Fn(Id) -> Option<Member>) -> Option<Vec<Member>> {
        if !self.settled() || self.handing.is_some() {
            return None;
        }
        let have = self.members();
        let near = |p: &Peer| p.sent.is_some() && self.now.saturating_sub(p.heard) <= self.patience / 2;
        let new = self.peers.iter().filter(|(id, p)| !self.is_member(**id) && p.ready && p.matched >= self.commit && near(p)).find_map(|(id, _)| may(*id))?;
        let without: Vec<Member> = have.iter().filter(|m| m.id.key != new.id.key).copied().collect();
        Some(if without.len() < have.len() { without } else { [have, &[new]].concat() })
    }
}

#[cfg(test)]
pub(super) mod cases;
#[cfg(test)]
mod sim;
