//! A cluster that lives in memory, with a clock of its own and a lot of bad luck: lines break,
//! machines stop, lose power or their whole disk, disks take seconds, clocks run at different
//! speeds, members come and go. Whatever happens, nothing that was confirmed may be lost, and
//! when the trouble ends, the cluster must work again by itself.
//!
//! For a longer run: NABASIEM_TEST_ROUNDS=20000 cargo test --release confirmed_is_never_lost
use super::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

const PATIENCE: u64 = 1000;

#[derive(Default, Clone)]
struct Disk {
    kept: Kept,
    /// Each file with its contents, and how much of it is really on the disk.
    files: BTreeMap<u64, (Part, Vec<u8>, usize)>,
}
impl Disk {
    fn parts(&self) -> Vec<Part> {
        self.files.values().map(|(p, b, _)| Part { len: b.len() as u64, ..p.clone() }).collect()
    }
}
struct Node {
    core: Core,
    disk: Disk,
    up: bool,
    /// Counts its lives. Whatever belonged to an earlier one is void.
    life: u64,
    /// Counts how often the log was cut off. Writes that were on their way then do not count.
    cuts: u64,
    asleep_until: u64,
    speed: f64,
    checked: Pos,
    copying: bool,
    /// Its copy is whole from here on.
    need: Pos,
}
enum Event {
    Tick(usize),
    /// The next letter on this line is there.
    Mail { from: Id, to: usize, line: u64 },
    Written { node: usize, life: u64, cuts: u64, upto: Pos },
    Work,
    Trouble,
    /// It asks the leader for a copy.
    Copy { node: usize, life: u64 },
    Copied { node: usize, life: u64, from: usize, was: u64 },
    Rise(usize),
    /// Others notice that no server runs there.
    Refused(usize, u64),
}

struct World {
    dice: StdRng,
    now: u64,
    count: u64,
    events: BinaryHeap<Reverse<(u64, u64)>>,
    what: BTreeMap<u64, Event>,
    nodes: Vec<Node>,
    /// Each line has a number that changes when it breaks, and the time of its last letter.
    lines: BTreeMap<(usize, usize), (u64, u64)>,
    /// Letters on their way. On one line they keep their order.
    mail: BTreeMap<(usize, usize), std::collections::VecDeque<Msg>>,
    blocked: BTreeSet<(usize, usize)>,
    /// What was confirmed, by whomever.
    truth: BTreeMap<u64, (u64, Vec<u8>)>,
    /// What was ever written, even if it was lost again: by part and term.
    ever: BTreeMap<(u64, u64), Vec<u8>>,
    led: BTreeMap<u64, usize>,
    calm: bool,
    /// Each history has troubles of its own. With all of them at once, the rare ones never
    /// meet each other.
    likes: Vec<u32>,
    hurry: u64,
    forgets: f64,
    /// The disk of the witness is full now and then.
    scarce: bool,
    wins: usize,
    told: bool,
    letters: bool,
    story: Vec<String>,
    /// This one never comes back.
    lost: Option<usize>,
}

fn id(i: usize, disk: u64) -> Id {
    Id { key: Key([i as u8 + 1; 32]), disk }
}
fn place(id: Id) -> usize {
    id.key.0[0] as usize - 1
}

impl World {
    fn new(seed: u64) -> Self {
        let mut dice = StdRng::seed_from_u64(seed);
        let n = dice.random_range(1..=5);
        let witness = (n == 3 && dice.random_bool(0.3)).then_some(2);
        let mut w = Self { dice, now: 0, count: 0, events: Default::default(), what: BTreeMap::new(), nodes: vec![], lines: BTreeMap::new(), mail: BTreeMap::new(), blocked: BTreeSet::new(), truth: BTreeMap::new(), ever: BTreeMap::new(), led: BTreeMap::new(), calm: false, likes: vec![], hurry: 1, forgets: 0.05, scarce: false, wins: 0, told: false, letters: false, story: vec![], lost: None };
        w.likes = (0..8).map(|_| if w.dice.random_bool(0.3) { 0 } else { w.dice.random_range(1..10) }).collect();
        w.likes[3] += 1;
        w.hurry = w.dice.random_range(1..=6);
        w.forgets = w.dice.random_range(0.0..0.4);
        w.scarce = witness.is_some() && w.dice.random_bool(0.3);
        for i in 0..n {
            let me = Member { id: id(i, 0), witness: witness == Some(i) };
            let mut disk = Disk::default();
            if i == 0 {
                // The one that had the data before there was a cluster.
                let p = Part { n: 1, term: 0, members: vec![me], before: None, len: 0 };
                let head = p.head();
                disk = Disk { kept: Kept::default(), files: [(1, (p, head.clone(), head.len()))].into() };
            }
            let core = w.wake(me, &disk, 1000 * i as u64);
            let speed = w.dice.random_range(0.9..1.1);
            w.nodes.push(Node { core, disk, up: true, life: 0, cuts: 0, asleep_until: 0, speed, checked: Pos::default(), copying: false, need: Pos::default() });
            w.at(0, Event::Tick(i));
        }
        for (i, j) in (0..n).flat_map(|i| (0..n).map(move |j| (i, j))) {
            w.nodes[i].core.met(id(j, 0));
        }
        w.at(100, Event::Work);
        w.at(2000, Event::Trouble);
        w
    }
    fn wake(&mut self, me: Member, disk: &Disk, now: u64) -> Core {
        let commit = disk.files.keys().next().map_or(Pos::default(), |n| Pos { segment: *n, offset: 0 });
        Core::new(me, disk.kept.clone(), disk.parts(), commit, PATIENCE, self.dice.random(), 1500, now)
    }
    fn at(&mut self, later: u64, e: Event) {
        self.count += 1;
        self.events.push(Reverse((self.now + later, self.count)));
        self.what.insert(self.count, e);
    }
    fn say(&mut self, t: String) {
        if self.told {
            println!("{:>6} {t}", self.now);
        }
        self.story.push(format!("{:>6} {t}", self.now));
    }
    fn clock(&self, i: usize) -> u64 {
        (self.now as f64 * self.nodes[i].speed) as u64 + 1000 * i as u64
    }
    fn break_line(&mut self, a: usize, b: usize) {
        for l in [(a, b), (b, a)] {
            self.lines.entry(l).or_default().0 += 1;
            self.mail.remove(&l);
        }
        for (x, y) in [(a, b), (b, a)] {
            let y = self.nodes[y].core.me.id;
            self.nodes[x].core.met(y);
        }
    }

    fn check(&mut self, i: usize, upto: Pos) {
        let n = &mut self.nodes[i];
        for (k, (p, data, _)) in n.disk.files.range(n.checked.segment..=upto.segment) {
            let long = if *k == upto.segment { upto.offset as usize } else { data.len() };
            assert!(long <= data.len(), "node {i} confirms what it does not have");
            let t = self.truth.entry(*k).or_insert((p.term, vec![]));
            assert_eq!(t.0, p.term, "two different parts {k} were confirmed");
            let same = long.min(t.1.len());
            assert!(data[..same] == t.1[..same], "node {i} confirms something else in part {k}");
            t.1.extend_from_slice(&data[same..long]);
            assert!(*k == upto.segment || t.1.len() == long, "part {k} was confirmed with another length");
        }
        n.checked = upto;
    }

    fn act(&mut self, i: usize, all: Vec<Do>) {
        for d in all {
            match d {
                Do::Save => self.nodes[i].disk.kept = self.nodes[i].core.kept.clone(),
                Do::Send(to, _) if self.nodes[place(to)].core.me.id != to => {}
                Do::Send(to, m) => {
                    let to = place(to);
                    if self.blocked.contains(&(i, to)) {
                        self.lines.entry((i, to)).or_default().0 += 1;
                        self.mail.remove(&(i, to));
                        continue;
                    }
                    let slow = !self.calm && self.dice.random_bool(0.01);
                    let takes = if slow { self.dice.random_range(100..2500) } else { self.dice.random_range(1..20) };
                    let l = self.lines.entry((i, to)).or_default();
                    l.1 = l.1.max(self.now + takes);
                    let (line, when) = (l.0, l.1 - self.now);
                    let from = self.nodes[i].core.me.id;
                    self.mail.entry((i, to)).or_default().push_back(m);
                    self.at(when, Event::Mail { from, to, line });
                }
                Do::CutOff(p) => {
                    let n = &mut self.nodes[i];
                    n.cuts += 1;
                    n.disk.files.retain(|k, _| *k < p.segment || *k == p.segment && p.offset > 0);
                    if let Some((_, b, safe)) = n.disk.files.get_mut(&p.segment) {
                        b.truncate(p.offset as usize);
                        *safe = (*safe).min(b.len());
                    }
                }
                Do::Write(at, data) => {
                    let n = &mut self.nodes[i];
                    let p = n.core.part(at.segment).expect("a part that is written is known").clone();
                    let e = self.ever.entry((at.segment, p.term)).or_default();
                    let same = e.len().saturating_sub(at.offset as usize).min(data.len());
                    assert!(e.len() as u64 >= at.offset && e[at.offset as usize..][..same] == data[..same], "part {} of term {} has two contents", at.segment, p.term);
                    e.extend_from_slice(&data[same..]);
                    let f = n.disk.files.entry(at.segment).or_insert((p, vec![], 0));
                    assert_eq!(f.1.len() as u64, at.offset, "a hole in the log");
                    f.1.extend_from_slice(&data);
                    let upto = Pos { offset: f.1.len() as u64, ..at };
                    let (life, cuts) = (n.life, n.cuts);
                    let slow = !self.calm && self.dice.random_bool(0.01);
                    let takes = if slow { self.dice.random_range(100..3000) } else { self.dice.random_range(0..15) };
                    self.at(takes, Event::Written { node: i, life, cuts, upto });
                }
                Do::Commit(p) => self.check(i, p),
                Do::Won => {
                    self.wins += 1;
                    let term = self.nodes[i].core.term();
                    self.say(format!("node {i} leads in term {term}"));
                    assert!(self.led.insert(term, i).is_none(), "two leaders in term {term}");
                    if self.led.range(term + 1..).next().is_some() {
                        // It slept while its votes came in. Others follow a newer leader already,
                        // so it cannot confirm anything, and will hear about it soon.
                        continue;
                    }
                    // Nobody who led before may still answer as if it did.
                    for (j, o) in self.nodes.iter().enumerate().filter(|(j, o)| *j != i && o.up) {
                        assert!(o.core.in_office().is_none_or(|t| t <= self.clock(j)), "node {j} still thinks that it is in office");
                    }
                    // Everything that was ever confirmed is here.
                    let n = &self.nodes[i];
                    assert!(n.core.me.witness || !n.core.lame && n.core.end() >= n.need, "node {i} leads with half a copy");
                    let first = n.core.parts[0].n;
                    for (k, (t, data)) in self.truth.range(first..) {
                        let (p, mine, _) = n.disk.files.get(k).unwrap_or_else(|| panic!("the new leader {i} lacks part {k}"));
                        assert!(p.term == *t && mine.len() >= data.len() && mine[..data.len()] == data[..], "the new leader {i} lacks something of part {k}");
                    }
                }
                Do::Lost => {
                    self.say(format!("node {i} leads no more"));
                    // It starts anew at once. What the system still had in memory is there, and is
                    // written before anything else happens.
                    self.fall(i, false);
                    self.rise(i);
                    return;
                }
                Do::Forget => panic!("node {i} lost what it had confirmed"),
                Do::Copy(_, base) => {
                    let n = &mut self.nodes[i];
                    if n.core.me.witness {
                        n.checked = Pos { segment: base, offset: 0 };
                        let out = n.core.copied(base);
                        self.act(i, out);
                    } else if !n.copying {
                        (n.copying, n.core.lame) = (true, true);
                        let life = n.life;
                        self.at(1, Event::Copy { node: i, life });
                    }
                }
            }
        }
    }
    fn fall(&mut self, i: usize, power: bool) {
        let n = &mut self.nodes[i];
        n.up = false;
        n.life += 1;
        if power {
            // Of what was on its way to the disk, some part got there. A file without a whole head
            // is none, and nothing after a hole counts.
            let mut whole = true;
            n.disk.files.retain(|_, (p, b, safe)| {
                let had = b.len();
                b.truncate(self.dice.random_range(*safe..=had));
                let keep = whole && b.len() >= p.head().len();
                whole = keep && b.len() == had;
                keep
            });
        }
        for j in 0..self.nodes.len() {
            if j != i {
                self.break_line(i, j);
            }
        }
    }
    fn rise(&mut self, i: usize) {
        self.nodes[i].disk.files.values_mut().for_each(|f| f.2 = f.1.len());
        let disk = self.nodes[i].disk.clone();
        let mut core = self.wake(self.nodes[i].core.me, &disk, self.clock(i));
        self.nodes.iter().for_each(|n| core.met(n.core.me.id));
        let checked = core.commit;
        let n = &mut self.nodes[i];
        (n.core, n.up, n.checked) = (core, true, checked);
        if n.copying {
            n.core.lame = true;
            let life = n.life;
            self.at(1, Event::Copy { node: i, life });
        }
    }

    /// Whether the rest is still a majority that holds all that was confirmed.
    fn can_lose(&self, i: usize) -> bool {
        // The newest one. An older one may not know yet that it was replaced.
        let Some(l) = self.nodes.iter().filter(|n| n.up && n.core.leads() && n.core.settled()).max_by_key(|n| n.core.term()) else { return false };
        let good = |m: &Member| {
            let n = &self.nodes[place(m.id)];
            place(m.id) != i && n.core.me.id == m.id && n.up && !n.core.lame && n.core.kept.floor.is_none() && n.core.commit >= n.need && n.core.last() >= l.core.last()
        };
        // Nobody may still think that the members are others.
        let sure = self.nodes.iter().all(|n| n.core.members().is_empty() || n.core.members() == l.core.members());
        sure && l.core.members().iter().filter(|m| good(m)).count() > l.core.members().len() / 2
    }
    fn trouble(&mut self) {
        let (i, j) = (self.dice.random_range(0..self.nodes.len()), self.dice.random_range(0..self.nodes.len()));
        let mut k = self.dice.random_range(0..self.likes.iter().sum::<u32>());
        let kind = self.likes.iter().position(|l| k < *l || { k -= l; false }).expect("one of them");
        match kind {
            0 if self.nodes[i].up => {
                let power = self.dice.random_bool(0.7);
                self.say(format!("node {i} falls{}", if power { " with its power" } else { "" }));
                self.fall(i, power);
                if !power {
                    let soon = self.dice.random_range(1..50);
                    self.at(soon, Event::Refused(i, self.nodes[i].life));
                }
                let later = if self.dice.random_bool(0.5) { self.dice.random_range(1..30) } else { self.dice.random_range(1..6000) };
                self.at(later, Event::Rise(i));
            }
            1 if i != j => {
                self.say(format!("nothing goes from {i} to {j}"));
                self.blocked.insert((i, j));
                if self.dice.random_bool(0.7) {
                    self.blocked.insert((j, i));
                }
            }
            3 => {
                for (a, b) in std::mem::take(&mut self.blocked) {
                    self.break_line(a, b);
                }
            }
            2 => {
                let long = self.dice.random_range(100..4000);
                self.nodes[i].asleep_until = self.now + long;
            }
            4 if i != j => self.break_line(i, j),
            // One disk at a time, and only when the others have everything.
            5 if self.can_lose(i) => {
                self.say(format!("node {i} gets an empty disk"));
                self.fall(i, true);
                self.nodes[i].disk = Disk::default();
                self.nodes[i].need = Pos::default();
                self.nodes[i].copying = !self.nodes[i].core.me.witness;
                self.nodes[i].core.me.id.disk += 1;
                self.rise(i);
                (0..self.nodes.len()).filter(|j| *j != i).for_each(|j| self.break_line(i, j));
            }
            6 => {
                let mut out = vec![];
                if self.nodes[i].up {
                    self.nodes[i].core.hand_over(&mut out);
                    self.act(i, out);
                }
            }
            // People take a node out through the database, which a witness does not have.
            7 if self.nodes[i].up && self.nodes[i].core.leads() && !self.nodes[i].core.me.witness && self.nodes[i].core.members().len() > 2 && i != j => {
                let two = self.dice.random_bool(0.2).then(|| self.dice.random_range(0..self.nodes.len()));
                let m: Vec<Member> = self.nodes[i].core.members().iter().filter(|m| place(m.id) != j && Some(place(m.id)) != two).copied().collect();
                let mut out = vec![];
                if self.nodes[i].core.change(m, &mut out) {
                    self.say(format!("node {j} is taken out by {i}"));
                }
                self.act(i, out);
            }
            _ => {}
        }
    }

    /// What the rest of the server does: writes, takes nodes in, and forgets old parts.
    fn work(&mut self) {
        for i in 0..self.nodes.len() {
            let n = &mut self.nodes[i];
            if !n.up || n.asleep_until > self.now {
                continue;
            }
            n.core.ready = n.core.me.witness || !n.core.lame && !n.core.parts.is_empty() && n.core.commit >= n.need;
            let mut out = vec![];
            if n.core.leads() && !n.core.me.witness {
                for _ in 0..self.dice.random_range(0..4) {
                    let long = self.dice.random_range(1..400);
                    let data: Vec<u8> = (0..long).map(|_| self.dice.random()).collect();
                    n.core.append(data, &mut out);
                }
            }
            let all: Vec<Member> = self.nodes.iter().map(|n| n.core.me).collect();
            let n = &mut self.nodes[i];
            if let Some(m) = n.core.next_members(|id| all.iter().find(|m| m.id == id).copied()) {
                let t = format!("node {i} wants the members {m:?}");
                if n.core.change(m, &mut out) {
                    self.say(t);
                }
            }
            self.act(i, out);
            if self.nodes[i].up && self.dice.random_bool(self.forgets) {
                let n = &mut self.nodes[i];
                let least = n.core.commit.segment.saturating_sub(self.dice.random_range(0..5));
                let tight = self.scarce && self.dice.random_bool(0.3);
                for k in n.core.prune(least, tight) {
                    n.disk.files.remove(&k);
                }
            }
        }
    }
    /// Sends on whatever a leader has for others.
    fn pump(&mut self, i: usize) {
        for to in self.nodes[i].core.peers.keys().copied().collect::<Vec<_>>() {
            loop {
                let n = &mut self.nodes[i];
                let files = &n.disk.files;
                let Some(m) = n.core.next_for(to, 1000, |at, most| files.get(&at.segment).map(|f| Arc::new(f.1[at.offset as usize..(at.offset + most) as usize].to_vec()))) else { break };
                self.act(i, vec![Do::Send(to, m)]);
            }
        }
    }

    fn step(&mut self) {
        let Reverse((when, k)) = self.events.pop().expect("there is always a next tick");
        self.now = when;
        let e = self.what.remove(&k).expect("each event once");
        let sleeps = |w: &Self, i: usize| (w.nodes[i].up && w.nodes[i].asleep_until > w.now).then(|| w.nodes[i].asleep_until - w.now);
        match e {
            Event::Tick(i) => {
                if self.nodes[i].up && sleeps(self, i).is_none() {
                    let now = self.clock(i);
                    let out = self.nodes[i].core.tick(now);
                    self.act(i, out);
                    self.pump(i);
                }
                self.at(40, Event::Tick(i));
            }
            Event::Mail { from, to, line } => {
                if self.lines[&(place(from), to)].0 != line {
                    return;
                }
                if let Some(later) = sleeps(self, to) {
                    return self.at(later, Event::Mail { from, to, line });
                }
                let m = self.mail.get_mut(&(place(from), to)).and_then(|q| q.pop_front()).expect("one letter for each event");
                if !self.nodes[to].up {
                    return;
                }
                if self.letters {
                    println!("{:>6} {from:?} -> {to}: {m:?}", self.now);
                }
                let now = self.clock(to);
                self.nodes[to].core.clock(now);
                let out = self.nodes[to].core.hear(from, m);
                self.act(to, out);
                self.pump(to);
            }
            Event::Written { node, life, cuts, upto } => {
                let n = &mut self.nodes[node];
                if n.life != life || n.cuts != cuts {
                    return;
                }
                // One flush covers everything that was written before.
                for (k, f) in n.disk.files.range_mut(..=upto.segment) {
                    f.2 = f.2.max(if *k == upto.segment { upto.offset as usize } else { f.1.len() });
                }
                let out = n.core.written(upto);
                self.act(node, out);
                self.pump(node);
            }
            Event::Work => {
                self.work();
                let later = self.dice.random_range(10..150);
                self.at(later, Event::Work);
            }
            Event::Trouble => {
                if !self.calm {
                    self.trouble();
                    let later = self.dice.random_range(50..3000) / self.hurry;
                    self.at(later, Event::Trouble);
                }
            }
            Event::Copy { node, life } => {
                if self.nodes[node].life != life {
                    return;
                }
                let from = self.nodes[node].core.leader.map(place).filter(|l| *l != node && self.nodes[*l].up && self.nodes[*l].core.leads() && !self.nodes[*l].core.me.witness);
                let Some(from) = from else { return self.at(300, Event::Copy { node, life }) };
                let (base, was) = (self.nodes[from].core.parts[0].n, self.nodes[from].life);
                self.say(format!("node {node} takes a copy from {from}, from part {base} on"));
                // The log comes at once, and the rest takes its time.
                self.nodes[node].checked = Pos { segment: base, offset: 0 };
                let out = self.nodes[node].core.copied(base);
                self.act(node, out);
                let takes = self.dice.random_range(10..2000);
                self.at(takes, Event::Copied { node, life, from, was });
            }
            Event::Copied { node, life, from, was } => {
                if self.nodes[node].life != life {
                    return;
                }
                if self.nodes[from].life != was {
                    return self.at(300, Event::Copy { node, life });
                }
                let need = self.nodes[from].core.commit;
                self.say(format!("node {node} has its copy from {from}"));
                let n = &mut self.nodes[node];
                (n.need, n.copying, n.core.lame) = (need, false, false);
            }
            Event::Refused(i, life) => {
                let gone = self.nodes[i].core.me.id;
                if self.nodes[i].life == life && !self.nodes[i].up {
                    for j in (0..self.nodes.len()).filter(|j| *j != i && !self.blocked.contains(&(*j, i))).collect::<Vec<_>>() {
                        if self.nodes[j].up && sleeps(self, j).is_none() {
                            let now = self.clock(j);
                            self.nodes[j].core.clock(now);
                            self.nodes[j].core.dead(gone, now);
                        }
                    }
                }
            }
            Event::Rise(i) => {
                if !self.nodes[i].up && self.lost != Some(i) {
                    self.rise(i);
                }
            }
        }
    }
    fn run(&mut self, until: u64) {
        while self.now < until {
            self.step();
        }
    }
}

fn play(seed: u64) -> usize {
    let mut w = World::new(seed);
    if let Ok(s) = std::env::var("NABASIEM_TEST_STORY") {
        (w.told, w.letters) = (true, s == "letters");
    }
    w.run(60_000);
    // Some histories end with a node that is gone for good.
    let gone = w.dice.random_range(0..w.nodes.len() * 2);
    if gone < w.nodes.len() && w.can_lose(gone) {
        w.say(format!("node {gone} is gone for good"));
        w.fall(gone, true);
        w.lost = Some(gone);
    }
    // The trouble is over.
    w.calm = true;
    for (a, b) in std::mem::take(&mut w.blocked) {
        w.break_line(a, b);
    }
    for i in 0..w.nodes.len() {
        if !w.nodes[i].up && w.lost != Some(i) {
            w.rise(i);
        }
    }
    let long = |w: &World| w.truth.values().map(|t| t.1.len()).sum::<usize>();
    w.run(75_000);
    let before = long(&w);
    w.run(95_000);
    let tell = |w: &World| {
        let all: Vec<_> = w.nodes.iter().map(|n| format!("{:?} {:?} last {:?} commit {:?} of {}", n.core.role, n.core.kept, n.core.last(), n.core.commit, n.core.members().len())).collect();
        format!("{}\n{}", w.story.join("\n"), all.join("\n"))
    };
    // A witness whose disk was full may lack what a server needs that was away. If then the only
    // server that has it is lost, the others wait. That is better than to go on without it.
    let stands = |w: &World| {
        let first = w.nodes.iter().find(|n| n.core.me.witness).and_then(|n| n.core.parts.first()).map_or(0, |p| p.n);
        w.scarce && w.nodes.iter().all(|n| n.core.me.witness || n.core.lame || n.core.parts.is_empty() || n.core.end().segment + 1 < first)
    };
    if stands(&w) {
        return w.wins;
    }
    assert_eq!(w.nodes.iter().filter(|n| n.up && n.core.leads()).count(), 1, "there is no single leader: {}", tell(&w));
    assert!(long(&w) > before, "nothing gets confirmed any more: {}", tell(&w));
    let l = w.nodes.iter().find(|n| n.up && n.core.leads()).unwrap();
    assert!(w.lost.is_some() || l.core.members().len() == w.nodes.len(), "not all are members: {}", tell(&w));
    assert!(w.nodes.iter().enumerate().all(|(i, n)| w.lost == Some(i) || n.core.commit.segment + 2 >= l.core.commit.segment), "somebody is left behind: {}", tell(&w));
    assert!(!l.core.me.witness, "a witness leads: {}", tell(&w));
    w.wins
}

#[test]
fn confirmed_is_never_lost() {
    let rounds: u64 = std::env::var("NABASIEM_TEST_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
    let first: u64 = std::env::var("NABASIEM_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let next = std::sync::atomic::AtomicU64::new(first);
    let wins = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get() / 2).max(1) {
            s.spawn(|| loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seed >= first + rounds {
                    break;
                }
                match std::panic::catch_unwind(|| play(seed)) {
                    Ok(n) => wins.fetch_add(n, std::sync::atomic::Ordering::Relaxed),
                    Err(e) => panic!("seed {seed}: {}", e.downcast_ref::<String>().cloned().or(e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default()),
                };
            });
        }
    });
    let wins = wins.into_inner();
    println!("{rounds} histories, {wins} elections won");
    assert!(wins as u64 > rounds * 3, "the simulation is too quiet to prove anything: {wins} elections in {rounds} histories");
}
