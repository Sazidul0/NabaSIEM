//! Reads the log, then normalises, detects, stores and correlates. Results and
//! the read position commit together, so a crash never loses or repeats work.
//!
//! Parsing, rules and compression run on several threads. Counting, grouping and
//! writing stay on one, in order, so the outcome does not depend on thread timing.
use crate::config::Config;
use crate::correlate::Crowd;
use crate::detect::{Detector, Hit, Prepared};
use crate::model::{now_ms, Event};
use crate::parse::Parsers;
use crate::threats::Threats;
use crate::store::{self, Line, Senders, BLOCK_LINES};
use crate::wal::{Batch, Pos, Reader, Wal};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const EVENTS_PER_COMMIT: usize = 5_000;
/// Text read from the log at once. Few long lines count like many short ones.
const BYTES_PER_COMMIT: usize = 32 << 20;
/// Of text in one block. To read one line again, its whole block is opened.
const BLOCK_BYTES: usize = 8 << 20;
/// Others, such as someone who approves a measure, wait no longer than about this for their turn.
const TURN: Duration = Duration::from_secs(1);
/// SQLite looks up to ten times a second whether it is free.
const PAUSE: Duration = Duration::from_millis(120);
const WARMUP_BLOCKS: i64 = 400;
const WARMUP_MS: i64 = 3_600_000;
/// How often the rules folder is looked at.
const LOOK_AT_RULES: Duration = Duration::from_secs(10);
/// Rebuilding the counters is worth some time at the start, but not all of it.
const WARMUP_TIME: Duration = Duration::from_secs(20);
const DAY_MS: i64 = 86_400_000;

#[derive(Default)]
pub struct Stats {
    pub events: AtomicU64,
    pub duplicate_batches: AtomicU64,
    /// Lines that crashed a parser or rule. Each is kept and stored as unparsed.
    pub crashed_lines: AtomicU64,
    /// What went wrong in here and has to be told, see `agents`.
    /// The tenant that is told, or nobody for all, and the text.
    pub troubles: Mutex<Vec<(String, String)>>,
    /// What was said about the room for evidence: 0 nothing, 1 nearly full, 2 full.
    pub shelf: std::sync::atomic::AtomicU64,
    /// When the newest stored events were received.
    pub newest: AtomicI64,
    /// Detection rules that could not be used.
    pub skipped_rules: AtomicU64,
    /// What the rules in use look at.
    pub known: RwLock<Arc<crate::detect::Known>>,
    /// The threat lists in use, and how they are.
    pub threats: RwLock<Arc<Threats>>,
    pub threat_lists: Mutex<Vec<serde_json::Value>>,
    /// How the cloud services are that are asked for logs, by customer and name.
    pub sources: Mutex<std::collections::BTreeMap<(String, String), serde_json::Value>>,
    /// How the company's own systems are that take approved measures.
    pub reach: crate::reach::Healths,
    pub pipeline: Pulse,
    pub triage: Pulse,
    pub watch: Pulse,
}

/// When a part of the server last came round, in milliseconds since the program started.
/// A clock that is set must not make a part look dead.
pub struct Pulse(AtomicI64);
/// A part that is new did not hang since the program started.
impl Default for Pulse {
    fn default() -> Self {
        Self(uptime_ms().into())
    }
}
impl Pulse {
    pub fn beat(&self) {
        self.0.store(uptime_ms(), Ordering::Relaxed);
    }
}
fn uptime_ms() -> i64 {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    START.elapsed().as_millis() as i64
}
/// A part that did not come round for this long hangs. Reviews are not watched, because
/// a model may think for ten minutes.
const HANGS_MS: i64 = 180_000;

impl Stats {
    /// The parts that hang.
    pub fn stuck(&self) -> Vec<&'static str> {
        self.stuck_at(uptime_ms())
    }
    fn stuck_at(&self, now: i64) -> Vec<&'static str> {
        let parts = [("storing events", &self.pipeline), ("urgent work", &self.triage), ("the watch over agents", &self.watch)];
        parts.into_iter().filter(|(_, p)| now - p.0.load(Ordering::Relaxed) > HANGS_MS).map(|(n, _)| n).collect()
    }
    pub fn threats(&self) -> Arc<Threats> {
        self.threats.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
    /// Tells everybody who relies on this server.
    pub fn trouble(&self, text: String) {
        self.tell("", text);
    }
    /// Tells only the tenant that it is about. The others must not learn what it uses.
    pub fn trouble_of(&self, tenant: &str, text: String) {
        self.tell(tenant, text);
    }
    fn tell(&self, tenant: &str, text: String) {
        eprintln!("{text}");
        let mut t = self.troubles.lock().unwrap_or_else(|p| p.into_inner());
        if t.len() < 100 {
            t.push((tenant.into(), text));
        }
    }
}

/// How far a group of batches was written when the server stopped in the middle of it.
#[derive(serde::Serialize, serde::Deserialize)]
struct Half {
    from: Pos,
    to: Pos,
    blocks: usize,
}

pub struct Pipeline {
    pub db: Connection,
    cfg: Config,
    parsers: Parsers,
    detector: Detector,
    sightings: store::Sightings,
    reader: Reader,
    /// The place in the log that the database knows. The reader may be further, when it passed
    /// over things that are not events.
    saved: Pos,
    /// In a cluster the node takes care of the log, and nothing here has to be on this disk.
    clustered: bool,
    workers: usize,
    pub stats: Arc<Stats>,
    /// Tells the log how far we are, so it can push back on senders.
    pub progress: Arc<AtomicU64>,
    crowd: Crowd,
    /// How long it writes before others get their turn.
    pub turn: Duration,
    /// The state of the rules folder in use, and at the last look.
    rules: (String, String),
    looked: Instant,
}

struct Block {
    id: i64,
    tenant: String,
    lines: Vec<Line>,
    senders: Senders,
}
struct Done {
    events: Vec<(Event, Prepared, Option<Hit>)>,
    data: Vec<u8>,
    filter: Vec<u8>,
    /// Earliest and latest event time.
    span: (i64, i64),
}

/// What the pipeline reads from the settings, and not from the database. A node of a cluster
/// loads it at the start, so that it only has to take over when it is needed.
pub struct Loaded {
    parsers: Parsers,
    detector: Detector,
    mark: String,
}
impl Loaded {
    pub fn load(cfg: &Config) -> Result<Self> {
        // First the state of the folder: what changes from here on is noticed later.
        let mark = crate::detect::mark(&cfg.rules_dir)?;
        Ok(Self { parsers: Parsers::load(&cfg.parsers_dir)?, detector: Detector::load(&cfg.rules_dir)?, mark })
    }
}

impl Pipeline {
    pub fn open(cfg: Config, stats: Arc<Stats>) -> Result<Self> {
        let l = Loaded::load(&cfg)?;
        Self::with(l, cfg, stats)
    }
    pub fn with(Loaded { parsers, detector, mark: rules }: Loaded, cfg: Config, stats: Arc<Stats>) -> Result<Self> {
        let db = store::open(&cfg.data_dir)?;
        // After a power cut the last commits here may be undone, together with the
        // read position, and the durable log simply replays them. Approvals and the
        // audit log use other connections, which flush every time.
        db.pragma_update(None, "synchronous", "NORMAL")?;
        stats.skipped_rules.store(detector.skipped.len() as u64, Ordering::Relaxed);
        *stats.known.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(detector.known.clone());
        let pos = place(&db)?;
        let reader = Reader::new(&cfg.data_dir.join("wal"), pos);
        let clustered = crate::cluster::clustered(&cfg.data_dir);
        let mut p = Self { db, workers: cfg.worker_count(), cfg, saved: pos, clustered, parsers, detector, sightings: Default::default(), reader, stats, progress: Default::default(), crowd: Default::default(), turn: TURN, rules: (rules.clone(), rules), looked: Instant::now() };
        p.warm_up()?;
        Ok(p)
    }

    /// Reads what this log writes, and only what is safely on disk.
    pub fn follow(&mut self, log: &Wal) {
        self.reader.safe = Some(log.safe.clone());
        self.progress = log.processed.clone();
        self.progress.store(self.reader.pos.segment, Ordering::Relaxed);
    }

    /// Takes changed rules without a restart. Only when the folder stayed as it is since the
    /// last look, so that nobody's half-saved file is used. Rules that do not load change nothing.
    pub fn renew(&mut self) -> Result<bool> {
        let now = match crate::detect::mark(&self.cfg.rules_dir) {
            Ok(m) => m,
            // A folder that is being replaced is gone for a moment.
            Err(_) => return Ok(false),
        };
        let quiet = std::mem::replace(&mut self.rules.1, now.clone()) == now;
        if !quiet || now == self.rules.0 {
            return Ok(false);
        }
        self.rules.0 = now;
        let new = match Detector::load(&self.cfg.rules_dir) {
            Ok(d) if d.counts().0 > 0 => d,
            bad => {
                let why = bad.err().map_or("there are none in the folder now".into(), |e| format!("{e:#}"));
                self.stats.trouble(format!("The changed rules cannot be used, and the old ones stay in use: {why}"));
                return Ok(false);
            }
        };
        for s in new.skipped.iter().filter(|s| !self.detector.skipped.contains(s)).take(10) {
            self.stats.trouble(format!("A changed rule cannot be used: {s}"));
        }
        let (was, is) = (self.detector.counts(), new.counts());
        self.detector = new;
        self.stats.skipped_rules.store(self.detector.skipped.len() as u64, Ordering::Relaxed);
        *self.stats.known.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(self.detector.known.clone());
        self.warm_up()?;
        // Each entry builds on the one before, so nobody may write one in between.
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        crate::audit::record(&tx, "-", "system", "rules.changed", serde_json::json!({"rules": is.0 + is.1, "before": was.0 + was.1, "skipped": self.detector.skipped.len()}))?;
        tx.commit()?;
        println!("Rules changed. Now in use: {}", self.describe());
        Ok(true)
    }

    /// Counting windows live in memory. Replay the last hour to rebuild them; the
    /// results are dropped because they were already recorded.
    fn warm_up(&mut self) -> Result<()> {
        let began = Instant::now();
        let ids: Vec<i64> = self
            .db
            .prepare("SELECT id FROM (SELECT id FROM blocks WHERE received>=(SELECT COALESCE(MAX(received),0) FROM blocks)-?1 ORDER BY id DESC LIMIT ?2) ORDER BY id")?
            .query_map([WARMUP_MS, WARMUP_BLOCKS], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut ids = ids.into_iter().peekable();
        while ids.peek().is_some() {
            if began.elapsed() > WARMUP_TIME {
                eprintln!("Counting begins without the oldest of the last hour's events, because reading them again takes too long");
                break;
            }
            // By size and not by number. A start that needs too much memory would fail each time.
            let (mut blocks, mut bytes) = (Vec::new(), 0);
            while bytes < BLOCK_BYTES * 2 && blocks.len() < self.workers * 2 {
                let Some(id) = ids.next() else { break };
                let (tenant, data): (String, Vec<u8>) = self.db.query_row(
                    "SELECT t.name,b.data FROM blocks b JOIN tenants t ON t.id=b.tid WHERE b.id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                match store::unpack(&data) {
                    Ok(lines) => {
                        bytes += lines.iter().map(|l| l.1.len()).sum::<usize>();
                        blocks.push(Block { id, tenant, lines, senders: Default::default() });
                    }
                    Err(e) => self.stats.trouble(format!("Block {id} of the database is damaged ({e:#}). Its events cannot be shown any more")),
                }
            }
            for d in self.workers().run(&blocks, false)? {
                for (ev, p, _) in d.events {
                    self.detector.finish(&ev, p);
                }
            }
        }
        Ok(())
    }

    fn workers(&self) -> Workers<'_> {
        Workers { parsers: &self.parsers, detector: &self.detector, stats: &self.stats, workers: self.workers }
    }

    pub fn describe(&self) -> String {
        let (d, k) = self.detector.counts();
        let mut s = format!("{} parsers, {d} detection rules, {k} correlation rules, {} worker thread(s)", self.parsers.len(), self.workers);
        match self.detector.index {
            Ok(()) => s.push_str(", shared text index"),
            Err(why) => s.push_str(&format!(", no shared text index ({why})")),
        }
        if !self.detector.skipped.is_empty() {
            s.push_str(&format!(", {} rules skipped", self.detector.skipped.len()));
        }
        s
    }
    pub fn skipped_rules(&self) -> &[String] {
        &self.detector.skipped
    }

    /// Processes what is waiting. Returns the number of events handled.
    pub fn step(&mut self) -> Result<usize> {
        let before = self.saved;
        // Stopped in the middle? Then read the same batches again and go on with the next block.
        let half = store::meta_get(&self.db, "wal_part")?.map(|s| serde_json::from_str::<Half>(&s)).transpose()?.filter(|h| h.from == before);
        let (mut batches, mut n, mut bytes, mut end) = (Vec::new(), 0, 0, before);
        while half.as_ref().map_or(n < EVENTS_PER_COMMIT && bytes < BYTES_PER_COMMIT, |h| end != h.to) {
            let Some((b, p)) = self.reader.next()? else { break };
            end = p;
            n += b.lines.len();
            bytes += b.lines.iter().map(String::len).sum::<usize>();
            batches.push(b);
        }
        std::mem::take(&mut self.reader.lost).into_iter().for_each(|t| self.stats.trouble(t));
        let skip = half.map_or(0, |h| h.blocks);
        if batches.is_empty() {
            // In a cluster each change of the database makes the log longer, also this one. So only
            // a new part counts.
            if if self.clustered { self.reader.pos.segment != before.segment } else { self.reader.pos != before } {
                store::meta_set(&self.db, "wal_pos", &serde_json::to_string(&self.reader.pos)?)?;
                self.saved = self.reader.pos;
                self.progress.store(self.reader.pos.segment, Ordering::Relaxed);
            }
            return Ok(0);
        }

        // Only this thread writes batch names, so checking before the write is safe.
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        let mut open: BTreeMap<String, (Vec<Line>, Senders)> = BTreeMap::new();
        for Batch { tenant, batch_id, received, sender, lines } in batches {
            let known: bool = self
                .db
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM batches WHERE tenant=?1 AND sender=?2 AND batch_id=?3)")?
                .query_row([&tenant, &sender, &batch_id], |r| r.get(0))?;
            if known || !seen.insert((tenant.clone(), sender.clone(), batch_id.clone())) {
                self.stats.duplicate_batches.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let o = open.entry(tenant.clone()).or_default();
            o.1.add(&sender, lines.len());
            o.0.extend(lines.into_iter().map(|l| (received, l)));
            names.push((tenant, sender, batch_id, received));
        }
        let mut blocks = Vec::new();
        let mut id = store::next_block(&self.db)? - skip as i64;
        for (tenant, (mut lines, mut senders)) in open {
            while !lines.is_empty() {
                let mut bytes = 0;
                let n = lines.iter().take(BLOCK_LINES).take_while(|l| { bytes += l.1.len(); bytes <= BLOCK_BYTES }).count().max(1);
                let (rest, others) = (lines.split_off(n), senders.split_off(n));
                blocks.push(Block { id, tenant: tenant.clone(), lines: std::mem::replace(&mut lines, rest), senders: std::mem::replace(&mut senders, others) });
                id += 1;
            }
        }
        let done = self.workers().run(&blocks, true)?;

        // A finished log segment is about to be deleted, so this commit, and with it
        // every earlier one, must really be on disk first.
        let prune = self.reader.pos.segment != before.segment;
        if prune && !self.clustered {
            self.db.pragma_update(None, "synchronous", "FULL")?;
        }

        // Everything slow is finished, so the write lock is held only briefly. A flood of
        // alerts takes longer. It is written in turns, so that others get theirs.
        let settle = self.cfg.triage.settle_secs * 1000;
        let mut handled = 0;
        let mut rest = blocks.iter().zip(done).enumerate().skip(skip);
        loop {
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.stats.pipeline.beat();
            let (since, mut touched, mut hidden) = (Instant::now(), BTreeSet::new(), std::collections::BTreeMap::new());
            let exceptions = crate::work::Exceptions::load(&tx, now_ms())?;
            let mut at = blocks.len();
            for (n, (b, d)) in rest.by_ref() {
                let tid = store::ensure_tenant(&tx, &b.tenant)?;
                let received = b.lines.last().map_or(0, |l| l.0);
                tx.prepare_cached("INSERT INTO blocks VALUES(?1,?2,?3,?4,?5)")?.execute(params![b.id, tid, received, d.data, serde_json::to_string(&b.senders)?])?;
                tx.prepare_cached("INSERT INTO filters VALUES(?1,?2,?3,?4,?5)")?.execute(params![b.id, tid, d.span.0, d.span.1, d.filter])?;
                tx.prepare_cached("INSERT INTO daily VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET events=events+?3")?
                    .execute(params![tid, received / DAY_MS, b.lines.len() as i64])?;
                handled += b.lines.len();
                self.stats.newest.fetch_max(received, Ordering::Relaxed);
                for (i, (ev, p, known)) in d.events.into_iter().enumerate() {
                    store::insert_event(&tx, tid, b.id, i, &ev)?;
                    self.sightings.note(&tx, tid, &ev)?;
                    if is_inventory(&ev) {
                        store::save_inventory(&tx, tid, &ev)?;
                    }
                    for hit in self.detector.finish(&ev, p).into_iter().chain(known) {
                        if let Some(x) = exceptions.find(&ev, &hit, self.detector.known.groups.contains_key(&hit.rule_id)) {
                            *hidden.entry(x).or_insert(0) += 1;
                            continue;
                        }
                        self.crowd.next(b.senders.of(i).unwrap_or(""), received);
                        touched.insert(crate::correlate::on_hit(&tx, &self.cfg.correlation, settle, &ev, &hit, &mut self.crowd)?);
                    }
                }
                if since.elapsed() >= self.turn {
                    at = n + 1;
                    break;
                }
            }
            for id in touched {
                crate::correlate::score(&tx, id)?;
            }
            for (id, n) in hidden {
                crate::work::count(&tx, id, n, now_ms())?;
            }
            if at < blocks.len() {
                store::meta_set(&tx, "wal_part", &serde_json::to_string(&Half { from: before, to: end, blocks: at })?)?;
                tx.commit()?;
                std::thread::sleep(PAUSE);
                continue;
            }
            // Only now are the batches known, and the place in the log moves on.
            for (tenant, sender, batch, received) in &names {
                tx.prepare_cached("INSERT INTO batches VALUES(?1,?2,?3,?4)")?.execute(params![tenant, sender, batch, received])?;
            }
            store::meta_set(&tx, "wal_pos", &serde_json::to_string(&self.reader.pos)?)?;
            tx.commit()?;
            self.saved = self.reader.pos;
            break;
        }
        self.stats.events.fetch_add(handled as u64, Ordering::Relaxed);
        self.progress.store(self.reader.pos.segment, Ordering::Relaxed);
        if prune {
            if !self.clustered {
                self.db.pragma_update(None, "synchronous", "NORMAL")?;
                self.reader.prune()?;
            }
            // Senders retry within minutes. A week of batch names is plenty.
            self.db.execute("DELETE FROM batches WHERE received<?1", [now_ms() - 7 * DAY_MS])?;
        }
        Ok(n)
    }

    /// Runs until told to stop. An error ends the process on purpose: restarting
    /// from the saved position is safe, guessing is not.
    pub fn run(mut self, stop: Arc<AtomicBool>) -> Result<()> {
        while !stop.load(Ordering::Relaxed) {
            self.stats.pipeline.beat();
            if self.looked.elapsed() > LOOK_AT_RULES {
                self.looked = Instant::now();
                store::patient("changing the rules", self.renew())?;
            }
            let done = store::patient("storing events", self.step())?;
            if done.is_none() {
                // Nothing of the last turn was saved, so it is all done again.
                self.reader.back(self.saved);
                self.sightings = Default::default();
            }
            // A little patience fills the blocks. Thousands of tiny ones would slow down every search.
            match done.unwrap_or(0) {
                0 => std::thread::sleep(Duration::from_millis(100)),
                n if n < BLOCK_LINES / 2 => std::thread::sleep(Duration::from_millis(400)),
                _ => {}
            }
        }
        Ok(())
    }
}

/// How far the log was read.
pub fn place(db: &Connection) -> Result<Pos> {
    Ok(store::meta_get(db, "wal_pos")?.map(|s| serde_json::from_str(&s)).transpose()?.unwrap_or_default())
}

fn is_inventory(ev: &Event) -> bool {
    ev.source == "nabasiem-endpoint" && ev.activity.as_deref() == Some("inventory")
}

/// The read-only parts that several threads may share.
struct Workers<'a> {
    parsers: &'a Parsers,
    detector: &'a Detector,
    stats: &'a Stats,
    workers: usize,
}

impl Workers<'_> {
    fn run(&self, blocks: &[Block], store_them: bool) -> Result<Vec<Done>> {
        let next = AtomicUsize::new(0);
        let out: Vec<Mutex<Option<Result<Done>>>> = blocks.iter().map(|_| Mutex::new(None)).collect();
        let run = || {
            while let Some((b, slot)) = {
                let i = next.fetch_add(1, Ordering::Relaxed);
                blocks.get(i).zip(out.get(i))
            } {
                let r = self.one_block(b, store_them);
                *slot.lock().unwrap() = Some(r);
            }
        };
        let extra = self.workers.min(blocks.len()).saturating_sub(1);
        std::thread::scope(|s| {
            for _ in 0..extra {
                s.spawn(run);
            }
            run();
        });
        out.into_iter().map(|m| m.into_inner().unwrap().context("a block was not processed")?).collect()
    }

    fn one_block(&self, b: &Block, store_it: bool) -> Result<Done> {
        let mut events = Vec::with_capacity(b.lines.len());
        let (mut words, mut span) = (crate::filter::Builder::default(), (i64::MAX, i64::MIN));
        words.senders(&b.senders);
        let threats = self.stats.threats();
        for (i, (received, line)) in b.lines.iter().enumerate() {
            let id = || format!("{}-{i}", b.id);
            // One hostile line must not be able to stop detection for everyone.
            let r = catch_unwind(AssertUnwindSafe(|| {
                let mut ev = self.parsers.parse(&b.tenant, id(), *received, line);
                #[cfg(test)]
                assert!(!line.contains("crash the parser"), "on purpose");
                let p = self.detector.prepare(&mut ev);
                let known = threats.check(&ev);
                (ev, p, known)
            }));
            let (mut ev, p, known) = r.unwrap_or_else(|_| {
                self.stats.crashed_lines.fetch_add(1, Ordering::Relaxed);
                let ev = Event { id: id(), tenant: b.tenant.clone(), time: *received, received: *received, source: "unparsed".into(), ..Default::default() };
                (ev, Prepared::default(), None)
            });
            span = (span.0.min(ev.time), span.1.max(ev.time));
            if store_it {
                words.event(&ev);
            }
            // No longer needed, and thousands of these are held at once.
            if !is_inventory(&ev) {
                ev.fields = Default::default();
            }
            ev.raw = String::new();
            events.push((ev, p, known));
        }
        Ok(Done { events, data: if store_it { store::pack(&b.lines)? } else { vec![] }, filter: words.finish(), span })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_that_crashes_a_parser_is_kept_and_stops_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let cfg = Config { data_dir: dir.path().into(), rules_dir: root.join("rules"), parsers_dir: root.join("parsers"), ..Default::default() };
        let wal = crate::wal::Wal::open(&dir.path().join("wal")).unwrap();
        let mut p = Pipeline::open(cfg, Default::default()).unwrap();
        let fail = |i: usize| format!("<38>1 - web01 sshd 7 - - Failed password for x from 203.0.113.9 port {} ssh2", 4000 + i);
        let mut lines: Vec<String> = (0..12).map(fail).collect();
        lines.insert(3, "crash the parser".into());
        wal.append_blocking(&Batch { tenant: "t".into(), batch_id: "1".into(), received: now_ms(), sender: "s".into(), lines }).unwrap();
        assert_eq!(p.step().unwrap(), 13);
        let n = |q: &str| p.db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(n("SELECT COUNT(*) FROM events"), 13);
        assert_eq!(n("SELECT COUNT(*) FROM alerts"), 1, "the attack around it is still found");
        assert_eq!(p.stats.crashed_lines.load(Ordering::Relaxed), 1);
        let ev = store::events_by_id(&p.db, &p.parsers, "t", &["1-3".into()]).unwrap();
        assert_eq!(ev[0].raw, "crash the parser");
    }

    #[test]
    fn a_part_that_hangs_is_noticed() {
        let start = uptime_ms();
        std::thread::sleep(Duration::from_millis(20));
        let s = Stats::default();
        assert!(s.stuck_at(start + HANGS_MS + 10).is_empty(), "its time begins when it does");
        s.pipeline.beat();
        let now = uptime_ms();
        assert!(s.stuck_at(now).is_empty());
        s.watch.0.store(now + HANGS_MS, Ordering::Relaxed);
        s.triage.0.store(now + HANGS_MS, Ordering::Relaxed);
        assert_eq!(s.stuck_at(now + HANGS_MS + 10_000), ["storing events"]);
    }
}
