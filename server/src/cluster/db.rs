//! The database of a node. A follower takes over the pages that the leader wrote to the log. A
//! leader writes them there.
//!
//! The file with the database is only worth something together with the log, see `Label`. After
//! every start, whatever the last process left beside it is thrown away, and the log is read
//! from the last whole checkpoint on. So it does not matter how that process ended, or whether
//! it had written something that no majority ever saw.
use super::core::{Part, HEAD};
use super::disk::{set_whole, Label};
use super::link::Links;
use super::node::{clock, Event, Node, Told};
use super::pages::{checkpoint, frames, overwrite, pack, peek, Applier, Tap, IN_RECORD, PAGES};
use crate::wal::{read_record, record, seg_path, Pos, Read1, MAX_RECORD};
use anyhow::{bail, ensure, Context, Result};
use axum::body::{Body, Bytes};
use http_body_util::BodyExt;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Changed pages beside the database before they are copied into it. Until then the log is kept.
/// Far fewer in test builds, so that the tests go through this often.
const CHECKPOINT: u64 = if cfg!(debug_assertions) { 400 } else { 16_000 };
/// Or after so many parts of the log, if what came in needs little room in the database.
const PARTS: u64 = 4;
/// What nobody waits for goes out this often, in milliseconds.
const CUT: u64 = 500;
/// And when much changes, only this often. New events touch the same pages of the indexes again and
/// again, and each time all of them would go to the disks of all nodes.
const CUT_MUCH: u64 = 2000;
/// How often a follower looks for something new.
const LOOK: Duration = Duration::from_millis(20);
/// Pieces of the database that are compared before they are copied.
const PIECE: usize = 64 << 10;

pub fn file(data: &Path) -> PathBuf {
    data.join("nabasiem.db")
}

/// Damage in the log of this node.
#[derive(Debug)]
struct Damaged(Pos);
impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "part {} of the log is damaged at byte {}", self.0.segment, self.0.offset)
    }
}
impl std::error::Error for Damaged {}

/// Reads the log for its pages. Events are passed over.
struct Records {
    dir: PathBuf,
    file: Option<File>,
    pos: Pos,
}
enum What {
    Head(Part),
    /// Where the record is, and whether the change ends with it.
    Pages(Pos, bool),
}
impl Records {
    fn at(data: &Path, pos: Pos) -> Self {
        Self { dir: data.join("wal"), file: None, pos }
    }
    fn open(&self, n: u64) -> Result<File> {
        File::open(seg_path(&self.dir, n)).with_context(|| format!("opening part {n} of the log"))
    }
    /// The next head or record with pages before `safe`.
    fn next(&mut self, safe: Pos) -> Result<Option<What>> {
        while self.pos < safe {
            if self.file.is_none() {
                let mut f = self.open(self.pos.segment)?;
                f.seek(SeekFrom::Start(self.pos.offset))?;
                self.file = Some(f);
            }
            let f = self.file.as_mut().expect("opened just now");
            let mut b = [0; 9];
            let n = f.read(&mut b)?;
            if n == 0 && self.pos.segment < safe.segment {
                (self.file, self.pos) = (None, Pos { segment: self.pos.segment + 1, offset: 0 });
                continue;
            }
            let long = u32::from_le_bytes(b[..4].try_into().expect("4")) as usize;
            if n < 9 || long == 0 || long > MAX_RECORD {
                bail!(Damaged(self.pos));
            }
            let at = self.pos;
            self.pos.offset += 8 + long as u64;
            if b[8] == HEAD || b[8] == PAGES[0] {
                f.seek(SeekFrom::Start(at.offset))?;
                let Read1::Record(b) = read_record(f)? else { bail!(Damaged(at)) };
                if b[0] == HEAD {
                    return Ok(Some(What::Head(serde_json::from_slice(&b[1..]).map_err(|_| Damaged(at))?)));
                }
                return Ok(Some(What::Pages(at, peek(&b).ok_or(Damaged(at))?.0)));
            }
            f.seek(SeekFrom::Start(self.pos.offset))?;
        }
        Ok(None)
    }
}

/// Finds whole changes in the log. The leader may have died in the middle of one, and then the
/// next leader begins with a change of its own.
struct Changes {
    log: Records,
    open: Vec<Pos>,
    term: u64,
    /// Everything before this is done. What is open begins here or later.
    done: Pos,
}
impl Changes {
    fn at(data: &Path, pos: Pos) -> Self {
        Self { log: Records::at(data, pos), open: vec![], term: 0, done: pos }
    }
    /// Hands the next whole change to `take`. False = there is none before `safe`.
    fn next(&mut self, safe: Pos, take: impl FnOnce(&mut dyn Iterator<Item = Result<Vec<u8>>>) -> Result<()>) -> Result<bool> {
        if self.term == 0 && self.log.pos.offset > 0 {
            // A change can go on in the next part, if that is of the same term.
            let (n, mut f) = (self.log.pos.segment, self.log.open(self.log.pos.segment)?);
            self.term = super::disk::head(&mut f, n)?.context(Damaged(Pos { segment: n, offset: 0 }))?.term;
        }
        while let Some(w) = self.log.next(safe)? {
            match w {
                What::Head(p) => {
                    if p.term != self.term {
                        self.open.clear();
                    }
                    self.term = p.term;
                }
                What::Pages(at, last) => {
                    self.open.push(at);
                    if last {
                        let mut file: Option<(u64, File)> = None;
                        let mut all = self.open.iter().map(|at| {
                            if file.as_ref().is_none_or(|f| f.0 != at.segment) {
                                file = Some((at.segment, self.log.open(at.segment)?));
                            }
                            let f = &mut file.as_mut().expect("opened just now").1;
                            f.seek(SeekFrom::Start(at.offset))?;
                            if let Read1::Record(b) = read_record(f)? { Ok(b) } else { bail!(Damaged(*at)) }
                        });
                        take(&mut all)?;
                        self.open.clear();
                        self.done = self.log.pos;
                        return Ok(true);
                    }
                }
            }
            if self.open.is_empty() {
                self.done = self.log.pos;
            }
        }
        if self.open.is_empty() {
            self.done = self.log.pos;
        }
        Ok(false)
    }
}

/// Asks that everything written to the database so far is on a majority.
pub type Confirms = Receiver<Told>;

pub struct Db {
    pub node: Arc<Node>,
    pub links: Arc<Links>,
    pub data: PathBuf,
    pub label: Arc<Mutex<Label>>,
    /// Set once the database makes sense.
    pub readable: Arc<AtomicBool>,
    /// The oldest part of the log that this node needs, as far as a majority knows of it.
    pub needs: Arc<AtomicU64>,
    /// The part whose events are in the database, for whoever takes in more.
    pub processed: Arc<AtomicU64>,
    /// The database here has everything that was confirmed at this time.
    pub fresh: Arc<AtomicU64>,
    /// Its rules and parsers can be used.
    pub fit: Arc<AtomicBool>,
    /// To wait for answers of other nodes.
    pub run: tokio::runtime::Handle,
}

impl Db {
    fn label(&self) -> Label {
        *self.label.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// On the disk first, so that nobody relies on something that a crash takes back.
    fn relabel(&self, f: impl FnOnce(&mut Label)) -> Result<()> {
        let mut l = self.label.lock().unwrap_or_else(|p| p.into_inner());
        let mut new = *l;
        f(&mut new);
        new.save(&self.data)?;
        *l = new;
        Ok(())
    }
    fn safe(&self) -> Pos {
        *self.node.safe.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs until the process ends. Calls `lead` once this node leads and its database has
    /// everything that was ever confirmed. From then on it writes for the others.
    pub fn work(&self, confirms: Confirms, lead: impl FnOnce() -> Result<()>) -> Result<()> {
        let r = self.follow(confirms, lead);
        if let Some(Damaged(at)) = r.as_ref().err().and_then(|e| e.downcast_ref::<Damaged>()) {
            self.relabel(|l| l.damaged = Some(*at))?;
        }
        r
    }
    fn follow(&self, confirms: Confirms, lead: impl FnOnce() -> Result<()>) -> Result<()> {
        set_whole(&self.data, false)?;
        if self.label().copying {
            self.copy()?;
        }
        let mut log = Changes::at(&self.data, self.label().from);
        self.redo(&mut log)?;

        let mut db = Applier::open(&file(&self.data))?;
        set_whole(&self.data, true)?;
        self.readable.store(true, Ordering::Release);
        let look = self.plain()?;
        let (mut ready, mut again, mut told) = (false, 0, 0);
        loop {
            let view = self.node.view.borrow().clone();
            if view.leads && log.log.pos >= view.begin {
                break;
            }
            let heard = self.node.heard();
            let safe = self.safe();
            let safe = if view.leads { safe.min(view.begin) } else { safe };
            let some = log.next(safe, |all| db.apply(all))?;
            if !some && !ready && self.fit.load(Ordering::Acquire) && view.leader.is_some() && log.log.pos >= safe {
                ready = true;
                self.node.send(Event::Ready(true));
            }
            if !some && log.log.pos >= safe {
                self.fresh.store(heard, Ordering::Release);
            }
            let now = clock();
            if now > again && (log.done.segment > self.label().from.segment + PARTS || frames(&look)?.0 >= CHECKPOINT) {
                // A crash in the middle leaves a file that makes sense only from `through` on.
                self.relabel(|l| l.through = log.done)?;
                if checkpoint(&look)? {
                    self.relabel(|l| l.from = log.done)?;
                } else {
                    // Somebody is reading.
                    again = now + 1000;
                }
            }
            if now > told + 1000 {
                told = now;
                // Only what is confirmed ever gets into the database of a follower.
                self.need(self.oldest(&look)?);
                self.processed.store(crate::pipeline::place(&look)?.segment, Ordering::Relaxed);
                self.tell(&look, log.log.pos)?;
            }
            if !some {
                std::thread::sleep(LOOK);
            }
        }
        // Half a change of the last leader is void.
        self.need(self.oldest(&look)?);
        self.processed.store(crate::pipeline::place(&look)?.segment, Ordering::Relaxed);
        drop((db, look));
        self.node.send(Event::Ready(true));
        Cutter::open(self, log.done)?.run(confirms, lead)
    }
    /// The oldest part of the log that this node cannot do without: from there the events are not
    /// in the database yet, or the changes are not in its file.
    fn oldest(&self, db: &Connection) -> Result<u64> {
        Ok(crate::pipeline::place(db)?.segment.min(self.label().from.segment))
    }
    fn need(&self, part: u64) {
        self.needs.store(part, Ordering::Release);
        self.node.send(Event::Needs(part));
    }
    /// How far the database of this node is, and who was removed.
    fn tell(&self, db: &Connection, at: Pos) -> Result<()> {
        self.links.info.lock().unwrap_or_else(|p| p.into_inner()).applied = at;
        let banned = super::removed(db)?;
        self.links.allow(&banned);
        self.node.send(Event::Banned(banned));
        Ok(())
    }
    /// A connection that leaves the file beside the database alone.
    fn plain(&self) -> Result<Connection> {
        let c = Connection::open(file(&self.data))?;
        c.busy_timeout(Duration::from_secs(5))?;
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        c.pragma_update(None, "wal_autocheckpoint", 0)?;
        c.pragma_update(None, "synchronous", "NORMAL")?;
        c.pragma_update(None, "journal_size_limit", 80 << 20)?;
        Ok(c)
    }

    /// Puts the pages from the log into the file while nobody has it open.
    fn redo(&self, log: &mut Changes) -> Result<()> {
        let f = bare(&self.data)?;
        loop {
            // Without a leader nobody knows what is confirmed.
            let safe = self.safe();
            if safe < self.label().through || self.node.view.borrow().leader.is_none() {
                std::thread::sleep(LOOK);
                continue;
            }
            self.relabel(|l| l.through = safe)?;
            while log.next(safe, |all| overwrite(&f, all))? {}
            let now = self.safe();
            if now.segment == safe.segment && now.offset < safe.offset + (4 << 20) {
                break;
            }
        }
        f.sync_all()?;
        self.relabel(|l| (l.from, l.through) = (log.done, log.done))
    }

    /// Takes the database of the leader, as far as this node has something else.
    fn copy(&self) -> Result<()> {
        loop {
            let leader = self.node.view.borrow().leader.filter(|l| l.key != self.node.me.id.key);
            let Some(l) = leader else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            match self.copy_from(l.key) {
                Ok(n) => {
                    println!("The copy of the database is here. {} MB of it were new", n.div_ceil(1 << 20));
                    self.node.send(Event::Whole);
                    return Ok(());
                }
                // What came already stays, and only the rest is sent next time.
                Err(e) => eprintln!("The copy of the database stopped and begins again: {e:#}"),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    fn copy_from(&self, leader: super::core::Key) -> Result<u64> {
        let f = OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).open(file(&self.data))?;
        let have = f.metadata()?.len();
        let (mut names, mut b) = (Vec::with_capacity((have as usize / PIECE + 1) * 16), vec![0; PIECE]);
        for at in (0..have).step_by(PIECE) {
            let n = PIECE.min((have - at) as usize);
            f.read_exact_at(&mut b[..n], at)?;
            names.extend_from_slice(&name(&b[..n]));
        }
        let ask = hyper::Request::post(COPY).header(hyper::header::HOST, "node").body(Body::from(names))?;
        // It has to hear all these names first, and answers at once then.
        let enough = Duration::from_secs(60 + have / (4 << 30));
        let r = self.run.block_on(async { tokio::time::timeout(enough, self.links.ask(leader, ask)).await }).context("the leader does not answer")?.map_err(|e| e.0)?;
        ensure!(r.status().is_success(), "the leader answered {}", r.status());
        let (mut body, mut b, mut got) = (r.into_body(), Vec::new(), 0);
        let mut from: Option<Pos> = None;
        loop {
            let frame = self.run.block_on(async { tokio::time::timeout(Duration::from_secs(60), body.frame()).await }).context("nothing comes any more")?;
            b.extend_from_slice(frame.context("it broke off")??.data_ref().context("no data")?);
            let mut used = 0;
            // The place in the file, the length of what follows, and then that.
            while let Some((head, rest)) = b[used..].split_at_checked(12) {
                let (at, long) = (u64::from_le_bytes(head[..8].try_into()?), u32::from_le_bytes(head[8..].try_into()?) as usize);
                ensure!(long <= 2 * PIECE, "a piece is too long");
                let Some(piece) = rest.get(..long) else { break };
                used += 12 + long;
                match (at, from) {
                    (BEGIN, None) => {
                        let (base, p): (u64, Pos) = serde_json::from_slice(piece)?;
                        ensure!(base <= p.segment, "a copy whose log begins too late");
                        self.node.copied(base)?;
                        from = Some(p);
                    }
                    (END, Some(from)) => {
                        let (through, size): (Pos, u64) = serde_json::from_slice(piece)?;
                        f.set_len(size)?;
                        f.sync_all()?;
                        self.relabel(|l| *l = Label { from, through, ..Default::default() })?;
                        return Ok(got);
                    }
                    (at, Some(_)) => {
                        let piece = zstd::bulk::decompress(piece, PIECE)?;
                        got += piece.len() as u64;
                        ensure!(at < 1 << 46, "a piece has no place");
                        f.write_all_at(&piece, at)?;
                    }
                    _ => bail!("an answer that nobody understands"),
                }
            }
            b.drain(..used);
        }
    }
}

/// The file with the database, without what the last process left beside it.
fn bare(data: &Path) -> Result<File> {
    for beside in ["-wal", "-shm"] {
        let mut p = file(data).into_os_string();
        p.push(beside);
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(|| format!("removing {}", PathBuf::from(p).display())),
            _ => {}
        }
    }
    Ok(OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).open(file(data))?)
}
/// Puts the database right with the log, up to its end, while no server runs.
pub fn repair(data: &Path, from: Pos, end: Pos) -> Result<()> {
    let (f, mut log) = (bare(data)?, Changes::at(data, from));
    while log.next(end, |all| overwrite(&f, all))? {}
    Ok(f.sync_all()?)
}

pub const COPY: &str = "/-/copy";
const BEGIN: u64 = u64::MAX;
const END: u64 = u64::MAX - 1;

fn name(b: &[u8]) -> [u8; 16] {
    Sha256::digest(b)[..16].try_into().expect("16 of 32")
}

/// A body whose pieces come from another thread.
pub struct Pieces(pub tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>);
impl hyper::body::Body for Pieces {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<std::io::Result<hyper::body::Frame<Bytes>>>> {
        self.0.poll_recv(cx).map(|p| p.map(|p| p.map(hyper::body::Frame::data)))
    }
}

/// Hands the database to another node, except the pieces that it has already. The file may
/// change meanwhile. All of that is in the log from `from` on, which the other reads as well.
pub fn give(data: PathBuf, node: Arc<Node>, label: Arc<Mutex<Label>>, needs: Arc<AtomicU64>, have: Bytes) -> Body {
    // If any other descriptor of this file is closed, the system drops the locks that SQLite
    // has on it, in this whole process. So this one never is.
    static MAIN: OnceLock<File> = OnceLock::new();
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(8);
    let work = move || -> Result<()> {
        if MAIN.get().is_none() {
            let _ = MAIN.set(File::open(file(&data))?);
        }
        let f = MAIN.get().context("no database")?;
        let label = move || *label.lock().unwrap_or_else(|p| p.into_inner());
        // The changes begin at `from`. But events that are not in the database yet can be older, and
        // the other may have to take them in one day.
        let from = label().from;
        let base = needs.load(Ordering::Acquire).min(from.segment);
        ensure!(base > 0, "this node does not know yet what it needs itself");
        // The other asks for the log as soon as it hears this.
        node.send(Event::Hold(base, clock() + 20_000));
        let send = |at: u64, b: &[u8]| -> Result<()> {
            let m = [&at.to_le_bytes()[..], &(b.len() as u32).to_le_bytes(), b].concat();
            tx.blocking_send(Ok(m.into())).ok().context("the other node is gone")
        };
        send(BEGIN, &serde_json::to_vec(&(base, from))?)?;
        let (mut at, mut b, began) = (0, vec![0; PIECE], clock());
        loop {
            // It may grow while this goes on.
            let size = f.metadata()?.len();
            if at >= size {
                send(END, &serde_json::to_vec(&(label().through, size))?)?;
                return Ok(());
            }
            let n = PIECE.min((size - at) as usize);
            f.read_exact_at(&mut b[..n], at)?;
            let i = at as usize / PIECE * 16;
            if have.get(i..i + 16) != Some(&name(&b[..n])) {
                send(at, &zstd::bulk::compress(&b[..n], 1)?)?;
            }
            at += n as u64;
            // The disk is there for others, too: no more than 200 MB in a second.
            let early = (at / 200_000).saturating_sub(clock() - began);
            if early > 20 {
                std::thread::sleep(Duration::from_millis(early));
            }
        }
    };
    tokio::task::spawn_blocking(move || {
        if let Err(e) = work() {
            eprintln!("A copy of the database for another node ended early: {e:#}");
        }
    });
    Body::new(Pieces(rx))
}

/// Writes what changes in the database of the leader to the log.
struct Cutter<'a> {
    db: &'a Db,
    tap: Tap,
    /// Asks for checkpoints and writes the marks.
    own: Connection,
    /// Reads all the time, so that nobody begins the file beside the database anew before
    /// everything in it is in the log.
    pin: Connection,
    /// Where in the log the last change ended, as far as it is confirmed.
    last: Pos,
    /// No other checkpoint before the file has grown to this.
    due: u64,
    /// Nor because of the length of the log before this time.
    rest: u64,
    helper: Option<std::thread::JoinHandle<Result<()>>>,
}

impl<'a> Cutter<'a> {
    fn open(db: &'a Db, last: Pos) -> Result<Self> {
        let own = db.plain()?;
        let tap = Tap::at_end(db.plain()?, &file(&db.data))?;
        let c = Self { db, tap, pin: db.plain()?, own, last, due: CHECKPOINT, rest: 0, helper: None };
        c.mark()?;
        pin(&c.pin)?;
        Ok(c)
    }
    /// A small change, so that there is something to hold on to.
    fn mark(&self) -> Result<()> {
        crate::store::meta_set(&self.own, "cluster_mark", &serde_json::to_string(&(self.last, self.db.node.view.borrow().term))?)
    }

    /// Sends what changed since the last time, and says how many pages that was. `told` hears when a majority has it.
    fn cut(&mut self, told: Option<Told>) -> Result<usize> {
        let found = self.tap.look()?;
        let (n, mut i) = (found.at.len(), 0);
        let mut some = Vec::with_capacity(n.min(IN_RECORD));
        let mut told = told;
        for (page, frame) in &found.at {
            some.push((*page, self.tap.read(*frame)?));
            i += 1;
            if some.len() == IN_RECORD || i == n {
                let b = record(&pack(&some, found.size, i == n)?);
                some.clear();
                let last = if i == n { told.take() } else { None };
                self.db.node.append(b, true, move |r| if let Some(t) = last { t(r) });
            }
        }
        if let Some(t) = told {
            // Nothing new. But something that went out before may still be on its way.
            self.db.node.send(Event::Confirm(t));
        }
        Ok(n)
    }
    /// Sends everything and waits until a majority has it.
    fn settle(&mut self) -> Result<Pos> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.cut(Some(Box::new(move |r| drop(tx.send(r)))))?;
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(p)) => {
                self.last = p;
                Ok(p)
            }
            Ok(Err(e)) => bail!(e),
            Err(_) => bail!("no majority confirms anything"),
        }
    }

    fn run(mut self, confirms: Confirms, lead: impl FnOnce() -> Result<()>) -> Result<()> {
        lead()?;
        let (mut next, mut told) = (clock() + CUT, 0);
        loop {
            let first = match confirms.recv_timeout(Duration::from_millis(next.saturating_sub(clock()))) {
                Ok(t) => Some(t),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            };
            let all: Vec<Told> = first.into_iter().chain(confirms.try_iter().take(1000)).collect();
            let mut all = all;
            if clock() > told + 1000 {
                told = clock();
                self.db.tell(&self.own, self.last)?;
                // The database here is ahead of what is confirmed. If this node fell now, it would
                // read the events after the older place again, so until then they have to stay.
                let (part, needs, node) = (self.db.oldest(&self.own)?, self.db.needs.clone(), self.db.node.clone());
                all.push(Box::new(move |r| {
                    if r.is_ok() {
                        needs.store(part, Ordering::Release);
                        node.send(Event::Needs(part));
                    }
                }));
            }
            let told_all: Option<Told> = (!all.is_empty()).then(|| Box::new(move |r: Result<Pos, String>| all.into_iter().for_each(|t| t(r.clone()))) as Told);
            let pages = self.cut(told_all)? as u64;
            next = clock() + (pages / 4).clamp(CUT, CUT_MUCH);
            if let Err(e) = self.shrink() {
                // Somebody writes or reads for long, or no majority answers just now.
                eprintln!("The journal of the database could not be shortened yet: {e:#}");
                self.due = self.tap.seen() + CHECKPOINT / 4;
            }
        }
    }

    /// Copies the changes into the database file, which only ever gets what a majority has. The
    /// larger part goes while others write, and only for the rest they wait.
    fn shrink(&mut self) -> Result<()> {
        if let Some(h) = self.helper.take_if(|h| h.is_finished()) {
            h.join().map_err(|_| anyhow::anyhow!("an error in the program"))??;
            return self.finish();
        }
        let long = clock() > self.rest && self.db.node.writing.load(Ordering::Relaxed) > self.db.label().from.segment + PARTS;
        if self.helper.is_some() || self.tap.seen() < self.due && !long {
            return Ok(());
        }
        self.rest = clock() + 10_000;
        // From here on, a checkpoint can go as far as this place and no further.
        let new = self.db.plain()?;
        pin(&new)?;
        let through = self.settle()?;
        self.db.relabel(|l| l.through = through)?;
        self.pin = new;
        let c = self.db.plain()?;
        self.helper = Some(std::thread::spawn(move || checkpoint(&c).map(drop)));
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        // Nobody writes until this is over.
        let mut c = self.db.plain()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let through = self.settle()?;
        self.db.relabel(|l| l.through = through)?;
        self.pin.execute_batch("ROLLBACK")?;
        let whole = checkpoint(&self.own);
        if let Ok(true) = whole {
            self.db.relabel(|l| l.from = through)?;
        }
        drop(tx);
        let before = self.tap.seen();
        // This begins the file beside the database anew, if nobody reads from it.
        self.mark()?;
        pin(&self.pin)?;
        self.cut(None)?;
        let anew = self.tap.seen() < before;
        self.due = if anew { CHECKPOINT } else { self.tap.seen() + CHECKPOINT / 4 };
        whole.map(drop)
    }
}

fn pin(c: &Connection) -> Result<()> {
    c.execute_batch("BEGIN")?;
    Ok(c.query_row("SELECT COUNT(*) FROM meta WHERE key='cluster_mark'", [], |_| Ok(()))?)
}

