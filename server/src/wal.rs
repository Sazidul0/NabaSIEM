//! Write-ahead log. A sender gets its acknowledgement only after its batch is on
//! disk. One fsync covers every batch that is waiting, so this stays fast.
use crate::quota::Quota;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
/// About 1 GB of unprocessed events. Beyond this, senders are asked to wait.
const MAX_BACKLOG: u64 = 16;
pub const MAX_RECORD: usize = 32 * 1024 * 1024;
const AGAIN: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 250 });
/// Damaged parts are kept for people to look at, but not more of them than this.
const KEEP_DAMAGED: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Batch {
    pub tenant: String,
    pub batch_id: String,
    pub received: i64,
    pub sender: String,
    pub lines: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Pos {
    pub segment: u64,
    pub offset: u64,
}

type Job = (Vec<u8>, oneshot::Sender<Result<(), String>>);
/// The answer to whoever shall try again in a moment.
pub const BUSY: &str = "busy";

#[derive(Clone)]
pub struct Wal {
    tx: SyncSender<Job>,
    writing: Arc<AtomicU64>,
    /// The segment being processed. The pipeline keeps this up to date. On a node that does not
    /// lead, it comes from the database, and where nobody knows it, it lies far ahead.
    pub processed: Arc<AtomicU64>,
    /// How far the log is safely on disk. Nobody may read further, because what comes
    /// after it can still be taken back.
    pub safe: Arc<Mutex<Pos>>,
    room: Option<Arc<Room>>,
    /// What each sender handed in today. Whoever appends for others asks and counts.
    pub quota: Arc<Quota>,
}

/// Watches the free space. A full disk would stop the database, too, and with it approvals.
struct Room {
    dir: PathBuf,
    least: u64,
    last: Mutex<Option<(Instant, bool)>>,
}
impl Room {
    fn enough(&self) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, ok)) = last.filter(|l| l.0.elapsed() < Duration::from_secs(2)) {
            return ok;
        }
        let ok = free(&self.dir).is_none_or(|n| n >= self.least);
        if last.is_none_or(|l| l.1) && !ok {
            eprintln!("The disk that holds {} is almost full. No more events are taken in until {} MB are free (min_free_mb)", self.dir.display(), self.least >> 20);
        }
        *last = Some((Instant::now(), ok));
        ok
    }
}
#[cfg(unix)]
pub fn free(dir: &Path) -> Option<u64> {
    rustix::fs::statvfs(dir).ok().map(|s| s.f_bavail * s.f_frsize)
}
#[cfg(not(unix))]
pub fn free(_: &Path) -> Option<u64> {
    None
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    /// The queue is full. The sender should retry later.
    Busy,
    /// The disk is almost full. Senders keep their events until there is room again.
    NoSpace,
    /// Sending it again will not help. The sender must split it.
    TooLarge,
    Failed(String),
}

pub(crate) fn seg_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("{n:012}.wal"))
}

pub(crate) fn segments(dir: &Path) -> Result<Vec<u64>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let name = e?.file_name().to_string_lossy().into_owned();
        if let Some(n) = name.strip_suffix(".wal").and_then(|s| s.parse().ok()) {
            v.push(n);
        }
    }
    v.sort_unstable();
    Ok(v)
}

/// How something is written to the log: its length, its checksum, and then itself.
pub fn record(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 8);
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(b).to_le_bytes());
    out.extend_from_slice(b);
    out
}

pub(crate) enum Read1 {
    Record(Vec<u8>),
    End,
    Torn,
}

pub(crate) fn read_record(f: &mut File) -> Result<Read1> {
    let mut head = [0u8; 8];
    let mut got = 0;
    while got < 8 {
        match f.read(&mut head[got..]) {
            Ok(0) => return Ok(if got == 0 { Read1::End } else { Read1::Torn }),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_le_bytes(head[..4].try_into().unwrap()) as usize;
    let crc = u32::from_le_bytes(head[4..].try_into().unwrap());
    if len == 0 || len > MAX_RECORD {
        return Ok(Read1::Torn);
    }
    let mut buf = vec![0u8; len];
    match f.read_exact(&mut buf) {
        Ok(()) if crc32fast::hash(&buf) == crc => Ok(Read1::Record(buf)),
        Ok(()) => Ok(Read1::Torn),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(Read1::Torn),
        Err(e) => Err(e.into()),
    }
}

/// Reads a record again when it looks damaged. A disk or memory that was wrong once may be
/// right the next time, and what is given up here is gone for good.
fn surely(mut read: impl FnMut() -> Result<Read1>) -> Result<Read1> {
    let mut r = read();
    for _ in 0..3 {
        if matches!(r, Ok(Read1::Record(_) | Read1::End)) {
            break;
        }
        std::thread::sleep(AGAIN);
        r = read();
    }
    r
}

/// The start of the next whole record after a damaged one. Every record begins with the
/// same words, and inside a line they would be written differently.
fn next_good(f: &mut File, after: u64) -> Option<u64> {
    const START: &[u8] = b"{\"tenant\":";
    let (mut at, mut buf) = (after + 1, Vec::new());
    loop {
        f.seek(SeekFrom::Start(at)).ok()?;
        buf.clear();
        Read::by_ref(f).take(1 << 20).read_to_end(&mut buf).ok()?;
        for i in buf.windows(START.len()).enumerate().filter(|(_, w)| *w == START).map(|(i, _)| at + i as u64) {
            // Its length and checksum stand before it.
            let head = i.checked_sub(8).filter(|h| *h > after);
            if let Some(h) = head {
                f.seek(SeekFrom::Start(h)).ok()?;
                if matches!(read_record(f), Ok(Read1::Record(_))) {
                    return Some(h);
                }
            }
        }
        if buf.len() < 1 << 20 {
            return None;
        }
        at += (buf.len() - START.len()) as u64;
    }
}

fn new_segment(dir: &Path, mut n: u64) -> std::io::Result<(File, u64)> {
    loop {
        match OpenOptions::new().create_new(true).read(true).write(true).open(seg_path(dir, n)) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => n += 1,
            r => {
                let f = r?;
                // Windows records new names by itself, and does not open folders this way.
                #[cfg(unix)]
                File::open(dir)?.sync_all()?;
                return Ok((f, n));
            }
        }
    }
}

impl Wal {
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_after(dir, Pos::default())
    }

    /// Opens the log, cutting off a half-written record left by a crash. Such a record was
    /// never acknowledged, so its sender will retry it. `read` is how far the database says
    /// it has read. New events must come after that, also when the log was deleted or is older.
    pub fn open_after(dir: &Path, read: Pos) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let existing = segments(dir)?;
        let mut current = existing.last().copied().unwrap_or(1);
        let mut good = 0u64;
        let mut f = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(seg_path(dir, current))?;
        loop {
            match read_record(&mut f)? {
                Read1::Record(b) => good += 8 + b.len() as u64,
                Read1::End => break,
                Read1::Torn => match next_good(&mut f, good) {
                    // Damage in the middle. What comes after it is whole and was acknowledged.
                    Some(n) => {
                        good = n;
                        f.seek(SeekFrom::Start(n))?;
                    }
                    None => {
                        eprintln!("The last record of the log is incomplete and was cut off. This is normal after a crash, and its sender sends it again");
                        f.set_len(good)?;
                        f.sync_all()?;
                        break;
                    }
                },
            }
        }
        if read > (Pos { segment: current, offset: good }) {
            (f, current) = new_segment(dir, read.segment.max(current) + 1)?;
            good = 0;
        }
        f.seek(SeekFrom::Start(good))?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        let writing = Arc::new(AtomicU64::new(current));
        let processed = Arc::new(AtomicU64::new(existing.first().copied().unwrap_or(1).max(read.segment)));
        let safe = Arc::new(Mutex::new(Pos { segment: current, offset: good }));

        let (tx, rx) = sync_channel::<Job>(1024);
        let (dir, seg_now, known) = (dir.to_path_buf(), writing.clone(), safe.clone());
        std::thread::Builder::new().name("wal".into()).spawn(move || {
            let mut out = Some(f);
            while let Ok(first) = rx.recv() {
                let mut jobs = vec![first];
                while jobs.len() < 512 {
                    match rx.try_recv() {
                        Ok(j) => jobs.push(j),
                        Err(_) => break,
                    }
                }
                let mut at = *known.lock().unwrap();
                let res = (|| -> std::io::Result<()> {
                    if out.is_none() || at.offset >= SEGMENT_BYTES {
                        let (f, n) = new_segment(&dir, at.segment + 1)?;
                        (out, at) = (Some(f), Pos { segment: n, offset: 0 });
                        seg_now.store(n, Ordering::Relaxed);
                    }
                    let file = out.as_mut().expect("opened just now");
                    let mut buf = Vec::new();
                    for (b, _) in &jobs {
                        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
                        buf.extend_from_slice(&crc32fast::hash(b).to_le_bytes());
                        buf.extend_from_slice(b);
                    }
                    file.write_all(&buf)?;
                    file.sync_data()?;
                    *known.lock().unwrap() = Pos { offset: at.offset + buf.len() as u64, ..at };
                    Ok(())
                })();
                if let (Err(e), Some(f)) = (&res, out.take_if(|_| res.is_err())) {
                    // After a failed write nobody knows what of it reached the disk, and asking the
                    // system again gives no honest answer. So this file ends here, and the next
                    // batch begins a new one.
                    eprintln!("The log could not be written: {e}. The senders were told to try again");
                    let _ = f.set_len(at.offset);
                    let _ = f.sync_all();
                }
                let msg = res.map_err(|e| e.to_string());
                for (_, reply) in jobs {
                    let _ = reply.send(msg.clone());
                }
            }
        })?;
        Ok(Self { tx, writing, processed, safe, room: None, quota: Arc::new(Quota::new(0)) })
    }

    /// In a cluster the log belongs to the node, and other nodes have to confirm what is in it.
    /// `send` takes records and says later what became of them.
    pub fn elsewhere(safe: Arc<Mutex<Pos>>, writing: Arc<AtomicU64>, send: impl Fn(Vec<u8>, Box<dyn FnOnce(Result<(), String>) + Send>) + Send + 'static) -> Result<Self> {
        let (tx, rx) = sync_channel::<Job>(1024);
        std::thread::Builder::new().name("wal".into()).spawn(move || {
            while let Ok((first, reply)) = rx.recv() {
                let (mut b, mut all) = (record(&first), vec![reply]);
                while all.len() < 512 && b.len() < 4 << 20 {
                    let Ok((next, reply)) = rx.try_recv() else { break };
                    b.extend_from_slice(&record(&next));
                    all.push(reply);
                }
                send(b, Box::new(move |r| all.into_iter().for_each(|a| drop(a.send(r.clone())))));
            }
        })?;
        let processed = Arc::new(AtomicU64::new(u64::MAX));
        Ok(Self { tx, writing, processed, safe, room: None, quota: Arc::new(Quota::new(0)) })
    }

    pub fn limit_senders(mut self, gb_per_day: u64) -> Self {
        self.quota = Arc::new(Quota::new(gb_per_day));
        self
    }

    /// Takes nothing more in when less than this is free on the disk of the data folder.
    pub fn keep_free(mut self, dir: &Path, mb: u64) -> Self {
        self.room = (mb > 0).then(|| Arc::new(Room { dir: dir.into(), least: mb << 20, last: Default::default() }));
        self
    }
    /// Bytes on the disk that are never used.
    pub fn keeps_free(&self) -> u64 {
        self.room.as_ref().map_or(0, |r| r.least)
    }
    /// Whole segments that were received but are not stored yet.
    pub fn backlog_mb(&self) -> u64 {
        self.writing.load(Ordering::Relaxed).saturating_sub(self.processed.load(Ordering::Relaxed)) * (SEGMENT_BYTES >> 20)
    }
    pub fn has_room(&self) -> bool {
        self.room.as_ref().is_none_or(|r| r.enough())
    }

    /// Whether there is room for more at all.
    pub fn takes(&self) -> Result<(), AppendError> {
        let backlog = self.writing.load(Ordering::Relaxed).saturating_sub(self.processed.load(Ordering::Relaxed));
        if backlog > MAX_BACKLOG {
            return Err(AppendError::Busy);
        }
        if self.has_room() { Ok(()) } else { Err(AppendError::NoSpace) }
    }

    fn submit(&self, batch: &Batch) -> Result<oneshot::Receiver<Result<(), String>>, AppendError> {
        self.takes()?;
        let bytes = serde_json::to_vec(batch).map_err(|e| AppendError::Failed(e.to_string()))?;
        if bytes.len() > MAX_RECORD {
            return Err(AppendError::TooLarge);
        }
        let (otx, orx) = oneshot::channel();
        match self.tx.try_send((bytes, otx)) {
            Ok(()) => Ok(orx),
            Err(TrySendError::Full(_)) => Err(AppendError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(AppendError::Failed("log writer stopped".into())),
        }
    }

    pub async fn append(&self, batch: &Batch) -> Result<(), AppendError> {
        match self.submit(batch)?.await {
            Ok(r) => r.map_err(said),
            Err(_) => Err(AppendError::Failed("log writer stopped".into())),
        }
    }

    pub fn append_blocking(&self, batch: &Batch) -> Result<(), AppendError> {
        match self.submit(batch)?.blocking_recv() {
            Ok(r) => r.map_err(said),
            Err(_) => Err(AppendError::Failed("log writer stopped".into())),
        }
    }
}

fn said(why: String) -> AppendError {
    if why == BUSY { AppendError::Busy } else { AppendError::Failed(why) }
}

/// One server per data folder. Two would write into the same log.
pub fn only_one(data_dir: &Path) -> Result<File> {
    let path = data_dir.join("server.lock");
    #[cfg(unix)]
    if let Ok(db) = std::fs::metadata(data_dir.join("nabasiem.db")) {
        let owner = std::os::unix::fs::MetadataExt::uid(&db);
        if rustix::process::geteuid().is_root() && owner != 0 {
            bail!("{} belongs to the account with number {owner}. Run the server as that account, or it could not read its own files later", data_dir.display());
        }
    }
    let f = OpenOptions::new().create(true).truncate(false).write(true).open(&path).with_context(|| format!("opening {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => bail!("another NabaSIEM server already uses {}", data_dir.display()),
        // Some network drives cannot do this. The server works there as before.
        Err(e) => {
            eprintln!("{} cannot be locked ({e}). Make sure that only one server uses this folder", data_dir.display());
            Ok(f)
        }
    }
}

/// Reads the log from a saved position.
pub struct Reader {
    dir: PathBuf,
    pub pos: Pos,
    file: Option<File>,
    /// Shared with the writer in the same process, see there.
    pub safe: Option<Arc<Mutex<Pos>>>,
    /// What could not be read. People have to know.
    pub lost: Vec<String>,
    damaged: BTreeSet<u64>,
}

impl Reader {
    pub fn new(dir: &Path, pos: Pos) -> Self {
        Self { dir: dir.into(), pos, file: None, safe: None, lost: vec![], damaged: BTreeSet::new() }
    }

    /// Goes back to where it was, to read the same again.
    pub fn back(&mut self, pos: Pos) {
        (self.pos, self.file) = (pos, None);
    }

    /// Next batch and the position after it, or None when caught up. Damage costs what is
    /// damaged and nothing else: a server that stops for it would lose everything after it.
    pub fn next(&mut self) -> Result<Option<(Batch, Pos)>> {
        loop {
            let safe = self.safe.as_ref().map(|s| *s.lock().unwrap());
            if safe.is_some_and(|s| self.pos >= s) {
                return Ok(None);
            }
            if self.file.is_none() {
                let segs = segments(&self.dir)?;
                let Some(&first) = segs.iter().find(|s| **s >= self.pos.segment) else { return Ok(None) };
                if first != self.pos.segment {
                    if self.pos.segment != 0 {
                        self.lost.push(format!("Part {} of the log is gone. Reading goes on with part {first}", self.pos.segment));
                    }
                    self.pos = Pos { segment: first, offset: 0 };
                }
                let mut f = File::open(seg_path(&self.dir, first)).context("opening log segment")?;
                f.seek(SeekFrom::Start(self.pos.offset))?;
                self.file = Some(f);
            }
            let f = self.file.as_mut().unwrap();
            let from = self.pos.offset;
            let read = if safe.is_none() { read_record(f) } else {
                let mut first = true;
                surely(|| {
                    if !std::mem::take(&mut first) {
                        // From the disk itself, and not from what the system remembers of it.
                        #[cfg(target_os = "linux")]
                        let _ = rustix::fs::fadvise(&*f, from, None, rustix::fs::Advice::DontNeed);
                        f.seek(SeekFrom::Start(from))?;
                    }
                    read_record(f)
                })
            };
            // A disk that cannot read a place counts as damage there, too.
            let (read, why) = read.map_or_else(|e| (Read1::Torn, format!("cannot be read ({e:#})")), |r| (r, "is damaged".into()));
            if let Read1::Record(b) = &read {
                self.pos.offset += 8 + b.len() as u64;
                if b[0] != b'{' {
                    // Written by a cluster for its other nodes: who belongs to it, or pages of the database.
                    continue;
                }
                match serde_json::from_slice(b) {
                    Ok(batch) => return Ok(Some((batch, self.pos))),
                    Err(e) => self.lost.push(format!("A record of the log cannot be understood: {e}")),
                }
                continue;
            }
            let later = segments(&self.dir)?.into_iter().find(|s| *s > self.pos.segment);
            if matches!(read, Read1::End) {
                let Some(next) = later else { return Ok(None) };
                // The writer only opens a new segment after this one is complete,
                // but a record may have landed between our read and that check.
                if f.metadata()?.len() > self.pos.offset {
                    f.seek(SeekFrom::Start(self.pos.offset))?;
                    continue;
                }
                self.back(Pos { segment: next, offset: 0 });
                continue;
            }
            let at = self.pos;
            let next = next_good(f, at.offset);
            if let Some(n) = next {
                f.seek(SeekFrom::Start(n))?;
                self.pos.offset = n;
            } else if let Some(next) = later {
                self.back(Pos { segment: next, offset: 0 });
            } else if let Some(s) = safe {
                self.back(s);
            } else {
                // The writer may be halfway through this record. Look again later.
                f.seek(SeekFrom::Start(at.offset))?;
                return Ok(None);
            }
            self.damaged.insert(at.segment);
            self.lost.push(format!("Part {} of the log {why} at byte {}{}", at.segment, at.offset, next.map_or(". What came after it in this part is lost".into(), |n| format!(". {} bytes are lost", n - at.offset))));
        }
    }

    /// Deletes segments that are fully processed. Damaged ones get another name, because
    /// somebody may still get something out of them.
    pub fn prune(&mut self) -> Result<()> {
        if crate::backup::held(&self.dir) {
            return Ok(());
        }
        for s in segments(&self.dir)?.into_iter().filter(|s| *s < self.pos.segment) {
            let (from, kept) = (seg_path(&self.dir, s), seg_path(&self.dir, s).with_extension("damaged"));
            let room = || std::fs::read_dir(&self.dir).map_or(0, |d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "damaged")).count()) < KEEP_DAMAGED;
            if self.damaged.contains(&s) && room() {
                std::fs::rename(&from, &kept)?;
                self.lost.push(format!("The damaged part of the log was kept as {}. Delete it when nobody needs it", kept.display()));
            } else {
                std::fs::remove_file(&from)?;
            }
        }
        self.damaged.retain(|s| *s >= self.pos.segment);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(id: &str) -> Batch {
        Batch { tenant: "t".into(), batch_id: id.into(), received: 0, sender: "s".into(), lines: vec![format!("line of {id}, which says {{\"tenant\":\"x\"}}")] }
    }
    fn all(r: &mut Reader) -> String {
        std::iter::from_fn(|| r.next().unwrap()).map(|b| b.0.batch_id).collect::<Vec<_>>().join(" ")
    }
    fn with(w: &Wal, dir: &Path, pos: Pos) -> Reader {
        Reader { safe: Some(w.safe.clone()), ..Reader::new(dir, pos) }
    }

    #[test]
    fn damage_costs_one_record_and_not_those_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let (one, start) = (seg_path(dir.path(), 1), Pos::default());
        let w = Wal::open(dir.path()).unwrap();
        let mut ends = vec![0];
        for i in ["a", "b", "c", "d"] {
            w.append_blocking(&batch(i)).unwrap();
            ends.push(w.safe.lock().unwrap().offset as usize);
        }
        drop(w);
        let whole = std::fs::read(&one).unwrap();
        // One byte in every place of the second record: its length, its checksum, its text.
        for at in ends[1]..ends[2] {
            let mut bad = whole.clone();
            bad[at] ^= 0x55;
            std::fs::write(&one, &bad).unwrap();
            let w = Wal::open(dir.path()).unwrap();
            assert_eq!(std::fs::metadata(&one).unwrap().len(), whole.len() as u64, "nothing is cut off");
            let mut r = with(&w, dir.path(), start);
            assert_eq!((all(&mut r).as_str(), r.lost.len()), ("a c d", 1), "byte {at}: {:?}", r.lost);
        }
        // Half a record at the end was never acknowledged.
        std::fs::write(&one, &whole[..ends[4] - 3]).unwrap();
        let w = Wal::open(dir.path()).unwrap();
        w.append_blocking(&batch("e")).unwrap();
        let mut r = with(&w, dir.path(), start);
        assert_eq!((all(&mut r).as_str(), r.lost.len()), ("a b c e", 0));
    }

    #[test]
    fn what_was_wrong_only_for_a_moment_is_not_lost() {
        let good = |n: &mut u32, at: u32| -> Result<Read1> {
            *n += 1;
            match *n {
                n if n >= at => Ok(Read1::Record(vec![1])),
                1 => Err(anyhow::anyhow!("the disk is busy")),
                _ => Ok(Read1::Torn),
            }
        };
        for (at, ok) in [(1, true), (2, true), (4, true), (5, false)] {
            let mut n = 0;
            assert_eq!(matches!(surely(|| good(&mut n, at)), Ok(Read1::Record(_))), ok, "right at the {at}. time");
        }
    }

    #[test]
    fn a_damaged_part_is_kept_for_people() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wal::open(dir.path()).unwrap();
        w.append_blocking(&batch("a")).unwrap();
        w.append_blocking(&batch("b")).unwrap();
        let mut b = std::fs::read(seg_path(dir.path(), 1)).unwrap();
        b[20] ^= 1;
        for s in 1..8 {
            std::fs::write(seg_path(dir.path(), s), &b).unwrap();
        }
        std::fs::write(seg_path(dir.path(), 8), b"").unwrap();
        let mut r = with(&w, dir.path(), Pos { segment: 1, offset: 0 });
        r.safe = Some(Arc::new(Mutex::new(Pos { segment: 8, offset: 0 })));
        assert_eq!(all(&mut r), ["b"; 7].join(" "));
        r.prune().unwrap();
        let left = |x: &str| std::fs::read_dir(dir.path()).unwrap().filter(|e| e.as_ref().unwrap().path().extension().unwrap() == x).count();
        assert_eq!((left("damaged"), left("wal"), r.lost.len()), (KEEP_DAMAGED, 1, 7 + KEEP_DAMAGED), "{:?}", r.lost);
    }

    /// Someone deletes the folder of the log, or brings back an older copy of it or of the database.
    #[test]
    fn a_log_that_does_not_fit_the_database_goes_on() {
        let far = Pos { segment: 57, offset: 1_000 };
        for old in [None, Some(3), Some(57), Some(90)] {
            let dir = tempfile::tempdir().unwrap();
            if let Some(n) = old {
                new_segment(dir.path(), n).unwrap();
            }
            let w = Wal::open_after(dir.path(), far).unwrap();
            w.append_blocking(&batch("new")).unwrap();
            let mut r = with(&w, dir.path(), far);
            assert_eq!(all(&mut r), "new", "{old:?}");
            assert_eq!(r.lost.is_empty(), old == Some(57), "{old:?}: {:?}", r.lost);
            w.append_blocking(&batch("more")).unwrap();
            assert_eq!(all(&mut r), "more");
        }
    }

    #[test]
    fn nobody_reads_what_may_still_be_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wal::open(dir.path()).unwrap();
        w.append_blocking(&batch("a")).unwrap();
        let mut r = with(&w, dir.path(), Pos::default());
        assert_eq!(all(&mut r), "a");
        // Written, but the disk has not confirmed it.
        let mut f = OpenOptions::new().append(true).open(seg_path(dir.path(), 1)).unwrap();
        let b = serde_json::to_vec(&batch("not yet")).unwrap();
        f.write_all(&[&(b.len() as u32).to_le_bytes()[..], &crc32fast::hash(&b).to_le_bytes(), &b].concat()).unwrap();
        assert_eq!(all(&mut r), "");
        w.safe.lock().unwrap().offset = f.metadata().unwrap().len();
        assert_eq!(all(&mut r), "not yet");
    }

    #[test]
    fn senders_wait_when_processing_falls_far_behind() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wal::open(dir.path()).unwrap();
        let b = Batch { tenant: "t".into(), batch_id: "1".into(), received: 0, sender: "s".into(), lines: vec!["x".into()] };
        w.append_blocking(&b).unwrap();
        w.writing.store(MAX_BACKLOG + 2, Ordering::Relaxed);
        assert_eq!(w.append_blocking(&b), Err(AppendError::Busy));
        w.processed.store(2, Ordering::Relaxed);
        w.append_blocking(&b).unwrap();
        // A disk that is almost full.
        assert_eq!(w.clone().keep_free(dir.path(), 1 << 40).append_blocking(&b), Err(AppendError::NoSpace));
        w.keep_free(dir.path(), 1).append_blocking(&b).unwrap();
    }
}
