//! The database as pages: what changed on the leader, and how the others take it over.
//!
//! SQLite writes each change to a file beside the database first (`-wal`), as whole pages.
//! `Tap` reads that file, so it sees the work of every connection and of every other program,
//! and nothing else in the server has to know about the cluster. Of a page that changed ten
//! times since the last look, only the newest version goes out.
use anyhow::{ensure, Context, Result};
use rusqlite::config::DbConfig;
use rusqlite::{params, Connection, TransactionBehavior};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub const PAGE: usize = 4096;
const HEAD: u64 = 32;
const FRAME: usize = 24 + PAGE;
/// Frames read from the disk at once.
const AT_ONCE: usize = 256;

fn be(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

/// The sum that SQLite keeps over its file. Each frame continues the one before, so a frame
/// that is only half there, or left over from earlier, never fits.
fn sum(big: bool, b: &[u8], mut s: (u32, u32)) -> (u32, u32) {
    let word = |w: &[u8]| {
        let w: [u8; 4] = w.try_into().expect("four bytes");
        if big { u32::from_be_bytes(w) } else { u32::from_le_bytes(w) }
    };
    for two in b.chunks_exact(8) {
        s.0 = s.0.wrapping_add(word(&two[..4])).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(word(&two[4..])).wrapping_add(s.0);
    }
    s
}

/// Fills as much of the buffer as the file has.
fn read_at(f: &File, mut b: &mut [u8], mut at: u64) -> std::io::Result<usize> {
    let mut got = 0;
    while !b.is_empty() {
        match f.read_at(b, at) {
            Ok(0) => break,
            Ok(n) => {
                (got, at) = (got + n, at + n as u64);
                b = &mut b[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// Where each page that changed has its newest version.
#[derive(Debug, Default, PartialEq)]
pub struct Found {
    /// How many pages the database has now.
    pub size: u32,
    /// The number of the page, and of the frame it is in.
    pub at: BTreeMap<u32, u64>,
}

/// Reads what SQLite wrote, as far as it is committed.
pub struct Tap {
    /// Only to ask SQLite how far its file counts. What a program wrote that was killed in the
    /// middle of a commit looks right, and is overwritten by whoever comes next.
    db: Connection,
    path: PathBuf,
    file: Option<File>,
    /// How often the file began anew, and two numbers that change each time.
    seq: u32,
    salt: [u32; 2],
    big: bool,
    sum: (u32, u32),
    /// The first frame that was not looked at yet.
    next: u64,
}

/// How many frames the file has, and how many of them are in the database.
pub fn frames(db: &Connection) -> Result<(u64, u64)> {
    let (n, done): (i64, i64) = db.query_row("PRAGMA wal_checkpoint(NOOP)", [], |r| Ok((r.get(1)?, r.get(2)?)))?;
    Ok((n.max(0) as u64, done.max(0) as u64))
}
/// Copies what is in the file into the database, as far as readers allow. True = all of it.
pub fn checkpoint(db: &Connection) -> Result<bool> {
    // It says that nobody was in the way even when somebody was. Only the numbers are honest.
    let (n, done): (i64, i64) = db.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| Ok((r.get(1)?, r.get(2)?)))?;
    Ok(n == done)
}

impl Tap {
    /// Begins behind everything that is in the file now.
    pub fn at_end(db: Connection, path: &Path) -> Result<Self> {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let mut t = Self { db, path: wal.into(), file: None, seq: 0, salt: [0; 2], big: false, sum: (0, 0), next: 0 };
        let (n, _) = frames(&t.db)?;
        if t.begin()? && n > 0 {
            let mut head = [0; 24];
            t.file.as_ref().context("no file")?.read_exact_at(&mut head, HEAD + (n - 1) * FRAME as u64)?;
            ensure!([be(&head, 8), be(&head, 12)] == t.salt, "the file of changes beside the database is not the one that SQLite uses");
            (t.next, t.sum) = (n, (be(&head, 16), be(&head, 20)));
        }
        Ok(t)
    }
    /// How many frames it has seen since the file began.
    pub fn seen(&self) -> u64 {
        self.next
    }

    /// Reads the beginning of the file. False = there is nothing in it.
    fn begin(&mut self) -> Result<bool> {
        if self.file.is_none() {
            match File::open(&self.path) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
                f => self.file = Some(f.with_context(|| format!("opening {}", self.path.display()))?),
            }
        }
        let f = self.file.as_ref().expect("opened just now");
        let mut head = [0; HEAD as usize];
        if read_at(f, &mut head, 0)? < head.len() {
            return Ok(false);
        }
        let (seq, salt) = (be(&head, 12), [be(&head, 16), be(&head, 20)]);
        if (seq, salt) != (self.seq, self.salt) {
            // SQLite began the file anew. The nodes only stay the same if that happened once, and
            // everything before was seen: `Cutter::finish` makes sure of it.
            let first = self.salt == [0; 2];
            ensure!(first || seq == self.seq.wrapping_add(1) && salt[0] == self.salt[0].wrapping_add(1), "another program changed the database behind the back of the cluster");
            let big = match be(&head, 0) {
                0x377f0682 => false,
                0x377f0683 => true,
                _ => return Ok(false),
            };
            let own = sum(big, &head[..24], (0, 0));
            if own != (be(&head, 24), be(&head, 28)) {
                return Ok(false);
            }
            ensure!(be(&head, 8) as usize == PAGE, "the pages of the database have {} bytes, and a cluster needs {PAGE}", be(&head, 8));
            (self.seq, self.salt, self.big, self.sum, self.next) = (seq, salt, big, own, 0);
        }
        Ok(true)
    }

    /// What was changed and committed since the last look.
    pub fn look(&mut self) -> Result<Found> {
        let (end, _) = frames(&self.db)?;
        let mut found = Found::default();
        if end == 0 || !self.begin()? {
            return Ok(found);
        }
        ensure!(end >= self.next, "the file of changes beside the database became shorter");
        let f = self.file.as_ref().context("no file")?;
        let mut buf = vec![0; FRAME * AT_ONCE.min((end - self.next) as usize)];
        while self.next < end {
            let n = AT_ONCE.min((end - self.next) as usize);
            let b = &mut buf[..n * FRAME];
            f.read_exact_at(b, HEAD + self.next * FRAME as u64)?;
            for frame in b.chunks_exact(FRAME) {
                let s = sum(self.big, &frame[24..], sum(self.big, &frame[..8], self.sum));
                ensure!([be(frame, 8), be(frame, 12)] == self.salt && s == (be(frame, 16), be(frame, 20)), "the file of changes beside the database is damaged at place {}", self.next);
                found.at.insert(be(frame, 0), self.next);
                // Only the last frame of a change names the size.
                found.size = be(frame, 4);
                (self.next, self.sum) = (self.next + 1, s);
            }
        }
        ensure!(found.size > 0 || found.at.is_empty(), "the last change in the file beside the database has no end");
        found.at.split_off(&found.size.saturating_add(1));
        Ok(found)
    }
    pub fn read(&self, frame: u64) -> Result<Vec<u8>> {
        let mut b = vec![0; PAGE];
        self.file.as_ref().context("no file")?.read_exact_at(&mut b, HEAD + frame * FRAME as u64 + 24)?;
        Ok(b)
    }
}

/// How a record with pages begins.
pub const PAGES: &[u8] = b"Pages";
/// Pages in one record. More would only need more memory at once.
pub const IN_RECORD: usize = 2048;
/// What stands before the compressed pages: the word, whether this is the last record of a
/// change, the size of the database after it, and how many pages these are.
pub const PAGES_HEAD: usize = 5 + 1 + 4 + 4;

pub fn pack(pages: &[(u32, Vec<u8>)], size: u32, last: bool) -> Result<Vec<u8>> {
    ensure!(pages.len() <= IN_RECORD, "too many pages for one record");
    let mut raw = Vec::with_capacity(pages.len() * (PAGE + 4));
    pages.iter().for_each(|p| raw.extend_from_slice(&p.0.to_le_bytes()));
    pages.iter().for_each(|p| raw.extend_from_slice(&p.1));
    let mut out = Vec::with_capacity(PAGES_HEAD + raw.len() / 3);
    out.extend_from_slice(PAGES);
    out.push(last as u8);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(pages.len() as u32).to_le_bytes());
    out.extend_from_slice(&zstd::bulk::compress(&raw, 1)?);
    Ok(out)
}
/// Whether the change ends with this record, and the size of the database then.
pub fn peek(b: &[u8]) -> Option<(bool, u32)> {
    let b = b.strip_prefix(PAGES)?.get(..9)?;
    Some((b[0] == 1, u32::from_le_bytes(b[1..5].try_into().ok()?)))
}
pub fn unpack(b: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    peek(b).context("this is no record with pages")?;
    let n = u32::from_le_bytes(b[10..14].try_into()?) as usize;
    ensure!(n <= IN_RECORD, "a record claims to hold {n} pages");
    let raw = zstd::bulk::decompress(&b[PAGES_HEAD..], n * (PAGE + 4))?;
    ensure!(raw.len() == n * (PAGE + 4), "a record with pages has the wrong length");
    let (names, all) = raw.split_at(n * 4);
    Ok(names.chunks_exact(4).zip(all.chunks_exact(PAGE)).map(|(n, p)| (u32::from_le_bytes(n.try_into().expect("four bytes")), p.to_vec())).collect())
}

/// Takes pages over while others read the database. They see all of a change or nothing of it.
pub struct Applier {
    c: Connection,
    size: u32,
}
impl Applier {
    pub fn open(db: &Path) -> Result<Self> {
        // The database must not be the main one of this connection. Otherwise SQLite reads the
        // list of the tables again in the middle of the change, when it is only half there. For
        // the same reason nothing else is ever asked here.
        let c = Connection::open_in_memory()?;
        c.busy_timeout(std::time::Duration::from_secs(15))?;
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        c.execute("ATTACH ?1 AS copy", [db.to_str().context("the name of the data folder is not plain text")?])?;
        c.pragma_update(None, "wal_autocheckpoint", 0)?;
        c.pragma_update(Some("copy"), "synchronous", "NORMAL")?;
        c.pragma_update(None, "writable_schema", "ON")?;
        Ok(Self { c, size: u32::MAX })
    }
    /// `records` gives the packed pages of one change, one after the other.
    pub fn apply(&mut self, records: impl Iterator<Item = Result<Vec<u8>>>) -> Result<()> {
        let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut size = 0;
        {
            let mut put = tx.prepare_cached("INSERT INTO sqlite_dbpage(pgno,data,schema) VALUES(?1,?2,'copy')")?;
            for r in records {
                let r = r?;
                size = peek(&r).context("this is no record with pages")?.1;
                for (n, page) in unpack(&r)? {
                    put.execute(params![n, page])?;
                }
            }
            if size == 0 {
                return Ok(());
            }
            if size < self.size {
                // Must be the last thing that is written, or SQLite forgets it.
                put.execute(params![size + 1, None::<Vec<u8>>])?;
            }
        }
        tx.commit()?;
        self.size = size;
        Ok(())
    }
}

/// Writes pages into a file that nobody has open as a database.
pub fn overwrite(f: &File, records: impl Iterator<Item = Result<Vec<u8>>>) -> Result<()> {
    let mut size = 0;
    for r in records {
        let r = r?;
        size = peek(&r).context("this is no record with pages")?.1;
        for (n, page) in unpack(&r)? {
            ensure!(n > 0, "there is no page 0");
            f.write_all_at(&page, (n as u64 - 1) * PAGE as u64)?;
        }
    }
    if size > 0 {
        f.set_len(size as u64 * PAGE as u64)?;
    }
    Ok(())
}

/// Whether the build of SQLite in here can write pages.
pub fn can() -> bool {
    Connection::open_in_memory().and_then(|c| c.query_row("SELECT COUNT(*) FROM sqlite_dbpage", [], |r| r.get::<_, i64>(0))).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(dir: &Path, name: &str) -> (PathBuf, Connection) {
        let path = dir.join(name);
        let c = Connection::open(&path).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        (path, c)
    }
    fn records(tap: &mut Tap, each: usize) -> Vec<Vec<u8>> {
        let found = tap.look().unwrap();
        let pages: Vec<_> = found.at.iter().map(|(n, at)| (*n, tap.read(*at).unwrap())).collect();
        let n = pages.chunks(each).len();
        pages.chunks(each).enumerate().map(|(i, p)| pack(p, found.size, i + 1 == n).unwrap()).collect()
    }
    /// The whole database, without the two places where SQLite counts its own changes.
    fn image(c: &Connection) -> Vec<Vec<u8>> {
        let mut all: Vec<Vec<u8>> = c.prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        all[0][24..28].fill(0);
        all[0][92..100].fill(0);
        all
    }

    #[test]
    fn a_look_finds_the_newest_version_of_what_was_committed() {
        let d = tempfile::tempdir().unwrap();
        let (path, mut c) = db(d.path(), "t.db");
        c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT)").unwrap();
        let mut tap = Tap::at_end(Connection::open(&path).unwrap(), &path).unwrap();
        assert_eq!(tap.look().unwrap(), Found::default(), "it begins at the end");
        for i in 0..50 {
            c.execute("INSERT INTO t(x) VALUES(?1)", [format!("row {i}")]).unwrap();
        }
        let f = tap.look().unwrap();
        assert_eq!(f.at.len(), 1, "fifty changes of one page are one page");
        assert!(tap.read(*f.at.values().next().unwrap()).unwrap().windows(6).any(|w| w == b"row 49"));
        // A large change spills into the file before it is committed.
        c.pragma_update(None, "cache_size", 10).unwrap();
        let tx = c.transaction().unwrap();
        for i in 0..2000 {
            tx.execute("INSERT INTO t(x) VALUES(?1)", [format!("{i} {}", "y".repeat(200))]).unwrap();
        }
        assert_eq!(tap.look().unwrap(), Found::default(), "not committed yet");
        tx.rollback().unwrap();
        c.execute("INSERT INTO t(x) VALUES('after')", []).unwrap();
        assert_eq!(tap.look().unwrap().at.len(), 1, "what was taken back never shows");
    }

    #[test]
    fn a_file_that_began_anew_twice_is_noticed() {
        let d = tempfile::tempdir().unwrap();
        let (path, c) = db(d.path(), "t.db");
        c.execute_batch("CREATE TABLE t(x)").unwrap();
        let mut tap = Tap::at_end(Connection::open(&path).unwrap(), &path).unwrap();
        for good in [true, false] {
            for _ in 0..if good { 1 } else { 2 } {
                assert!(checkpoint(&c).unwrap());
                c.execute("INSERT INTO t VALUES(1)", []).unwrap();
            }
            assert_eq!(tap.look().is_ok(), good);
        }
    }

    /// The same work for a follower that others read, and for one that begins from a file.
    #[test]
    fn a_copy_is_the_same_page_by_page() {
        let d = tempfile::tempdir().unwrap();
        let (path, mut c) = db(d.path(), "a.db");
        c.pragma_update(None, "auto_vacuum", "INCREMENTAL").unwrap();
        c.execute_batch("VACUUM; CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT); CREATE INDEX i ON t(x)").unwrap();
        assert!(checkpoint(&c).unwrap());
        let (live, cold) = (d.path().join("live.db"), d.path().join("cold.db"));
        std::fs::copy(&path, &live).unwrap();
        std::fs::copy(&path, &cold).unwrap();
        let mut tap = Tap::at_end(Connection::open(&path).unwrap(), &path).unwrap();
        let mut to = Applier::open(&live).unwrap();
        let reader = Connection::open(&live).unwrap();
        let mut log = vec![];
        for round in 0..30i64 {
            let tx = c.transaction().unwrap();
            for i in 0..round * 20 {
                tx.execute("INSERT INTO t(x) VALUES(?1)", [format!("{round} {i} {}", "z".repeat(i as usize % 700))]).unwrap();
            }
            if round % 7 == 6 {
                tx.execute_batch(&format!("DELETE FROM t WHERE id%3>0; PRAGMA incremental_vacuum; CREATE TABLE t{round}(x)")).unwrap();
            }
            tx.commit().unwrap();
            let some = records(&mut tap, 7);
            to.apply(some.iter().cloned().map(Ok)).unwrap();
            log.push(some);
            assert_eq!(reader.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok");
            let count = |c: &Connection| c.query_row("SELECT COUNT(*),COALESCE(SUM(LENGTH(x)),0) FROM t", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).unwrap();
            assert_eq!(count(&reader), count(&c), "round {round}");
        }
        assert!(image(&reader) == image(&c));
        // Doing some of it twice changes nothing, as after a crash.
        let f = File::options().write(true).open(&cold).unwrap();
        for some in log[..20].iter().chain(&log[5..]) {
            overwrite(&f, some.iter().cloned().map(Ok)).unwrap();
        }
        assert!(image(&Connection::open(&cold).unwrap()) == image(&c));
    }

    #[test]
    fn what_is_no_record_with_pages_is_refused() {
        let good = pack(&[(1, vec![7; PAGE]), (9, vec![8; PAGE])], 9, true).unwrap();
        assert_eq!((peek(&good), unpack(&good).unwrap().len()), (Some((true, 9)), 2));
        let mut many = good.clone();
        many[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut fewer = good.clone();
        fewer[10] = 1;
        for bad in [&many[..], &fewer, &good[..PAGES_HEAD], &good[..3], b"", b"{\"tenant\":1}", &good[..good.len() - 1]] {
            assert!(unpack(bad).is_err());
        }
        assert!(can());
    }
}
