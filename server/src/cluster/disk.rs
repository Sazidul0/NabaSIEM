//! What a node keeps on its disk: who it is, how it voted, and the files of the log.
use super::core::{Kept, Mark, Member, Part, HEAD};
use crate::wal::{read_record, seg_path, segments, Pos, Read1};
use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::Arc;

/// Where all of this is. The folder belongs to a cluster if there is a state in it.
pub fn dir(data: &Path) -> PathBuf {
    data.join("cluster")
}
pub fn clustered(data: &Path) -> bool {
    dir(data).join(STATE).exists()
}
const STATE: &str = "state.json";
const LABEL: &str = "label.json";
/// There as long as the database makes sense for others, and different in each life of a server.
const WHOLE: &str = "whole";
/// 'cluster alone' has repaired the database. From then on the log would only take it back.
const LEAVING: &str = "leaving";

/// What a backup looks at before and after it reads the database: while a server starts, it
/// changes the file without asking SQLite.
pub fn whole(data: &Path) -> Option<Vec<u8>> {
    std::fs::read(dir(data).join(WHOLE)).ok().filter(|b| !b.is_empty())
}
pub fn set_whole(data: &Path, is: bool) -> Result<()> {
    if is { put(&dir(data).join(WHOLE), rand::random::<u64>().to_string().as_bytes()) } else { gone(data, WHOLE) }
}
pub fn leaving(data: &Path) -> bool {
    dir(data).join(LEAVING).exists()
}
pub fn set_leaving(data: &Path) -> Result<()> {
    put(&dir(data).join(LEAVING), b"1")
}
/// Removes one of these files, for good.
fn gone(data: &Path, name: &str) -> Result<()> {
    match std::fs::remove_file(dir(data).join(name)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e).with_context(|| format!("removing {name}")),
        Err(_) => Ok(()),
        Ok(()) => Ok(File::open(dir(data))?.sync_all()?),
    }
}
/// The folder belongs to a single server from now on. The state goes first, because it says
/// that there is a cluster. What stays after a crash means nothing without it.
pub fn leave(data: &Path) -> Result<()> {
    [STATE, LABEL, WHOLE, "flushed", "control.sock", LEAVING].iter().try_for_each(|f| gone(data, f))
}
/// Before a cluster begins here: nothing of an earlier one may count.
pub fn clean(data: &Path) -> Result<()> {
    [WHOLE, "flushed", LEAVING].iter().try_for_each(|f| gone(data, f))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    /// The number of the cluster. Without one it is new here and takes that of the others.
    pub cluster: Option<String>,
    pub disk: u64,
    pub kept: Kept,
}
impl State {
    pub fn new(cluster: Option<String>) -> Self {
        Self { cluster, disk: rand::random(), kept: Kept::default() }
    }
    pub fn load(data: &Path) -> Result<Option<Self>> {
        get(&dir(data).join(STATE))
    }
    pub fn save(&self, data: &Path) -> Result<()> {
        put(&dir(data).join(STATE), &serde_json::to_vec(self)?)
    }
}

/// What the database file is worth. Pages are only ever added to it in whole checkpoints, and a
/// crash in the middle of one leaves some old and some new. The log puts that right.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Label {
    /// It holds everything up to here, so the log has to be read from here on.
    pub from: Pos,
    /// Some pages may be newer. Only from here on it makes sense as a whole.
    pub through: Pos,
    /// It is a copy that is not finished.
    #[serde(default)]
    pub copying: bool,
    /// Here somebody found damage in the log.
    #[serde(default)]
    pub damaged: Option<Pos>,
}
impl Label {
    pub fn load(data: &Path) -> Result<Option<Self>> {
        get(&dir(data).join(LABEL))
    }
    pub fn save(&self, data: &Path) -> Result<()> {
        put(&dir(data).join(LABEL), &serde_json::to_vec(self)?)
    }
}

fn get<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map(Some).with_context(|| format!("{} is damaged", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}
/// All or nothing, also when the power fails. Only the service account may read it.
pub fn put(path: &Path, b: &[u8]) -> Result<()> {
    let dir = path.parent().context("no folder")?;
    std::fs::create_dir_all(dir)?;
    let new = path.with_extension("new");
    let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&new)?;
    f.write_all(b)?;
    f.sync_all()?;
    std::fs::rename(&new, path)?;
    File::open(dir)?.sync_all().with_context(|| format!("writing {}", path.display()))
}

/// The files of the log.
pub struct Files {
    pub dir: PathBuf,
    /// How far the log is safely on this disk, as far as the system was told. It tells a record
    /// that a crash tore, which nobody relies on, from one that the disk lost later.
    flushed: File,
}

/// The head of a part.
pub fn head(f: &mut File, n: u64) -> Result<Option<Part>> {
    let Read1::Record(b) = read_record(f)? else { return Ok(None) };
    let part = b.strip_prefix(&[HEAD]).and_then(|b| serde_json::from_slice::<Part>(b).ok());
    Ok(part.filter(|p| p.n == n))
}

impl Files {
    pub fn open(data: &Path) -> Result<Self> {
        let log = data.join("wal");
        std::fs::create_dir_all(&log)?;
        let flushed = OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).open(dir(data).join("flushed"))?;
        Ok(Self { dir: log, flushed })
    }
    /// Whether this node is the only member, as far as its log says.
    pub fn only(&self, me: Member) -> Result<bool> {
        let Some(n) = segments(&self.dir)?.last().copied() else { return Ok(false) };
        Ok(head(&mut File::open(seg_path(&self.dir, n))?, n)?.is_some_and(|p| p.members == [me]))
    }
    fn flushed(&self) -> Pos {
        let mut b = [0; 20];
        let whole = self.flushed.read_exact_at(&mut b, 0).is_ok() && crc32fast::hash(&b[..16]).to_le_bytes() == b[16..];
        if whole { Pos { segment: u64::from_le_bytes(b[..8].try_into().expect("8")), offset: u64::from_le_bytes(b[8..16].try_into().expect("8")) } } else { Pos::default() }
    }
    fn is_flushed(&self, p: Pos) -> std::io::Result<()> {
        let mut b = [p.segment.to_le_bytes(), p.offset.to_le_bytes()].concat();
        b.extend_from_slice(&crc32fast::hash(&b).to_le_bytes());
        self.flushed.write_all_at(&b, 0)
    }

    /// Reads which parts there are, and cuts off what is not whole. Everything that is cut off
    /// can be had again from the others. If this node had already told them that it is safe here,
    /// that comes back, too: until the node has caught up, its word counts for less. Without
    /// `repair` the files stay as they are.
    pub fn scan(&self, repair: bool, damaged: Option<Pos>, me_alone: impl Fn(&Part) -> bool) -> Result<(Vec<Part>, Option<Mark>)> {
        let told = self.flushed();
        let (mut parts, mut bad): (Vec<Part>, Option<Pos>) = (vec![], None);
        let all = segments(&self.dir)?;
        for (i, n) in all.iter().enumerate() {
            let mut f = OpenOptions::new().read(true).write(true).open(seg_path(&self.dir, *n))?;
            let len = f.metadata()?.len();
            let follows = |p: &Part| parts.last().is_none_or(|l: &Part| l.n + 1 == p.n && p.before == Some((l.term, l.len)));
            let Some(mut p) = head(&mut f, *n)?.filter(follows) else {
                bad = Some(Pos { segment: *n, offset: 0 });
                break;
            };
            p.len = len;
            if i + 1 == all.len() {
                // Only here a crash can have left half a record. Parts before are finished, and
                // the next one says how long they are.
                let mut good = p.head().len() as u64;
                while let Read1::Record(b) = read_record(&mut f)? {
                    good += 8 + b.len() as u64;
                }
                if good < len && !(me_alone(&p) && (Pos { segment: *n, offset: good }) < told) {
                    bad = Some(Pos { segment: *n, offset: good });
                    p.len = good;
                }
            }
            parts.push(p);
        }
        let mut lost = None;
        if let Some(at) = damaged.filter(|d| bad.is_none_or(|b| *d < b)) {
            parts.retain(|p| p.n < at.segment || p.n == at.segment && at.offset > 0);
            if let Some(p) = parts.last_mut().filter(|p| p.n == at.segment) {
                p.len = p.len.min(at.offset);
            }
            bad = Some(at);
        }
        if let Some(at) = bad {
            if at < told {
                eprintln!("The log is damaged in part {} at byte {}, although it was already safe up to part {} byte {}. The others have it, and it is fetched again", at.segment, at.offset, told.segment, told.offset);
                lost = Some(Mark { term: parts.last().map_or(0, |p| p.term), pos: told });
            }
            if repair {
                cut(&self.dir, at)?;
            }
        } else if parts.last().is_some_and(|p| p.end() < told) {
            lost = Some(Mark { term: parts.last().map_or(0, |p| p.term), pos: told });
        }
        Ok((parts, lost))
    }

    /// Writes what comes in, until nobody sends any more. One flush covers all that waits.
    /// `done` hears how far everything is safe, and after how many cuts that was.
    pub fn run(self, jobs: Receiver<Job>, done: impl Fn(Pos, u64)) {
        let end = |what: &str, e: std::io::Error| -> ! {
            // After a failed write nobody knows what of it reached the disk, and asking the
            // system again gives no honest answer. The others go on without this node.
            eprintln!("The log could not be {what}: {e}. This node ends, and starts again with what is on its disk");
            std::process::exit(1);
        };
        let (mut file, mut cuts): (Option<(u64, File)>, u64) = (None, 0);
        while let Ok(first) = jobs.recv() {
            let (mut next, mut upto) = (Some(first), None);
            while let Some(j) = next {
                match j {
                    Job::Cut(at) => {
                        cuts += 1;
                        (file, upto) = (None, None);
                        let _ = self.is_flushed(at.min(self.flushed()));
                        cut(&self.dir, at).unwrap_or_else(|e| end("cut", e));
                    }
                    Job::Write(at, data) => {
                        upto = Some(Pos { offset: at.offset + data.len() as u64, ..at });
                        self.write(&mut file, at, &data).unwrap_or_else(|e| end("written", e));
                    }
                    Job::Remove(old) => old.iter().for_each(|n| drop(std::fs::remove_file(seg_path(&self.dir, *n)))),
                }
                next = jobs.try_recv().ok();
            }
            if let (Some(p), Some((_, f))) = (upto, &file) {
                f.sync_data().unwrap_or_else(|e| end("written", e));
                let _ = self.is_flushed(p);
                done(p, cuts);
            }
        }
    }
    fn write(&self, file: &mut Option<(u64, File)>, at: Pos, data: &[u8]) -> std::io::Result<()> {
        if file.as_ref().is_none_or(|f| f.0 != at.segment) {
            if let Some((_, f)) = file.take() {
                // It is finished. A later part must never be there without it.
                f.sync_data()?;
            }
            let f = OpenOptions::new().create(true).truncate(at.offset == 0).read(true).write(true).mode(0o600).open(seg_path(&self.dir, at.segment))?;
            if at.offset == 0 {
                File::open(&self.dir)?.sync_all()?;
            }
            *file = Some((at.segment, f));
        }
        file.as_ref().expect("opened just now").1.write_all_at(data, at.offset)
    }
}

pub enum Job {
    /// Nothing from here on counts.
    Cut(Pos),
    Write(Pos, Arc<Vec<u8>>),
    Remove(Vec<u64>),
}

/// The newest goes first, so that a crash in between leaves no hole.
fn cut(dir: &Path, at: Pos) -> std::io::Result<()> {
    for n in segments(dir).map_err(std::io::Error::other)?.into_iter().rev().filter(|n| *n > at.segment || *n == at.segment && at.offset == 0) {
        std::fs::remove_file(seg_path(dir, n))?;
    }
    File::open(dir)?.sync_all()?;
    if at.offset > 0 {
        let f = OpenOptions::new().write(true).open(seg_path(dir, at.segment))?;
        f.set_len(at.offset)?;
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::record;

    fn files() -> (tempfile::TempDir, Files) {
        let d = tempfile::tempdir().unwrap();
        State::new(None).save(d.path()).unwrap();
        let f = Files::open(d.path()).unwrap();
        (d, f)
    }
    /// Two parts with three records each, and where each record ends.
    fn filled() -> (tempfile::TempDir, Vec<Pos>) {
        let (d, f) = files();
        let (tx, rx) = std::sync::mpsc::channel();
        let (mut before, mut ends) = (None, vec![]);
        for n in [5, 6] {
            let p = Part { n, term: n, members: vec![], before, len: 0 };
            let mut at = Pos { segment: n, offset: 0 };
            for b in [p.head(), record(b"{one"), record(b"{two"), record(b"{three")] {
                at.offset += b.len() as u64;
                tx.send(Job::Write(Pos { offset: at.offset - b.len() as u64, ..at }, Arc::new(b))).unwrap();
                ends.push(at);
            }
            before = Some((n, at.offset));
        }
        drop(tx);
        let last = std::cell::Cell::new(Pos::default());
        f.run(rx, |p, _| last.set(p));
        assert_eq!(last.get(), ends[7]);
        (d, ends)
    }
    fn found(d: &tempfile::TempDir) -> (Vec<Pos>, Option<Pos>) {
        let (parts, lost) = Files::open(d.path()).unwrap().scan(true, None, |_| false).unwrap();
        (parts.iter().map(Part::end).collect(), lost.map(|m| m.pos))
    }

    #[test]
    fn a_torn_record_is_cut_off_and_a_lost_one_is_remembered() {
        let (d, ends) = filled();
        assert_eq!(found(&d), (vec![ends[3], ends[7]], None));
        // Something more was on its way when the power failed. Nobody was told that it is safe.
        let path = seg_path(&d.path().join("wal"), 6);
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, [&whole[..], &record(b"{four")[..9]].concat()).unwrap();
        assert_eq!(found(&d), (vec![ends[3], ends[7]], None));
        assert_eq!(std::fs::read(&path).unwrap(), whole);
        // The disk loses what it had said was safe.
        let mut bad = whole.clone();
        bad[ends[5].offset as usize + 9] ^= 1;
        std::fs::write(&path, bad).unwrap();
        assert_eq!(found(&d), (vec![ends[3], ends[5]], Some(ends[7])));
    }

    #[test]
    fn parts_that_do_not_fit_together_are_not_used() {
        for (name, n, at) in [("shorter than the next one says", 5, 3), ("no head", 6, 3)] {
            let (d, ends) = filled();
            let path = seg_path(&d.path().join("wal"), n);
            let whole = std::fs::read(&path).unwrap();
            std::fs::write(&path, &whole[..if n == 5 { whole.len() - at } else { at }]).unwrap();
            let (parts, lost) = found(&d);
            assert_eq!((parts.len(), lost), (1, Some(ends[7])), "{name}");
            assert!(!seg_path(&d.path().join("wal"), 6).exists(), "{name}");
        }
    }

    #[test]
    fn damage_that_a_reader_found_is_cut_out_as_well() {
        let (d, ends) = filled();
        assert_eq!(Files::open(d.path()).unwrap().scan(false, Some(ends[1]), |_| false).unwrap().0[0].end(), ends[1]);
        assert_eq!(found(&d).0, [ends[3], ends[7]], "only looking changes nothing");
        let (parts, lost) = Files::open(d.path()).unwrap().scan(true, Some(ends[1]), |_| false).unwrap();
        assert_eq!((parts.len(), parts[0].end(), lost.unwrap().pos), (1, ends[1], ends[7]));
        assert_eq!(found(&d).0, [ends[1]]);
    }

    #[test]
    fn a_cut_takes_everything_behind_it() {
        let (d, ends) = filled();
        let f = Files::open(d.path()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Job::Cut(ends[1])).unwrap();
        tx.send(Job::Write(ends[1], Arc::new(record(b"{new")))).unwrap();
        drop(tx);
        f.run(rx, |_, cuts| assert_eq!(cuts, 1));
        let end = Pos { segment: 5, offset: ends[1].offset + 12 };
        assert_eq!(found(&d), (vec![end], None));
    }
}
