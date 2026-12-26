//! Batches wait on disk until the server confirms them. Each file holds the lines
//! and the read positions that follow them, written in one step. So whatever moment
//! the agent dies, no line is lost and none is read twice.
//!
//! The file with the highest number always holds the current positions. That is why
//! a confirmed batch is renamed to .done, and goes only when a newer file exists.
use crate::sys;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

const MAGIC: &[u8; 4] = b"NBS1";
const MAX_SET_ASIDE: u64 = 50 << 20;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Positions {
    pub files: Vec<crate::tail::FilePos>,
    pub journal: Option<crate::journal::JournalPos>,
    /// Windows event logs, by name. The place is a bookmark in the system's own format.
    #[serde(default)]
    pub event_logs: std::collections::BTreeMap<String, String>,
    /// Which start of the machine this belongs to.
    #[serde(default)]
    pub boot: String,
    /// When the agent last looked for new files, in ms.
    #[serde(default)]
    pub looked: i64,
    /// Patterns in use, to tell a newly configured file from a newly created one.
    pub patterns: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Head {
    pub id: String,
    pub lines: usize,
    pub positions: Positions,
}

struct Inner {
    /// Number and size of each batch not yet confirmed, oldest first.
    waiting: VecDeque<(u64, u64)>,
    newest: u64,
}

pub struct Spool {
    dir: PathBuf,
    agent_id: String,
    inner: Mutex<Inner>,
    changed: Condvar,
    _lock: File,
}

fn load(path: &Path) -> Result<(Head, Vec<u8>)> {
    let mut b = fs::read(path)?;
    ensure!(b.len() >= 40 && b.starts_with(MAGIC), "incomplete");
    let sum = b.split_off(b.len() - 32);
    ensure!(Sha256::digest(&b).as_slice() == sum, "damaged");
    let n = u32::from_le_bytes(b[4..8].try_into()?) as usize;
    let head = serde_json::from_slice(b.get(8..8 + n).context("damaged")?)?;
    Ok((head, b.split_off(8 + n)))
}

/// Somebody else may have deleted the file. Trying again for ever does not bring it back.
fn gone(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

impl Spool {
    /// Opens the folder. Returns the last positions, or None on the first start.
    pub fn open(dir: &Path) -> Result<(Self, Option<Positions>, Vec<String>)> {
        sys::private_dir(dir).with_context(|| format!("preparing the folder {}", dir.display()))?;
        let lock = sys::private_file().create(true).truncate(false).open(dir.join("lock"))?;
        if !sys::take_lock(&lock)? {
            bail!("another agent is already using {}", dir.display());
        }
        let id_file = dir.join("id");
        let agent_id = match fs::read_to_string(&id_file) {
            Ok(s) if s.len() == 32 => s,
            _ => {
                let s = sys::random_hex()?;
                sys::private_file().create(true).truncate(true).open(&id_file)?.write_all(s.as_bytes())?;
                s
            }
        };

        let mut found = Vec::new();
        for e in fs::read_dir(dir)? {
            let p = e?.path();
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("").to_string();
            match p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) {
                Some(n) if ext == "batch" || ext == "done" => found.push((n, ext == "batch", p)),
                Some(_) if ext == "tmp" => fs::remove_file(&p)?,
                _ => {}
            }
        }
        found.sort();
        let mut problems = Vec::new();
        let (mut waiting, mut positions, mut older, any) = (VecDeque::new(), None, None::<PathBuf>, !found.is_empty());
        let newest = found.last().map_or(0, |f| f.0);
        let spool = Self { dir: dir.into(), agent_id, inner: Mutex::new(Inner { waiting: VecDeque::new(), newest }), changed: Condvar::new(), _lock: lock };
        for (n, unsent, path) in found {
            match load(&path) {
                Ok((h, body)) => {
                    positions = Some(h.positions);
                    if unsent {
                        waiting.push_back((n, body.len() as u64));
                    }
                    // Superseded by this newer file.
                    if let Some(old) = older.replace(path).filter(|p| p.extension().is_some_and(|x| x == "done")) {
                        fs::remove_file(old)?;
                    }
                }
                Err(e) => {
                    problems.push(format!("A saved batch was unreadable ({e}) and was set aside. Its lines may be missing or repeated"));
                    spool.keep_aside(&format!("{n}.damaged"), &fs::read(&path).unwrap_or_default())?;
                    fs::remove_file(&path)?;
                }
            }
        }
        if any && positions.is_none() {
            problems.push("The saved read positions were unreadable. Reading continues at the end of each file".into());
        }
        spool.inner.lock().unwrap().waiting = waiting;
        Ok((spool, positions, problems))
    }

    fn path(&self, n: u64, ext: &str) -> PathBuf {
        self.dir.join(format!("{n:016}.{ext}"))
    }

    /// Saves a batch, or only the positions when there is no body.
    pub fn push(&self, body: Option<&[u8]>, lines: usize, positions: &Positions) -> io::Result<()> {
        let n = self.inner.lock().unwrap().newest + 1;
        let data = body.unwrap_or_default();
        // The content is part of the name. Two copies of one virtual machine then
        // never use the same name for different lines.
        let id = hex::encode(&Sha256::new().chain_update(&self.agent_id).chain_update(n.to_le_bytes()).chain_update(data).finalize()[..20]);
        let head = serde_json::to_vec(&Head { id, lines, positions: positions.clone() })?;
        let mut b = Vec::with_capacity(data.len() + head.len() + 40);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&(head.len() as u32).to_le_bytes());
        b.extend_from_slice(&head);
        b.extend_from_slice(data);
        let sum = Sha256::digest(&b);
        b.extend_from_slice(&sum);

        let tmp = self.path(n, "tmp");
        let saved = (|| {
            let mut f = sys::private_file().create(true).truncate(true).open(&tmp)?;
            f.write_all(&b)?;
            f.sync_data()
        })();
        if let Err(e) = saved {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let mut inner = self.inner.lock().unwrap();
        sys::rename_durably(&tmp, &self.path(n, if body.is_some() { "batch" } else { "done" }))?;
        let before = std::mem::replace(&mut inner.newest, n);
        let _ = fs::remove_file(self.path(before, "done"));
        if body.is_some() {
            inner.waiting.push_back((n, data.len() as u64));
            self.changed.notify_all();
        }
        Ok(())
    }

    /// The oldest unconfirmed batch. An unreadable one is set aside and skipped.
    pub fn oldest(&self) -> Option<(u64, Result<(Head, Vec<u8>)>)> {
        let n = self.inner.lock().unwrap().waiting.front()?.0;
        Some((n, load(&self.path(n, "batch"))))
    }

    /// The server has this batch.
    pub fn confirm(&self, n: u64) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.newest == n {
            gone(fs::rename(self.path(n, "batch"), self.path(n, "done")))?;
        } else {
            gone(fs::remove_file(self.path(n, "batch")))?;
        }
        inner.waiting.retain(|w| w.0 != n);
        Ok(())
    }

    /// Moves a batch that cannot be read out of the way. Whatever happens to the file, the
    /// next one gets its turn.
    pub fn skip(&self, n: u64) -> io::Result<()> {
        let (batch, mut inner) = (self.path(n, "batch"), self.inner.lock().unwrap());
        inner.waiting.retain(|w| w.0 != n);
        // The newest also holds the places up to which the logs were read. The next one saved replaces it.
        sys::private_dir(&self.aside_dir())?;
        gone(fs::rename(&batch, self.aside_dir().join(format!("{n}.damaged"))))
    }

    /// Keeps something that cannot be sent, for a person to look at.
    pub fn keep_aside(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let dir = self.dir.join("refused");
        sys::private_dir(&dir)?;
        sys::private_file().create(true).truncate(true).open(dir.join(name))?.write_all(data)?;
        let mut all: Vec<_> = fs::read_dir(&dir)?.filter_map(|e| e.ok().and_then(|e| Some((e.metadata().ok()?, e.path())))).collect();
        all.sort_by_key(|(m, _)| std::cmp::Reverse(m.modified().ok()));
        let mut total = 0;
        for (m, p) in all {
            total += m.len();
            if total > MAX_SET_ASIDE {
                fs::remove_file(p)?;
            }
        }
        Ok(())
    }
    pub fn aside_dir(&self) -> PathBuf {
        self.dir.join("refused")
    }

    pub fn waiting(&self) -> (u64, u64) {
        let i = self.inner.lock().unwrap();
        (i.waiting.len() as u64, i.waiting.iter().map(|w| w.1).sum())
    }
    pub fn wait(&self, max: Duration) {
        let i = self.inner.lock().unwrap();
        if i.waiting.is_empty() {
            let _ = self.changed.wait_timeout(i, max);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(mark: &str) -> Positions {
        Positions { patterns: vec![mark.into()], ..Default::default() }
    }
    fn reopen(d: &Path) -> (Spool, Option<String>, usize) {
        let (s, p, problems) = Spool::open(d).unwrap();
        (s, p.map(|p| p.patterns[0].clone()), problems.len())
    }

    #[test]
    fn positions_and_batches_survive_every_order_of_events() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("state");
        let (s, p, _) = reopen(&d);
        assert!(p.is_none());
        s.push(None, 0, &at("start")).unwrap();
        assert!(Spool::open(&d).is_err(), "two agents must not share a folder");
        drop(s);
        let (s, p, _) = reopen(&d);
        assert_eq!((p.as_deref(), s.waiting().0), (Some("start"), 0));
        s.push(Some(b"one"), 1, &at("p1")).unwrap();
        s.push(Some(b"two"), 1, &at("p2")).unwrap();
        let first = s.oldest().unwrap();
        let id = first.1.unwrap().0.id;
        drop(s);
        let (s, p, _) = reopen(&d);
        assert_eq!((p.as_deref(), s.waiting()), (Some("p2"), (2, 6)));
        assert_eq!(s.oldest().unwrap().1.unwrap().0.id, id, "a resend keeps its name");
        s.confirm(first.0).unwrap();
        s.confirm(s.oldest().unwrap().0).unwrap();
        drop(s);
        let (s, p, _) = reopen(&d);
        assert_eq!((p.as_deref(), s.waiting().0), (Some("p2"), 0), "positions outlive the last batch");
        s.push(Some(b"three"), 1, &at("p3")).unwrap();
        assert_eq!(fs::read_dir(&d).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some()).count(), 1);
    }

    #[test]
    fn damage_is_noticed_and_never_stops_the_agent() {
        let t = tempfile::tempdir().unwrap();
        let (s, ..) = reopen(t.path());
        s.push(Some(b"good"), 1, &at("p1")).unwrap();
        s.push(Some(b"torn"), 1, &at("p2")).unwrap();
        let bad = s.path(2, "batch");
        drop(s);
        let mut b = fs::read(&bad).unwrap();
        b.truncate(b.len() / 2);
        fs::write(&bad, b).unwrap();
        fs::write(t.path().join("0000000000000003.tmp"), "x").unwrap();
        let (s, p, problems) = reopen(t.path());
        assert_eq!((p.as_deref(), s.waiting().0, problems), (Some("p1"), 1, 1), "back to the last good position");
        assert!(s.aside_dir().join("2.damaged").exists());
        s.push(Some(b"next"), 1, &at("p3")).unwrap();
        assert!(s.path(3, "batch").exists());
    }

    #[test]
    fn a_batch_that_is_gone_or_damaged_does_not_hold_up_the_next() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("state");
        let (s, ..) = reopen(&d);
        for part in [b"one", b"two", b"six"] {
            s.push(Some(part), 1, &at("p")).unwrap();
        }
        fs::remove_file(s.path(1, "batch")).unwrap();
        let (n, r) = s.oldest().unwrap();
        assert!(n == 1 && r.is_err());
        s.skip(n).unwrap();
        fs::write(s.path(2, "batch"), "damaged").unwrap();
        let (n, r) = s.oldest().unwrap();
        assert!(n == 2 && r.is_err());
        s.skip(n).unwrap();
        assert_eq!(fs::read(s.aside_dir().join("2.damaged")).unwrap(), b"damaged", "a person can still look at it");
        let (n, r) = s.oldest().unwrap();
        assert_eq!((n, r.unwrap().1), (3, b"six".to_vec()));
        fs::remove_file(s.path(3, "batch")).unwrap();
        s.confirm(n).unwrap();
        assert!(s.oldest().is_none());
    }
}
