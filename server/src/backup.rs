//! Copies of everything the server knows, made while it runs.
//!
//! A backup is a folder that stands for one moment. The log keeps its old parts while the
//! database is copied, so events that had arrived but were not stored yet are in it, too.
//! Evidence never changes, so it takes room only once however many backups hold it.
//! With a key, each file is encrypted before it leaves the data folder (`seal.rs`).
use crate::config::Config;
use crate::model::now_ms;
use crate::pipeline::Stats;
use crate::seal::{self, Key};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

const LIST: &str = "backup.json";
/// The list of a backup that is encrypted.
const SEALED: &str = "backup.sealed";
/// The database on its way into an encrypted backup. It must not be readable on the other disk, not even for a moment.
const COPY: &str = "backup.tmp";
const PREFIX: &str = "nabasiem-";
const HOUR_MS: i64 = 3_600_000;
/// While this file is there, the log deletes nothing. One left behind by a crash counts for some hours only.
const HOLD: &str = "hold";

pub fn held(wal: &Path) -> bool {
    fs::metadata(wal.join(HOLD)).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|t| t < Duration::from_secs(6 * 3600)))
}
struct Hold(PathBuf);
impl Drop for Hold {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Serialize, Deserialize)]
struct Item {
    path: String,
    size: u64,
    sha256: String,
}
#[derive(Serialize, Deserialize)]
struct List {
    version: String,
    made: i64,
    files: Vec<Item>,
}

fn private_dir(d: &Path) -> std::io::Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.recursive(true).create(d)
}
fn private_file(p: &Path) -> std::io::Result<File> {
    let mut o = File::options();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.write(true).create_new(true).open(p)
}
/// Reads a file as long as it was at the start.
fn plain(from: &Path) -> Result<impl Read> {
    let f = File::open(from).with_context(|| format!("reading {}", from.display()))?;
    let long = f.metadata()?.len();
    Ok(f.take(long))
}
/// Reads a file of a backup.
fn kept(backup: &Path, name: &str, key: Option<&Key>) -> Result<Box<dyn Read>> {
    let f = plain(&backup.join(name))?;
    Ok(match key {
        Some(k) => Box::new(k.reader(f, name)?),
        None => Box::new(f),
    })
}
fn copy(mut from: impl Read, to: &mut dyn Write) -> Result<(u64, String)> {
    let (mut h, mut buf, mut size) = (Sha256::new(), vec![0; 1 << 20], 0);
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok((size, hex::encode(h.finalize())));
        }
        h.update(&buf[..n]);
        to.write_all(&buf[..n])?;
        size += n as u64;
    }
}
/// Writes a file of a backup, encrypted if there is a key.
fn keep(from: impl Read, to: File, name: &str, key: Option<&Key>) -> Result<(u64, String)> {
    let (done, to) = match key {
        Some(k) => {
            let mut w = k.writer(to, name)?;
            (copy(from, &mut w)?, w.finish()?)
        }
        None => {
            let mut to = to;
            (copy(from, &mut to)?, to)
        }
    };
    to.sync_all()?;
    Ok(done)
}
fn below(dir: &Path) -> Result<Vec<PathBuf>> {
    let (mut open, mut out) = (vec![dir.to_path_buf()], vec![]);
    while let Some(d) = open.pop() {
        for e in fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
            let e = e?;
            match e.file_type()? {
                t if t.is_dir() => open.push(e.path()),
                t if t.is_file() => out.push(e.path()),
                _ => {}
            }
        }
    }
    out.sort();
    Ok(out)
}
fn list(dir: &Path, key: Option<&Key>) -> Result<List> {
    let sealed = dir.join(SEALED).exists();
    ensure!(sealed || dir.join(LIST).exists(), "{} is no finished backup", dir.display());
    ensure!(!sealed || key.is_some(), "this backup is encrypted. Put the key into the file that 'backup.key_file' names");
    let mut t = vec![];
    kept(dir, if sealed { SEALED } else { LIST }, key.filter(|_| sealed))?.take(1 << 30).read_to_end(&mut t)?;
    Ok(serde_json::from_slice(&t)?)
}
/// The key, but only for a backup that needs one.
fn key_for<'a>(dir: &Path, key: Option<&'a Key>) -> Option<&'a Key> {
    key.filter(|_| dir.join(SEALED).exists())
}
/// The key from the settings.
pub fn key(cfg: &Config) -> Result<Option<Key>> {
    cfg.backup.key_file.as_deref().map(Key::read).transpose()
}
/// Makes a new key. Never over an old one, which may be the only way into a backup.
pub fn new_key(path: &Path) -> Result<()> {
    let mut f = private_file(path).with_context(|| format!("writing {}", path.display()))?;
    writeln!(f, "{}", hex::encode(rand::random::<[u8; 32]>()))?;
    Ok(f.sync_all()?)
}
/// When a backup was made. Its name says so, and it gets the name when it is finished.
fn made(p: &Path) -> Option<i64> {
    let t = p.file_name()?.to_str()?.strip_prefix(PREFIX)?;
    Some(chrono::NaiveDateTime::parse_from_str(t, "%Y%m%d-%H%M%S").ok()?.and_utc().timestamp_millis())
}
/// All finished backups in a folder, the oldest first.
pub fn finished(dir: &Path) -> Vec<(i64, PathBuf)> {
    let mut v: Vec<_> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(PREFIX)) && p.extension().is_none())
        .filter_map(|p| Some((made(&p)?, p))).collect();
    v.sort();
    v
}

struct Making<'a> {
    to: &'a Path,
    key: Option<&'a Key>,
    data: &'a Path,
    before: Option<PathBuf>,
    files: Vec<Item>,
}
impl Making<'_> {
    fn place(&self, name: &str) -> Result<PathBuf> {
        let to = self.to.join(name);
        private_dir(to.parent().context("no folder")?)?;
        Ok(to)
    }
    fn copy(&mut self, from: &Path, name: &str) -> Result<()> {
        let to = self.place(name)?;
        let (size, sha256) = keep(plain(from)?, private_file(&to).with_context(|| format!("writing {}", to.display()))?, name, self.key)?;
        self.files.push(Item { path: name.into(), size, sha256 });
        Ok(())
    }
    /// For files that never change: takes the one of the backup before, if it is on the same disk.
    fn again(&mut self, from: &Path, name: &str, known: &std::collections::HashMap<String, (u64, String)>) -> Result<()> {
        if let (Some(old), Some((size, sha))) = (&self.before, known.get(name)) {
            let same = fs::metadata(from).is_ok_and(|m| m.len() == *size) && fs::metadata(old.join(name)).is_ok_and(|m| m.len() == if self.key.is_some() { seal::length(*size) } else { *size });
            if same && fs::hard_link(old.join(name), self.place(name)?).is_ok() {
                self.files.push(Item { path: name.into(), size: *size, sha256: sha.clone() });
                return Ok(());
            }
        }
        self.copy(from, name)
    }
    fn database(&mut self, from: &Path, name: &str) -> Result<()> {
        let to = if self.key.is_some() { self.data.join(COPY) } else { self.place(name)? };
        // Made here first, because the database would make it readable for others.
        private_file(&to)?;
        let c = Connection::open_with_flags(from, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        c.busy_timeout(Duration::from_secs(60))?;
        // A node of a cluster decides itself what gets into its file, also when its server is down.
        c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, crate::cluster::clustered(self.data))?;
        c.execute("VACUUM INTO ?1", [to.to_str().context("the name of the folder is not plain text")?]).with_context(|| format!("copying {}", from.display()))?;
        if self.key.is_some() {
            self.copy(&to, name)?;
            return Ok(fs::remove_file(&to)?);
        }
        File::open(&to)?.sync_all()?;
        let (size, sha256) = copy(plain(&to)?, &mut std::io::sink())?;
        self.files.push(Item { path: name.into(), size, sha256 });
        Ok(())
    }
}

/// Makes one backup below `dir` and gives its folder. `settings` are files and folders that
/// are put beside the data, for people. They are not brought back by themselves.
pub fn make(cfg: &Config, dir: &Path, settings: &[PathBuf]) -> Result<PathBuf> {
    ensure!(dir.is_absolute(), "'{}' must be a full path", dir.display());
    let data = fs::canonicalize(&cfg.data_dir).with_context(|| format!("there is no {}", cfg.data_dir.display()))?;
    ensure!(data.join("nabasiem.db").exists(), "there is no database in {}", data.display());
    private_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    ensure!(!fs::canonicalize(dir)?.starts_with(&data), "a backup inside {} is lost together with it. Choose another disk", data.display());
    let key = key(cfg)?;
    let secret = cfg.backup.key_file.as_deref().and_then(|k| fs::canonicalize(k).ok());
    ensure!(!secret.as_ref().is_some_and(|s| fs::canonicalize(dir).is_ok_and(|d| s.starts_with(d))), "the key lies beside the backups, so whoever finds them can open them. Keep it somewhere else");
    let evidence = if cfg.backup.evidence && data.join("evidence").exists() { below(&data.join("evidence"))? } else { vec![] };
    let before = finished(dir).pop().map(|b| b.1);
    // Only one that was made the same way can lend its files.
    let known: std::collections::HashMap<_, _> = before.as_ref().filter(|b| b.join(SEALED).exists() == key.is_some()).and_then(|b| list(b, key.as_ref()).ok()).map(|l| l.files.into_iter().map(|f| (f.path, (f.size, f.sha256))).collect()).unwrap_or_default();
    let size = |p: &Path| fs::metadata(p).map_or(0, |m| m.len());
    let need = size(&data.join("nabasiem.db")) + evidence.iter().filter(|e| !known.contains_key(&name_of(&data, e))).map(|e| size(e)).sum::<u64>() + (200 << 20);
    if let Some(free) = crate::wal::free(dir).filter(|f| *f < need) {
        bail!("{} has {} MB free, and a backup needs up to {} MB", dir.display(), free >> 20, need >> 20);
    }
    let copy_at = data.join(COPY);
    if copy_at.exists() {
        fs::remove_file(&copy_at)?;
    }
    if key.is_some() {
        let need = size(&data.join("nabasiem.db")) + (cfg.min_free_mb << 20);
        if let Some(free) = crate::wal::free(&data).filter(|f| *f < need) {
            bail!("{} has {} MB free, and an encrypted backup needs {} MB there for a moment", data.display(), free >> 20, need >> 20);
        }
    }
    let made = now_ms();
    let name = format!("{PREFIX}{}", chrono::DateTime::from_timestamp_millis(made).unwrap_or_default().format("%Y%m%d-%H%M%S"));
    let (part, done) = (dir.join(format!("{name}.part")), dir.join(&name));
    ensure!(!done.exists(), "{} exists already", done.display());
    // What an earlier attempt left behind.
    for e in fs::read_dir(dir)?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX) && e.path().extension().is_some_and(|x| x == "part")) {
        fs::remove_dir_all(e.path())?;
    }
    fs::create_dir(&part)?;
    #[cfg(unix)]
    fs::set_permissions(&part, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let mut m = Making { to: &part, key: key.as_ref(), data: &data, before, files: vec![] };
    let r = (|| -> Result<()> {
        let wal = data.join("wal");
        let _hold = wal.exists().then(|| Hold(wal.join(HOLD)));
        if let Some(h) = &_hold {
            fs::write(&h.0, "a backup is being made")?;
        }
        let whole = || crate::cluster::disk::whole(&data);
        let began = whole();
        ensure!(!crate::cluster::clustered(&data) || began.is_some(), "the database of this node is not whole at present. Start its server and wait until it follows the others, or make the backup on another node");
        // The log of a cluster holds every change of the database as well. Of that, a backup only
        // needs what came in and is not in the database yet.
        let from = if crate::cluster::clustered(&data) { crate::pipeline::place(&crate::store::look(&data)?)?.segment } else { 0 };
        let old = |f: &Path| f.extension().is_some_and(|x| x == "wal") && f.file_stem().and_then(|n| n.to_str()?.parse::<u64>().ok()).is_some_and(|n| n < from);
        m.database(&data.join("nabasiem.db"), "data/nabasiem.db")?;
        ensure!(began == whole(), "the server started anew while its database was read. Try again");
        if data.join("sources.db").exists() {
            m.database(&data.join("sources.db"), "data/sources.db")?;
        }
        for f in below(&wal).unwrap_or_default().iter().filter(|f| f.extension().is_some_and(|x| x == "wal" || x == "damaged") && !old(f)) {
            m.copy(f, &format!("data/{}", name_of(&data, f).trim_start_matches("data/")))?;
        }
        if data.join("signing.key").exists() {
            m.copy(&data.join("signing.key"), "data/signing.key")?;
        }
        for f in &evidence {
            // Its time to be deleted may have come meanwhile.
            if f.exists() {
                m.again(f, &name_of(&data, f), &known)?;
            }
        }
        let open = |f: &Path| secret.is_none() || fs::canonicalize(f).ok() != secret;
        for s in settings.iter().filter(|s| s.exists() && open(s)) {
            let base = s.file_name().context("no name")?.to_string_lossy().into_owned();
            if s.is_dir() {
                for f in below(s)?.into_iter().filter(|f| open(f)) {
                    m.copy(&f, &format!("settings/{base}/{}", f.strip_prefix(s)?.display()))?;
                }
            } else {
                m.copy(s, &format!("settings/{base}"))?;
            }
        }
        let l = List { version: env!("CARGO_PKG_VERSION").into(), made, files: std::mem::take(&mut m.files) };
        let name = if key.is_some() { SEALED } else { LIST };
        keep(&serde_json::to_vec_pretty(&l)?[..], private_file(&part.join(name))?, name, key.as_ref())?;
        fs::rename(&part, &done)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_dir_all(&part);
        let _ = fs::remove_file(&copy_at);
    }
    r.map(|_| done)
}
fn name_of(data: &Path, f: &Path) -> String {
    format!("data/{}", f.strip_prefix(data).unwrap_or(f).to_string_lossy().replace('\\', "/"))
}

/// Whether a backup is whole and unchanged. Gives the number of files and bytes.
pub fn check(from: &Path, key: Option<&Key>) -> Result<(usize, u64)> {
    let l = list(from, key)?;
    let key = key_for(from, key);
    ensure!(l.files.iter().any(|f| f.path == "data/nabasiem.db"), "the backup holds no database");
    for f in &l.files {
        ensure!(Path::new(&f.path).components().all(|c| matches!(c, Component::Normal(_))), "'{}' in the list of the backup leads out of it", f.path);
        let (size, sha) = copy(kept(from, &f.path, key)?, &mut std::io::sink())?;
        ensure!(size == f.size && sha == f.sha256, "{} in the backup is damaged", f.path);
    }
    Ok((l.files.len(), l.files.iter().map(|f| f.size).sum()))
}

/// Puts the data of a backup into an empty data folder. Settings that were encrypted are put
/// beside it for people to look at.
pub fn restore(cfg: &Config, from: &Path) -> Result<usize> {
    let key = key(cfg)?;
    check(from, key.as_ref())?;
    let to = &cfg.data_dir;
    for f in ["nabasiem.db", "wal", "evidence", "signing.key", "sources.db"] {
        ensure!(!to.join(f).exists(), "{} is there already. Move the old folder away first, nothing is overwritten", to.join(f).display());
    }
    ensure!(!crate::cluster::clustered(to), "{} belongs to a node of a cluster. Restore into a new, empty data folder. To begin a cluster with that data, run 'nabasiem cluster start' after it", to.display());
    private_dir(to)?;
    let l = list(from, key.as_ref())?;
    let key = key_for(from, key.as_ref());
    // The database last. Without it nothing looks finished.
    let (last, mut rest): (Vec<_>, Vec<_>) = l.files.iter().filter(|f| f.path.starts_with("data/") || key.is_some()).partition(|f| f.path == "data/nabasiem.db");
    rest.extend(last);
    for f in &rest {
        let at = f.path.strip_prefix("data/").map_or_else(|| to.join("from-backup").join(&f.path), |p| to.join(p));
        private_dir(at.parent().context("no folder")?)?;
        let (_, sha) = keep(kept(from, &f.path, key)?, private_file(&at)?, "", None)?;
        ensure!(sha == f.sha256, "{} changed while it was read", f.path);
    }
    // In a cluster these two are in the database, and a single server has files for them.
    let c = crate::store::open(to)?;
    if !to.join("sources.db").exists() {
        crate::sources::move_out(to, &c)?;
    }
    #[cfg(feature = "dfir")]
    crate::dfir::bundle::move_out(to, &c)?;
    Ok(rest.len())
}

/// Whatever was taken back after the backup was made works again, and somebody has to know.
pub fn valid_again(c: &rusqlite::Connection) -> Result<String> {
    let last: i64 = c.query_row("SELECT COALESCE(MAX(time),0) FROM audit", [], |r| r.get(0))?;
    let all: Vec<String> = c
        .prepare("SELECT tenant||'/'||name||' ('||role||')' FROM tokens WHERE revoked IS NULL AND expires>?1 ORDER BY tenant,role,name")?
        .query_map([now_ms()], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let when = chrono::DateTime::from_timestamp_millis(last).unwrap_or_default().format("%Y-%m-%d %H:%M UTC");
    let shown = all.iter().take(50).cloned().collect::<Vec<_>>().join(", ");
    Ok(format!("The last entry is from {when}. Tokens, sign-ins, exceptions and blocks that were ended after that are valid again. End them again now, before the server starts.\nValid tokens ({}): {shown}{}", all.len(), if all.len() > 50 { ", …" } else { "" }))
}

/// Makes backups by itself, and deletes the oldest ones it made.
pub struct Keeper {
    pub cfg: Config,
    pub settings: Vec<PathBuf>,
    pub stats: Arc<Stats>,
}
impl Keeper {
    pub fn step(&self, now: i64) -> Result<Option<PathBuf>> {
        let b = &self.cfg.backup;
        // Those from a clock that was ahead say nothing about when the next is due, and go first.
        let (all, ahead): (Vec<_>, Vec<_>) = finished(&b.dir).into_iter().partition(|l| l.0 <= now);
        // A little early, so that it does not wander through the day.
        if all.last().is_some_and(|l| now - l.0 < b.every_hours.max(1) * HOUR_MS - HOUR_MS / 12) {
            return Ok(None);
        }
        let new = make(&self.cfg, &b.dir, &self.settings)?;
        for (_, old) in all.iter().rev().chain(&ahead).skip(b.keep.max(1) - 1) {
            fs::remove_dir_all(old).with_context(|| format!("deleting the old backup {}", old.display()))?;
        }
        Ok(Some(new))
    }
    pub fn run(self, stop: Arc<AtomicBool>) {
        let mut told = 0;
        while !stop.load(Relaxed) {
            let r = self.step(now_ms());
            if let Err(e) = &r {
                // Said once a day, and tried again every hour.
                if now_ms() - told > 24 * HOUR_MS {
                    told = now_ms();
                    self.stats.trouble(format!("no backup could be made: {e:#}"));
                }
            }
            for _ in 0..if r.is_err() { 7200 } else { 600 } {
                if stop.load(Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}
