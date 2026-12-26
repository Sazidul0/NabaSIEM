//! Takes files out of use without destroying them. Each goes, packed, into a
//! private folder, with all that is needed to put it back.
//!
//! The agent has every right on this machine, and the files it is sent to can lie
//! in folders that an attacker controls. So a path is never trusted twice: what was
//! opened is compared with what was asked for, and only that is removed.
use super::host;
use crate::sys;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Kept {
    pub path: PathBuf,
    /// Set when it was only a link. Then there are no contents.
    pub link: Option<PathBuf>,
    pub sha256: String,
    pub size: u64,
    pub id: (u64, u64),
    pub mode: u32,
    pub owner: (u32, u32),
    /// Last change, in ms.
    pub changed: i64,
    /// Windows: who may do what with it.
    #[serde(default)]
    pub rights: String,
}

/// Reading one file takes no longer than this. A disk of a user can hand out one byte a second.
const READING: Duration = Duration::from_secs(900);

/// Packs what is left to read, but no more than `max` bytes. The file can grow meanwhile, and
/// so its size says nothing. Returns the fingerprint and size of the contents.
pub fn pack_to(from: &mut impl Read, to: &Path, max: u64) -> Result<(String, u64)> {
    let r = pack(from, to, max);
    if r.is_err() {
        let _ = std::fs::remove_file(to);
    }
    r
}
fn pack(from: &mut impl Read, to: &Path, max: u64) -> Result<(String, u64)> {
    let since = Instant::now();
    if let Some(dir) = to.parent() {
        sys::private_dir(dir)?;
    }
    let mut z = zstd::stream::Encoder::new(sys::private_file().create(true).truncate(true).open(to)?, 3)?;
    let (mut h, mut b, mut size) = (Sha256::new(), vec![0; 128 * 1024], 0);
    loop {
        let n = match from.read(&mut b) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        h.update(&b[..n]);
        z.write_all(&b[..n])?;
        size += n as u64;
        ensure!(size <= max, "it grew while it was read, and is now larger than {} MB", max >> 20);
        ensure!(since.elapsed() < READING, "reading it takes too long");
    }
    z.finish()?.sync_all()?;
    Ok((hex::encode(h.finalize()), size))
}

/// The same path without links in the folders leading to it. The last part stays.
fn settled(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)), "{} is not a full path", path.display());
    host::plain_name(path)?;
    ensure!(sys::on_own_disk(path), "{} lies on a file system that a user made, or on another machine. Look at it there", path.display());
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { bail!("{} is not a file", path.display()) };
    // Only links of the system are followed. Otherwise someone could swap a folder of theirs for a link to /etc.
    Ok(host::resolve(dir).with_context(|| format!("looking for {}", path.display()))?.join(name))
}

/// Refuses what the machine cannot do without.
pub fn spare(path: &Path, known: bool) -> Result<()> {
    let full = settled(path)?;
    // `keep` refuses these with a better reason.
    let why = if host::belongs_to(&full).is_some() { None } else { host::needed(&full, known) };
    ensure!(why.is_none(), "{} stays, because {}. Look at it by hand", path.display(), why.unwrap_or_default());
    Ok(())
}

/// Opens an ordinary file, and makes sure that no link led somewhere else.
pub fn open(path: &Path) -> Result<File> {
    let want = settled(path)?;
    let f = sys::open_log(&want, false).with_context(|| format!("opening {}", path.display()))?;
    ensure!(sys::meta(&f)?.is_file, "{} is not an ordinary file", path.display());
    let got = sys::real_path(&f, &want)?;
    ensure!(host::same_path(&got, &want), "{} leads to {}", path.display(), got.display());
    Ok(f)
}

/// Copies a file into the vault. The original stays until `remove`.
/// With `guard`, files that belong to the system or to installed software are refused.
pub fn keep(vault: &Path, path: &Path, hash: Option<&str>, max: u64, guard: bool) -> Result<Kept> {
    let full = settled(path)?;
    let m = sys::meta_at(&full, false).with_context(|| format!("looking for {}", path.display()))?;
    if guard {
        if let Some(owner) = host::belongs_to(&full) {
            bail!("{} belongs to {owner}. Taking it away could break this machine. Install it again instead", path.display());
        }
    }
    if m.is_link {
        ensure!(hash.is_none(), "{} is a link now, not the file that was seen", path.display());
        return Ok(Kept { link: Some(std::fs::read_link(&full)?), path: full, id: m.id, owner: m.owner, ..Default::default() });
    }
    ensure!(m.len <= max, "{} is larger than 'max_file_mb' allows", path.display());
    let dir = vault.parent().context("no folder")?;
    sys::private_dir(dir)?;
    ensure!(sys::free_bytes(dir).is_none_or(|f| f > m.len + (100 << 20)), "the disk is too full to keep a copy of {}", path.display());
    let mut f = open(path)?;
    let m = sys::meta(&f)?;
    let (sha256, size) = pack_to(&mut f, vault, max).with_context(|| format!("copying {}", path.display()))?;
    if let Some(h) = hash.filter(|h| !h.eq_ignore_ascii_case(&sha256)) {
        let _ = std::fs::remove_file(vault);
        bail!("{} is not the file that was seen. Its fingerprint is {sha256}, not {h}", path.display());
    }
    Ok(Kept { rights: host::rights(&f), path: full, link: None, sha256, size, id: m.id, mode: m.mode, owner: m.owner, changed: m.changed })
}

/// Removes the original, if it still is the one that was kept.
pub fn remove(k: &Kept) -> Result<()> {
    match sys::meta_at(&k.path, false) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("looking for {}", k.path.display())),
        Ok(m) => ensure!(m.id == k.id && (k.link.is_some() || (m.len == k.size && m.changed == k.changed)), "{} was changed a moment ago. Look at it again", k.path.display()),
    }
    host::delete(k).with_context(|| format!("removing {}", k.path.display()))?;
    ensure!(sys::meta_at(&k.path, false).map_or(true, |m| m.id != k.id), "{} is still there", k.path.display());
    Ok(())
}

/// Whether exactly this lies in its place already. A power cut can come after it was put back
/// and before that was written down.
fn is_back(k: &Kept) -> bool {
    let Ok(m) = sys::meta_at(&k.path, false) else { return false };
    if let Some(to) = &k.link {
        return m.is_link && std::fs::read_link(&k.path).is_ok_and(|l| l == *to);
    }
    let mut h = Sha256::new();
    m.is_file && m.len == k.size && m.owner == k.owner && open(&k.path).is_ok_and(|f| std::io::copy(&mut f.take(k.size), &mut h).is_ok()) && hex::encode(h.finalize()) == k.sha256
}

pub fn restore(vault: &Path, k: &Kept) -> Result<()> {
    if is_back(k) {
        return Ok(());
    }
    let (dir, name) = (k.path.parent().context("no folder")?, k.path.file_name().context("no name")?);
    host::put(dir, name, k, &mut |to| {
        let mut from = zstd::stream::Decoder::new(sys::open_log(vault, false).context("opening the copy")?)?;
        std::io::copy(&mut from, to)?;
        to.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_millis(k.changed.max(0) as u64))?;
        to.sync_all()?;
        host::set_rights(to, k)
    })
    .with_context(|| format!("putting {} back", k.path.display()))?;
    host::relabel(&k.path);
    Ok(())
}
