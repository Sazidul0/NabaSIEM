//! Follows log files. The hard part is not reading but noticing what happened to a
//! file since the last look: renamed, copied and emptied, rewritten, replaced or
//! deleted, possibly while the agent was not running.
//!
//! Two things identify a place in a file: its inode, and the last bytes before the
//! place (the "mark"). Inodes are reused and can change after a reboot. The mark
//! cannot match by accident, as long as log lines carry a time.
//!
//! After a power cut the end of a file may be missing or read as zeros, although it
//! was read before. A few earlier places are kept for that case.
use crate::batch::{Batch, MAX_LINE};
use crate::config::Config;
use crate::listing::Listing;
use crate::status::Status;
use crate::sys::{self, Meta};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const CHUNK: usize = 256 * 1024;
/// Read from one file before the others get their turn, also when nothing in it is a line.
const ONE_TURN: usize = 16 << 20;
const MARK: u64 = 256;
const MAX_FILES: usize = 1000;
/// Files that were renamed or deleted and are still held open. A service may only have so many
/// files open, and an account that may write logs can rename as many as it likes.
const MAX_LEFT: usize = 500;
/// How long a renamed file is watched after its last line. Programs often keep
/// writing to the old file for a while. On Windows they cannot, and an open file is in
/// the way when the next rotation replaces it.
const KEEP_RENAMED: Duration = Duration::from_secs(if cfg!(windows) { 10 } else { 3600 });
/// The same for a deleted file. Shorter, because holding it open uses disk space.
const KEEP_DELETED: Duration = Duration::from_secs(if cfg!(windows) { 0 } else { 30 });
const KEEP_MISSING_MS: i64 = 7 * 86_400_000;
/// Time between the earlier places we keep, and how long they are of use. By then
/// every system has written its files to the disk.
/// How long a program may go on writing to its old log after rotation, in ms.
const LATE: i64 = 3_600_000;
/// Files are stamped by a clock that ticks only every few ms, so a stamp can lie
/// before the moment of writing.
const TICK: i64 = 50;
/// Names in one folder among which old copies are looked for.
const MAX_NAMES: usize = 50_000;
/// How many finished old copies are remembered.
const MAX_FINISHED: usize = 1000;
const STEP: Duration = Duration::from_secs(3);
const SETTLED: Duration = Duration::from_secs(90);
/// After this long without a new line, an entry of several lines is complete.
const PAUSE_MS: i64 = 2_000;

type Id = (u64, u64);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FilePos {
    pub path: PathBuf,
    pub ino: u64,
    /// Start of the first line not yet saved.
    pub offset: u64,
    pub mark: String,
    /// Inside a line that was too long. Skip to its end.
    pub skip: bool,
    /// Last change of the file when it was last read, in ms.
    pub changed: i64,
    pub seen: i64,
    /// Older places, newest first. Only while the file is being written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier: Vec<(u64, String)>,
}

struct Tail {
    path: PathBuf,
    label: String,
    file: File,
    id: Id,
    offset: u64,
    /// The last bytes before `offset`.
    before: Vec<u8>,
    skip: bool,
    /// Size and time of change when the end was last reached.
    quiet: Option<(u64, i64)>,
    changed: i64,
    /// Since when the file is no longer found under a watched name.
    left: Option<Instant>,
    grew: Instant,
    earlier: VecDeque<(Instant, u64, String)>,
    /// Two bytes for each character.
    wide: bool,
    /// Indented lines belong to the line before them.
    join: bool,
}

enum Outcome {
    End,
    /// The batch is full and the file has more.
    More,
    /// The content before our place is gone.
    Replaced,
}

fn mark_of(b: &[u8]) -> String {
    if b.is_empty() { String::new() } else { format!("{}:{}", b.len(), hex::encode(&Sha256::digest(b)[..12])) }
}

fn read_before(f: &File, offset: u64) -> io::Result<Vec<u8>> {
    let n = offset.min(MARK);
    let mut b = vec![0; n as usize];
    sys::read_exact_at(f, &mut b, offset - n)?;
    Ok(b)
}

/// Which links the agent may pass through. The folder named in the settings, up to
/// the first wildcard, is trusted. Whatever a wildcard matched is not, because other
/// accounts may be able to create it.
#[derive(Clone)]
struct Links {
    follow: bool,
    roots: Vec<PathBuf>,
}

impl Links {
    fn new(cfg: &Config) -> Self {
        let root = |p: &String| {
            let plain = plain(p);
            // Up to and including the last separator, so that C:\ and / stay whole.
            PathBuf::from(plain.rfind(std::path::is_separator).map_or("/", |i| &plain[..=i]))
        };
        Self { follow: cfg.follow_links, roots: cfg.files.iter().map(root).collect() }
    }

    fn open(&self, path: &Path) -> io::Result<(File, Meta)> {
        let f = sys::open_log(path, self.follow)?;
        let m = sys::meta(&f)?;
        if !m.is_file || (m.is_link && !self.follow) {
            return Err(io::Error::other("not a regular file"));
        }
        if !self.follow {
            // Ask which file was really opened. Checking the path beforehand would
            // leave a moment in which a folder can be swapped for a link.
            let real = sys::real_path(&f, path)?;
            let expected = |r: &PathBuf| Some(fs::canonicalize(r).ok()?.join(path.strip_prefix(r).ok()?));
            let same = |a: &Path| a == real || (cfg!(windows) && a.to_string_lossy().eq_ignore_ascii_case(&real.to_string_lossy()));
            if !self.roots.iter().filter_map(expected).any(|e| same(&e)) {
                return Err(io::Error::other(format!("a link leads to {}. Set follow_links to allow links", real.display())));
            }
        }
        Ok((f, m))
    }
}

/// The part of a pattern before the first star.
fn plain(pattern: &str) -> &str {
    pattern.split(['*', '?', '[']).next().unwrap_or(pattern)
}

fn packed(name: &str) -> bool {
    [".gz", ".xz", ".bz2", ".zst", ".zip", ".lz4", ".journal", ".journal~"].iter().any(|x| name.ends_with(x))
}

/// Text in 16-bit characters, as some programs on Windows write it, starts like this.
const WIDE: [u8; 2] = [0xff, 0xfe];
fn is_wide(f: &File) -> bool {
    let mut b = [0u8; 2];
    sys::read_exact_at(f, &mut b, 0).is_ok() && b == WIDE
}

fn looks_binary(f: &File) -> bool {
    let mut b = [0u8; 1024];
    let n = sys::read_at(f, &mut b, 0).unwrap_or(0);
    if b.starts_with(&WIDE) {
        return false;
    }
    let text: Vec<u8> = b[..n].iter().copied().filter(|b| *b != 0).collect();
    let odd = text.iter().filter(|b| (**b < 32 && !b"\t\n\r\x1b\x08\x0c".contains(b)) || **b == 127).count();
    text.len() >= 16 && odd * 20 > text.len()
}

/// True for names that log rotation gives to old copies of `base`, such as
/// auth.log.1, app.log-20261222, app-20261222.log and app.1.log.
fn is_old_copy(base: &str, name: &str) -> bool {
    let tail_ok = |rest: &str| rest.starts_with(['.', '-', '_']) && rest.contains(|c: char| c.is_ascii_digit());
    if name == base {
        return false;
    }
    if name.strip_prefix(base).is_some_and(tail_ok) {
        return true;
    }
    let Some((stem, ext)) = base.rsplit_once('.') else { return false };
    !stem.is_empty() && name.strip_prefix(stem).and_then(|r| r.strip_suffix(&format!(".{ext}"))).is_some_and(tail_ok)
}

fn old_copies(path: &Path) -> Vec<(PathBuf, Meta)> {
    path.parent().map_or(vec![], |dir| copies_among(path, &names_in(dir)))
}
fn names_in(dir: &Path) -> Vec<String> {
    fs::read_dir(dir).into_iter().flatten().take(MAX_NAMES).filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()
}
/// The old copies of `path` among the names in its folder, oldest first.
fn copies_among(path: &Path, names: &[String]) -> Vec<(PathBuf, Meta)> {
    let Some(base) = path.file_name().and_then(|n| n.to_str()) else { return vec![] };
    let mut v: Vec<_> = names
        .iter()
        .filter(|n| is_old_copy(base, n))
        .map(|n| path.with_file_name(n))
        .filter_map(|p| sys::meta_at(&p, false).ok().map(|m| (p, m)))
        .filter(|(_, m)| m.is_file)
        .collect();
    v.sort_by_key(|(_, m)| m.changed);
    v
}

/// Rotation, unlike an intruder, leaves a fresh copy next to the file.
fn just_rotated(path: &Path) -> bool {
    let now = sys::now_ms();
    old_copies(path).iter().any(|(_, m)| now - m.touched < 300_000)
}

/// A name may hold line breaks. The server refuses those, and one odd name must not
/// get a whole batch refused.
fn label(path: &Path) -> String {
    path.to_string_lossy().chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

impl Tail {
    fn new(path: &Path, file: File, m: &Meta) -> Self {
        Self {
            path: path.into(), label: label(path), file, id: m.id, offset: 0, before: vec![], skip: false,
            quiet: None, changed: m.changed, left: None, grew: Instant::now(), earlier: VecDeque::new(), wide: false, join: false,
        }
    }

    fn at_end(mut self) -> io::Result<Self> {
        self.offset = sys::meta(&self.file)?.len;
        self.before = read_before(&self.file, self.offset)?;
        // In the middle of a line, the first half is not ours, so skip the rest too.
        self.skip = if is_wide(&self.file) { self.offset > 2 && !self.before.ends_with(b"\n\0") } else { self.before.last().is_some_and(|b| *b != b'\n') };
        Ok(self)
    }

    /// Continues from a saved place if this file still holds the same text before it.
    fn resumed(mut self, p: &FilePos) -> Option<Self> {
        if sys::meta(&self.file).ok()?.len < p.offset {
            return None;
        }
        let before = read_before(&self.file, p.offset).ok()?;
        if mark_of(&before) != p.mark {
            return None;
        }
        (self.offset, self.before, self.skip) = (p.offset, before, p.skip);
        self.earlier = p.earlier.iter().map(|(at, mark)| (Instant::now(), *at, mark.clone())).collect();
        Some(self)
    }

    /// The end that we read is gone, but the text before it is still the same. Goes
    /// back to the last place that fits. Some lines may be read twice, none is lost.
    fn shortened(mut self, p: &FilePos) -> Option<Self> {
        let len = sys::meta(&self.file).ok()?.len;
        let (at, before) = p.earlier.iter().filter(|(at, _)| *at > 0 && *at <= len).find_map(|(at, mark)| {
            let b = read_before(&self.file, *at).ok()?;
            (mark_of(&b) == *mark).then_some((*at, b))
        })?;
        (self.offset, self.before) = (at, before);
        if is_wide(&self.file) {
            return Some(self);
        }
        // Zeros show exactly where the loss begins. All before them was read already.
        let (mut from, mut buf, mut zeros, mut turns) = (at, vec![0; CHUNK], false, 0);
        // What is left of a very long row of zeros is skipped when the file is read.
        while from < len && (zeros || from < p.offset) && turns < 16 * ONE_TURN / CHUNK {
            turns += 1;
            if zeros {
                from = sys::next_data(&self.file, from).unwrap_or(len).min(len);
                if from == len {
                    break;
                }
            }
            let n = sys::read_at(&self.file, &mut buf, from).ok().filter(|n| *n > 0)?;
            let hit = if zeros { buf[..n].iter().position(|b| *b != 0) } else { memchr::memchr(0, &buf[..n]) };
            from += hit.unwrap_or(n) as u64;
            match (hit, zeros) {
                (Some(_), true) => break,
                (Some(_), false) if from < p.offset => zeros = true,
                (Some(_), false) => break,
                (None, _) => {}
            }
        }
        if zeros {
            self.offset = from;
            self.before = read_before(&self.file, from).ok()?;
        }
        Some(self)
    }

    fn pos(&self) -> FilePos {
        FilePos {
            path: self.path.clone(), ino: self.id.1, offset: self.offset, mark: mark_of(&self.before), skip: self.skip,
            changed: self.changed, seen: sys::now_ms(),
            earlier: if self.grew.elapsed() < SETTLED { self.earlier.iter().map(|(_, at, m)| (*at, m.clone())).collect() } else { vec![] },
        }
    }

    fn read(&mut self, buf: &mut Vec<u8>, batch: &mut Batch) -> io::Result<Outcome> {
        let m = sys::meta(&self.file)?;
        let now = (m.len, m.changed);
        if now.0 < self.offset {
            return Ok(Outcome::Replaced);
        }
        if self.quiet == Some(now) {
            return Ok(Outcome::End);
        }
        // Emptied and filled again since the last look?
        let n = self.before.len();
        buf.resize(n, 0);
        if sys::read_exact_at(&self.file, buf, self.offset - n as u64).is_err() || *buf != self.before {
            return Ok(Outcome::Replaced);
        }
        self.changed = now.1;
        if now.0 > self.offset && self.earlier.front().is_none_or(|(t, at, _)| t.elapsed() >= STEP && *at < self.offset) {
            self.earlier.push_front((Instant::now(), self.offset, mark_of(&self.before)));
            // The newest one that is old enough stays, for it is surely on the disk.
            while self.earlier.len() > 1 && self.earlier[self.earlier.len() - 2].0.elapsed() > SETTLED {
                self.earlier.pop_back();
            }
        }
        buf.clear();
        self.wide = is_wide(&self.file);
        // The last entry may still go on, unless nothing came for a while.
        let settled = sys::now_ms() - m.changed > PAUSE_MS;
        let mut held = false;
        let mut at = self.offset;
        let mut left = ONE_TURN;
        loop {
            if batch.full() || left == 0 {
                return Ok(Outcome::More);
            }
            let old = buf.len();
            buf.resize(old + CHUNK, 0);
            let n = loop {
                match sys::read_at(&self.file, &mut buf[old..], at) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    r => break r?,
                }
            };
            buf.truncate(old + n);
            if n == 0 {
                break;
            }
            at += n as u64;
            left = left.saturating_sub(n);
            let hole = buf[old..].iter().all(|b| *b == 0);
            let used = self.take_lines(buf, batch, settled, &mut held);
            if used > 0 {
                self.offset += used as u64;
                self.grew = Instant::now();
                self.before.extend_from_slice(&buf[used.saturating_sub(MARK as usize)..used]);
                let extra = self.before.len().saturating_sub(MARK as usize);
                self.before.drain(..extra);
                buf.drain(..used);
            }
            if hole && buf.is_empty() {
                // Anybody who may write to a log can make it terabytes long at no cost.
                let to = sys::next_data(&self.file, at).map_or_else(|| sys::meta(&self.file).map(|m| m.len), Ok)?;
                let to = if self.wide { to & !1 } else { to };
                if let Some(b) = Some(to).filter(|to| *to > at).and_then(|to| read_before(&self.file, to).ok()) {
                    (self.offset, self.before, at) = (to, b, to);
                }
            }
        }
        // An unfinished last line stays unread until its end arrives.
        self.quiet = (!held).then_some(now);
        Ok(Outcome::End)
    }

    /// End of the line that begins at `from`, and where the next one begins.
    fn line_end(&self, buf: &[u8], from: usize) -> Option<(usize, usize)> {
        if self.wide {
            return buf[from..].chunks_exact(2).position(|c| c == b"\n\0").map(|i| (from + 2 * i, from + 2 * i + 2));
        }
        memchr::memchr(b'\n', &buf[from..]).map(|n| (from + n, from + n + 1))
    }

    fn keep(&self, line: &[u8], batch: &mut Batch) {
        if self.wide {
            let text = String::from_utf16_lossy(&line.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
            batch.add(&self.label, text.trim_start_matches('\u{feff}').as_bytes());
        } else {
            batch.add(&self.label, line);
        }
    }

    /// Moves whole entries into the batch and returns how many bytes that took.
    /// `held` tells that one is left because more lines may belong to it.
    fn take_lines(&mut self, buf: &[u8], batch: &mut Batch, settled: bool, held: &mut bool) -> usize {
        let longest = if self.wide { 2 * MAX_LINE } else { MAX_LINE };
        // Never stop in the middle of a character.
        let whole = if self.wide { buf.len() & !1 } else { buf.len() };
        let indented = |at: usize| matches!(buf[at], b' ' | b'\t');
        let mut start = 0;
        while !batch.full() {
            if !self.skip && !self.wide {
                // Emptying a file under a program that writes at a fixed position
                // leaves a hole, which reads as zeros, possibly gigabytes of them.
                start += buf[start..].iter().take_while(|b| **b == 0).count();
            }
            let Some((mut end, mut next)) = self.line_end(buf, start) else {
                if self.skip {
                    return whole;
                }
                if whole - start >= longest {
                    self.keep(&buf[start..start + longest], batch);
                    batch.clipped += 1;
                    self.skip = true;
                    return whole;
                }
                break;
            };
            if std::mem::take(&mut self.skip) {
                start = next;
                continue;
            }
            while self.join && (next >= whole || indented(next)) {
                match self.line_end(buf, next).filter(|_| next < whole) {
                    // Too long for one entry. The rest becomes the next one.
                    Some(more) if more.0 - start > longest => break,
                    Some(more) => (end, next) = more,
                    None if settled => break,
                    None => {
                        *held = true;
                        return start;
                    }
                }
            }
            self.keep(&buf[start..end], batch);
            start = next;
        }
        start
    }

    /// The file is finished, so an unfinished last line is all there will be.
    fn last_words(&self, batch: &mut Batch) {
        let mut b = vec![0; MAX_LINE];
        if let (false, Ok(n)) = (self.skip, sys::read_at(&self.file, &mut b, self.offset)) {
            self.keep(&b[..n], batch);
        }
    }
}

pub struct Files {
    patterns: Vec<String>,
    scope: Vec<String>,
    exclude: Vec<glob::Pattern>,
    join: Vec<glob::Pattern>,
    state_dir: PathBuf,
    links: Links,
    journal: bool,
    tails: Vec<Tail>,
    /// Saved places whose file cannot be opened at the moment.
    parked: Vec<FilePos>,
    /// Files that are not text, with size and time of change when that was found. The number of
    /// a deleted file soon belongs to a new one.
    ignored: HashMap<Id, (u64, i64)>,
    /// Read errors since the last scan.
    trouble: BTreeMap<String, String>,
    buf: Vec<u8>,
    turn: usize,
    /// The machine was started again since the places were saved.
    rebooted: bool,
    /// Do not wait for the next look at the folders.
    pub hurry: bool,
    /// Old copies read to their end and closed, so that they are not read again.
    finished: VecDeque<FilePos>,
    /// Nothing before this moment, in ms, is ours to read.
    since: i64,
    pub keep_renamed: Duration,
    pub max_left: usize,
    /// When the folders were last looked at, in ms.
    pub looked: i64,
}

const UNREAD: &str = "Not reading";
/// What is wrong with files. An account that may write logs can make thousands of links, and
/// one text for each would fill every message to the server.
#[derive(Default)]
struct Problems {
    /// By what is the matter, and then by file.
    files: BTreeMap<(&'static str, String), BTreeMap<String, String>>,
    other: BTreeMap<String, String>,
}
impl Problems {
    fn add(&mut self, what: &'static str, path: &Path, why: impl ToString) {
        let why = why.to_string();
        let kind = why.split(" leads to ").next().unwrap_or("").to_string();
        self.files.entry((what, kind)).or_default().insert(path.to_string_lossy().into_owned(), why);
    }
    fn texts(self) -> BTreeMap<String, String> {
        let mut all = self.other;
        for ((what, kind), files) in self.files {
            if files.len() <= 3 {
                all.extend(files.into_iter().map(|(f, why)| (format!("file:{f}"), format!("{what} {f}: {why}"))));
            } else {
                let (more, first): (_, Vec<_>) = (files.len() - 2, files.iter().take(2).collect());
                all.insert(format!("file:{what} {kind}"), format!("{what} {}, {} and {more} more: {}", first[0].0, first[1].0, first[0].1));
            }
        }
        all
    }
}

struct Found {
    path: PathBuf,
    id: Id,
    changed: i64,
    pattern: usize,
}

impl Files {
    pub fn new(cfg: &Config) -> Self {
        Self {
            patterns: cfg.files.clone(),
            scope: cfg.scope(),
            exclude: cfg.exclude.iter().filter_map(|p| glob::Pattern::new(p).ok()).collect(),
            join: cfg.join_indented.iter().filter_map(|p| glob::Pattern::new(p).ok()).collect(),
            state_dir: fs::canonicalize(&cfg.state_dir).unwrap_or(cfg.state_dir.clone()),
            links: Links::new(cfg),
            journal: cfg.journal,
            tails: vec![],
            parked: vec![],
            ignored: HashMap::new(),
            rebooted: false,
            hurry: false,
            finished: VecDeque::new(),
            since: i64::MAX,
            looked: 0,
            keep_renamed: KEEP_RENAMED,
            max_left: MAX_LEFT,
            trouble: BTreeMap::new(),
            buf: vec![],
            turn: 0,
        }
    }

    /// All files the patterns match now, each once, and why others were left out. The last
    /// answer tells whether there were too many to see all.
    fn find(&mut self) -> (Vec<Found>, Problems, bool) {
        let mut found: Vec<Found> = Vec::new();
        let mut seen = HashSet::new();
        let mut problems = Problems::default();
        let mut twice = Vec::new();
        let mut odd = HashMap::new();
        let mut any = vec![false; self.patterns.len()];
        let list = Listing::of(&self.patterns, self.links.follow);
        for (p, e) in &list.closed {
            any.iter_mut().zip(&self.patterns).filter(|(_, w)| p.starts_with(plain(w))).for_each(|(a, _)| *a = true);
            problems.add("Cannot look into", p, e);
        }
        for (i, path) in list.hits {
            let name = path.to_string_lossy();
            if packed(&name) || path.starts_with(&self.state_dir) || self.exclude.iter().any(|x| sys::matches(x, &path)) {
                continue;
            }
            any[i] = true;
            if path.to_str().is_none() {
                problems.add(UNREAD, &path, "its name is not valid text");
                continue;
            }
            let meta = match sys::meta_at(&path, false) {
                Ok(m) if m.is_link && !self.links.follow => {
                    problems.add(UNREAD, &path, "it is a link. Set follow_links to allow links");
                    continue;
                }
                Ok(m) if m.is_link => sys::meta_at(&path, true),
                r => r,
            };
            let meta = match meta {
                Ok(m) => m,
                // Gone since the listing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    problems.add(UNREAD, &path, e);
                    continue;
                }
            };
            let id = meta.id;
            if !meta.is_file || seen.contains(&id) {
                continue;
            }
            if let Some(was) = self.ignored.get(&id) {
                let now = (meta.len, meta.touched);
                if *was == now || self.links.open(&path).is_ok_and(|(f, _)| looks_binary(&f)) {
                    odd.insert(id, now);
                    seen.insert(id);
                    problems.add(UNREAD, &path, "it does not look like text");
                    continue;
                }
            }
            seen.insert(id);
            let copied = ["/var/log/syslog", "/var/log/auth.log", "/var/log/messages", "/var/log/secure", "/var/log/kern.log"];
            if self.journal && copied.contains(&&*name) {
                twice.push(name.to_string());
            }
            found.push(Found { id, changed: meta.changed, pattern: i, path });
        }
        self.ignored = odd;
        for (p, _) in self.patterns.iter().zip(any).filter(|(_, any)| !any) {
            problems.other.insert(format!("file:{p}"), format!("Nothing matches {p}"));
        }
        if !twice.is_empty() {
            problems.other.insert("file:twice".into(), format!("{} usually repeats the system journal, so events may count twice. Collect only one of them", twice.join(", ")));
        }
        let many = found.len() > MAX_FILES || list.cut.is_some();
        if let Some(d) = list.cut {
            problems.other.insert("file:cut".into(), format!("There are too many files, the last in {}, so not all of them are seen. Leave that folder out", d.display()));
        }
        if found.len() > MAX_FILES {
            problems.other.insert("file:many".into(), format!("{} files match, but only the {MAX_FILES} most recently changed are read", found.len()));
            found.sort_by_key(|f| std::cmp::Reverse(f.changed));
            found.truncate(MAX_FILES);
        }
        (found, problems, many)
    }

    /// Continues where the last run stopped. `saved` is None on the very first start.
    pub fn restore(&mut self, saved: Option<&crate::spool::Positions>, read_existing: bool, batch: &mut Batch, status: &Status) {
        self.looked = sys::now_ms();
        self.since = saved.map(|s| s.looked).filter(|at| *at > 0).unwrap_or(self.looked) - TICK;
        let (found, mut problems, _) = self.find();
        let mut current: HashMap<PathBuf, Found> = found.into_iter().map(|f| (f.path.clone(), f)).collect();
        let known: &[String] = saved.map_or(&[], |s| &s.patterns);
        // The same limits as last time? If not, a file may be new to us only.
        self.rebooted = saved.is_some_and(|s| !sys::same_boot(&s.boot, &sys::boot()));
        let limits = |v: &[String]| v.iter().filter(|p| p.starts_with(['!', '@'])).cloned().collect::<Vec<_>>();
        let same_limits = limits(known) == limits(&self.scope);
        self.place(saved.map_or(&[], |s| &s.files), &mut current, batch, &mut problems);
        if let Some(s) = saved.filter(|s| s.looked > 0 && same_limits) {
            let placed: HashSet<&Path> = s.files.iter().map(|p| &*p.path).collect();
            let new = current.values().filter(|f| known.contains(&self.patterns[f.pattern]) && !placed.contains(&*f.path)).map(|f| f.path.clone()).collect();
            self.never_seen(new, &current);
        }
        let mut rest: Vec<Found> = current.into_values().collect();
        rest.sort_by(|a, b| a.path.cmp(&b.path));
        for f in rest {
            // A file that appeared while the agent was off is read from its start.
            // One that is only now configured is read from its end.
            let whole = read_existing || (same_limits && known.contains(&self.patterns[f.pattern]));
            self.add(&f, whole, &mut problems);
        }
        // Older files first, so lines go out in the order they were written.
        self.tails.sort_by_key(|t| (t.left.is_none(), t.changed));
        status.files.store(self.tails.len() as u64, Ordering::Relaxed);
        status.replace("file:", problems.texts());
    }

    /// False once a file is no longer part of the settings.
    fn wanted(&self, path: &Path) -> bool {
        self.patterns.iter().any(|p| glob::Pattern::new(p).is_ok_and(|p| sys::matches(&p, path))) && !self.exclude.iter().any(|x| sys::matches(x, path))
    }
    fn taken(&self, id: Id) -> bool {
        self.tails.iter().any(|t| t.id == id)
    }

    /// Finds the text that followed each saved place, whatever happened to the files.
    fn place(&mut self, places: &[FilePos], current: &mut HashMap<PathBuf, Found>, batch: &mut Batch, problems: &mut Problems) {
        // Files that only changed their name come first. What is left after that was
        // really copied, emptied, packed or deleted.
        let mut left: Vec<&FilePos> = places.iter().filter(|p| self.wanted(&p.path)).collect();
        let mut last: BTreeMap<&Path, i64> = BTreeMap::new();
        for p in &left {
            let l = last.entry(&p.path).or_insert(0);
            *l = (*l).max(p.changed);
        }
        left.retain(|p| !self.by_inode(p, current));
        left.retain(|p| !self.cut_short(p, current, batch));
        for p in left {
            self.by_text(p, current, batch, problems);
        }
        for (path, since) in last {
            self.between(path, since, current);
        }
    }

    /// Rotated more than once while nobody looked: read what lies in between.
    fn between(&mut self, path: &Path, since: i64, current: &mut HashMap<PathBuf, Found>) {
        for (copy, m) in old_copies(path) {
            if self.unread(&copy, &m, since) {
                current.retain(|_, f| f.id != m.id);
                self.follow_copy(&copy, path);
            }
        }
    }

    /// The same for files that appeared and were already rotated before the first look.
    fn never_seen(&mut self, new: Vec<PathBuf>, current: &HashMap<PathBuf, Found>) {
        let mut folders: HashMap<PathBuf, Vec<String>> = HashMap::new();
        for path in new {
            let Some(dir) = path.parent() else { continue };
            let names = folders.entry(dir.into()).or_insert_with(|| names_in(dir));
            let since = self.finished.iter().filter(|p| p.path == path).map(|p| p.changed).fold(self.since, i64::max);
            for (copy, m) in copies_among(&path, names) {
                // What the settings name themselves is read under its own name.
                if self.unread(&copy, &m, since) && !current.values().any(|f| f.id == m.id) {
                    self.follow_copy(&copy, &path);
                }
            }
        }
    }

    /// Whether this old copy holds lines written after `since` that nobody read.
    fn unread(&self, copy: &Path, m: &Meta, since: i64) -> bool {
        // app-2.log may be a copy of app.log, or a log of its own. A copy that we never
        // saw cannot be older than our last look.
        m.changed >= since && m.born.is_none_or(|b| b >= since - LATE) && !packed(&copy.to_string_lossy()) && !self.taken(m.id)
    }

    fn follow_copy(&mut self, copy: &Path, was: &Path) {
        let Ok((f, m)) = self.links.open(copy) else { return };
        // Finished before, and now somebody wrote to it again.
        let place = self.finished.iter().rev().find(|p| p.ino == m.id.1).and_then(|p| Tail::new(copy, f.try_clone().ok()?, &m).resumed(p));
        self.renamed(place.unwrap_or_else(|| Tail::new(copy, f, &m)), was);
    }

    fn finish(&mut self, p: FilePos) {
        if self.finished.len() >= MAX_FINISHED {
            // What is forgotten must not count as unread later.
            self.since = self.finished.pop_front().map_or(self.since, |p| self.since.max(p.changed));
        }
        self.finished.push_back(p);
    }

    /// Follows an old copy. It keeps the name it had, so its lines are filed under the
    /// log they belong to and a restart knows which settings it falls under.
    fn renamed(&mut self, mut t: Tail, was: &Path) {
        (t.path, t.label, t.left) = (was.into(), label(was), Some(Instant::now()));
        self.tails.push(t);
    }

    /// Finds the file itself, under its old name or a new one.
    fn by_inode(&mut self, p: &FilePos, current: &mut HashMap<PathBuf, Found>) -> bool {
        let watched = current.values().find(|f| f.id.1 == p.ino && f.path.parent() == p.path.parent()).map(|f| f.path.clone());
        let found = watched.clone().or_else(|| old_copies(&p.path).into_iter().find(|(_, m)| m.id.1 == p.ino).map(|(path, _)| path));
        let Some(path) = found else { return false };
        let Some(t) = self.links.open(&path).ok().and_then(|(f, m)| Tail::new(&path, f, &m).resumed(p)) else { return false };
        if t.id.1 != p.ino || self.taken(t.id) {
            return false;
        }
        current.retain(|_, f| f.id != t.id);
        if watched.is_some() { self.tails.push(t) } else { self.renamed(t, &p.path) }
        true
    }

    /// The same file without its end, as after a power cut.
    fn cut_short(&mut self, p: &FilePos, current: &mut HashMap<PathBuf, Found>, batch: &mut Batch) -> bool {
        let Some(f) = current.get(&p.path).filter(|f| f.id.1 == p.ino && !self.taken(f.id)) else { return false };
        let Ok((file, m)) = self.links.open(&f.path) else { return false };
        let len = m.len;
        let t = match file.try_clone().ok().and_then(|c| Tail::new(&p.path, c, &m).shortened(p)) {
            Some(t) => t,
            // So new that nothing of it had reached the disk.
            None if self.rebooted && len == 0 && !p.earlier.is_empty() => Tail::new(&p.path, file, &m),
            None => return false,
        };
        let name = p.path.display();
        let (kind, text) = if self.rebooted {
            ("lines_lost", format!("The end of {name} did not survive a crash of the machine. What the agent had sent before is safe on the server"))
        } else {
            ("log_emptied", format!("{name} lost its last lines while the agent was off"))
        };
        batch.note(kind, &p.path.to_string_lossy(), text);
        current.retain(|_, f| f.id != t.id);
        self.tails.push(t);
        true
    }

    /// The file is not there any more. Finds a copy with the same text, or says so.
    fn by_text(&mut self, p: &FilePos, current: &mut HashMap<PathBuf, Found>, batch: &mut Batch, problems: &mut Problems) {
        let copies = old_copies(&p.path);
        let here = match self.links.open(&p.path) {
            Ok((f, m)) => Some(Tail::new(&p.path, f, &m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !copies.is_empty() => None,
            Err(e) => {
                // Perhaps a disk not mounted yet, or a passing lack of rights.
                if sys::now_ms() - p.seen < KEEP_MISSING_MS {
                    self.parked.push(p.clone());
                    current.remove(&p.path);
                    if e.kind() != io::ErrorKind::NotFound {
                        problems.add(UNREAD, &p.path, e);
                    }
                }
                return;
            }
        };
        if p.offset == 0 {
            return; // Nothing was read yet, so there is no text to look for.
        }
        // Same text under a new inode, as after a restore or on a network disk.
        if let Some(t) = here.filter(|t| !self.taken(t.id)).and_then(|t| t.resumed(p)) {
            current.retain(|_, f| f.id != t.id);
            self.tails.push(t);
            return;
        }
        let copy = copies.iter().rev().filter(|(path, m)| !packed(&path.to_string_lossy()) && !self.taken(m.id)).find_map(|(path, _)| {
            let (f, m) = self.links.open(path).ok()?;
            Tail::new(path, f, &m).resumed(p)
        });
        if let Some(t) = copy {
            current.retain(|_, f| f.id != t.id);
            return self.renamed(t, &p.path);
        }
        // When the file's present owner is known too, this was an older copy that
        // has since been cleaned up.
        if self.tails.iter().any(|t| t.path == p.path && t.left.is_none()) {
            return;
        }
        let name = p.path.display();
        if just_rotated(&p.path) || copies.iter().any(|c| packed(&c.0.to_string_lossy()) && c.1.changed >= p.changed) {
            eprintln!("{name} was rotated and packed while the agent was off, so its last lines may be missing");
        } else {
            batch.note("log_emptied", &p.path.to_string_lossy(), format!("{name} lost its contents while the agent was off, and no rotated copy exists"));
        }
    }

    fn add(&mut self, f: &Found, whole: bool, problems: &mut Problems) {
        if self.taken(f.id) {
            return;
        }
        let mut refuse = |why: String| problems.add(UNREAD, &f.path, why);
        match self.links.open(&f.path) {
            Ok((file, m)) if looks_binary(&file) => {
                refuse("it does not look like text".into());
                self.ignored.insert(f.id, (m.len, m.touched));
            }
            Ok((file, m)) => {
                // A fresh copy of a file we follow, made by rotation: its beginning is
                // already read, so only what follows our place is new.
                let name = |p: &Path| p.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let copied = self.tails.iter().filter(|t| whole && t.offset > 0 && t.path.parent() == f.path.parent() && is_old_copy(&name(&t.path), &name(&f.path)));
                let copied = copied.into_iter().find_map(|t| Tail::new(&f.path, file.try_clone().ok()?, &m).resumed(&t.pos()));
                let t = Tail::new(&f.path, file, &m);
                match if let Some(c) = copied { Ok(c) } else if whole { Ok(t) } else { t.at_end() } {
                    Ok(t) => self.tails.push(t),
                    Err(e) => refuse(e.to_string()),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => refuse(e.to_string()),
        }
    }

    /// Looks for new, renamed and deleted files. `low_disk` lets go of deleted files
    /// that wait to be read, because holding them open keeps the disk full.
    pub fn scan(&mut self, batch: &mut Batch, status: &Status, low_disk: bool) {
        self.hurry = false;
        self.looked = sys::now_ms();
        let (found, mut problems, many) = self.find();
        problems.other.append(&mut self.trouble);
        let mut by_id: HashMap<Id, Found> = found.into_iter().map(|f| (f.id, f)).collect();
        let mut keep = Vec::with_capacity(self.tails.len());
        let mut beside = 0;
        let mut moved: Vec<(PathBuf, i64)> = Vec::new();
        for mut t in std::mem::take(&mut self.tails) {
            if let Some(f) = by_id.remove(&t.id) {
                // Renamed to another watched name: the same file, so read it once.
                (t.path, t.left) = (f.path, None);
                keep.push(t);
                continue;
            }
            // Still there, and only not seen because somebody made too many others.
            if many && beside < self.max_left && t.left.is_none() && sys::meta_at(&t.path, false).is_ok_and(|m| m.id == t.id) {
                beside += 1;
                keep.push(t);
                continue;
            }
            let Ok(m) = sys::meta(&t.file) else { continue };
            let deleted = m.gone;
            if t.left.is_none() {
                t.left = Some(Instant::now());
                t.grew = Instant::now();
                moved.push((t.path.clone(), t.changed));
                // On Windows the name of a deleted file can stay until everyone closes it.
                let there = sys::meta_at(&t.path, false).is_ok_and(|m| !m.gone);
                if deleted && !there && !just_rotated(&t.path) {
                    batch.note("log_deleted", &t.label, format!("{} was deleted, and no rotated copy exists", t.label));
                }
            }
            let unread = m.len.saturating_sub(t.offset);
            if low_disk && deleted && unread > 0 {
                batch.note("lines_lost", &t.label, format!("{unread} bytes of {} were given up: the file was deleted and the disk is full", t.label));
                eprintln!("{}: {unread} bytes given up, the file was deleted and the disk is full", t.label);
                continue;
            }
            let limit = if deleted { KEEP_DELETED } else { self.keep_renamed };
            if t.quiet == Some((m.len, m.changed)) && t.grew.elapsed() >= limit {
                t.last_words(batch);
                self.finish(t.pos());
                continue;
            }
            keep.push(t);
        }
        self.tails = keep;

        let mut current: HashMap<PathBuf, Found> = by_id.into_values().map(|f| (f.path.clone(), f)).collect();
        let parked = std::mem::take(&mut self.parked);
        self.place(&parked, &mut current, batch, &mut problems);
        for (path, since) in &moved {
            self.between(path, *since, &mut current);
        }
        let seen = |p: &Path| moved.iter().any(|m| m.0 == p) || parked.iter().any(|m| m.path == p) || self.tails.iter().any(|t| t.path == p);
        let new = current.keys().filter(|p| !seen(p)).cloned().collect();
        self.never_seen(new, &current);
        let mut new: Vec<Found> = current.into_values().collect();
        new.sort_by_key(|f| f.changed);
        for f in new {
            self.add(&f, true, &mut problems);
        }
        self.let_go(batch);
        status.files.store(self.tails.len() as u64, Ordering::Relaxed);
        status.replace("file:", problems.texts());
    }

    /// Lets go of old files when too many of them are held open, first of those that were read
    /// to their end and had no new line for the longest time.
    fn let_go(&mut self, batch: &mut Batch) {
        let mut left: Vec<(bool, Instant, usize)> = self.tails.iter().enumerate().filter(|(_, t)| t.left.is_some()).map(|(i, t)| {
            let read = sys::meta(&t.file).is_ok_and(|m| t.quiet == Some((m.len, m.changed)));
            (!read, t.grew, i)
        }).collect();
        if left.len() <= self.max_left {
            return;
        }
        left.sort();
        // What still has lines gets twice the room, because those would be lost.
        let (done, waiting): (Vec<_>, Vec<_>) = (left.iter().filter(|l| !l.0).map(|l| l.2).collect(), left.iter().filter(|l| l.0).map(|l| l.2).collect());
        let over = left.len() - self.max_left;
        let mut go: Vec<usize> = done.into_iter().take(over).chain(waiting.iter().copied().take(waiting.len().saturating_sub(2 * self.max_left))).collect();
        go.sort_by_key(|i| std::cmp::Reverse(*i));
        let mut lost = Vec::new();
        for i in go {
            let t = self.tails.remove(i);
            if waiting.contains(&i) {
                lost.push(t.label);
            } else {
                t.last_words(batch);
                self.finish(t.pos());
            }
        }
        if let Some(l) = lost.last() {
            batch.note("lines_lost", l, format!("The last lines of {} files such as {l} were given up: too many files were renamed or deleted at once", lost.len()));
        }
    }

    /// Reads what is new into the batch. Returns true if a file has more to give.
    pub fn read(&mut self, batch: &mut Batch) -> bool {
        let n = self.tails.len();
        if !self.join.is_empty() {
            self.tails.iter_mut().for_each(|t| t.join = self.join.iter().any(|p| sys::matches(p, &t.path)));
        }
        let mut failed = Vec::new();
        let mut more = false;
        for k in 0..n {
            let i = (self.turn + k) % n;
            let t = &mut self.tails[i];
            match t.read(&mut self.buf, batch) {
                // Until we close it, nobody can create a new file with this name.
                Ok(Outcome::End) if cfg!(windows) => self.hurry |= t.left.is_none() && sys::meta(&t.file).is_ok_and(|m| m.gone),
                Ok(Outcome::End) => {}
                Ok(Outcome::More) => {
                    // Start with the next file, so one busy log cannot starve the others.
                    self.turn = (i + 1) % n;
                    more = true;
                    break;
                }
                Ok(Outcome::Replaced) => self.replaced(i, batch),
                Err(e) => failed.push((i, e)),
            }
        }
        // Such as a network disk that went away. The next scan opens the file again.
        failed.sort_by_key(|(i, _)| std::cmp::Reverse(*i));
        for (i, e) in failed {
            let t = self.tails.remove(i);
            self.trouble.insert(format!("file:failed{}", self.trouble.len().min(3)), format!("Reading {} failed: {e}", t.label));
            self.parked.push(t.pos());
        }
        // A buffer that once held a long line need not stay large.
        self.buf.clear();
        self.buf.shrink_to(CHUNK);
        more
    }

    /// The file was emptied in place. If rotation copied it first, the copy still has
    /// the lines written between our last look and the emptying.
    fn replaced(&mut self, i: usize, batch: &mut Batch) {
        let p = self.tails[i].pos();
        let same = self.tails[i].file.try_clone().ok().and_then(|f| {
            let m = sys::meta(&f).ok()?;
            Tail::new(&p.path, f, &m).shortened(&p)
        });
        if let Some(mut t) = same {
            (t.path, t.label, t.left) = (self.tails[i].path.clone(), self.tails[i].label.clone(), self.tails[i].left);
            batch.note("log_emptied", &t.label, format!("{} lost its last lines", t.label));
            self.tails[i] = t;
            return;
        }
        let copy = old_copies(&p.path).into_iter().rev().filter(|(path, _)| !packed(&path.to_string_lossy())).find_map(|(path, m)| {
            if self.tails.iter().any(|t| t.id == m.id) || p.offset == 0 {
                return None;
            }
            let (f, m) = self.links.open(&path).ok()?;
            Tail::new(&path, f, &m).resumed(&p)
        });
        let t = &mut self.tails[i];
        if copy.is_none() && t.left.is_none() && !just_rotated(&p.path) {
            batch.note("log_emptied", &t.label, format!("{} was emptied, and no rotated copy exists", t.label));
        }
        (t.offset, t.skip, t.quiet) = (0, false, None);
        t.before.clear();
        t.earlier.clear();
        if let Some(c) = copy {
            self.renamed(c, &p.path);
        }
    }

    pub fn positions(&self) -> Vec<FilePos> {
        self.tails.iter().map(Tail::pos).chain(self.parked.iter().cloned()).collect()
    }
    pub fn list(&self) -> Vec<&Path> {
        self.tails.iter().map(|t| t.path.as_path()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_of_its_own_is_no_old_copy() {
        let files = Files::new(&Config::default());
        let now = 1_800_000_000_000;
        let unread = |name: &str, changed, born| {
            let m = Meta { id: (1, 2), len: 9, changed, touched: changed, born, is_file: true, is_link: false, gone: false, mode: 0, owner: (0, 0) };
            files.unread(Path::new(name), &m, now)
        };
        assert!(unread("/x/app-2.log", now + 5, Some(now + 1)) && unread("/x/app-2.log", now + 5, None), "rotated since the last look");
        assert!(!unread("/x/app-2.log", now - 5, Some(now - 90_000)), "older than the last look");
        assert!(!unread("/x/app-2.log", now + 5, Some(now - 2 * LATE)), "in use for hours, so it is another log");
        assert!(!unread("/x/app.log.2.gz", now + 5, None), "packed");
    }
}
