//! Watches the machine itself: programs, connections, important files, and what is
//! installed, open or set to start by itself.
pub mod checks;
pub mod hash;
pub mod integrity;
pub mod inventory;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod shell;
#[cfg(target_os = "linux")]
#[path = "facts_linux.rs"]
pub mod facts;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
#[path = "facts_windows.rs"]
pub mod facts;

use crate::config::{Config, Monitor};
use crate::feed::Feed;
use crate::status::{vital, Status};
use crate::sys;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const SEEN_UNTIL: &str = "programs.seen";

pub struct Ctx {
    pub monitor: Monitor,
    /// The Windows event logs that are collected.
    pub logs: Vec<String>,
    pub state_dir: PathBuf,
    pub watched: Watched,
    pub writers: Mutex<Writers>,
    /// The system tells us about writes, so there is no need to look often.
    pub told: AtomicBool,
    /// An important file changed, so the list of what starts by itself is worth a look.
    pub changed: AtomicBool,
    pub feed: Feed,
    pub status: Arc<Status>,
    pub stop: Arc<AtomicBool>,
}

impl Ctx {
    pub fn new(cfg: &Config, feed: Feed, status: Arc<Status>, stop: Arc<AtomicBool>) -> Self {
        let watched = Watched::unread(&cfg.monitor);
        let patterns = watched.patterns.clone();
        // A network folder that does not answer must not keep the rest from starting.
        if let Ok(f) = sys::within(Duration::from_secs(20), "the watched folders", move || Ok(Found::new(&patterns))) {
            *watched.now.write().unwrap() = f;
        }
        Self { monitor: cfg.monitor.clone(), logs: cfg.event_logs.clone(), state_dir: cfg.state_dir.clone(), watched, writers: Mutex::default(), told: AtomicBool::new(false), changed: AtomicBool::new(false), feed, status, stop }
    }
    /// Lets the next start tell which programs began in the meantime.
    pub fn seen_until_now(&self) {
        if let Ok(b) = pack(&sys::now_ms()) {
            let _ = write(&self.state_dir, SEEN_UNTIL, &b);
        }
    }
    /// Sleeps, but not past the order to stop.
    pub fn nap(&self, d: Duration) {
        let until = Instant::now() + d;
        while !self.stop.load(Ordering::Relaxed) && Instant::now() < until {
            crate::status::alive();
            std::thread::sleep((until - Instant::now()).min(Duration::from_millis(100)));
        }
    }
}

/// Starts a thread for each part that is switched on.
pub fn start<'a>(s: &'a std::thread::Scope<'a, '_>, ctx: &'a Ctx) {
    let m = &ctx.monitor;
    if m.programs || m.connections {
        #[cfg(target_os = "linux")]
        s.spawn(|| vital("watches programs", || linux::run(ctx)));
        #[cfg(windows)]
        s.spawn(|| vital("watches programs", || windows::run(ctx)));
    }
    if m.integrity {
        s.spawn(|| vital("compares files", || integrity::run(ctx)));
        #[cfg(target_os = "linux")]
        s.spawn(|| vital("compares the history files of shells", || shell::run(ctx)));
    }
    if m.inventory {
        s.spawn(|| vital("takes stock", || inventory::run(ctx)));
    }
}

/// Tells the person installing the agent what will be watched, and what will not work.
pub fn check(cfg: &Config, status: &Status) {
    let m = &cfg.monitor;
    let parts = [(m.programs, "programs"), (m.connections, "connections"), (m.integrity, "important files"), (m.inventory, "accounts, ports, software and what starts by itself")];
    for (_, what) in parts.iter().filter(|p| p.0) {
        println!("Watches  {what}");
    }
    let watched = Watched::new(m);
    if m.integrity && !watched.list().iter().any(|r| r.path.exists()) {
        status.set("integrity", "None of the 'paths' under 'monitor' exists");
    }
    if m.programs || m.connections {
        #[cfg(target_os = "linux")]
        match linux::check(&watched) {
            Ok(missing) if missing.is_empty() => {}
            Ok(missing) => status.set("watch", format!("This kernel does not report everything. Missing: {}", missing.join(", "))),
            Err(e) => status.set("watch", format!("The kernel does not let the agent watch ({e:#}). Without that, it looks once a second and misses what is faster")),
        }
        #[cfg(windows)]
        if m.programs && windows::starts_are_audited() != Some(true) {
            println!("         Programs that run for less than half a second can be missed. 'audit on' changes that");
        }
    }
    if m.inventory {
        let mut trouble = vec![];
        facts::Facts::default().collect(&mut trouble);
        if !trouble.is_empty() {
            status.set("inventory", trouble.join(". "));
        }
    }
}

/// A folder with everything in it, a single file, or the files with fitting names in one folder.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Root {
    pub path: PathBuf,
    pub names: Option<glob::Pattern>,
}
impl Root {
    fn of_user(&self) -> bool {
        ["/home", "/root", "/Users"].iter().any(|d| self.path.starts_with(d)) || self.path.to_string_lossy().to_lowercase().contains(":\\users\\")
    }
}

/// Where the patterns lead at the moment. What belongs to users comes last, so that only
/// they can lose something when there is too much of it.
#[derive(Default)]
struct Found {
    roots: Vec<Root>,
    /// The same for the kernel, which goes by the numbers of files. 1 means this one and what
    /// is directly in it, 3 also everything below.
    #[cfg_attr(windows, allow(dead_code))]
    numbers: Arc<Vec<(u64, u32)>>,
}

/// Folders that one pattern may lead to within the folder of one user.
const MOST_BELOW: usize = if cfg!(test) { 5 } else { 500 };

/// The folders that a pattern leads to. Below each hit of the first part with a star there
/// are only so many, so nobody can hide the folders of others behind lots of their own.
fn places(pattern: &Path) -> Vec<PathBuf> {
    let star = |p: &Path| p.to_string_lossy().contains(['*', '?', '[']);
    let parts: Vec<_> = pattern.components().collect();
    let first = parts.iter().position(|c| star(Path::new(c))).unwrap_or(parts.len().saturating_sub(1));
    let (base, rest): (PathBuf, PathBuf) = (parts[..=first].iter().collect(), parts[first + 1..].iter().collect());
    glob::glob_with(&base.to_string_lossy(), sys::MATCH).into_iter().flatten().flatten().flat_map(|b| {
        if star(&rest) {
            return facts::below(&b, &rest, MOST_BELOW);
        }
        let p = if rest.as_os_str().is_empty() { b } else { b.join(&rest) };
        if p.exists() { vec![p] } else { vec![] }
    }).collect()
}

impl Found {
    /// Looks at the disks, so it can wait for one that does not answer.
    fn new(patterns: &[String]) -> Self {
        let (mut roots, mut known) = (Vec::new(), HashSet::new());
        // /bin is often a link to /usr/bin. Looking once is enough.
        let real = |p: PathBuf| std::fs::canonicalize(&p).ok().map(|r| if cfg!(windows) { p } else { r });
        for p in patterns {
            let path = Path::new(p);
            let last = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let names = if last.contains(['*', '?', '[']) { glob::Pattern::new(&last).ok() } else { None };
            let Some(dir) = path.parent().filter(|d| !last.is_empty() && !d.as_os_str().is_empty()) else {
                roots.extend(real(path.into()).map(|path| Root { path, names: None }));
                continue;
            };
            for hit in places(dir) {
                // A file that does not exist yet counts if its folder does: to make it is what matters.
                let there = names.is_none() && hit.join(&last).exists();
                let path = if there { real(hit.join(&last)) } else { real(hit).map(|h| if names.is_none() { h.join(&last) } else { h }) };
                roots.extend(path.map(|path| Root { path, names: names.clone() }).filter(|r| known.insert(r.clone())));
            }
        }
        roots.sort_by_key(Root::of_user);
        Self { numbers: Arc::new(numbers(&roots)), roots }
    }
}

#[cfg(target_os = "linux")]
fn numbers(roots: &[Root]) -> Vec<(u64, u32)> {
    use std::os::unix::fs::MetadataExt;
    let (mut all, mut at) = (Vec::<(u64, u32)>::new(), HashMap::new());
    let mut add = |ino: u64, how: u32| {
        let i = *at.entry(ino).or_insert(all.len());
        if i == all.len() {
            all.push((ino, how));
        }
        all[i].1 |= how;
    };
    for r in roots {
        let is = std::fs::metadata(&r.path).ok();
        if let Some(m) = &is {
            add(m.ino(), if r.names.is_none() { 3 } else { 1 });
        }
        // Editors put a new file in the place of the old one, so its folder counts, too.
        if !is.is_some_and(|m| m.is_dir()) {
            if let Some(m) = r.path.parent().and_then(|d| std::fs::metadata(d).ok()) {
                add(m.ino(), 1);
            }
        }
    }
    all
}
#[cfg(not(target_os = "linux"))]
fn numbers(_: &[Root]) -> Vec<(u64, u32)> {
    vec![]
}

/// Which files must not change unnoticed.
pub struct Watched {
    patterns: Vec<String>,
    ignore: Vec<glob::Pattern>,
    now: RwLock<Found>,
}

impl Watched {
    pub fn new(m: &Monitor) -> Self {
        let w = Self::unread(m);
        w.refresh();
        w
    }
    fn unread(m: &Monitor) -> Self {
        let patterns = if m.paths.is_empty() { facts::IMPORTANT.iter().map(|p| facts::expand(p)).collect() } else { m.paths.clone() };
        let ignore = facts::UNIMPORTANT.iter().map(|p| facts::expand(p)).chain(m.ignore.iter().cloned()).filter_map(|p| glob::Pattern::new(&p).ok()).collect();
        Self { patterns, ignore, now: RwLock::default() }
    }
    /// Looks which of the patterns lead somewhere, because home folders come and go.
    pub fn refresh(&self) {
        let found = Found::new(&self.patterns);
        *self.now.write().unwrap() = found;
    }
    pub fn list(&self) -> Vec<Root> {
        self.now.read().unwrap().roots.clone()
    }
    /// What the kernel is to watch. Never touches a disk, so it never waits for one.
    #[cfg(target_os = "linux")]
    pub fn numbers(&self) -> Arc<Vec<(u64, u32)>> {
        self.now.read().unwrap().numbers.clone()
    }
    pub fn ignored(&self, path: &Path) -> bool {
        self.ignore.iter().any(|p| sys::matches(p, path))
    }
    pub fn covers(&self, path: &Path) -> bool {
        let inside = |r: &Root| match &r.names {
            None => path.starts_with(&r.path),
            Some(n) => path.parent() == Some(&r.path) && path.file_name().is_some_and(|f| n.matches_with(&f.to_string_lossy(), sys::MATCH)),
        };
        self.now.read().unwrap().roots.iter().any(inside) && !self.ignored(path)
    }
}

#[derive(Clone, Debug)]
pub struct Writer {
    pub image: String,
    pub user: String,
    pub pid: u32,
    pub at: i64,
    pub deleted: bool,
    /// It installs software, or something that does started it.
    pub update: bool,
}

/// Who touched a watched file last. Lets the comparison of files name the program.
#[derive(Default)]
pub struct Writers {
    last: HashMap<PathBuf, Writer>,
    /// Bytes of text in it. Paths can be long, and anybody can make many.
    text: usize,
    pub news: bool,
}
impl Writers {
    pub fn note(&mut self, path: &Path, w: Writer) {
        self.keep(path, w);
        self.news = true;
    }
    /// The same for a file that the comparison of important files leaves out.
    pub fn keep(&mut self, path: &Path, w: Writer) {
        if self.last.len() > 20_000 || self.text > 16 << 20 {
            self.last.clear();
            self.text = 0;
        }
        self.text += path.as_os_str().len() + w.image.len();
        self.last.insert(path.into(), w);
    }
    /// Who made the file what it is since `touched`. Only if the times fit: someone
    /// else may have changed it in a way that was not seen.
    pub fn of(&self, path: &Path, touched: i64) -> Option<Writer> {
        self.last.get(path).filter(|w| !w.deleted && (touched - w.at).abs() < 10_000).cloned()
    }
    pub fn deleted(&self, path: &Path) -> Option<Writer> {
        self.last.get(path).filter(|w| w.deleted).cloned()
    }
    pub fn forget_old(&mut self, now: i64) {
        self.last.retain(|_, w| now - w.at < 600_000);
        self.text = self.last.iter().map(|(p, w)| p.as_os_str().len() + w.image.len()).sum();
    }
}

pub fn pack(data: &impl serde::Serialize) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(&serde_json::to_vec(data)?, 3)
}
/// Saves a picture of the machine so that a power cut leaves the old or the new one.
pub fn write(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = dir.join(format!("{name}.new"));
    let mut f = sys::private_file().create(true).truncate(true).open(&tmp)?;
    f.write_all(data)?;
    f.sync_data()?;
    drop(f);
    sys::rename_durably(&tmp, &dir.join(name))
}
/// None when there is none yet. An unreadable one is an error, so that it is not
/// silently replaced by a picture of a machine that was changed meanwhile.
// Nobody else can write to this folder.
#[allow(clippy::disallowed_methods)]
pub fn load<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> anyhow::Result<Option<T>> {
    match std::fs::read(dir.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(b) => Ok(Some(serde_json::from_slice(&zstd::stream::decode_all(&b[..])?)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The folder as the agent names it. Windows would put `\\?\` in front, where the `?` counts as a pattern.
    fn real(d: &Path) -> PathBuf {
        if cfg!(windows) { d.into() } else { d.canonicalize().unwrap() }
    }

    #[test]
    fn a_file_counts_before_it_exists() {
        let d = tempfile::tempdir().unwrap();
        let base = real(d.path());
        let home = base.join("home");
        for who in ["ann", "bob"] {
            std::fs::create_dir_all(home.join(who)).unwrap();
        }
        std::fs::write(home.join("ann/.profile"), "x").unwrap();
        let at = |p: &str| base.join(p).to_string_lossy().into_owned();
        let m = Monitor { paths: vec![at("home/*/.profile"), at("home/*/.ssh"), at("home/*/lib/*.pth"), at("nowhere/file")], ..Default::default() };
        let w = Watched::new(&m);
        assert!(w.covers(&home.join("ann/.profile")) && w.covers(&home.join("bob/.profile")), "one is there, one is not yet");
        assert!(w.covers(&home.join("bob/.ssh/authorized_keys")));
        assert!(!w.covers(&home.join("bob/.profile2")) && !w.covers(&home.join("bob")) && !w.covers(&home.join("bob/lib/x.pth")));
        assert_eq!(w.list().len(), 4, "a folder that does not exist gives nothing: {:?}", w.list());
        std::fs::create_dir_all(home.join("bob/lib")).unwrap();
        w.refresh();
        assert!(w.covers(&home.join("bob/lib/x.pth")) && !w.covers(&home.join("bob/lib/deep/x.pth")));
    }

    /// One user makes thousands of folders that fit. There is room for some of them, and
    /// for everything of the others.
    #[test]
    fn nobody_hides_others_behind_folders_of_their_own() {
        let d = tempfile::tempdir().unwrap();
        let home = real(d.path()).join("home");
        for i in 0..MOST_BELOW + 20 {
            std::fs::create_dir_all(home.join(format!("ann/lib/python3{i}/site"))).unwrap();
        }
        std::fs::create_dir_all(home.join("bob/lib/python3/site")).unwrap();
        let w = Watched::new(&Monitor { paths: vec![home.join("*/lib/python3*/site/*.pth").to_string_lossy().into_owned()], ..Default::default() });
        assert_eq!(w.list().len(), MOST_BELOW + 1);
        assert!(w.covers(&home.join("bob/lib/python3/site/x.pth")));
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let ino = std::fs::metadata(home.join("bob/lib/python3/site")).unwrap().ino();
            assert!(w.numbers().contains(&(ino, 1)) && w.numbers().len() == MOST_BELOW + 1, "{:?}", w.numbers());
            // The numbers stay as they were until somebody looks again: the kernel's part asks no disk.
            std::fs::remove_dir_all(&home).unwrap();
            assert_eq!(w.numbers().len(), MOST_BELOW + 1);
            w.refresh();
            assert!(w.numbers().is_empty());
        }
    }
}
