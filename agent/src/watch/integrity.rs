//! Compares important files with the last look. Finds changes that no one saw
//! happen: made while the agent was off, from another system, or past the kernel.
use super::{hash::digest, load, pack, write, Ctx, Root};
use crate::feed::{Done, Event};
use crate::sys::{self, Meta};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const PICTURE: &str = "files.picture";
const EVERY: Duration = Duration::from_secs(60);
/// When nothing tells us about writes. What changes twice in between is seen once.
const ALONE: Duration = Duration::from_secs(15);
/// After a reported write. Long enough for the program to finish it.
const SOON: Duration = Duration::from_secs(3);
const MOST_FILES: usize = 200_000;
/// Below one place. A user who fills a folder must not switch off the watch over the others.
const MOST_EACH: usize = if cfg!(test) { 300 } else { 100_000 };

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    id: (u64, u64),
    len: u64,
    changed: i64,
    touched: i64,
    mode: u32,
    owner: (u32, u32),
    /// None for files that could not be read.
    sha256: Option<String>,
}

impl Seen {
    fn new(m: &Meta, sha256: Option<String>) -> Self {
        Self { id: m.id, len: m.len, changed: m.changed, touched: m.touched, mode: m.mode, owner: m.owner, sha256 }
    }
    fn untouched(&self, m: &Meta) -> bool {
        *self == Self::new(m, self.sha256.clone())
    }
}

pub type Picture = BTreeMap<PathBuf, Seen>;

/// Everything below the roots. Folders that exist but cannot be read are listed
/// apart, because their files are not gone.
#[derive(Default)]
struct Walk {
    files: BTreeMap<PathBuf, Meta>,
    closed: Vec<(PathBuf, String)>,
    /// Places with too many files.
    full: Vec<PathBuf>,
    /// Files, folders and what cannot be read, in this place and in those before it.
    here: usize,
    before: usize,
}
impl Walk {
    /// Counted before anything is kept, because anybody can fill a folder with millions of
    /// files. One with a very long name takes the room of several. False when it is too much.
    fn count(&mut self, p: &Path) -> bool {
        self.here += 1 + p.as_os_str().len() / 256;
        !self.over()
    }
    fn over(&self) -> bool {
        self.here > MOST_EACH || self.before + self.here > MOST_FILES
    }
}

fn walk(ctx: &Ctx, roots: &[Root]) -> Walk {
    let mut w = Walk::default();
    let mut todo: Vec<PathBuf> = Vec::new();
    let folder = |dir: &Path, names: Option<&glob::Pattern>, w: &mut Walk, todo: &mut Vec<PathBuf>| {
        let list = match std::fs::read_dir(dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => return w.closed.push((dir.into(), e.to_string())),
        };
        for e in list.flatten() {
            let p = e.path();
            if names.is_some_and(|n| !n.matches_with(&e.file_name().to_string_lossy(), sys::MATCH)) || ctx.watched.ignored(&p) {
                continue;
            }
            if !w.count(&p) {
                return;
            }
            match e.file_type() {
                Ok(t) if t.is_dir() => {
                    if names.is_none() {
                        todo.push(p);
                    }
                }
                Ok(t) if t.is_file() || t.is_symlink() => match sys::meta_at(&p, false) {
                    Ok(m) => drop(w.files.insert(p, m)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => w.closed.push((p, e.to_string())),
                },
                _ => {}
            }
        }
    };
    let mut all: BTreeMap<PathBuf, Meta> = BTreeMap::new();
    for r in roots {
        w.files.clear();
        w.here = 0;
        let closed = w.closed.len();
        todo.clear();
        match sys::meta_at(&r.path, false) {
            Ok(m) if m.is_file || m.is_link => drop(w.files.insert(r.path.clone(), m)),
            Ok(_) => folder(&r.path, r.names.as_ref(), &mut w, &mut todo),
            Err(_) => {}
        }
        while let Some(d) = todo.pop().filter(|_| !w.over()) {
            folder(&d, None, &mut w, &mut todo);
        }
        if w.over() {
            w.closed.truncate(closed);
            w.full.push(r.path.clone());
        } else {
            w.before += w.here;
            all.append(&mut w.files);
        }
    }
    w.files = all;
    w
}

fn fingerprint(path: &Path, m: &Meta) -> Option<String> {
    if m.is_link {
        // Where a link leads is its content.
        return Some(hex::encode(Sha256::digest(std::fs::read_link(path).ok()?.to_string_lossy().as_bytes())));
    }
    digest(sys::open_log(path, false).ok()?)
}

/// Whether a file is only what the system puts into the home folder of every new account.
fn like_template(path: &Path, sha: &Option<String>) -> bool {
    let Some(t) = path.file_name().map(|n| Path::new("/etc/skel").join(n)).filter(|t| cfg!(unix) && t != path) else { return false };
    sha.is_some() && sys::meta_at(&t, false).ok().and_then(|m| fingerprint(&t, &m)) == *sha
}

struct Watcher<'a> {
    ctx: &'a Ctx,
    picture: Option<Picture>,
}

impl Watcher<'_> {
    /// Compares, and hands over what is different. False when the agent is stopping.
    fn look(&mut self, now: i64) -> bool {
        self.compare(now, software_update(now))
    }
    /// An installation (`update`) excuses what it does itself, and nothing that somebody else
    /// does meanwhile.
    fn compare(&mut self, now: i64, update: bool) -> bool {
        let ctx = self.ctx;
        ctx.watched.refresh();
        let w = walk(ctx, &ctx.watched.list());
        match w.full.first() {
            Some(p) => ctx.status.set("too many files", format!("{} holds too many files to compare, so changes there can be missed{}. Leave it out under monitor.paths, or look at what fills it",
                p.display(), if w.full.len() > 1 { format!(" (and in {} more places)", w.full.len() - 1) } else { String::new() })),
            None => ctx.status.clear("too many files"),
        }
        match w.closed.first() {
            Some((p, e)) => ctx.status.set("files", format!("{} of the watched places cannot be read, such as {} ({e})", w.closed.len(), p.display())),
            None => ctx.status.clear("files"),
        }
        let first = self.picture.is_none();
        let old = self.picture.get_or_insert_default();
        let mut unknown: Vec<(usize, PathBuf)> = Vec::new();
        let mut lines = Vec::new();
        let mut different = first;
        for (path, m) in &w.files {
            if ctx.stop.load(Ordering::Relaxed) {
                // Half a first picture would hide what is missing in it.
                if first {
                    self.picture = None;
                }
                return true;
            }
            let before = old.get(path);
            if before.is_some_and(|b| b.untouched(m)) {
                continue;
            }
            let began = Instant::now();
            let sha = fingerprint(path, m);
            if first {
                std::thread::sleep((began.elapsed() * 3).min(Duration::from_secs(2)));
            }
            let new = Seen::new(m, sha);
            different = true;
            if !first {
                let who = ctx.writers.lock().unwrap().of(path, m.touched);
                let event = |kind| {
                    let mut v = Event::new(kind, if m.touched > 0 && m.touched <= now { m.touched } else { now }).with("TargetFilename", path.to_string_lossy()).with("sha256", new.sha256.clone())
                        .with("Size", m.len).with("PackageUpdate", update && who.as_ref().is_none_or(|w| w.update));
                    if cfg!(unix) {
                        v = v.with("Mode", format!("{:04o}", m.mode)).with("Owner", format!("{}:{}", m.owner.0, m.owner.1));
                    }
                    if let Some(w) = &who {
                        v = v.with("Image", w.image.as_str()).with("User", w.user.as_str()).with("ProcessId", w.pid);
                    }
                    v
                };
                let count = lines.len();
                match before {
                    None => lines.push(event("file_added").with("FromTemplate", like_template(path, &new.sha256).then_some(true)).line()),
                    Some(b) if b.sha256 != new.sha256 => {
                        let mut v = event("file_changed").with("PreviousSha256", b.sha256.clone());
                        if b.mode != new.mode {
                            v = v.with("PreviousMode", format!("{:04o}", b.mode));
                        }
                        lines.push(v.line());
                    }
                    Some(b) if (b.mode, b.owner) != (new.mode, new.owner) => {
                        lines.push(event("file_mode").with("PreviousMode", format!("{:04o}", b.mode)).with("PreviousOwner", format!("{}:{}", b.owner.0, b.owner.1)).line());
                    }
                    _ => {}
                }
                if update && who.is_none() && lines.len() > count {
                    unknown.push((count, path.clone()));
                }
            }
            old.insert(path.clone(), new);
        }
        let closed = |p: &Path| w.closed.iter().any(|(c, _)| p.starts_with(c)) || w.full.iter().any(|c| p.starts_with(c));
        let gone: Vec<PathBuf> = old.keys().filter(|p| !w.files.contains_key(*p) && !closed(p)).cloned().collect();
        for p in gone {
            different = true;
            let b = old.remove(&p).unwrap();
            // No longer watched after a change of the settings is not deleted.
            if !ctx.watched.covers(&p) && sys::meta_at(&p, false).is_ok() {
                continue;
            }
            let mut v = Event::new("file_removed", now).with("TargetFilename", p.to_string_lossy()).with("PreviousSha256", b.sha256);
            let who = ctx.writers.lock().unwrap().deleted(&p);
            v = v.with("PackageUpdate", update && who.as_ref().is_none_or(|w| w.update));
            if let Some(w) = who {
                v = v.with("Image", w.image).with("User", w.user).with("ProcessId", w.pid);
            }
            lines.push(v.line());
        }
        // What is remembered of places that are full now must not pile up either.
        if old.len() > MOST_FILES {
            old.retain(|p, _| !w.full.iter().any(|c| p.starts_with(c)));
        }
        // Nobody saw who did it, so the file has to be one that a package brings.
        #[cfg(target_os = "linux")]
        if !unknown.is_empty() {
            let known = crate::respond::packages_of(&unknown.iter().map(|u| u.1.clone()).collect::<Vec<_>>());
            for (i, _) in unknown.iter().filter(|u| !known.contains(&u.1)) {
                lines[*i] = lines[*i].replacen("\"PackageUpdate\":true", "\"PackageUpdate\":false", 1);
            }
        }
        #[cfg(not(target_os = "linux"))]
        drop(unknown);
        if first {
            let n = old.len();
            lines.push(Event::new("baseline", now).with("Count", n).with("message", format!("Took the first picture of {n} important files. Changes are reported from here on")).line());
        }
        if !different {
            return true;
        }
        ctx.changed.store(!first, Ordering::Relaxed);
        self.hand_over(lines)
    }

    fn hand_over(&self, mut lines: Vec<String>) -> bool {
        let data = match pack(self.picture.as_ref().unwrap()) {
            Ok(d) => d,
            Err(_) => return true,
        };
        let (dir, status) = (self.ctx.state_dir.clone(), self.ctx.status.clone());
        let done: Done = Box::new(move || match write(&dir, PICTURE, &data) {
            Ok(()) => status.clear("picture"),
            Err(e) => status.set("picture", format!("The picture of important files cannot be saved: {e}")),
        });
        let last = lines.split_off(lines.len() - lines.len() % 500);
        while !lines.is_empty() {
            let rest = lines.split_off(500.min(lines.len()));
            if !self.ctx.feed.events(std::mem::replace(&mut lines, rest), None, &self.ctx.stop) {
                return false;
            }
        }
        self.ctx.feed.events(last, Some(done), &self.ctx.stop)
    }
}

/// Whether software was installed or updated in the last quarter of an hour.
pub fn software_update(now: i64) -> bool {
    super::facts::package_places().iter().filter_map(|p| sys::meta_at(p, true).ok()).any(|m| (now - m.changed).abs() < 900_000)
}

pub fn run(ctx: &Ctx) {
    let picture = match load::<Picture>(&ctx.state_dir, PICTURE) {
        Ok(p) => p,
        Err(e) => {
            let text = format!("The saved picture of important files is damaged ({e:#}). A new one is taken, so changes made while the agent was off cannot be seen");
            ctx.status.set("picture", text);
            None
        }
    };
    let mut w = Watcher { ctx, picture };
    let mut last: Option<Instant> = None;
    while !ctx.stop.load(Ordering::Relaxed) {
        let news = ctx.writers.lock().unwrap().news;
        let every = if ctx.told.load(Ordering::Relaxed) { EVERY } else { ALONE };
        if last.is_none_or(|t| t.elapsed() >= every || (news && t.elapsed() >= SOON)) {
            if news {
                ctx.nap(SOON);
            }
            let now = sys::now_ms();
            {
                let mut n = ctx.writers.lock().unwrap();
                n.news = false;
                n.forget_old(now);
            }
            if !w.look(now) {
                return;
            }
            last = Some(Instant::now());
        }
        ctx.nap(Duration::from_millis(500));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use super::super::Writer;
    use crate::config::{Config, Monitor};
    use crate::feed::{Feed, Item};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc::Receiver;

    fn events(rx: &Receiver<Item>) -> Vec<String> {
        let mut all = vec![];
        while let Ok(i) = rx.try_recv() {
            all.extend(i.lines.iter().map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                let name = Path::new(v["TargetFilename"].as_str().unwrap_or("")).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                format!("{} {name}{}", v["nabasiem_event"].as_str().unwrap(), v["Image"].as_str().map(|i| format!(" by {i}")).unwrap_or_default())
            }));
            if let Some(d) = i.done {
                d();
            }
        }
        all
    }

    #[test]
    fn every_kind_of_change_is_found_once() {
        let t = tempfile::tempdir().unwrap();
        let (dir, state) = (fs::canonicalize(t.path()).unwrap().join("etc"), t.path().join("state"));
        fs::create_dir_all(dir.join("deep/er")).unwrap();
        fs::create_dir(&state).unwrap();
        for f in ["a", "b", "mode", "gone", "deep/er/c", "x.swp"] {
            fs::write(dir.join(f), f).unwrap();
        }
        std::os::unix::fs::symlink("a", dir.join("link")).unwrap();
        let cfg = Config { state_dir: state.clone(), monitor: Monitor { integrity: true, paths: vec![dir.to_string_lossy().into()], ignore: vec!["**/*.swp".into()], ..Default::default() }, ..Default::default() };
        let start = || {
            let (feed, rx) = Feed::new(100);
            (Ctx::new(&cfg, feed, Default::default(), Default::default()), rx)
        };
        let (ctx, rx) = start();
        let mut w = Watcher { ctx: &ctx, picture: None };
        w.look(sys::now_ms());
        assert_eq!(events(&rx), ["baseline "]);
        w.look(sys::now_ms());
        assert!(events(&rx).is_empty());

        // The agent is off while things change, then starts with the saved picture.
        let old_time = fs::metadata(dir.join("a")).unwrap().modified().unwrap();
        fs::write(dir.join("a"), "A").unwrap();
        // Setting the old time back does not hide the change.
        fs::File::options().write(true).open(dir.join("a")).unwrap().set_modified(old_time).unwrap();
        fs::write(dir.join("b"), "b").unwrap();
        fs::write(dir.join("deep/er/new"), "n").unwrap();
        fs::write(dir.join("y.swp"), "n").unwrap();
        fs::remove_file(dir.join("gone")).unwrap();
        fs::set_permissions(dir.join("mode"), PermissionsExt::from_mode(0o4755)).unwrap();
        fs::remove_file(dir.join("link")).unwrap();
        std::os::unix::fs::symlink("b", dir.join("link")).unwrap();
        let (ctx, rx) = start();
        ctx.writers.lock().unwrap().note(&dir.join("a"), Writer { update: false, image: "/bin/sed".into(), user: "u".into(), pid: 7, at: sys::now_ms(), deleted: false });
        ctx.writers.lock().unwrap().note(&dir.join("deep/er/new"), Writer { update: false, image: "/bin/rm".into(), user: "u".into(), pid: 8, at: sys::now_ms(), deleted: true });
        let mut w = Watcher { ctx: &ctx, picture: load(&state, PICTURE).unwrap() };
        w.look(sys::now_ms());
        assert_eq!(events(&rx), ["file_changed a by /bin/sed", "file_added new", "file_changed link", "file_mode mode", "file_removed gone"]);
        w.look(sys::now_ms());
        assert!(events(&rx).is_empty());

        // A folder that cannot be read is a problem to report, not a pile of deleted files.
        fs::set_permissions(dir.join("deep"), PermissionsExt::from_mode(0o0)).unwrap();
        w.look(sys::now_ms());
        let as_root = fs::read_dir(dir.join("deep")).is_ok();
        fs::set_permissions(dir.join("deep"), PermissionsExt::from_mode(0o755)).unwrap();
        assert!(events(&rx).is_empty() && (as_root || ctx.status.list()[0].contains("cannot be read")), "{:?}", ctx.status.list());

        // Whoever fills one place switches off the watch over that place, and nothing else.
        let home = dir.with_file_name("home");
        fs::create_dir(&home).unwrap();
        fs::write(home.join("mine"), "1").unwrap();
        let cfg = Config { monitor: Monitor { paths: vec![home.to_string_lossy().into(), dir.to_string_lossy().into()], ..cfg.monitor.clone() }, ..cfg.clone() };
        let (feed, rx2) = Feed::new(100);
        let ctx2 = Ctx::new(&cfg, feed, Default::default(), Default::default());
        let mut w2 = Watcher { ctx: &ctx2, picture: load(&state, PICTURE).unwrap() };
        w2.look(sys::now_ms());
        assert_eq!(events(&rx2), ["file_added mine"]);
        for d in 0..4 {
            fs::create_dir(home.join(d.to_string())).unwrap();
            (0..100).for_each(|i| fs::write(home.join(format!("{d}/{i}")), "").unwrap());
        }
        fs::write(dir.join("a"), "AA").unwrap();
        w2.look(sys::now_ms());
        assert_eq!(events(&rx2), ["file_changed a"]);
        assert!(ctx2.status.list().iter().any(|p| p.contains("home holds too many files")), "{:?}", ctx2.status.list());

        // The same with everything in one folder, and with nothing but folders. Neither is
        // even kept in memory.
        for kind in ["files", "folders"] {
            (0..4).for_each(|d| drop(fs::remove_dir_all(home.join(d.to_string()))));
            let one = home.join("one");
            let _ = fs::remove_dir_all(&one);
            fs::create_dir(&one).unwrap();
            for i in 0..MOST_EACH + 200 {
                let p = one.join(i.to_string());
                if kind == "files" { fs::write(p, "").unwrap() } else { fs::create_dir(p).unwrap() }
            }
            let found = walk(&ctx2, &ctx2.watched.list());
            assert!(found.full == [home.clone()] && found.here <= MOST_EACH + 1 && !found.files.keys().any(|p| p.starts_with(&home)), "{kind}: {:?} {}", found.full, found.here);
            fs::write(dir.join("a"), format!("A {kind}")).unwrap();
            w2.look(sys::now_ms());
            assert_eq!(events(&rx2), ["file_changed a"], "{kind}");
        }
        fs::remove_dir_all(&home).unwrap();
        w2.look(sys::now_ms());
        assert_eq!(events(&rx2), ["file_removed mine"]);

        // Crash before the lines are on disk: the picture stays old, so it is found again.
        fs::write(dir.join("b"), "B").unwrap();
        w.look(sys::now_ms());
        drop(rx);
        let (ctx, rx) = start();
        Watcher { ctx: &ctx, picture: load(&state, PICTURE).unwrap() }.look(sys::now_ms());
        assert_eq!(events(&rx), ["file_changed b"]);
        fs::write(state.join(PICTURE), "junk").unwrap();
        assert!(load::<Picture>(&state, PICTURE).is_err());
    }

    #[test]
    fn an_update_excuses_only_what_it_does_itself() {
        let t = tempfile::tempdir().unwrap();
        let (dir, state) = (fs::canonicalize(t.path()).unwrap().join("etc"), t.path().join("state"));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(&state).unwrap();
        for f in ["installer", "someone", "nobody"] {
            fs::write(dir.join(f), "1").unwrap();
        }
        let cfg = Config { state_dir: state, monitor: Monitor { integrity: true, paths: vec![dir.to_string_lossy().into()], ..Default::default() }, ..Default::default() };
        let (feed, rx) = Feed::new(100);
        let ctx = Ctx::new(&cfg, feed, Default::default(), Default::default());
        let mut w = Watcher { ctx: &ctx, picture: None };
        w.compare(sys::now_ms(), true);
        events(&rx);
        for f in ["installer", "someone", "nobody"] {
            fs::write(dir.join(f), "22").unwrap();
        }
        let by = |image: &str, update| Writer { update, image: image.into(), user: "root".into(), pid: 7, at: sys::now_ms(), deleted: false };
        ctx.writers.lock().unwrap().note(&dir.join("installer"), by("/usr/bin/cp", true));
        ctx.writers.lock().unwrap().note(&dir.join("someone"), by("/usr/bin/cp", false));
        w.compare(sys::now_ms(), true);
        let lines: Vec<Value> = rx.try_iter().flat_map(|i| i.lines).map(|l| serde_json::from_str(&l).unwrap()).collect();
        let excused = |f: &str| lines.iter().find(|v| v["TargetFilename"].as_str().is_some_and(|t| t.ends_with(f))).unwrap()["PackageUpdate"].as_bool();
        assert_eq!((excused("installer"), excused("someone"), excused("nobody")), (Some(true), Some(false), Some(false)));
    }
}
