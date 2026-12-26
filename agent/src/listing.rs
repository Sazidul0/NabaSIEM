//! Which files a pattern from the settings matches. The folders may belong to an account
//! that wants to hide something: it can fill them with millions of files, or with links that
//! lead round in circles for ever. So everything here has an end, a link never comes before
//! the real place, and nothing is kept in memory that does not match.
use crate::sys::{self, MATCH};
use glob::Pattern;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

/// Names looked at for all patterns together, and how many may match. One with a very long
/// path counts as several.
const LOOKED: usize = 400_000;
const KEPT: usize = 50_000;
const DEEPEST: usize = 64;

pub struct Listing {
    /// Which pattern, and what it matched. What was reached through a link comes last.
    pub hits: Vec<(usize, PathBuf)>,
    linked: Vec<(usize, PathBuf)>,
    /// Folders that cannot be read.
    pub closed: Vec<(PathBuf, io::Error)>,
    /// Where it was given up, because there is too much.
    pub cut: Option<PathBuf>,
    looked: usize,
    kept: usize,
    /// Folders that a link led to, so that no circle is followed twice.
    been: HashSet<(usize, usize, (u64, u64))>,
    follow: bool,
}

/// One part of a pattern after the first star.
struct Part {
    name: Pattern,
    /// Holds a star or the like.
    open: bool,
    /// Any number of folders may come before it.
    deep: bool,
}

struct Place<'a> {
    dir: PathBuf,
    parts: &'a [Part],
    depth: usize,
    linked: bool,
}

fn open(p: &str) -> bool {
    p.contains(['*', '?', '['])
}

impl Listing {
    /// `follow` allows links to folders where a pattern says "any number of folders".
    pub fn of(patterns: &[String], follow: bool) -> Self {
        Self::within(patterns, follow, LOOKED, KEPT)
    }
    fn within(patterns: &[String], follow: bool, looked: usize, kept: usize) -> Self {
        let mut l = Self { hits: vec![], linked: vec![], closed: vec![], cut: None, looked, kept, been: HashSet::new(), follow };
        for (i, p) in patterns.iter().enumerate() {
            let (mut base, mut parts, mut deep) = (PathBuf::new(), Vec::new(), false);
            for c in Path::new(p).components() {
                let c = c.as_os_str().to_string_lossy();
                match (&*c, Pattern::new(&c)) {
                    ("**", _) => deep = true,
                    (_, Ok(name)) if open(&c) || deep || !parts.is_empty() => parts.push(Part { name, open: open(&c), deep: std::mem::take(&mut deep) }),
                    _ => base.push(&*c),
                }
            }
            if parts.is_empty() {
                // One that ends in ** names only folders.
                if !deep && std::fs::symlink_metadata(&base).is_ok() {
                    l.hits.push((i, base));
                }
            } else {
                l.folder(i, Place { dir: base, parts: &parts, depth: 0, linked: false });
            }
        }
        l.hits.append(&mut l.linked);
        l
    }

    fn folder(&mut self, i: usize, at: Place) {
        let Some((part, rest)) = at.parts.split_first().filter(|_| self.cut.is_none()) else { return };
        crate::status::alive();
        if !part.open && !part.deep {
            let p = at.dir.join(part.name.as_str());
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                let is_dir = !rest.is_empty() && std::fs::metadata(&p).is_ok_and(|m| m.is_dir());
                self.hit(i, p, is_dir, Place { linked: at.linked || m.is_symlink(), ..at });
            }
            return;
        }
        if at.linked {
            // Each once, however many links lead there.
            let Ok(m) = sys::meta_at(&at.dir, true) else { return };
            if !self.been.insert((i, at.parts.len(), m.id)) {
                return;
            }
        }
        if at.depth > DEEPEST {
            self.cut = Some(at.dir);
            return;
        }
        let list = if sys::on_own_disk(&at.dir) { std::fs::read_dir(&at.dir) } else { Err(io::Error::other("it lies on a disk that is really a program of some user")) };
        let list = match list {
            Ok(l) => l,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return,
            Err(e) => return self.closed.push((at.dir, e)),
        };
        let (mut fit, mut below) = (Vec::new(), Vec::new());
        for e in list {
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    self.closed.push((at.dir.clone(), e));
                    break;
                }
            };
            if self.looked == 0 || self.kept == 0 {
                self.cut = Some(at.dir);
                return;
            }
            self.looked -= 1;
            let fits = part.name.matches_with(&e.file_name().to_string_lossy(), MATCH);
            if !fits && !part.deep {
                continue;
            }
            let p = e.path();
            let link = e.file_type().is_ok_and(|t| t.is_symlink());
            let is_dir = (part.deep || !rest.is_empty()) && if link { std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) } else { e.file_type().is_ok_and(|t| t.is_dir()) };
            if fits || is_dir {
                self.kept = self.kept.saturating_sub(1 + p.as_os_str().len() / 256);
            }
            if part.deep && is_dir {
                below.push((link, p.clone()));
            }
            if fits {
                fit.push((link, p, is_dir));
            }
        }
        // In order, and what really is here before what is only linked.
        fit.sort();
        for (link, p, is_dir) in fit {
            self.hit(i, p, is_dir, Place { dir: PathBuf::new(), linked: at.linked || link, ..at });
        }
        below.sort();
        for (link, dir) in below {
            if link && !self.follow {
                // Only to say which files are left out for that reason.
                let near: Vec<Part> = at.parts.iter().enumerate().map(|(k, p)| Part { name: p.name.clone(), open: p.open, deep: p.deep && k > 0 }).collect();
                if near.iter().all(|p| !p.deep) {
                    self.folder(i, Place { dir, parts: &near, depth: at.depth + 1, linked: true });
                }
                continue;
            }
            self.folder(i, Place { dir, parts: at.parts, depth: at.depth + 1, linked: at.linked || link });
        }
    }

    /// Something that fits the first part. It is found, or the rest is looked for below it.
    fn hit(&mut self, i: usize, p: PathBuf, is_dir: bool, at: Place) {
        let rest = &at.parts[1..];
        if rest.is_empty() {
            if at.linked { self.linked.push((i, p)) } else { self.hits.push((i, p)) }
        } else if is_dir {
            self.folder(i, Place { dir: p, parts: rest, depth: at.depth + 1, linked: at.linked });
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn tree() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().canonicalize().unwrap();
        for f in ["app/a.log", "app/x/b.log", "app/x/y/c.log", "app/x/c.txt", "web/1/e.log", "web/2/e.log", "web/.h/e.log"] {
            fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            fs::write(d.join(f), f).unwrap();
        }
        (t, d)
    }
    fn names(d: &Path, l: &Listing) -> Vec<String> {
        l.hits.iter().map(|h| h.1.strip_prefix(d).unwrap().to_string_lossy().into_owned()).collect()
    }
    fn list(d: &Path, p: &[&str], follow: bool) -> Vec<String> {
        names(d, &Listing::of(&p.iter().map(|p| d.join(p).to_string_lossy().into_owned()).collect::<Vec<_>>(), follow))
    }

    #[test]
    fn patterns_mean_what_they_always_meant() {
        let (_t, d) = tree();
        for p in ["app/a.log", "app/*.log", "app/**/*.log", "**/*.log", "web/*/e.log", "web/[12]/e.log", "**/x/**/*.log", "*/*/e.log", "none/*.log", "none", "app/*", "**/**/c.*", "web/?/*"] {
            let mut want: Vec<String> = glob::glob_with(&d.join(p).to_string_lossy(), MATCH).unwrap().flatten().map(|h| h.strip_prefix(&d).unwrap().to_string_lossy().into_owned()).collect();
            let mut got = list(&d, &[p], false);
            want.sort();
            got.sort();
            assert_eq!(got, want, "{p}");
        }
    }

    /// Two links in one folder are enough to make any number of paths.
    #[test]
    fn links_that_lead_round_in_circles_have_an_end() {
        let (_t, d) = tree();
        for (to, at) in [(".", "app/l1"), (".", "app/l2"), ("..", "app/x/up1"), ("..", "app/x/up2"), ("../web", "app/aaa")] {
            symlink(to, d.join(at)).unwrap();
        }
        let since = std::time::Instant::now();
        let real = ["app/a.log", "app/x/b.log", "app/x/y/c.log", "web/.h/e.log", "web/1/e.log", "web/2/e.log"];
        for follow in [false, true] {
            let got = list(&d, &["**/*.log"], follow);
            assert_eq!(got[..real.len()], real, "the real places first");
            assert!(got.len() < 40, "{}: {got:?}", got.len());
            list(&d, &["*/**/*/**/*.log"], follow);
        }
        assert!(since.elapsed().as_secs() < 5);
        // Nobody can take the place of a log with a link in a folder that comes before it.
        assert_eq!(list(&d, &["app/aaa/*/*.log", "web/1/*.log"], false).iter().position(|p| p == "web/1/e.log"), Some(3), "no star before the link: the settings name it");
        assert_eq!(list(&d, &["app/*/1/*.log", "web/1/*.log"], false), ["web/1/e.log", "app/aaa/1/e.log"]);
    }

    #[test]
    fn a_folder_with_too_much_in_it_is_given_up() {
        let (_t, d) = tree();
        for i in 0..500 {
            fs::write(d.join(format!("app/{i}.log")), "").unwrap();
        }
        let p = [d.join("app/*.log").to_string_lossy().into_owned(), d.join("app/*.txt").to_string_lossy().into_owned()];
        let l = Listing::within(&p, false, 10_000, 100);
        assert!(l.cut == Some(d.join("app")) && l.hits.len() <= 100, "{:?} {}", l.cut, l.hits.len());
        assert_eq!(Listing::within(&p, false, 100, 10_000).cut, Some(d.join("app")));
        assert!(Listing::within(&p, false, 10_000, 10_000).cut.is_none());
        fs::create_dir_all(d.join("d/".repeat(DEEPEST + 3))).unwrap();
        assert!(Listing::of(&[d.join("**/*.log").to_string_lossy().into_owned()], false).cut.is_some());
    }
}
