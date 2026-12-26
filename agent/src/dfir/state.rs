//! Records the state of a machine for an investigation. What disappears first is
//! read first (RFC 3227): programs and connections, then who is signed in, then the
//! files. Nothing on the machine is changed, and every part says when it is incomplete.
use crate::feed::cut;
use crate::sys::{self, Meta};
use crate::watch::hash;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "state_linux.rs"]
mod parts;
#[cfg(windows)]
#[path = "state_windows.rs"]
mod parts;

/// Containment waits for this, so it has to be quick.
const TIME: Duration = Duration::from_secs(40);
const MAX_FILES: usize = 4_000;
/// A file larger than this gets no fingerprint.
const MAX_HASHED: u64 = 64 << 20;
const DAY: i64 = 86_400_000;

type Part = fn(&mut Look) -> Result<Value, String>;

pub struct Look {
    /// Files changed after this time are of interest.
    since: i64,
    until: Instant,
    /// Why the part being read is not complete.
    short: Option<String>,
}

pub fn collect(host: &str, since: i64) -> Value {
    let (now, began) = (sys::now_ms(), Instant::now());
    let since = if since > 0 { since.max(now - 90 * DAY) } else { now - 7 * DAY };
    let mut look = Look { since, until: began + TIME, short: None };
    let (mut all, mut missing, mut order) = (Map::new(), Vec::new(), Vec::new());
    for (name, read) in parts::ORDER {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&mut look))).unwrap_or_else(|_| Err("an error in the agent".into()));
        order.push(json!([name, began.elapsed().as_millis() as u64]));
        let why = match r {
            Ok(v) => {
                all.insert(name.to_string(), v);
                look.short.take()
            }
            Err(e) => Some(e),
        };
        missing.extend(why.map(|w| json!([name, w])));
    }
    json!({"version": 1, "host": host, "os": sys::os_name(), "system": std::env::consts::OS, "agent": env!("CARGO_PKG_VERSION"), "taken": now, "since": since,
        "took_ms": began.elapsed().as_millis() as u64, "order": order, "parts": all, "missing": missing})
}

impl Look {
    fn late(&mut self) -> bool {
        let late = Instant::now() > self.until;
        if late {
            self.short.get_or_insert("there was not enough time".into());
        }
        late
    }

    fn file(&mut self, path: &Path, m: &Meta) -> Value {
        let mut v = json!({"path": path.to_string_lossy(), "size": m.len, "changed": m.changed, "touched": m.touched});
        if cfg!(unix) {
            v["mode"] = format!("{:04o}", m.mode).into();
            v["owner"] = json!([m.owner.0, m.owner.1]);
        }
        if let Some(b) = m.born {
            v["born"] = b.into();
        }
        if m.is_link {
            v["link"] = std::fs::read_link(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default().into();
            return v;
        }
        // Virus scanners look at every file that is opened, which can take longer than all the rest.
        if self.late() {
            return v;
        }
        let Ok(f) = sys::open_log(path, false) else { return v };
        let mut head = [0u8; 4];
        let n = sys::read_at(&f, &mut head, 0).unwrap_or(0);
        let kind = match &head[..n] {
            [0x7f, b'E', b'L', b'F'] => "program",
            [b'M', b'Z', ..] => "program",
            [b'#', b'!', ..] => "script",
            _ => match path.extension().map(|e| e.to_ascii_lowercase()).as_deref().and_then(|e| e.to_str()) {
                Some("ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "hta" | "sh" | "py" | "pl" | "php" | "jsp" | "jspx" | "asp" | "aspx" | "ashx") => "script",
                Some("zip" | "7z" | "rar" | "gz" | "tgz" | "xz" | "bz2" | "zst" | "tar" | "iso" | "img" | "cab") => "archive",
                _ => "",
            },
        };
        if !kind.is_empty() {
            v["kind"] = kind.into();
        }
        if m.len <= MAX_HASHED && (!kind.is_empty() || m.mode & 0o111 != 0) && !self.late() {
            v["sha256"] = hash::digest(f).into();
        }
        v
    }

    /// Keeps the part that is read now from taking all the time that is left.
    fn at_most(&mut self, secs: u64) {
        self.until = self.until.min(Instant::now() + Duration::from_secs(secs));
    }

    /// Goes through folders, nearest first, and never follows links.
    fn walk(&mut self, roots: Vec<PathBuf>, depth: usize, limit: usize, stop: Instant, skip: impl Fn(&Path) -> bool, mut take: impl FnMut(&Path, &Meta) -> bool) -> Vec<(PathBuf, Meta)> {
        let mut out = Vec::new();
        let mut todo: std::collections::VecDeque<(PathBuf, usize)> = roots.into_iter().map(|r| (r, 0)).collect();
        while let Some((dir, deep)) = todo.pop_front() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                if Instant::now() > stop.min(self.until) {
                    self.short.get_or_insert(format!("there was not enough time to look beyond {}", dir.display()));
                    return out;
                }
                let path = e.path();
                let Ok(m) = sys::meta_at(&path, false) else { continue };
                if !m.is_file && !m.is_link && e.file_type().is_ok_and(|t| t.is_dir()) {
                    if deep < depth && !skip(&path) {
                        todo.push_back((path.clone(), deep + 1));
                    }
                    if !cfg!(unix) || m.mode & 0o6000 == 0 {
                        continue;
                    }
                }
                if take(&path, &m) {
                    if out.len() >= limit {
                        self.short.get_or_insert(format!("only the first {limit} files were looked at"));
                        return out;
                    }
                    out.push((path, m));
                }
            }
        }
        out
    }
}

/// The last lines of a file, each of limited length.
fn tail(path: &Path, lines: usize) -> Vec<String> {
    let Ok(f) = sys::open_log(path, false) else { return vec![] };
    let len = sys::meta(&f).map_or(0, |m| m.len);
    let from = len.saturating_sub(256 * 1024);
    let mut b = vec![0u8; (len - from) as usize];
    if sys::read_exact_at(&f, &mut b, from).is_err() {
        return vec![];
    }
    let text = String::from_utf8_lossy(&b);
    let all: Vec<&str> = text.lines().skip((from > 0) as usize).collect();
    all[all.len().saturating_sub(lines)..].iter().map(|l| cut(l, 1000).to_string()).collect()
}

/// Commands people typed, with what is known about the file that holds them.
fn history(look: &mut Look, patterns: &[&str]) -> Value {
    let mut out = Vec::new();
    for f in patterns.iter().flat_map(|p| glob::glob_with(p, sys::MATCH).into_iter().flatten().flatten()).take(200) {
        let Ok(m) = sys::meta_at(&f, false) else { continue };
        let mut v = look.file(&f, &m);
        v["lines"] = tail(&f, 500).into();
        out.push(v);
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine_is_recorded_completely_and_in_order() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("x.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let began = Instant::now();
        let v = collect("here", 0);
        assert!(began.elapsed() < TIME + Duration::from_secs(20), "{:?} {}", began.elapsed(), v["order"]);
        let names: Vec<&str> = v["order"].as_array().unwrap().iter().map(|o| o[0].as_str().unwrap()).collect();
        assert_eq!((names[0], names[1], names.len()), ("processes", "connections", parts::ORDER.len()));
        let me = v["parts"]["processes"].as_array().unwrap().iter().find(|p| p["pid"] == std::process::id()).expect("this program runs");
        assert_eq!(me["sha256"].as_str().unwrap().len(), 64);
        for part in ["autoruns", "users", "admins", "ports", "network"] {
            assert!(v["parts"][part].is_object(), "{part}: {}", v["missing"]);
        }
        println!("{} ms, {} bytes, missing {}, {}", v["took_ms"], v.to_string().len(), v["missing"], v["order"]);
        println!("{:?}", v["parts"].as_object().unwrap().iter().map(|(k, p)| (k, p.to_string().len())).collect::<Vec<_>>());
    }

    #[test]
    fn long_files_give_their_last_lines() {
        let t = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(t.path(), (0..100_000).map(|i| format!("line {i}\n")).collect::<String>()).unwrap();
        let l = tail(t.path(), 3);
        assert_eq!(l, ["line 99997", "line 99998", "line 99999"]);
        std::fs::write(t.path(), "one").unwrap();
        assert_eq!(tail(t.path(), 3), ["one"]);
    }
}
