//! What is wrong right now. Shown in the console through heartbeats, and written
//! to the agent's own log once per change, so the log cannot feed on itself.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

static FILE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// A Windows service has no console, so its own log is a file.
pub fn write_to(path: &std::path::Path) {
    *FILE.lock().unwrap() = Some(path.into());
}
/// Writes to the agent's own log.
pub fn say(text: &str) {
    eprintln!("{text}");
    if let Some(p) = &*FILE.lock().unwrap() {
        use std::io::Write;
        if std::fs::metadata(p).is_ok_and(|m| m.len() > 1 << 20) {
            let _ = std::fs::rename(p, p.with_extension("log.old"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(p) {
            let _ = writeln!(f, "{} {text}", &crate::sys::utc(crate::sys::now_ms().max(0) as u64 * 1000)[..19]);
        }
    }
}

#[derive(Default)]
pub struct Status {
    problems: Mutex<BTreeMap<String, String>>,
    changes: AtomicU64,
    pub files: AtomicU64,
    pub sent: AtomicU64,
}

impl Status {
    pub fn set(&self, topic: &str, text: impl Into<String>) {
        let text = text.into();
        let mut p = self.problems.lock().unwrap();
        if p.get(topic) != Some(&text) {
            say(&format!("Problem: {text}"));
            p.insert(topic.into(), text);
            self.changes.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn clear(&self, topic: &str) {
        if let Some(old) = self.problems.lock().unwrap().remove(topic) {
            say(&format!("Solved: {old}"));
            self.changes.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// Replaces all problems whose topic starts with `prefix`.
    pub fn replace(&self, prefix: &str, now: BTreeMap<String, String>) {
        let old: Vec<String> = self.problems.lock().unwrap().keys().filter(|k| k.starts_with(prefix) && !now.contains_key(*k)).cloned().collect();
        old.iter().for_each(|k| self.clear(k));
        now.into_iter().for_each(|(k, v)| self.set(&k, v));
    }
    pub fn list(&self) -> Vec<String> {
        self.problems.lock().unwrap().values().cloned().collect()
    }
    /// What a message to the server has room for: it takes no more than this, and refuses one
    /// that is too long. Files come last, because anybody who may write logs can spoil many.
    pub fn short(&self) -> Vec<String> {
        const MOST: usize = 20;
        let p = self.problems.lock().unwrap();
        let (files, rest): (Vec<_>, Vec<_>) = p.iter().partition(|(k, _)| k.starts_with("file:"));
        let mut all: Vec<String> = rest.into_iter().chain(files).map(|(_, v)| if v.chars().count() > 300 { v.chars().take(297).chain("...".chars()).collect() } else { v.clone() }).collect();
        if all.len() > MOST {
            let more = all.len() - MOST + 1;
            all.truncate(MOST - 1);
            all.push(format!("And {more} more problems. The agent's own log on that machine has all of them"));
        }
        all
    }
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }
}

/// For work that must never end quietly: an agent that sees nothing but still says it is
/// well would be worse than none. After an error in it the whole agent ends, and the
/// service manager starts it again. Everything not yet sent is safe on disk.
pub fn vital<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let pulse = Arc::new(AtomicU64::new(UNKNOWN));
    {
        let mut all = PARTS.lock().unwrap();
        all.retain(|p| p.1.strong_count() > 0);
        all.push((what.into(), Arc::downgrade(&pulse)));
    }
    PULSE.set(Some(pulse));
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        say(&format!("An error in the part that {what}. The agent ends, so that it is started again"));
        std::process::exit(70)
    });
    // What has ended does not hang, even while its thread is still being taken down.
    PULSE.set(None);
    done
}

/// All parts that run now, and when each last showed that it goes on.
static PARTS: Mutex<Vec<(String, Weak<AtomicU64>)>> = Mutex::new(vec![]);
/// Parts that only wait for others, such as for the next line of the journal, never say anything.
const UNKNOWN: u64 = u64::MAX;
thread_local! {
    static PULSE: RefCell<Option<Arc<AtomicU64>>> = const { RefCell::new(None) };
}
/// Whatever a part does in one go takes less than this.
const HANGS: u64 = 600;

fn seconds() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}
/// Says that this part goes on. One that hangs raises no error, so nobody else would notice.
/// Called with every turn of a loop and whenever a file is opened.
pub fn alive() {
    PULSE.with_borrow(|p| if let Some(p) = p { p.store(seconds(), Ordering::Relaxed) });
}
/// Parts that said nothing for so many seconds.
pub fn stuck(secs: u64) -> Vec<String> {
    let quiet = |p: &Weak<AtomicU64>| p.upgrade().map(|p| p.load(Ordering::Relaxed)).is_some_and(|t| t != UNKNOWN && seconds().saturating_sub(t) >= secs);
    PARTS.lock().unwrap().iter().filter(|p| quiet(&p.1)).map(|p| p.0.clone()).collect()
}
/// Turns what hangs into a problem that people see.
pub fn look_after(s: &Status) {
    tell(s, &stuck(HANGS), &crate::sys::held());
}
fn tell(s: &Status, stuck: &[String], held: &[String]) {
    match stuck {
        [] => s.clear("hangs"),
        all => s.set("hangs", format!("The part that {} hangs. Start the agent again, and look for a disk or a network folder that does not answer", all.join(" and the part that "))),
    }
    match held {
        [] => s.clear("held"),
        all => s.set("held", format!("Nobody can read {}, because something holds the reader up. Honest programs do not do that, so look at what it is", all.join(", "))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_to_the_server_has_room_for_all_that_matters() {
        let s = Status::default();
        (0..500).for_each(|i| s.set(&format!("file:{i:03}"), format!("Not reading {i} {}", "ш".repeat(400))));
        s.set("watch", "The kernel does not report");
        let l = s.short();
        assert!(l.len() == 20 && l[0].starts_with("The kernel") && l[19].contains("482 more") && l.iter().all(|t| t.chars().count() <= 300), "{l:?}");
        s.replace("file:", BTreeMap::new());
        assert_eq!(s.short(), s.list());
    }

    #[test]
    fn a_part_that_hangs_is_noticed() {
        let mine = || stuck(0).into_iter().filter(|p| p.starts_with("test")).collect::<Vec<_>>();
        std::thread::scope(|s| {
            let (ready, wait) = std::sync::mpsc::channel();
            for says in [true, false] {
                let ready = ready.clone();
                s.spawn(move || vital(if says { "tests" } else { "test that only waits" }, || {
                    if says {
                        alive();
                    }
                    ready.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }));
            }
            (0..2).for_each(|_| wait.recv().unwrap());
            assert_eq!(mine(), ["tests"]);
            assert!(!stuck(HANGS).iter().any(|p| p == "tests"), "it said something a moment ago");
        });
        assert!(mine().is_empty(), "what has ended does not hang");
        let (s, one) = (Status::default(), |what: &str| vec![what.to_string()]);
        tell(&s, &one("reads logs"), &one("/proc/7/mem"));
        let said = s.list().join(" ");
        assert!(said.contains("part that reads logs hangs") && said.contains("Nobody can read /proc/7/mem"), "{said}");
        tell(&s, &[], &[]);
        assert!(s.list().is_empty(), "what goes on again is no problem any more");
    }
}
