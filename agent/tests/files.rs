//! What can happen to a log file, and what the agent must make of it: every
//! finished line once, in order, and a warning when something is off.
use nabasiem_agent::batch::{Batch, MAX_LINE, SELF};
use nabasiem_agent::config::Config;
use nabasiem_agent::spool::Positions;
use nabasiem_agent::status::Status;
use nabasiem_agent::tail::Files;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    files: Files,
    status: Status,
    batch: Batch,
    n: u32,
}

impl Rig {
    /// Watches `patterns` inside a new folder. Nothing exists yet.
    fn new(patterns: &[&str]) -> Self {
        Self::with(patterns, |_| {})
    }
    fn with(patterns: &[&str], prepare: impl FnOnce(&Rig)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config { files: patterns.iter().map(|p| format!("{}/{p}", dir.path().display())).collect(), state_dir: dir.path().join("state"), ..Default::default() };
        fs::create_dir(&cfg.state_dir).unwrap();
        let mut r = Rig { files: Files::new(&cfg), dir, cfg, status: Status::default(), batch: Batch::default(), n: 0 };
        prepare(&r);
        r.files.restore(None, false, &mut r.batch, &r.status);
        r
    }
    fn p(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn add(&self, name: &str, text: &str) {
        self.append(name, text.as_bytes());
    }
    fn append(&self, name: &str, text: &[u8]) {
        OpenOptions::new().append(true).create(true).open(self.p(name)).unwrap().write_all(text).unwrap();
    }
    fn mv(&self, a: &str, b: &str) {
        fs::rename(self.p(a), self.p(b)).unwrap();
    }
    fn scan(&mut self) {
        self.files.scan(&mut self.batch, &self.status, false);
    }
    /// Lines read since the last call, without those the agent wrote itself.
    fn read(&mut self) -> Vec<String> {
        let mut out = vec![];
        loop {
            let more = self.files.read(&mut self.batch);
            out.extend(self.batch.body("h", 0).0.groups);
            if !more {
                break;
            }
        }
        out.retain(|g| {
            if g.path == SELF {
                self.n += g.lines.len() as u32;
            }
            g.path != SELF
        });
        out.into_iter().flat_map(|g| g.lines).collect()
    }
    /// Number of warnings the agent sent about files so far.
    fn notes(&mut self) -> u32 {
        std::mem::take(&mut self.n)
    }
    fn off(&mut self) -> Positions {
        let p = Positions { files: self.files.positions(), journal: None, event_logs: Default::default(), boot: nabasiem_agent::sys::boot(), looked: self.files.looked, patterns: self.cfg.scope() };
        self.files = Files::new(&self.cfg);
        // Positions must survive being written to disk.
        serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap()
    }
    fn on(&mut self, saved: &Positions) {
        self.files = Files::new(&self.cfg);
        self.status = Status::default();
        self.files.restore(Some(saved), false, &mut self.batch, &self.status);
    }
    fn problems(&self) -> String {
        self.status.list().join("\n")
    }
}

#[test]
fn a_first_start_reads_only_what_is_new() {
    let mut r = Rig::with(&["*.log"], |r| {
        r.add("a.log", "old\n");
        r.add("b.log", "old\nhalf a li");
    });
    assert!(r.read().is_empty());
    r.add("a.log", "new\n");
    r.add("b.log", "ne\nwhole\n");
    assert_eq!(r.read(), ["new", "whole"], "half a line is no line");
    // A file created later is read from its start.
    r.add("c.log", "first\nsecond\n");
    r.scan();
    assert_eq!(r.read(), ["first", "second"]);
    // One that appears while the agent is off as well. One newly configured is not.
    let s = r.off();
    r.add("d.log", "while off\n");
    r.add("old.txt", "history\n");
    r.cfg.files.push(r.p("*.txt").display().to_string());
    r.on(&s);
    assert_eq!(r.read(), ["while off"]);
    r.add("old.txt", "news\n");
    assert_eq!(r.read(), ["news"]);
}

#[test]
fn a_renamed_file_is_read_to_its_end() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "1\n2\n");
    r.scan();
    assert_eq!(r.read(), ["1", "2"]);
    r.add("a.log", "3\n");
    r.mv("a.log", "a.log.1");
    r.add("a.log", "4\n");
    r.scan();
    // Many programs keep writing to the old file for a while.
    r.add("a.log.1", "late\n");
    assert_eq!(r.read(), ["3", "late", "4"]);
    r.scan();
    r.add("a.log.1", "later\n");
    assert_eq!(r.read(), ["later"]);
    // Packed and deleted by rotation. The open file still has the last line.
    r.add("a.log.1", "last\n");
    fs::write(r.p("a.log.1.gz"), "x").unwrap();
    fs::remove_file(r.p("a.log.1")).unwrap();
    r.scan();
    assert_eq!((r.read(), r.notes()), (vec!["last".to_string()], 0));
}

/// A flood can fill several files between two looks at the folder.
#[test]
fn files_rotated_faster_than_anyone_looks_are_still_read() {
    let mut r = Rig::with(&["a.log"], |r| {
        r.add("a.log.1", "from long ago\n");
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    r.add("a.log", "1\n");
    r.scan();
    assert_eq!(r.read(), ["1"]);
    let mut n = 2;
    for rounds in [1, 2, 4] {
        let from = n;
        for _ in 0..rounds {
            r.add("a.log", &format!("{n}\n"));
            std::thread::sleep(std::time::Duration::from_millis(20));
            for k in (1..20).rev() {
                let _ = fs::rename(r.p(&format!("a.log.{k}")), r.p(&format!("a.log.{}", k + 1)));
            }
            r.mv("a.log", "a.log.1");
            r.add("a.log", &format!("{}\n", n + 1));
            n += 2;
        }
        r.scan();
        let mut got = r.read();
        got.sort_by_key(|l| l.parse::<i32>().unwrap());
        assert_eq!(got, (from..n).map(|i| i.to_string()).collect::<Vec<_>>(), "{rounds} rounds");
    }
    assert_eq!(r.notes(), 0);
}

/// The same before the agent ever saw the file, while it runs and while it is off.
#[test]
fn a_new_file_rotated_before_the_first_look_is_read_from_the_beginning() {
    let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
    for off in [false, true] {
        let mut r = Rig::with(&["a.log"], |r| {
            r.add("a.log.7", "from long ago\n");
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        r.scan();
        pause();
        let saved = off.then(|| r.off());
        for n in 1..=4 {
            pause();
            r.add("a.log", &format!("{n}\n"));
            for k in (1..5).rev() {
                let _ = fs::rename(r.p(&format!("a.log.{k}")), r.p(&format!("a.log.{}", k + 1)));
            }
            r.mv("a.log", "a.log.1");
        }
        r.add("a.log", "5\n");
        match saved {
            Some(s) => r.on(&s),
            None => r.scan(),
        }
        let mut got = r.read();
        got.sort();
        assert_eq!(got, ["1", "2", "3", "4", "5"], "off: {off}");
        assert_eq!(r.notes(), 0);
        // All copies are finished and forgotten. Nothing comes twice when the file goes and
        // comes back, and a late line in an old copy is still found.
        r.files.keep_renamed = Default::default();
        for round in 0..3 {
            pause();
            for k in (1..12).rev() {
                let _ = fs::rename(r.p(&format!("a.log.{k}")), r.p(&format!("a.log.{}", k + 1)));
            }
            r.mv("a.log", "a.log.1");
            (0..3).for_each(|_| { r.scan(); assert!(r.read().is_empty(), "round {round}, off: {off}"); });
            pause();
            r.add("a.log.1", "late\n");
            pause();
            r.add("a.log", "new\n");
            r.scan();
            let mut got = r.read();
            got.sort();
            assert_eq!(got, ["late", "new"], "round {round}, off: {off}");
        }
    }
}

/// app-2.log can be an old copy of app.log, or a log of its own that nobody asked for.
#[test]
fn neighbours_that_look_like_copies_are_left_alone() {
    // A log of its own that the settings do name keeps its name.
    let mut r = Rig::new(&["app*.log"]);
    r.add("app.log", "one\n");
    r.add("app-2.log", "two\n");
    r.scan();
    let mut groups = vec![];
    r.files.read(&mut r.batch);
    groups.extend(r.batch.body("h", 0).0.groups.into_iter().map(|g| (g.path.rsplit(['/', '\\']).next().unwrap().to_string(), g.lines)));
    groups.sort();
    assert_eq!(groups, [("app-2.log".to_string(), vec!["two".to_string()]), ("app.log".to_string(), vec!["one".to_string()])]);
}

#[test]
fn copied_and_emptied_files_lose_nothing() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "1\n");
    r.scan();
    assert_eq!(r.read(), ["1"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    r.add("a.log", "2 after our last look\n");
    fs::copy(r.p("a.log"), r.p("a.log.1")).unwrap();
    File::create(r.p("a.log")).unwrap();
    r.add("a.log", "3\n");
    let mut got = r.read();
    got.extend(r.read());
    got.sort();
    assert_eq!((got, r.notes()), (vec!["2 after our last look".to_string(), "3".into()], 0));
}

#[test]
fn a_file_refilled_past_our_place_is_noticed() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "10:00 one\n");
    r.scan();
    r.read();
    File::create(r.p("a.log")).unwrap();
    r.add("a.log", "10:05 two\n10:06 three\n");
    r.read();
    assert_eq!(r.notes(), 1, "emptied without a copy is worth a warning");
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "10:00 one\n");
    r.scan();
    r.read();
    File::create(r.p("a.log")).unwrap();
    r.add("a.log", "10:05 two\n10:06 three\n");
    let mut got = r.read();
    got.extend(r.read());
    assert_eq!(got, ["10:05 two", "10:06 three"]);
}

#[test]
fn whatever_happens_while_the_agent_is_off_is_caught_up() {
    let start = |r: &mut Rig| {
        r.add("a.log", "10:00 a\n10:01 b\n");
        r.scan();
        assert_eq!(r.read().len(), 2);
        let s = r.off();
        r.add("a.log", "10:02 c\n");
        s
    };
    // Nothing special.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    r.on(&s);
    assert_eq!(r.read(), ["10:02 c"]);
    // Rotated once, then twice.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    r.mv("a.log", "a.log.1");
    r.add("a.log", "10:03 d\n");
    r.on(&s);
    assert_eq!(r.read(), ["10:02 c", "10:03 d"]);
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    r.mv("a.log", "a.log.1");
    std::thread::sleep(std::time::Duration::from_millis(10));
    r.add("a.log", "10:03 d\n");
    r.mv("a.log.1", "a.log.2");
    r.mv("a.log", "a.log.1");
    std::thread::sleep(std::time::Duration::from_millis(10));
    r.add("a.log", "10:04 e\n");
    r.on(&s);
    assert_eq!(r.read(), ["10:02 c", "10:03 d", "10:04 e"]);
    // Copied and emptied.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    fs::copy(r.p("a.log"), r.p("a.log-20261222")).unwrap();
    File::create(r.p("a.log")).unwrap();
    r.add("a.log", "10:03 d\n");
    r.on(&s);
    assert_eq!((r.read(), r.notes()), (vec!["10:02 c".to_string(), "10:03 d".into()], 0));
    // Same content under another inode, as after restoring a backup.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    fs::copy(r.p("a.log"), r.p("x")).unwrap();
    r.mv("x", "a.log");
    r.on(&s);
    assert_eq!(r.read(), ["10:02 c"]);
    // Wiped by hand.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    fs::write(r.p("a.log"), "10:09 z\n").unwrap();
    r.on(&s);
    assert_eq!((r.read(), r.notes()), (vec!["10:09 z".to_string()], 1));
    // Gone for a while, such as a disk mounted late.
    let mut r = Rig::new(&["a.log"]);
    let s = start(&mut r);
    r.mv("a.log", "elsewhere");
    r.on(&s);
    r.scan();
    assert!(r.read().is_empty());
    let s = r.off();
    r.on(&s);
    r.mv("elsewhere", "a.log");
    r.scan();
    assert_eq!(r.read(), ["10:02 c"], "the place is kept until the file is back");
}

#[test]
fn unfinished_and_endless_lines() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "one\ntw");
    r.scan();
    assert_eq!(r.read(), ["one"]);
    assert!(r.read().is_empty());
    r.add("a.log", "o\r\n\n   \nthree\n");
    assert_eq!(r.read(), ["two", "three"]);
    // A line without an end. The start is kept, the rest skipped, also over a restart.
    r.append("a.log", &vec![b'x'; 3 * MAX_LINE]);
    let got = r.read();
    assert_eq!((got.len(), got[0].len()), (1, MAX_LINE));
    let s = r.off();
    r.on(&s);
    r.append("a.log", b"xxx\nnext\n");
    assert_eq!(r.read(), ["next"]);
    // The last line of a file that is gone will never be finished.
    r.add("a.log", "no line end");
    assert!(r.read().is_empty());
}

#[test]
fn text_in_wide_characters() {
    let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let mut r = Rig::with(&["*.log"], |r| {
        r.append("old.log", &[&[0xff, 0xfe][..], &wide("Старая запись\r\nполови")].concat());
    });
    // Ċ holds the byte of a line break, and Ā begins with a zero.
    let text = "Ошибка входа: মিয়া\r\nĊ and Ā stay whole 😀\r\nunfinished";
    r.append("a.log", &[0xff, 0xfe]);
    r.scan();
    assert!(r.read().is_empty());
    for half in wide(text).chunks(7) {
        r.append("a.log", half);
        r.files.read(&mut r.batch);
    }
    r.append("old.log", &wide("на\r\nновая\r\n"));
    let mut got = r.read();
    got.sort();
    assert_eq!(got, ["Ċ and Ā stay whole 😀", "Ошибка входа: মিয়া", "новая"]);
    let s = r.off();
    r.append("a.log", &wide(" no more\r\n"));
    r.on(&s);
    assert_eq!(r.read(), ["unfinished no more"]);
    r.append("a.log", &wide(&"x".repeat(MAX_LINE + 10)));
    r.append("a.log", &wide("\nnext\n"));
    let got = r.read();
    assert_eq!((got[0].len(), got[1].as_str(), got.len()), (MAX_LINE, "next", 2));
}

#[test]
fn an_entry_of_several_lines_stays_together() {
    let mut r = Rig::new(&["*.log"]);
    r.cfg.join_indented = vec![r.p("app.log").display().to_string()];
    let s = r.off();
    r.on(&s);
    r.add("other.log", "one\n  two\n");
    r.add("app.log", "10:00 boom\n\tat a.b(C.java:1)\n    at d.e(F.java:2)\n10:01 fine\n");
    r.scan();
    // The last one may go on, so it waits.
    let mut got = r.read();
    got.sort();
    assert_eq!(got, ["  two", "10:00 boom\n\tat a.b(C.java:1)\n    at d.e(F.java:2)", "one"]);
    r.add("app.log", "  because\n");
    assert!(r.read().is_empty());
    // Nothing is lost or doubled if the agent stops while it waits.
    let s = r.off();
    r.on(&s);
    assert!(r.read().is_empty());
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(r.read(), ["10:01 fine\n  because"]);
    // One without an end is cut like any other long line.
    r.add("app.log", &format!("start\n{}", " more\n".repeat(MAX_LINE / 3)));
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let got = r.read();
    assert!(got[0].starts_with("start\n more\n") && got[0].len() <= MAX_LINE, "{}", got[0].len());
    assert_eq!(got.concat().matches("more").count(), MAX_LINE / 3);
}

#[test]
fn holes_and_strange_bytes() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "one\n");
    r.scan();
    r.read();
    // Emptied under a program that keeps writing at its old position: 50 MB of zeros.
    let mut f = OpenOptions::new().write(true).open(r.p("a.log")).unwrap();
    f.set_len(0).unwrap();
    f.seek(SeekFrom::Start(50 << 20)).unwrap();
    f.write_all(b"after the hole\n\xff\xfe odd\n").unwrap();
    let mut got = r.read();
    got.extend(r.read());
    assert_eq!(got, ["after the hole", "\u{fffd}\u{fffd} odd"]);
}

/// Costs nothing to make: `truncate -s 8T app.log`. Reading it would take an hour.
#[cfg(target_os = "linux")]
#[test]
fn a_file_made_terabytes_long_holds_nobody_up() {
    for wide in [false, true] {
        let mut r = Rig::new(&["*.log"]);
        let text = |s: &str| if wide { s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>() } else { s.as_bytes().to_vec() };
        r.append("a.log", if wide { &[0xff, 0xfe] } else { b"" });
        r.append("a.log", &text("one\n"));
        r.scan();
        assert_eq!(r.read(), ["one"]);
        let since = std::time::Instant::now();
        let long = |len| OpenOptions::new().write(true).open(r.p("a.log")).unwrap().set_len(len);
        if long(8 << 40).is_err() {
            return eprintln!("skipped, because this disk has no such files");
        }
        r.append("a.log", &text("\nafter the hole\n"));
        r.add("b.log", "important\n");
        r.scan();
        let mut got = r.read();
        got.retain(|l| !l.is_empty());
        got.sort();
        assert_eq!(got, ["after the hole", "important"], "wide {wide}");
        // The place in it survives a restart, and what comes later is read.
        let s = r.off();
        r.append("a.log", &text("more\n"));
        r.on(&s);
        assert_eq!(r.read(), ["more"]);
        // The end is lost, and then it is even longer than before.
        std::thread::sleep(std::time::Duration::from_millis(3100));
        r.append("a.log", &text("and more\n"));
        assert_eq!(r.read(), ["and more"]);
        let f = OpenOptions::new().write(true).open(r.p("a.log")).unwrap();
        f.set_len(1 << 40).unwrap();
        f.set_len(9 << 40).unwrap();
        r.append("a.log", &text("\nlast\n"));
        let mut got = r.read();
        got.extend(r.read());
        assert_eq!(got.last().unwrap(), "last");
        assert!(since.elapsed().as_secs() < 20, "{:?}", since.elapsed());
    }
}

#[test]
fn a_file_full_of_nothing_lets_the_others_have_their_turn() {
    let mut r = Rig::new(&["*.log"]);
    // Written in full, so there is no hole to jump over.
    r.append("a.log", &vec![b'\n'; 40 << 20]);
    r.add("b.log", "important\n");
    r.scan();
    let mut turns = 0;
    let mut first = None;
    while r.files.read(&mut r.batch) {
        turns += 1;
        first = first.or((!r.batch.is_empty()).then_some(turns));
    }
    assert!((2..10).contains(&turns) && first.is_none_or(|f| f <= 2), "{turns} turns, the other after {first:?}");
    assert_eq!(r.read(), ["important"]);
}

/// A machine full of containers has hundreds of links in its log folder, and an account that
/// may write logs can make thousands. The server takes no long lists of problems.
#[cfg(unix)]
#[test]
fn many_files_with_the_same_trouble_make_one_text() {
    let mut r = Rig::new(&["**/*.log"]);
    fs::create_dir(r.p("app")).unwrap();
    for i in 0..300 {
        symlink("/etc/hostname", r.p(&format!("app/{i:03}.log"))).unwrap();
        r.append(&format!("app/bin{i:03}.log"), &[1, 2, 3, 4].repeat(100));
    }
    r.add("app/good.log", "yes\n");
    r.scan();
    r.scan();
    assert_eq!(r.read(), ["yes"]);
    let p = r.status.list();
    assert!(p.len() == 2 && p.iter().all(|t| t.len() < 1000 && t.contains(" and 298 more: ")), "{p:?}");
    assert!(p.iter().any(|t| t.contains("app/000.log") && t.contains("Set follow_links")), "{p:?}");
}

/// A service may have only so many files open. Rotated ones used to stay open for an hour.
#[test]
fn many_rotated_files_do_not_stay_open_and_lose_nothing() {
    let mut r = Rig::new(&["*.log"]);
    r.files.max_left = 10;
    let mut want = 0;
    for round in 0..8 {
        for i in 0..10 {
            r.add(&format!("{i}.log"), &format!("{round} {i}\n"));
        }
        r.scan();
        want += 10;
        assert_eq!(r.read().len(), 10, "round {round}");
        for i in 0..10 {
            r.mv(&format!("{i}.log"), &format!("{i}.log.{round}"));
        }
        r.scan();
        r.read();
        r.scan();
        assert!(r.files.list().len() <= 10, "{} are open", r.files.list().len());
    }
    assert_eq!((want, r.notes()), (80, 0));
    // A late line in one that was let go is still found with the next rotation.
    r.add("3.log.2", "late\n");
    r.add("3.log", "new\n");
    r.scan();
    assert!(r.read().contains(&"new".to_string()));
    // Files that nobody could read yet get more room, but not without end, and then it is said.
    for i in 0..60 {
        r.add(&format!("n{i}.log"), "never read\n");
    }
    r.scan();
    (0..60).for_each(|i| r.mv(&format!("n{i}.log"), &format!("gone{i}")));
    r.scan();
    assert!(r.files.list().len() <= 30, "{} are open", r.files.list().len());
    r.read();
    assert_eq!(r.notes(), 1);
}

/// Whoever makes a thousand new logs must not push out one that is quiet at the moment.
#[test]
fn a_flood_of_new_files_does_not_hide_a_quiet_one() {
    let mut r = Rig::new(&["*.log"]);
    r.files.keep_renamed = Default::default();
    r.add("quiet.log", "1\n");
    r.scan();
    assert_eq!(r.read(), ["1"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    for i in 0..1010 {
        r.add(&format!("n{i}.log"), "");
    }
    for _ in 0..3 {
        r.scan();
        assert!(r.read().is_empty());
    }
    assert!(r.problems().contains("most recently changed"), "{}", r.problems());
    r.add("quiet.log", "2\n");
    assert_eq!(r.read(), ["2"]);
}

/// The disk gives the number of a deleted file to the next one.
#[test]
fn a_new_log_is_read_although_its_number_belonged_to_something_odd() {
    let mut r = Rig::new(&["*.log"]);
    let odd = |r: &Rig| r.append("a.log", &(0..2000u32).flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()).collect::<Vec<_>>());
    odd(&r);
    r.scan();
    odd(&r);
    r.scan();
    assert!(r.read().is_empty() && r.problems().contains("does not look like text"), "{}", r.problems());
    // The same file for the disk, as if it had been deleted and made anew.
    File::create(r.p("a.log")).unwrap();
    r.add("a.log", "a log like any other\n");
    r.scan();
    assert_eq!((r.read(), r.problems()), (vec!["a log like any other".to_string()], String::new()));
}

/// A link must not take the place of the log that it leads to.
#[cfg(unix)]
#[test]
fn a_link_in_a_folder_that_comes_first_hides_nothing() {
    let mut r = Rig::new(&["**/*.log"]);
    fs::create_dir(r.p("app")).unwrap();
    fs::create_dir(r.p("web")).unwrap();
    symlink("../web", r.p("app/aaa")).unwrap();
    symlink(".", r.p("app/round")).unwrap();
    symlink(".", r.p("app/again")).unwrap();
    r.add("web/access.log", "GET /\n");
    r.scan();
    assert_eq!(r.read(), ["GET /"]);
}

#[cfg(unix)]
#[test]
fn only_ordinary_text_files_are_read() {
    let mut r = Rig::with(&["*.log*"], |r| {
        r.add("secret", "root only\n");
        symlink(r.p("secret"), r.p("link.log")).unwrap();
        fs::create_dir(r.p("dir.log")).unwrap();
        let fifo = std::ffi::CString::new(r.p("pipe.log").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        r.append("bin.log", &(0..2000u32).flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()).collect::<Vec<_>>());
        r.add("a.log.2.gz", "packed");
        r.add("a.log", "");
        fs::hard_link(r.p("a.log"), r.p("same.log")).unwrap();
    });
    let add = |r: &Rig| {
        r.add("a.log", "yes\n");
        r.add("secret", "no\n");
        r.add("bin.log", "no\n");
    };
    add(&r);
    r.scan();
    r.scan();
    assert_eq!(r.read(), ["yes"], "and a file with two names once");
    let p = r.problems();
    assert!(p.contains("link.log: it is a link") && p.contains("bin.log: it does not look like text"), "{p}");
    let s = r.off();
    r.cfg.follow_links = true;
    r.on(&s);
    assert!(r.read().is_empty(), "what the settings newly allow is read from its end");
    r.add("a.log", "yes\n");
    r.add("secret", "allowed now\n");
    assert_eq!(r.read(), ["yes", "allowed now"]);
    // And what they no longer include is left alone, even with a saved place.
    let s = r.off();
    r.cfg.files = vec![r.p("secret").display().to_string()];
    r.on(&s);
    r.add("a.log", "no longer\n");
    r.add("secret", "still\n");
    assert_eq!(r.read(), ["still"]);
}

#[cfg(unix)]
#[test]
fn a_linked_folder_cannot_lead_the_agent_astray() {
    let secret = tempfile::tempdir().unwrap();
    fs::write(secret.path().join("app.log"), "x\n").unwrap();
    let mut r = Rig::with(&["apps/*/app.log"], |r| {
        fs::create_dir_all(r.p("real/good")).unwrap();
        // The folder named in the settings may itself be a link: that was a choice.
        symlink(r.p("real"), r.p("apps")).unwrap();
        r.add("apps/good/app.log", "");
        symlink(secret.path(), r.p("apps/evil")).unwrap();
    });
    fs::write(secret.path().join("app.log"), "x\nsecret\n").unwrap();
    r.add("apps/good/app.log", "fine\n");
    r.scan();
    assert_eq!(r.read(), ["fine"]);
    assert!(r.problems().contains("evil/app.log: a link leads to"), "{}", r.problems());
}

/// A program on Windows can refuse to share the file it writes.
#[cfg(windows)]
#[test]
fn a_locked_file_is_reported_and_continues_where_it_was() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut r = Rig::new(&["a.log", "b.log"]);
    r.add("a.log", "1\n");
    r.scan();
    r.read();
    let s = r.off();
    let mut alone = OpenOptions::new().append(true).share_mode(0).open(r.p("a.log")).unwrap();
    alone.write_all(b"2\n").unwrap();
    r.on(&s);
    r.scan();
    assert!(r.read().is_empty() && r.problems().contains("Not reading") || r.problems().contains("a.log"), "{}", r.problems());
    drop(alone);
    r.scan();
    assert_eq!(r.read(), ["2"]);
}

/// Watching a log must not stop its program from rotating it.
#[cfg(windows)]
#[test]
fn a_watched_file_can_still_be_renamed_and_deleted() {
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "1\n");
    r.scan();
    assert_eq!(r.read(), ["1"]);
    r.add("a.log", "2\n");
    r.mv("a.log", "a.log.1");
    r.add("a.log", "3\n");
    r.scan();
    assert_eq!(r.read(), ["2", "3"]);
    fs::remove_file(r.p("a.log")).unwrap();
    r.add("a.log", "4\n");
    r.scan();
    r.scan();
    assert_eq!(r.read(), ["4"]);
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_is_reported_and_continues_where_it_was() {
    if unsafe { libc::geteuid() } == 0 {
        return; // Root can read everything.
    }
    let mode = |r: &Rig, m| fs::set_permissions(r.p("a.log"), fs::Permissions::from_mode(m)).unwrap();
    let mut r = Rig::new(&["a.log"]);
    r.add("a.log", "1\n");
    r.scan();
    r.read();
    r.add("a.log", "2\n");
    let s = r.off();
    mode(&r, 0o000);
    r.on(&s);
    r.scan();
    assert!(r.read().is_empty() && r.problems().contains("Permission denied"), "{}", r.problems());
    let s = r.off();
    r.on(&s);
    mode(&r, 0o600);
    r.scan();
    assert_eq!((r.read(), r.problems()), (vec!["2".to_string()], String::new()));
}

#[test]
fn a_file_that_lost_its_end_is_not_read_all_over() {
    // After a power cut: shorter, or with zeros where the last lines were. New lines
    // may already follow. The third number is how many old lines may come twice.
    let line = |i: usize| format!("Dec 22 10:00:00 web01 app: line {i:04}\n");
    let lines = |a: usize, b: usize| (a..b).map(line).collect::<String>();
    let n = line(0).len();
    for (tail, twice) in [("".to_string(), 150), (lines(500, 520), 150), ("\0".repeat(3 * n) + &lines(500, 520), 0), ("\0".repeat(400 * n) + &lines(500, 520), 0), (lines(500, 900), 150)] {
        for running in [false, true] {
            let mut r = Rig::with(&["*.log"], |_| {});
            r.add("a.log", &lines(0, 250));
            r.scan();
            assert_eq!(r.read().len(), 250);
            // Enough time for the agent to note a second place.
            std::thread::sleep(std::time::Duration::from_millis(3100));
            r.add("a.log", &lines(250, 300));
            assert_eq!(r.read().len(), 50);
            r.add("a.log", &lines(300, 400));
            assert_eq!(r.read().len(), 100);
            let off = (!running).then(|| r.off());
            r.notes();
            let f = std::fs::OpenOptions::new().write(true).open(r.p("a.log")).unwrap();
            f.set_len(350 * n as u64).unwrap();
            r.add("a.log", &tail);
            if let Some(mut s) = off {
                s.boot = "an earlier start".into();
                r.on(&s);
            }
            let mut got = r.read();
            got.extend(r.read());
            let new = tail.trim_start_matches('\0').lines().count();
            assert!(got.len() >= new && got.len() <= new + twice, "{} of {new}, running {running}", got.len());
            assert_eq!(got[got.len() - new..].concat(), tail.trim_start_matches('\0').replace('\n', ""));
            assert_eq!(r.notes(), 1);
            r.add("a.log", "and on\n");
            assert_eq!(r.read(), ["and on"]);
        }
    }
}

#[cfg(unix)]
#[test]
fn a_name_cannot_spoil_a_batch() {
    let mut r = Rig::new(&["*.log"]);
    r.add("a\nb\u{1b}.log", "x\n");
    r.scan();
    r.files.read(&mut r.batch);
    let g = r.batch.body("h", 0).0.groups;
    assert!(g[0].path.ends_with("a?b?.log"), "{}", g[0].path);
}

#[test]
fn wiping_and_deleting_logs_is_reported_and_rotation_is_not() {
    let mut r = Rig::new(&["*.log"]);
    r.add("a.log", "1\n");
    r.add("b.log", "1\n");
    r.scan();
    r.read();
    r.mv("a.log", "a.log.1");
    r.add("a.log", "2\n");
    r.scan();
    assert_eq!((r.read().len(), r.notes()), (1, 0));
    r.add("b.log", "2 just before the end\n");
    fs::remove_file(r.p("b.log")).unwrap();
    r.scan();
    // Wine does not tell that an open file was deleted. Windows does.
    let told = u32::from(std::env::var("WINEPREFIX").is_err());
    assert_eq!((r.read(), r.notes()), (vec!["2 just before the end".to_string()], told), "the open file still has it");
    r.scan();
    r.read();
    assert_eq!(r.notes(), 0, "said once");
}

#[test]
fn old_copies_that_match_too_are_not_read_twice() {
    for copy in [false, true] {
        let mut r = Rig::new(&["a.log*"]);
        for i in 0..5 {
            r.add("a.log", &format!("10:0{i} line\n10:0{i} more\n"));
            r.scan();
            assert_eq!(r.read().len(), 2, "round {i}, copy {copy}");
            for k in (1..5).rev() {
                let _ = fs::rename(r.p(&format!("a.log.{k}")), r.p(&format!("a.log.{}", k + 1)));
            }
            if copy {
                fs::copy(r.p("a.log"), r.p("a.log.1")).unwrap();
                r.scan();
                File::create(r.p("a.log")).unwrap();
            } else {
                r.mv("a.log", "a.log.1");
            }
            let s = r.off();
            r.on(&s);
            assert!(r.read().is_empty(), "round {i}, copy {copy}");
        }
    }
}

#[test]
fn a_busy_file_does_not_hold_up_the_others() {
    let mut r = Rig::new(&["*.log"]);
    r.append("a.log", &b"busy busy busy busy busy busy busy\n".repeat(200_000));
    r.add("b.log", "important\n");
    r.scan();
    assert!(r.files.read(&mut r.batch));
    let first = r.batch.body("h", 0).0;
    assert!(first.groups.iter().all(|g| g.path.ends_with("a.log")));
    r.files.read(&mut r.batch);
    let second = r.batch.body("h", 0).0;
    assert!(second.groups[0].path.ends_with("b.log"));
}

/// Random writing, rotation, looks and restarts. Every line must arrive once.
#[test]
fn random_histories_never_lose_or_repeat_a_line() {
    let rounds: u64 = std::env::var("NABASIEM_TEST_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    for seed in 0..rounds {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) % n
        };
        let mut r = Rig::new(&[if seed % 2 == 0 { "a.log" } else { "a.log*" }]);
        // Now and then the file is created, and even rotated, before anyone looks.
        if seed % 3 > 0 {
            r.add("a.log", "");
            r.scan();
        }
        let (mut n, mut copies, mut got) = (0, 0, Vec::new());
        let mut log = Vec::new();
        let mut half = false;
        let mut write = |r: &Rig, k: u64, half: &mut bool| {
            for _ in 0..k {
                // The first half may be the end of a line that was cut in two.
                r.add("a.log", &if *half { format!("{n:06}\n") } else { format!("12:00 line {n:06}\n") });
                *half = false;
                n += 1;
            }
        };
        for _ in 0..40 {
            let what = rnd(10);
            log.push(what);
            if what >= 7 && !r.p("a.log").exists() {
                r.add("a.log", "");
            }
            match what {
                0..=2 => write(&r, rnd(6), &mut half),
                3 if !half => {
                    r.add("a.log", "12:00 line ");
                    half = true;
                }
                4 | 5 => got.extend(r.read()),
                6 => r.scan(),
                // The current file moves away or is copied and emptied.
                7 | 8 if !half => {
                    for k in (1..=copies).rev() {
                        r.mv(&format!("a.log.{k}"), &format!("a.log.{}", k + 1));
                    }
                    copies += 1;
                    if what == 7 {
                        r.mv("a.log", "a.log.1");
                        // Programs take a moment to open the new file.
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        r.add("a.log", "");
                        if rnd(2) == 0 {
                            r.scan();
                        }
                    } else {
                        // The one case that cannot be noticed: a file that was empty at
                        // the last look is filled, copied and emptied before the next.
                        write(&r, 1, &mut half);
                        got.extend(r.read());
                        write(&r, rnd(3), &mut half);
                        fs::copy(r.p("a.log"), r.p("a.log.1")).unwrap();
                        File::create(r.p("a.log")).unwrap();
                        got.extend(r.read());
                    }
                }
                9 => {
                    let s = r.off();
                    write(&r, rnd(4), &mut half);
                    if rnd(2) == 0 && !half {
                        for k in (1..=copies).rev() {
                            r.mv(&format!("a.log.{k}"), &format!("a.log.{}", k + 1));
                        }
                        copies += 1;
                        r.mv("a.log", "a.log.1");
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        r.add("a.log", "");
                        write(&r, rnd(4), &mut half);
                    }
                    r.on(&s);
                }
                _ => {}
            }
        }
        if half {
            write(&r, 1, &mut half);
        }
        r.scan();
        got.extend(r.read());
        got.extend(r.read());
        got.sort();
        let want: Vec<String> = (0..n).map(|i| format!("12:00 line {i:06}")).collect();
        let lost: Vec<_> = want.iter().filter(|w| !got.contains(w)).collect();
        let twice: Vec<_> = got.windows(2).filter(|w| w[0] == w[1]).map(|w| &w[0]).collect();
        assert!(got == want, "seed {seed}: lost {lost:?}, repeated {twice:?}, steps {log:?}");
    }
}
