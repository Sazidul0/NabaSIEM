use super::*;
use std::fs;
#[cfg(target_os = "linux")]
use std::net::UdpSocket;

struct Lab {
    dir: tempfile::TempDir,
    cfg: Config,
    status: Status,
}
fn lab() -> Lab {
    let dir = tempfile::Builder::new().prefix("respond").tempdir().unwrap();
    let mut cfg = Config { server: "http://127.0.0.1:1".into(), host: "web01".into(), token_file: dir.path().join("none"), ..Default::default() };
    cfg.respond.allow = vec!["all".into(), "collect_file".into()];
    cfg.respond.dir = fs::canonicalize(dir.path()).unwrap().join("respond");
    Lab { dir, cfg, status: Status::default() }
}
impl Lab {
    fn open(&self) -> Respond<'_> {
        Respond::open(&self.cfg, &self.status).unwrap()
    }
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let p = fs::canonicalize(self.dir.path()).unwrap().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p
    }
}
fn order(id: i64, verb: &str, args: Value) -> Order {
    Order { id, host: "WEB01".into(), verb: verb.into(), args, minutes: 0, valid_secs: 60, yara: String::new() }
}
fn state(r: &Respond, id: i64) -> (State, String) {
    let e = &r.book[&id];
    (e.state, e.text.clone())
}
fn hash(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s))
}

#[test]
fn a_file_is_taken_away_and_comes_back_as_it_was() {
    let l = lab();
    let p = l.file("tmp/evil", "bad");
    let before = sys::meta_at(&p, false).unwrap();
    let mut r = l.open();
    r.take(order(1, "quarantine_file", json!({"path": p, "sha256": hash("other")})));
    assert!(state(&r, 1).0 == State::Failed && state(&r, 1).1.contains("not the file that was seen") && p.exists());
    r.take(order(2, "quarantine_file", json!({"path": p, "sha256": hash("bad").to_uppercase()})));
    assert_eq!(state(&r, 2).0, State::Done, "{:?}", state(&r, 2));
    assert!(!p.exists() && r.vault(2).exists() && !r.vault(1).exists());
    // The vault itself holds nothing that could run or that a scanner would find.
    assert_ne!(fs::read(r.vault(2)).unwrap(), b"bad");

    // The same order again changes nothing, even when a new file is there.
    fs::write(&p, "new").unwrap();
    r.take(order(2, "quarantine_file", json!({"path": p, "sha256": hash("bad").to_uppercase()})));
    assert_eq!(fs::read(&p).unwrap(), b"new");
    // A number that was something else before does nothing at all.
    r.take(order(2, "quarantine_file", json!({"path": p})));
    assert_eq!(fs::read(&p).unwrap(), b"new");

    // Never overwrites what is there now.
    r.take(order(3, "undo", json!({"order": 2})));
    assert!(state(&r, 3).0 == State::Failed && state(&r, 3).1.contains("another file"), "{:?}", state(&r, 3));
    assert_eq!((state(&r, 2).0, fs::read(&p).unwrap()), (State::Done, b"new".to_vec()));
    fs::remove_dir_all(p.parent().unwrap()).unwrap();
    // Whoever owns the folder above decides where a new one would really be.
    r.take(order(6, "undo", json!({"order": 2})));
    assert!(state(&r, 6).0 == State::Failed && state(&r, 6).1.contains("Make it again") && state(&r, 2).0 == State::Done, "{:?}", state(&r, 6));
    fs::create_dir(p.parent().unwrap()).unwrap();
    r.take(order(4, "undo", json!({"order": 2})));
    assert_eq!((state(&r, 4).0, state(&r, 2).0), (State::Done, State::Undone), "{:?}", state(&r, 4));
    let after = sys::meta_at(&p, false).unwrap();
    assert_eq!((fs::read(&p).unwrap(), after.mode, after.owner, after.changed), (b"bad".to_vec(), before.mode, before.owner, before.changed));
    r.take(order(5, "undo", json!({"order": 2})));
    assert!(state(&r, 5).1.contains("already") && list(&l.cfg).unwrap().is_empty());
}

#[test]
fn only_plain_files_in_plain_places_are_touched() {
    let l = lab();
    let p = l.file("a/x", "x");
    let mut r = l.open();
    let dir = p.parent().unwrap().to_path_buf();
    let mut try_path = |id: i64, p: &str| {
        r.take(order(id, "quarantine_file", json!({ "path": p })));
        let (s, t) = state(&r, id);
        assert_eq!(s, State::Failed, "{p}: {t}");
        t
    };
    try_path(1, "x");
    // As text, because Windows works out ".." when a path is put together.
    try_path(2, &format!("{0}{1}..{1}a{1}x", dir.display(), std::path::MAIN_SEPARATOR));
    try_path(3, dir.to_str().unwrap());
    try_path(4, dir.join("none").to_str().unwrap());
    try_path(5, "");
    #[cfg(unix)]
    {
        assert!(try_path(6, "/bin/sh").contains("belongs to"));
        try_path(7, "/proc/self/exe");
        assert!(try_path(11, "/etc/passwd").contains("may need it"));
        std::os::unix::fs::symlink(&dir, dir.parent().unwrap().join("link")).unwrap();
        assert!(try_path(8, dir.parent().unwrap().join("link/x").to_str().unwrap()).contains("is a link that somebody made"));
        // A link itself can be removed. What it leads to stays.
        let link = dir.join("sh");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        r.take(order(9, "quarantine_file", json!({ "path": link })));
        assert!(state(&r, 9).0 == State::Done && fs::symlink_metadata(&link).is_err() && Path::new("/bin/sh").exists(), "{:?}", state(&r, 9));
        r.take(order(10, "undo", json!({"order": 9})));
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/bin/sh"));
    }
    assert!(p.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn what_a_machine_cannot_do_without_stays() {
    use super::host::needed;
    for p in ["/etc/shadow", "/etc/fstab", "/etc/pam.d/common-auth", "/boot/vmlinuz", "/var/lib/dpkg/status", "/usr/lib/modules/6/modules.dep"] {
        assert!(needed(Path::new(p), false).is_some(), "{p}");
    }
    for p in ["/etc/cron.d/x", "/etc/systemd/system/x.service", "/etc/ld.so.preload", "/tmp/x", "/home/ann/x", "/usr/local/bin/x", "/var/www/x.php"] {
        assert!(needed(Path::new(p), false).is_none(), "{p}");
    }
    // Somebody saw exactly this file there, and no package brought it.
    assert!(needed(Path::new("/usr/lib/libkeyutils.so.9"), true).is_none() && needed(Path::new("/etc/shadow"), true).is_some());
}

/// An attacker who owns a folder swaps it for a link, as fast as they can.
#[cfg(target_os = "linux")]
#[test]
fn a_folder_that_is_swapped_for_a_link_leads_nowhere() {
    use std::os::unix::ffi::OsStrExt;
    let l = lab();
    let p = l.file("theirs/x", "bad");
    let (dir, safe) = (p.parent().unwrap().to_path_buf(), l.file("safe/x", "good"));
    let (safe_dir, link) = (safe.parent().unwrap().to_path_buf(), dir.with_file_name("link"));
    // SAFETY: has no conditions.
    if unsafe { libc::geteuid() } == 0 {
        return; // Links made by root count as part of the system.
    }
    std::os::unix::fs::symlink(&safe_dir, &link).unwrap();
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let (a, b) = (c(&dir), c(&link));
    // As many rounds as a slow disk manages in three seconds, or more time if those are too few.
    let (least, end) = (std::time::Instant::now() + Duration::from_secs(3), std::time::Instant::now() + Duration::from_secs(60));
    let (mut took, mut put, mut wrong, mut last) = (0, 0, Vec::new(), String::new());
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            // Ends by the clock, so that a failure below cannot leave it running.
            while std::time::Instant::now() < end && !done.load(std::sync::atomic::Ordering::Relaxed) {
                // Away and back, then a moment of peace, in which something can go wrong.
                for wait in [5, 60] {
                    // SAFETY: both texts end in zero.
                    unsafe { libc::renameat2(libc::AT_FDCWD, a.as_ptr(), libc::AT_FDCWD, b.as_ptr(), libc::RENAME_EXCHANGE) };
                    std::thread::sleep(Duration::from_micros(wait));
                }
            }
        });
        let vault = l.cfg.respond.dir.join("vault/9.zst");
        while std::time::Instant::now() < if took > 20 { least } else { end } && wrong.is_empty() {
            let Ok(k) = files::keep(&vault, &p, None, 1 << 20, false) else { continue };
            if k.sha256 != hash("bad") || k.path != p {
                wrong.push(format!("took {k:?}"));
            }
            if files::remove(&k).is_err() {
                continue;
            }
            took += 1;
            if fs::read(&safe).ok().as_deref() != Some(b"good") {
                wrong.push("removed the other file".into());
            }
            // Now the other folder has room for a file of that name.
            fs::remove_file(&safe).unwrap();
            while let Err(e) = files::restore(&vault, &k) {
                last = format!("{e:#}");
                if std::time::Instant::now() > end {
                    wrong.push(format!("never came back: {last}"));
                    break;
                }
            }
            let there: Vec<_> = fs::read_dir(&safe_dir).unwrap().flatten().map(|f| f.path()).collect();
            if !there.is_empty() {
                wrong.push(format!("made {there:?}"));
            }
            put += 1;
            fs::write(&safe, "good").unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    assert!(wrong.is_empty(), "after {took} rounds: {wrong:?}");
    assert!(took > 20 && took == put, "{took} {put} {last}");
}

/// Names and arguments are chosen by the program and prove nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_program_cannot_hide_from_being_stopped() {
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;
    let l = lab();
    let odd = l.file("x", "").with_file_name(std::ffi::OsStr::from_bytes(b"[k\xff) Z 1"));
    fs::copy("/bin/sleep", &odd).unwrap();
    let mut r = l.open();
    // The second one ends its first thread, so that /proc says it is dead.
    let half = "import threading,time,ctypes\nthreading.Thread(target=time.sleep,args=(60,)).start()\nctypes.CDLL(None).syscall(60,0)";
    let all = [Command::new(&odd).arg("60").spawn(), Command::new("python3").args(["-c", half]).spawn()];
    std::thread::sleep(Duration::from_millis(700));
    for (i, mut c) in all.into_iter().flatten().enumerate() {
        let (mut users, boot) = (crate::watch::linux::Users::default(), crate::watch::linux::boot_ms());
        let p = crate::watch::linux::read_program(c.id(), &mut users, boot, Some(&mut Default::default())).unwrap();
        assert!(p.image.starts_with('/') && p.sha256.is_some() && !crate::watch::linux::is_kernel(c.id()), "{p:?}");
        let id = 1 + i as i64;
        r.take(order(id, "stop_process", json!({"pid": c.id(), "start": p.start, "image": p.image})));
        assert_eq!(state(&r, id).0, State::Done, "{:?}", state(&r, id));
        assert!(!c.wait().unwrap().success());
    }
}

#[test]
fn orders_are_refused_when_they_do_not_belong_here() {
    let mut l = lab();
    l.cfg.respond.allow = vec!["quarantine_file".into()];
    let p = l.file("x", "x");
    let mut r = l.open();
    let args = json!({ "path": p });
    let mut refused = |id: i64, o: Order, why: &str| {
        r.take(Order { id, ..o });
        assert!(state(&r, id).0 == State::Failed && state(&r, id).1.contains(why), "{:?}", state(&r, id));
    };
    refused(1, Order { host: "web02".into(), ..order(0, "quarantine_file", args.clone()) }, "is for web02");
    refused(2, order(0, "isolate_host", json!({})), "not switched on");
    refused(3, Order { valid_secs: 0, ..order(0, "quarantine_file", args.clone()) }, "too old");
    refused(4, order(0, "run_command", json!({"command": "id"})), "not switched on");
    refused(6, order(0, "quarantine_file", json!({"path": "/usr/local/bin/nabasiem-agent"})), "belongs to the NabaSIEM agent");
    refused(7, order(0, "quarantine_file", json!({"path": l.cfg.respond.dir.join("vault").join("1.zst")})), "belongs to the NabaSIEM agent");
    refused(5, order(0, "undo", json!({"order": 77})), "knows no measure");
    // What was refused does not count.
    r.take(order(10, "quarantine_file", json!({"path": "/none/x"})));
    r.take(order(11, "quarantine_file", json!({"path": l.file("y", "y")})));
    assert_eq!((r.book[&10].begun, r.book[&11].begun, state(&r, 11).0), (false, true, State::Done), "{:?}", state(&r, 11));
    fill(&mut r, 11, PER_HOUR - 1);
    r.take(order(200, "quarantine_file", args));
    assert!(state(&r, 200).1.contains("within an hour") && p.exists());
}

/// As if the same had been done many times more.
fn fill(r: &mut Respond, like: i64, n: usize) {
    for id in 1000..1000 + n as i64 {
        let mut e = r.book[&like].clone();
        e.order.id = id;
        r.book.insert(id, e);
    }
}

/// Evidence is asked for by itself. However much of it, a person can still protect the machine.
#[cfg(feature = "dfir")]
#[test]
fn many_wishes_for_evidence_do_not_hold_up_a_measure() {
    let mut l = lab();
    l.cfg.respond.allow = vec!["quarantine_file".into(), "collect_file".into()];
    let p = l.file("x", "x");
    let mut r = l.open();
    r.take(order(11, "collect_file", json!({"path": "/none/x"})));
    fill(&mut r, 11, PER_HOUR - 1);
    r.take(order(12, "collect_file", json!({"path": "/none/x"})));
    assert!(state(&r, 12).1.contains("within an hour"), "{:?}", state(&r, 12));
    r.take(order(100, "quarantine_file", json!({ "path": p })));
    assert!(state(&r, 100).0 == State::Done && !p.exists(), "{:?}", state(&r, 100));
}

#[test]
fn addresses_that_matter_are_never_blocked() {
    let l = lab();
    let mut r = l.open();
    let own = host::own_addresses();
    for (i, ip) in ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1", "nonsense", "1.2.3.4; reboot"].iter().map(|s| s.to_string()).chain(own.iter().map(|a| a.to_string())).enumerate() {
        r.take(order(i as i64 + 1, "block_ip", json!({ "ip": ip })));
        let (s, t) = state(&r, i as i64 + 1);
        assert!(s == State::Failed && !t.contains("refused:"), "{ip} came as far as the firewall: {t}");
    }
    // Not reached yet, so nothing is known about it.
    r.take(order(90, "isolate_host", json!({})));
    assert!(state(&r, 90).1.contains("not known yet"), "{:?}", state(&r, 90));
}

#[test]
fn what_a_power_cut_interrupted_is_finished() {
    let l = lab();
    let p = l.file("x", "x");
    {
        let mut r = l.open();
        let o = order(1, "quarantine_file", json!({ "path": p }));
        let undo = r.prepare(&o).unwrap();
        let e = |o: Order, undo: Value| Entry { state: State::Started, text: String::new(), at: sys::now_ms(), until: None, undo, reported: false, begun: true, tries: 0, order: o };
        r.book.insert(1, e(o, undo));
        r.book.insert(2, e(order(2, "stop_process", json!({"pid": 1})), Value::Null));
        // The agent ended each time it came to this one.
        r.book.insert(3, Entry { tries: 3, ..e(order(3, "quarantine_file", json!({ "path": l.file("y", "y") })), Value::Null) });
        r.save().unwrap();
        assert!(p.exists());
    }
    let mut r = l.open();
    r.resume();
    assert!(state(&r, 1).0 == State::Done && !p.exists());
    assert!(state(&r, 2).0 == State::Failed && state(&r, 2).1.contains("interrupted"));
    assert!(state(&r, 3).0 == State::Failed && state(&r, 3).1.contains("each time"));
    // Two at once would get in each other's way.
    assert!(Respond::open(&l.cfg, &l.status).is_err());
}

#[test]
fn time_limits_end_measures_and_a_damaged_list_is_reported() {
    let l = lab();
    let p = l.file("x", "x");
    let mut r = l.open();
    r.take(Order { minutes: 30, ..order(1, "quarantine_file", json!({ "path": p })) });
    r.end_old();
    assert!(!p.exists());
    r.book.get_mut(&1).unwrap().until = Some(sys::now_ms() - 1);
    r.end_old();
    assert!(p.exists() && state(&r, 1).0 == State::Ended);
    let (v, ids) = r.report();
    assert_eq!((v["results"][0]["state"].as_str(), ids.len()), (Some("ended"), 1));
    drop(r);
    fs::write(l.cfg.respond.dir.join(BOOK), "junk").unwrap();
    let r = l.open();
    assert!(r.book.is_empty() && l.status.list()[0].contains("damaged") && l.cfg.respond.dir.join("measures.damaged").exists());
}

#[test]
fn someone_at_the_machine_can_undo_with_and_without_the_agent() {
    let l = lab();
    let (a, b) = (l.file("a", "a"), l.file("b", "b"));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut r = l.open();
        r.take(order(1, "quarantine_file", json!({ "path": a })));
        r.take(order(2, "quarantine_file", json!({ "path": b })));
    }
    assert_eq!(list(&l.cfg).unwrap().len(), 2);
    assert!(undo_here(&l.cfg, Some(7)).is_err());
    undo_here(&l.cfg, Some(1)).unwrap();
    assert!(a.exists() && !b.exists());
    std::thread::scope(|s| {
        let t = s.spawn(|| run(&l.cfg, stop.clone()));
        std::thread::sleep(Duration::from_secs(1));
        let r = undo_here(&l.cfg, None);
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
        r.unwrap();
    });
    assert!(b.exists() && list(&l.cfg).unwrap().is_empty());
}

/// A person said yes to one program. Whatever has its number now is not meant.
#[cfg(target_os = "linux")]
#[test]
fn only_the_program_that_was_shown_is_stopped() {
    use crate::watch::linux::{boot_ms, read_program, Users};
    let l = lab();
    let mut r = l.open();
    let find = |pid: u32| read_program(pid, &mut Users::default(), boot_ms(), None).unwrap();
    let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let p = find(c.id());
    let args = |start: i64, image: &str| json!({"pid": c.id(), "start": start, "image": image});
    for (id, a, why) in [(1, args(p.start, "/tmp/.x"), "not /tmp/.x"), (2, json!({"pid": c.id(), "start": p.start}), "which program"), (3, args(sys::now_ms() + 3_600_000, &p.image), "in the future"), (4, args(p.start - 10_000, &p.image), "ended already")] {
        r.take(order(id, "stop_process", a));
        assert!(state(&r, id).0 == State::Failed && state(&r, id).1.contains(why), "{:?}", state(&r, id));
    }
    // The start is worked out from the clock each time, so it may differ a little.
    assert!((find(c.id()).start - p.start).abs() < 100, "it still runs");
    r.take(order(5, "stop_process", args(p.start, &p.image)));
    assert_eq!(state(&r, 5).0, State::Done, "{:?}", state(&r, 5));
    c.wait().unwrap();
}

/// Malware that is in no file at all, where stopping it matters most.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_is_only_in_memory_is_stopped() {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    let l = lab();
    let mut r = l.open();
    // SAFETY: makes a new descriptor that nobody else owns. Without a flag, it stays open for the child.
    let mut f = unsafe { File::from_raw_fd(libc::memfd_create(c"evil".as_ptr(), 0)) };
    f.write_all(&fs::read("/bin/sleep").unwrap()).unwrap();
    // The one that server and agent say now, and the one of an agent from before.
    for (id, image) in [(1, "/memfd:evil"), (2, "memfd:evil")] {
        let mut c = std::process::Command::new(format!("/proc/self/fd/{}", f.as_raw_fd())).arg("60").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let p = crate::watch::linux::read_program(c.id(), &mut Default::default(), crate::watch::linux::boot_ms(), None).unwrap();
        assert_eq!(p.image, "/memfd:evil");
        r.take(order(id + 10, "stop_process", json!({"pid": c.id(), "start": p.start, "image": "memfd:other"})));
        assert!(state(&r, id + 10).1.contains("now runs"), "{:?}", state(&r, id + 10));
        r.take(order(id, "stop_process", json!({"pid": c.id(), "start": p.start, "image": image})));
        assert_eq!(state(&r, id).0, State::Done, "{:?}", state(&r, id));
        assert!(!c.wait().unwrap().success());
    }
}

/// Linux knows the age of a program and not its date, so its date moves with the clock.
#[cfg(target_os = "linux")]
#[test]
fn a_clock_that_was_set_does_not_make_a_program_look_ended() {
    let hour = 3_600_000;
    let mut c = Clock::default();
    assert_eq!(c.look("a", 1_000_000_000, 10_000), None);
    assert_eq!(c.look("a", 1_000_050_400, 60_000), None, "held in time, not set");
    // Seen 20 s after the start of the machine. Later the clock goes an hour forward.
    let (seen, age) = (1_000_010_000, 20_000);
    assert_eq!(c.look("a", 1_000_090_000 + hour, 100_000), Some(hour));
    let zero = 1_000_090_000 + hour - 100_000;
    let ok = |c: &Clock, age: i64, seen: i64| c.was_there(5, zero + age, seen, zero + 200_000, 200_000);
    assert!(ok(&c, age, seen).is_ok());
    let no = ok(&c, 150_000, seen).unwrap_err().to_string();
    assert!(no.contains("ended already, or the clock"), "{no}: another one with the same number");
    // What was seen by the new clock is judged by the new clock.
    assert!(ok(&c, 150_000, zero + 150_000).is_ok() && ok(&c, 190_000, zero + 150_000).is_err());
    // An hour back again. What was seen meanwhile lies in the future now.
    assert_eq!(c.look("a", 1_000_290_000, 300_000), Some(-hour));
    let zero_now = 1_000_290_000 - 300_000;
    assert!(c.was_there(5, zero_now + 150_000, zero + 150_000, zero_now + 310_000, 310_000).is_ok());
    assert!(c.was_there(5, zero_now + 10_000, zero_now + 9 * hour, zero_now + 310_000, 310_000).unwrap_err().to_string().contains("future"));
    // The machine starts again. Nothing of this matters any more.
    assert_eq!((c.look("b", 5, 5), c.before.len()), (None, 0));
    assert_eq!(ok(&c, 150_000, zero).unwrap_err().to_string(), "process 5 has ended already");
}

#[test]
fn a_clock_that_was_set_does_not_change_how_long_a_measure_lasts() {
    let l = lab();
    let (p, q) = (l.file("x", "x"), l.file("y", "y"));
    let mut r = l.open();
    r.take(Order { minutes: 30, ..order(1, "quarantine_file", json!({ "path": p })) });
    r.take(Order { minutes: 30, ..order(2, "quarantine_file", json!({ "path": q })) });
    // The second one is from before the machine started, when the clock was right.
    let (up, year) = (sys::up_ms(), 365 * 86_400_000);
    let zero = sys::now_ms() - up;
    r.book.get_mut(&2).unwrap().at = zero - 5;
    let (one, two) = (r.book[&1].until.unwrap(), r.book[&2].until.unwrap());
    r.clock_was_set(year, zero, up);
    assert_eq!((r.book[&1].until, r.book[&2].until), (Some(one + year), Some(two)));
    r.clock_was_set(-year, zero + year, up);
    assert_eq!(r.book[&1].until, Some(one));
    // Even if the clock was a year ahead when it was taken, and nobody saw how it was set.
    r.book.get_mut(&1).unwrap().until = Some(one + year);
    r.end_old();
    assert!(!p.exists());
    r.latest.insert(1, Instant::now());
    r.end_old();
    assert!(p.exists() && state(&r, 1).0 == State::Ended && !q.exists());
}

/// 'crontab -e' and most editors write a new file and give it the old name.
#[cfg(target_os = "linux")]
#[test]
fn lines_come_back_into_a_file_that_was_replaced_since() {
    let l = lab();
    let p = l.file("cron/ann", "a\nevil\nb\n");
    let r = l.open();
    let e = |id: i64| {
        let kept = files::keep(&r.vault(id), &p, None, 1 << 20, false).unwrap();
        json!({"kept": kept, "lines": ["evil"]})
    };
    let undo = e(1);
    host::disable_autorun("x", &undo).unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "a\nb\n");
    fs::remove_file(&p).unwrap();
    fs::write(&p, "a\nc\n").unwrap();
    let back = || host::enable_autorun(&r.vault(1), "x", &undo);
    back().unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "a\nc\nevil\n");
    back().unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "a\nc\nevil\n", "once is enough");
    // Taken away as a whole.
    fs::remove_file(&p).unwrap();
    back().unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "evil\n");
    // Never through a link, a second name, or into the file of somebody else.
    let other = l.file("other", "good\n");
    let refused = |why: &str| {
        let e = format!("{:#}", back().unwrap_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "good\n", "{why}: {e}");
    };
    fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&other, &p).unwrap();
    refused("a link");
    fs::remove_file(&p).unwrap();
    fs::hard_link(&other, &p).unwrap();
    refused("a second name");
    fs::remove_file(&p).unwrap();
    fs::remove_dir(p.parent().unwrap()).unwrap();
    fs::rename(&other, l.file("theirs/x", "").with_file_name("ann")).unwrap();
    std::os::unix::fs::symlink(p.parent().unwrap().with_file_name("theirs"), p.parent().unwrap()).unwrap();
    let e = format!("{:#}", back().unwrap_err());
    assert!(e.contains("somewhere else now") || e.contains("a user made"), "{e}");
    assert_eq!(fs::read_to_string(&p).unwrap(), "good\n");
}

#[test]
fn a_file_that_a_power_cut_left_put_back_counts_as_back() {
    let l = lab();
    let p = l.file("x", "bad");
    let mut r = l.open();
    r.take(order(1, "quarantine_file", json!({ "path": p })));
    let kept = serde_json::from_value(r.book[&1].undo.clone()).unwrap();
    // It was put back, but the list does not know. Another try left something half written.
    files::restore(&r.vault(1), &kept).unwrap();
    let half = p.with_file_name(format!(".{}.nabasiem", sys::random_hex().unwrap()));
    fs::write(&half, "ba").unwrap();
    r.take(order(2, "undo", json!({"order": 1})));
    assert_eq!((state(&r, 2).0, state(&r, 1).0), (State::Done, State::Undone), "{:?}", state(&r, 2));
    r.take(order(3, "quarantine_file", json!({ "path": p })));
    fs::write(&p, "dab").unwrap();
    r.take(order(4, "undo", json!({"order": 3})));
    assert!(state(&r, 4).0 == State::Failed && fs::read(&p).unwrap() == b"dab", "of the same size, but not the same");
    fs::remove_file(&p).unwrap();
    r.take(order(5, "undo", json!({"order": 3})));
    assert_eq!((state(&r, 5).0, fs::read(&p).unwrap()), (State::Done, b"bad".to_vec()));
    #[cfg(target_os = "linux")]
    assert!(!half.exists());
}

/// Otherwise a measure that cannot be undone would keep the agent on the machine for ever.
#[test]
fn a_measure_can_be_forgotten_at_the_machine_and_nothing_is_undone() {
    let l = lab();
    let (a, b) = (l.file("a", "a"), l.file("b", "b"));
    {
        let mut r = l.open();
        r.take(order(1, "quarantine_file", json!({ "path": a })));
        r.take(order(2, "quarantine_file", json!({ "path": b })));
        r.book.values_mut().for_each(|e| e.reported = true);
        r.save().unwrap();
    }
    assert!(forget_here(&l.cfg, 7).is_err());
    let said = forget_here(&l.cfg, 1).unwrap().join("");
    assert!(said.contains("NOT undone") && said.contains("1.zst") && !a.exists() && l.cfg.respond.dir.join("vault/1.zst").exists(), "{said}");
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|s| {
        let t = s.spawn(|| run(&l.cfg, stop.clone()));
        std::thread::sleep(Duration::from_secs(1));
        let r = forget_here(&l.cfg, 2);
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
        assert!(r.unwrap()[0].contains("NOT undone"));
    });
    assert!(!b.exists() && list(&l.cfg).unwrap().is_empty());
    // The server hears of both.
    let r = l.open();
    let (v, _) = r.report();
    assert!(v["results"].as_array().unwrap().iter().filter(|x| x["state"] == "ended" && x["text"].as_str().unwrap().contains("NOT undone")).count() == 2, "{v}");
}

#[test]
fn a_machine_with_a_new_name_still_undoes_what_was_done_under_the_old_one() {
    let mut l = lab();
    let p = l.file("x", "x");
    l.open().take(order(1, "quarantine_file", json!({ "path": p })));
    l.cfg.host = "web09".into();
    let mut r = l.open();
    r.take(Order { host: "other".into(), ..order(2, "undo", json!({"order": 1})) });
    r.take(order(3, "quarantine_file", json!({ "path": l.file("y", "y") })));
    for id in [2, 3] {
        assert!(state(&r, id).1.contains("this order is for"), "{:?}", state(&r, id));
    }
    r.take(order(5, "undo", json!({"order": 1})));
    assert!(state(&r, 5).0 == State::Done && p.exists(), "{:?}", state(&r, 5));
}

#[cfg(target_os = "linux")]
#[test]
fn a_program_and_all_it_started_are_stopped() {
    use crate::watch::linux::{boot_ms, read_program, running, Users};
    let l = lab();
    let mut r = l.open();
    let find = |pid: u32| read_program(pid, &mut Users::default(), boot_ms(), None);
    // Only those of this run count, even when an earlier one left some behind.
    let me = std::process::id();
    let mut c = std::process::Command::new("/bin/sh").args(["-c", &format!("sleep 987.{me} & (sleep 986.{me} & sleep 985.{me}) & wait")]).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let (start, image) = find(c.id()).map(|p| (p.start, p.image)).unwrap();
    let left = || running().into_iter().filter(|p| find(*p).is_some_and(|p| p.cmdline.starts_with("sleep 98") && p.cmdline.ends_with(&format!(".{me}")))).count();
    assert_eq!(left(), 3);
    // Someone else has this number now.
    r.take(order(1, "stop_process", json!({"pid": c.id(), "start": start - 60_000, "image": image})));
    assert!(state(&r, 1).1.contains("ended already") && left() == 3, "{:?}", state(&r, 1));
    for (id, pid) in [(2, 1), (3, 2), (4, std::process::id()), (5, std::os::unix::process::parent_id())] {
        r.take(order(id, "stop_process", json!({"pid": pid, "start": sys::now_ms(), "image": find(pid).unwrap().image})));
        let (s, t) = state(&r, id);
        assert!(s == State::Failed && !t.contains("ended already") && !t.contains("now runs"), "process {pid}: {t}");
    }
    r.take(order(6, "stop_process", json!({"pid": c.id(), "start": start, "image": image})));
    let (s, t) = state(&r, 6);
    assert!(s == State::Done && t.contains("with 3 program(s)") && left() == 0, "{t}");
    assert!(!c.wait().unwrap().success());
    r.take(order(7, "undo", json!({"order": 6})));
    assert!(state(&r, 7).1.contains("cannot be undone"));
}

/// Runs one of the tests below as root of a small world of its own, where
/// firewall rules touch nothing real.
#[cfg(target_os = "linux")]
fn in_own_network(test: &str) {
    let me = std::env::current_exe().unwrap();
    let ok = std::process::Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success());
    if !ok {
        return eprintln!("skipped, because this machine lets nobody make a network of their own");
    }
    let out = std::process::Command::new("unshare").args(["-rnm", "--propagation", "private"]).arg(me).args(["--exact", test, "--ignored", "--nocapture"]).output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(target_os = "linux")]
#[test]
fn the_firewall_takes_the_rules() {
    in_own_network("respond::tests::own_network_firewall");
}
/// A full disk is easily made, and some file systems keep nothing back for the administrator.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_does_not_hold_up_a_measure() {
    in_own_network("respond::tests::own_full_disk");
}
#[cfg(target_os = "linux")]
#[test]
fn a_machine_is_cut_off_again_before_anything_else() {
    in_own_network("respond::tests::own_network_restart");
}
#[cfg(target_os = "linux")]
#[test]
fn a_server_at_a_new_address_is_found_when_it_proves_itself() {
    in_own_network("respond::tests::own_network_lookup");
}

#[cfg(target_os = "linux")]
fn sh(c: &str) -> (bool, String) {
    let o = std::process::Command::new("sh").args(["-c", c]).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by a test above"]
fn own_full_disk() {
    let l = lab();
    fs::create_dir(&l.cfg.respond.dir).unwrap();
    let (ok, t) = sh(&format!("mount -t tmpfs -o size=70m tmpfs '{}'", l.cfg.respond.dir.display()));
    assert!(ok, "{t}");
    let mut r = l.open();
    let reserve = l.cfg.respond.dir.join(RESERVE);
    assert_eq!(fs::metadata(&reserve).unwrap().len(), RESERVED as u64);
    let _ = sh(&format!("cat /dev/zero > '{}'", l.cfg.respond.dir.join("junk").display()));
    assert!(fs::write(l.cfg.respond.dir.join("more"), [1; 5000]).is_err(), "the disk is full");
    let mut c = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let p = crate::watch::linux::read_program(c.id(), &mut Default::default(), crate::watch::linux::boot_ms(), None).unwrap();
    r.take(order(1, "stop_process", json!({"pid": c.id(), "start": p.start, "image": p.image})));
    assert_eq!(state(&r, 1).0, State::Done, "{:?}", state(&r, 1));
    c.wait().unwrap();
    assert!(!reserve.exists() && load::<Vec<Entry>>(&l.cfg.respond.dir, BOOK).unwrap().unwrap()[0].state == State::Done);
    // Not taken again while the disk is full, but later.
    keep_reserve(&l.cfg.respond.dir);
    assert!(!reserve.exists());
    fs::remove_file(l.cfg.respond.dir.join("junk")).unwrap();
    keep_reserve(&l.cfg.respond.dir);
    assert!(reserve.exists());
}

/// As if a machine started again on which something was done.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by a test above"]
fn own_network_restart() {
    let mut l = lab();
    assert!(sh("ip link set lo up && ip link add up0 type dummy && ip addr add 192.0.2.10/24 dev up0 && ip link set up0 up").0);
    let there = || sh("nft list ruleset").1;
    let clean = there();
    // Nothing was ever done, the list is damaged, or there is nothing in it: nothing changes.
    let dir = l.cfg.respond.dir.clone();
    assert!(!wall_up(&dir).unwrap());
    drop(l.open());
    fs::write(dir.join(BOOK), "junk").unwrap();
    assert!(wall_up(&dir).is_err());
    fs::write(dir.join(BOOK), "").unwrap();
    assert!(wall_up(&dir).is_err());
    fs::remove_file(dir.join(BOOK)).unwrap();
    assert_eq!(there(), clean);
    {
        let mut r = l.open();
        let e = Entry { state: State::Done, text: String::new(), at: sys::now_ms(), until: None, undo: json!({"server": ["192.0.2.1:7443"]}), reported: true, begun: true, tries: 0, order: order(1, "isolate_host", json!({})) };
        r.book.insert(1, e);
        r.save().unwrap();
    }
    assert!(wall_up(&dir).unwrap());
    let cut = there();
    assert!(cut.contains("192.0.2.1") && cut.matches("drop").count() >= 3, "{cut}");
    assert!(sh("nft flush ruleset").0);
    // The server does not answer, which takes a while to find out. The rules do not wait for it.
    l.cfg.server = "http://192.0.2.1:7443".into();
    let stop = Arc::new(AtomicBool::new(false));
    let since = Instant::now();
    std::thread::scope(|s| {
        let t = s.spawn(|| run(&l.cfg, stop.clone()));
        while !there().contains("192.0.2.1") && since.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let took = since.elapsed();
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(since.elapsed() > took + Duration::from_secs(1), "the server was asked only after that");
    });
    assert_eq!(there(), cut);
}

/// A name server and two servers in a world of their own, one of them with a certificate that
/// the agent does not trust.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by a test above"]
fn own_network_lookup() {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use std::io::{Read, Write};
    let mut l = lab();
    let d = fs::canonicalize(l.dir.path()).unwrap();
    if !sh("openssl version").0 {
        return println!("skipped, because openssl is not installed");
    }
    fs::write(d.join("cert"), "[req]\ndistinguished_name=dn\nx509_extensions=v\n[dn]\n[v]\nsubjectAltName=DNS:siem.test\nbasicConstraints=critical,CA:FALSE\n").unwrap();
    for n in ["good", "bad"] {
        let (ok, t) = sh(&format!("cd '{}' && openssl req -x509 -config cert -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=siem.test -keyout {n}.key -out {n}.pem", d.display()));
        assert!(ok, "{t}");
    }
    // An /etc of its own, which only this test sees.
    let (ok, t) = sh("mount -t tmpfs tmpfs /etc && printf 'nameserver 127.0.0.53\\nnameserver 192.0.2.53\\n' > /etc/resolv.conf && ip link set lo up && ip link add up0 type veth peer name far0 && ip addr add 192.0.2.10/24 dev up0 && ip link set up0 up");
    assert!(ok, "{t}");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = |n: &str| {
        let cert = CertificateDer::from_pem_file(d.join(format!("{n}.pem"))).unwrap();
        let key = PrivateKeyDer::from_pem_file(d.join(format!("{n}.key"))).unwrap();
        Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![cert], key).unwrap())
    };
    let tls = [("192.0.2.66:7443", server("bad")), ("192.0.2.77:7443", server("good"))];
    // What the name server says, and which servers were given a token.
    let says: Arc<Mutex<Vec<[u8; 4]>>> = Arc::new(Mutex::new(vec![[192, 0, 2, 66]]));
    let tokens: Arc<Mutex<Vec<String>>> = Arc::default();
    let (tell, told) = std::sync::mpsc::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (say_, got) = (says.clone(), tokens.clone());
    std::thread::spawn(move || {
        // SAFETY: moves this thread alone into a network of its own.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        tell.send(unsafe { libc::gettid() }).unwrap();
        wait.recv().unwrap();
        let (ok, t) = sh("ip link set lo up && ip link set far0 up && for i in 53 66 77; do ip addr add 192.0.2.$i/24 dev far0; done");
        assert!(ok, "{t}");
        let dns = UdpSocket::bind("192.0.2.53:53").unwrap();
        for (at, c) in tls {
            let (listen, got) = (std::net::TcpListener::bind(at).unwrap(), got.clone());
            std::thread::spawn(move || for s in listen.incoming().flatten() {
                let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(c.clone()).unwrap(), s);
                let mut b = vec![0; 4096];
                if let Ok(n) = t.read(&mut b) {
                    if String::from_utf8_lossy(&b[..n]).to_lowercase().contains("authorization") {
                        got.lock().unwrap().push(at.into());
                    }
                    let _ = t.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}");
                    let _ = t.flush();
                }
            });
        }
        tell.send(0).unwrap();
        let mut b = [0; 512];
        while let Ok((n, from)) = dns.recv_from(&mut b) {
            let ips = if b[n - 3] == 1 { say_.lock().unwrap().clone() } else { vec![] };
            let mut a = b[..n].to_vec();
            (a[2], a[7]) = (0x81, ips.len() as u8);
            ips.iter().for_each(|ip| a.extend([&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4][..], ip].concat()));
            let _ = dns.send_to(&a, from);
        }
    });
    let tid = told.recv().unwrap();
    let (ok, t) = sh(&format!("ip link set far0 netns {tid}"));
    assert!(ok, "{t}");
    go.send(()).unwrap();
    told.recv().unwrap();

    fs::write(d.join("token"), "naba_x").unwrap();
    sh(&format!("chmod 600 '{}/token'", d.display()));
    (l.cfg.server, l.cfg.token_file, l.cfg.ca_file) = ("https://siem.test:7443".into(), d.join("token"), Some(d.join("good.pem")));
    fs::create_dir(&l.cfg.respond.dir).unwrap();
    fs::write(l.cfg.respond.dir.join("server.addresses"), "192.0.2.1:7443").unwrap();
    let mut r = l.open();
    let e = Entry { state: State::Done, text: String::new(), at: sys::now_ms(), until: None, undo: json!({"server": ["192.0.2.1:7443"]}), reported: true, begun: true, tries: 0, order: order(1, "isolate_host", json!({})) };
    r.book.insert(1, e);
    r.mend_wall(true);
    let rules = || sh("nft list ruleset").1;
    let closed = |r: &Respond| {
        let t = rules();
        assert!(!t.contains("skuid") && !t.contains("192.0.2.53") && !t.contains("192.0.2.66") && host::wall_stands(&r.wall()), "{t}");
        let to = |ip: &str| UdpSocket::bind("0.0.0.0:0").unwrap().send_to(b"x", (ip, 53)).is_err();
        assert!(to("192.0.2.53") && to("192.0.2.66"));
    };
    closed(&r);
    // Somebody answers with an address of their own.
    assert!(!r.find_server().unwrap());
    assert_eq!((r.client.addresses(), r.book[&1].undo["server"].clone()), (vec!["192.0.2.1:7443".parse().unwrap()], json!(["192.0.2.1:7443"])));
    closed(&r);
    says.lock().unwrap().push([192, 0, 2, 77]);
    assert!(r.find_server().unwrap());
    let new: SocketAddr = "192.0.2.77:7443".parse().unwrap();
    assert_eq!((r.client.addresses(), r.book[&1].undo["server"].clone()), (vec![new], json!(["192.0.2.77:7443"])));
    closed(&r);
    assert!(rules().contains("192.0.2.77") && !rules().contains("192.0.2.1 "));
    assert_eq!(*tokens.lock().unwrap(), ["192.0.2.77:7443"], "nobody else was given the token");
    // From now on it is the way as ever, also after a restart of the agent.
    r.reaches_server().unwrap();
    assert_eq!(fs::read_to_string(l.cfg.respond.dir.join("server.addresses")).unwrap(), "192.0.2.77:7443");
    drop(r);
    assert_eq!(l.open().wall().alone, Some((1, vec![new])));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by the test above"]
fn own_network_firewall() {
    let sh = |c: &str| {
        let o = std::process::Command::new("sh").args(["-c", c]).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    let l = lab();
    assert!(sh("ip link set lo up && ip link add up0 type dummy && ip addr add 192.0.2.10/24 dev up0 && ip addr add 2001:db8::10/64 dev up0 nodad && ip link set up0 up").0);
    let hits = |ip: &str| sh(&format!("nft list table inet nabasiem 2>/dev/null | grep -c '{ip}'")).1.trim().parse::<u32>().unwrap_or(0);
    for with_nft in [true, false] {
        if !with_nft {
            // Hides nft, so that the other way is used, as on older systems.
            let (ok, t) = sh("for f in /usr/sbin/nft /sbin/nft; do [ -e $f ] && mount --bind /dev/null $f; done; true");
            assert!(ok, "{t}");
            if !sh("iptables -S").0 {
                return println!("no iptables here");
            }
        }
        let mut r = l.open();
        let base = if with_nft { 0 } else { 100 };
        for (i, ip) in ["203.0.113.9", "2001:db8:1::9"].iter().enumerate() {
            r.take(order(base + 1 + i as i64, "block_ip", json!({ "ip": ip })));
            assert_eq!(state(&r, base + 1 + i as i64).0, State::Done, "{:?}", state(&r, base + 1 + i as i64));
        }
        assert!(host::wall_stands(&r.wall()));
        let reach = |ip: &str| std::net::UdpSocket::bind(if ip.contains(':') { "[::]:0" } else { "0.0.0.0:0" }).unwrap().send_to(b"x", (ip, 9)).map(|_| ()).map_err(|e| e.kind());
        let denied = Err(std::io::ErrorKind::PermissionDenied);
        assert_eq!((reach("203.0.113.9").is_err(), reach("192.0.2.77")), (true, Ok(())));
        assert_eq!(reach("2001:db8::77"), Ok(()));
        if with_nft {
            assert_eq!((hits("203.0.113.9"), hits("2001:db8:1::9")), (4, 4));
        }
        // Someone empties the firewall. The agent notices.
        sh(if with_nft { "nft flush ruleset" } else { "iptables -F; iptables -X" });
        assert!(!host::wall_stands(&r.wall()));
        r.mend_wall(false);
        assert!(host::wall_stands(&r.wall()));
        // Someone takes out the rules and leaves the empty shell.
        let (ok, t) = sh(if with_nft { "nft flush chain inet nabasiem output" } else { "iptables -F NABASIEM_OUT" });
        assert!(ok && !host::wall_stands(&r.wall()), "{t}");
        r.mend_wall(false);
        assert!(host::wall_stands(&r.wall()) && reach("203.0.113.9").is_err());
        if !with_nft {
            // A rule before ours that lets everything pass.
            assert!(sh("iptables -I OUTPUT 1 -j ACCEPT").0);
            assert!(!host::wall_stands(&r.wall()));
            r.mend_wall(false);
            assert!(host::wall_stands(&r.wall()) && reach("203.0.113.9").is_err());
            assert_eq!(sh("iptables -S OUTPUT | grep -c NABASIEM_OUT").1.trim(), "1", "only one of ours is left");
            assert!(sh("iptables -D OUTPUT -j ACCEPT").0);
        }

        // The server does not answer here, so the machine must end up connected.
        r.client = Arc::new(Client::with(&l.cfg, &l.cfg.respond.dir).unwrap());
        let _ = fs::write(l.cfg.respond.dir.join("server.addresses"), "192.0.2.1:7443");
        r.client = Arc::new(Client::with(&l.cfg, &l.cfg.respond.dir).unwrap());
        r.take(order(base + 3, "isolate_host", json!({})));
        let (s, t) = state(&r, base + 3);
        assert!(s == State::Failed && t.contains("connected again"), "{t}");
        assert_eq!(reach("192.0.2.77"), Ok(()), "still cut off");

        // The same wall, kept this time.
        let w = Wall { alone: Some((9, vec!["192.0.2.1:7443".parse().unwrap()])), ..Default::default() };
        host::set_wall(&w).unwrap();
        assert_eq!((reach("192.0.2.77"), reach("192.0.2.1"), reach("2001:db8::77")), (denied, denied, denied));
        let to_server = std::net::TcpStream::connect_timeout(&"192.0.2.1:7443".parse().unwrap(), Duration::from_millis(300)).unwrap_err().kind();
        assert_ne!(to_server, std::io::ErrorKind::PermissionDenied, "the way to the server is open");
        assert_eq!(std::net::TcpStream::connect_timeout(&"127.0.0.1:9".parse().unwrap(), Duration::from_millis(300)).unwrap_err().kind(), std::io::ErrorKind::ConnectionRefused, "programs on this machine still reach each other");
        for i in [1, 2] {
            r.take(order(base + 10 + i, "undo", json!({"order": base + i})));
            assert_eq!(state(&r, base + 10 + i).0, State::Done, "{:?}", state(&r, base + 10 + i));
        }
        assert_eq!((reach("192.0.2.77"), hits("203")), (Ok(()), 0));
        let left = sh(if with_nft { "nft list ruleset" } else { "iptables -S; ip6tables -S" }).1.to_lowercase();
        assert!(!left.contains("nabasiem"), "{left}");
    }
}

#[cfg(windows)]
#[test]
fn a_program_and_all_it_started_are_stopped() {
    use crate::watch::windows::{look_at, running};
    let l = lab();
    let mut r = l.open();
    // One shell starts another, which waits by asking this machine for an answer.
    let mut c = std::process::Command::new("cmd.exe").args(["/c", "cmd /c ping -n 987 127.0.0.1 > nul & rem"]).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let (start, image) = look_at(c.id()).map(|p| (p.start, p.image)).unwrap();
    let left = || running().into_iter().filter_map(|p| look_at(p.0)).filter(|p| p.cmdline.contains("987")).count();
    assert!(left() >= 3, "{}", left());
    r.take(order(1, "stop_process", json!({"pid": c.id(), "start": start - 60_000, "image": image})));
    assert!(state(&r, 1).1.contains("ended already") && left() >= 3, "{:?}", state(&r, 1));
    let vital = running().into_iter().find(|p| p.2.eq_ignore_ascii_case("winlogon.exe") || p.2.eq_ignore_ascii_case("services.exe")).map_or(4, |p| p.0);
    for (id, pid) in [(2, 4), (3, vital), (4, std::process::id())] {
        let image = look_at(pid).map(|p| p.image).unwrap_or_default();
        r.take(order(id, "stop_process", json!({"pid": pid, "start": sys::now_ms(), "image": image})));
        assert_eq!(state(&r, id).0, State::Failed, "process {pid}");
    }
    r.take(order(6, "stop_process", json!({"pid": c.id(), "start": start, "image": image})));
    let (s, t) = state(&r, 6);
    assert!(s == State::Done && t.contains("program(s) it had started") && left() == 0, "{t}");
    assert!(!c.wait().unwrap().success());
}

/// Makes accounts, services and firewall rules, so it runs only where someone said
/// that the machine is there for tests. Needs the rights of an administrator.
#[cfg(windows)]
#[test]
fn everything_that_starts_by_itself_accounts_and_addresses() {
    let Ok(peer) = std::env::var("NABASIEM_TEST_MACHINE") else { return eprintln!("skipped: set NABASIEM_TEST_MACHINE to the address and port of something this machine can reach") };
    let ps = |s: &str| {
        let o = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", s]).output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)).trim().to_string()
    };
    let clean = r#"net user nabaeve /delete 2>$null; sc.exe delete nabasvc | Out-Null; schtasks /delete /tn '\naba task' /f 2>$null; reg delete 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v 'naba run' /f 2>$null; Get-NetFirewallRule -DisplayName 'NabaSIEM-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; $null"#;
    ps(clean);
    ps(r#"net user nabaeve 'Lab-Only-7431!' /add; New-Service -Name nabasvc -BinaryPathName 'C:\Windows\System32\ping.exe -n 100 127.0.0.1' -StartupType Automatic | Out-Null; copy C:\Windows\System32\ping.exe C:\Users\Public\nabasvc.exe; sc.exe config nabasvc binPath= 'C:\Users\Public\nabasvc.exe -n 100 127.0.0.1'; schtasks /create /tn '\naba task' /tr 'C:\Users\Public\x y.exe' /sc daily /ru SYSTEM /f; reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v 'naba run' /t REG_EXPAND_SZ /d '%PUBLIC%\x.exe -q' /f"#);
    let l = lab();
    let mut r = l.open();
    let mut id = 0;
    let mut go = |r: &mut Respond, verb: &str, args: Value| {
        id += 1;
        r.take(order(id, verb, args));
        let (s, t) = state(r, id);
        assert_eq!(s, State::Done, "{verb}: {t}");
        (id, t)
    };
    let startup = crate::watch::facts::expand(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup\naba.cmd");
    fs::write(&startup, "@echo off").unwrap();
    let all = || crate::watch::facts::autoruns();
    let run = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\naba run";
    let before = all();
    let mut undo = Vec::new();
    for (name, after) in [("service nabasvc", Some("(disabled)")), ("task naba task", Some("x y.exe")), (run, None), (&startup, None)] {
        let value = before.get(name).unwrap_or_else(|| panic!("{name} is not in the list")).clone();
        let (n, t) = go(&mut r, "disable_autorun", json!({"name": name, "value": value, "was": ""}));
        println!("{t}");
        undo.push(n);
        let now = all();
        match after {
            Some(a) => assert!(now[name].as_str().unwrap().contains(a), "{name}: {}", now[name]),
            None => assert!(!now.contains_key(name), "{name}"),
        }
    }
    assert!(ps("(Get-ScheduledTask 'naba task').State").contains("Disabled"));
    // Windows itself is left alone.
    for (i, name) in ["service EventLog", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell"].iter().enumerate() {
        r.take(order(900 + i as i64, "disable_autorun", json!({"name": name, "value": "", "was": ""})));
        assert_eq!(state(&r, 900 + i as i64).0, State::Failed, "{name}: {:?}", state(&r, 900 + i as i64));
    }
    for n in undo.into_iter().rev() {
        go(&mut r, "undo", json!({ "order": n }));
    }
    let after = all();
    for name in ["service nabasvc", "task naba task", run, &startup] {
        assert_eq!(after.get(name), before.get(name), "{name}");
    }
    assert!(ps("(Get-ScheduledTask 'naba task').State").contains("Ready"));
    fs::remove_file(&startup).unwrap();

    // Accounts.
    let active = || crate::watch::facts::one("users").unwrap()["nabaeve"].as_str().unwrap().to_string();
    let (n, t) = go(&mut r, "disable_user", json!({"user": "NABAEVE"}));
    assert!(t.contains("can no longer sign in") && active().starts_with("disabled"), "{t}, {}", active());
    go(&mut r, "undo", json!({ "order": n }));
    assert!(active().starts_with("active"));
    for (i, who) in ["nobody-here", "OTHER\\ann", "a/b"].iter().enumerate() {
        r.take(order(910 + i as i64, "disable_user", json!({ "user": who })));
        assert_eq!(state(&r, 910 + i as i64).0, State::Failed, "{who}");
    }

    // Addresses. A connection that is open already has to break off, too.
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let far: SocketAddr = peer.parse().unwrap();
    let reach = |a: &SocketAddr| TcpStream::connect_timeout(a, Duration::from_secs(2)).is_ok();
    let mut open = TcpStream::connect(far).unwrap();
    open.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (n, _) = go(&mut r, "block_ip", json!({"ip": far.ip().to_string()}));
    assert!(!reach(&far) && host::wall_stands(&r.wall()));
    let _ = open.write_all(b"GET / HTTP/1.0\r\n\r\n");
    assert!(!matches!(open.read(&mut [0; 16]), Ok(n) if n > 0), "the old connection still works");
    ps("Get-NetFirewallRule -DisplayName 'NabaSIEM-*' | Remove-NetFirewallRule");
    assert!(!host::wall_stands(&r.wall()));
    r.mend_wall(false);
    assert!(!reach(&far) && host::wall_stands(&r.wall()));
    go(&mut r, "undo", json!({ "order": n }));
    assert!(reach(&far) && host::wall_stands(&Wall::default()));

    // Cut off, except for one address and port.
    let w = |port: u16| Wall { alone: Some((9, vec![SocketAddr::new(far.ip(), port)])), ..Default::default() };
    host::set_wall(&w(far.port())).unwrap();
    let to_name_server = ps("(Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Measure-Object).Count");
    let ok = (reach(&far), host::wall_stands(&w(far.port())), TcpStream::connect_timeout(&"127.0.0.1:9".parse().unwrap(), Duration::from_secs(3)).unwrap_err().kind());
    host::set_wall(&Wall::default()).unwrap();
    host::set_wall(&w(far.port() ^ 1)).unwrap();
    let other_port = reach(&far);
    host::set_wall(&Wall::default()).unwrap();
    assert_eq!((ok, other_port, to_name_server.as_str(), reach(&far)), ((true, true, std::io::ErrorKind::ConnectionRefused), false, "0", true));
    ps(clean);
    let _ = fs::remove_file(r"C:\Users\Public\nabasvc.exe");
}

#[test]
fn a_file_that_grows_without_end_does_not_fill_the_disk() {
    let t = tempfile::tempdir().unwrap();
    let to = t.path().join("copy");
    let e = files::pack_to(&mut std::io::repeat(7), &to, 1 << 20).unwrap_err();
    assert!(e.to_string().contains("grew") && !to.exists(), "{e:#}");
    assert_eq!(files::pack_to(&mut std::io::Read::take(std::io::repeat(7), 1 << 20), &to, 1 << 20).unwrap().1, 1 << 20);
}

#[cfg(target_os = "linux")]
#[test]
fn a_key_file_made_endless_after_the_order_is_left_alone() {
    let l = lab();
    let p = l.file("authorized_keys", "a key\n");
    let kept = files::keep(&l.cfg.respond.dir.join("k"), &p, None, 1 << 20, false).unwrap();
    fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(1 << 40).unwrap();
    let undo = json!({"kept": kept, "lines": ["a key"]});
    for r in [host::disable_autorun("x", &undo), host::enable_autorun(Path::new("/none"), "x", &undo)] {
        assert!(format!("{:#}", r.unwrap_err()).contains("too large"));
    }
    assert_eq!(fs::metadata(&p).unwrap().len(), 1 << 40, "it was not changed");
}
