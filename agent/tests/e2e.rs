//! The agent and the real server together, with everything in between going wrong.
#![allow(clippy::disallowed_methods)]
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use nabasiem::pipeline::Pipeline;
use nabasiem::store::{self, Role};
use nabasiem::wal::Wal;
use nabasiem::{agents, api, parse::Parsers, policy};
use nabasiem_agent::config::{Config, Monitor};
use nabasiem_agent::run;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    Busy,
    /// The server stores the batch, but its reply never arrives.
    ReplyLost,
    /// Something in between answers 200 with a web page.
    LoginPage,
    Redirect,
    /// A proxy with a small size limit.
    Limit(u64),
    /// A proxy that calls everything a bad request.
    BadProxy,
}
#[derive(Default)]
struct Middle {
    fault: Mutex<Option<Fault>>,
    calls: AtomicUsize,
}

async fn middle(State(m): State<Arc<Middle>>, req: Request, next: Next) -> Response {
    m.calls.fetch_add(1, Ordering::Relaxed);
    let size = req.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse::<u64>().ok()).unwrap_or(0);
    let fault = m.fault.lock().unwrap().unwrap_or(Fault::None);
    let reply = |code: u16, text: &'static str| Response::builder().status(code).body(Body::from(text)).unwrap();
    match fault {
        Fault::Busy => (axum::http::StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")], "").into_response(),
        Fault::ReplyLost => {
            next.run(req).await;
            reply(502, "bad gateway")
        }
        Fault::LoginPage => reply(200, "<html>Please sign in</html>"),
        Fault::Redirect => Response::builder().status(302).header("location", "/elsewhere").body(Body::empty()).unwrap(),
        Fault::Limit(n) if size > n => {
            // Read it all first, as real proxies do.
            let _ = axum::body::to_bytes(req.into_body(), usize::MAX).await;
            reply(413, "<html>too large</html>")
        }
        Fault::BadProxy => reply(400, "<html>bad request</html>"),
        _ => next.run(req).await,
    }
}

struct Site {
    dir: tempfile::TempDir,
    cfg: nabasiem::config::Config,
    wal: Wal,
    pipe: Pipeline,
    board: Arc<agents::Board>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    desk: Arc<nabasiem::respond::Desk>,
    middle: Arc<Middle>,
    agent: Config,
    _rt: tokio::runtime::Runtime,
}
impl Site {
    fn new() -> Self {
        Self::with(|_| ())
    }
    fn with(change: impl FnOnce(&mut nabasiem::config::Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut cfg = nabasiem::config::Config { data_dir: dir.path().join("server"), rules_dir: root.join("rules"), parsers_dir: root.join("parsers"), ..Default::default() };
        cfg.triage.settle_secs = 0;
        change(&mut cfg);
        drop(store::open(&cfg.data_dir).unwrap());
        let wal = Wal::open(&cfg.data_dir.join("wal")).unwrap();
        let pipe = Pipeline::open(cfg.clone(), Default::default()).unwrap();
        let mut app = api::App::new(cfg.clone(), wal.clone(), Default::default()).unwrap();
        app.ask_time = Duration::from_secs(1);
        let (board, desk, middle_state) = (app.board.clone(), app.desk.clone(), Arc::new(Middle::default()));
        let app = api::router(app).layer(from_fn_with_state(middle_state.clone(), middle));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        rt.spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await });

        fs::create_dir(dir.path().join("log")).unwrap();
        let agent = Config {
            server: url, token_file: dir.path().join("token"), host: "web01".into(), files: vec![format!("{}/log/*.log", dir.path().display())],
            state_dir: dir.path().join("state"), min_free_mb: 0, scan: Duration::from_millis(100), ..Default::default()
        };
        let s = Self { cfg, wal, pipe, board, desk, middle: middle_state, agent, dir, _rt: rt };
        let t = policy::new_token(&s.pipe.db, "acme", "web01", Role::Agent, 30).unwrap();
        s.set_token(&t);
        s
    }
    fn set_token(&self, t: &str) {
        fs::write(&self.agent.token_file, format!("{t}\n")).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&self.agent.token_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn fault(&self, f: Fault) {
        *self.middle.fault.lock().unwrap() = Some(f);
    }
    fn log(&self, name: &str) -> PathBuf {
        self.dir.path().join("log").join(name)
    }
    fn add(&self, name: &str, text: &str) {
        OpenOptions::new().append(true).create(true).open(self.log(name)).unwrap().write_all(text.as_bytes()).unwrap();
    }
    fn start(&self) -> Running {
        let (cfg, stop) = (self.agent.clone(), Arc::new(AtomicBool::new(false)));
        let s = stop.clone();
        let (tx, ready) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = tx.send(());
            run::run(&cfg, s).unwrap();
        });
        ready.recv().unwrap();
        // The state folder holds a first position once reading has started.
        wait("the agent to start", || has_position(&self.agent.state_dir));
        Running { stop, thread: Some(thread) }
    }
    /// Every stored line with the file it came from, in the order it was stored.
    fn stored(&mut self) -> Vec<(String, String)> {
        while self.pipe.step().unwrap() > 0 {}
        let blocks: Vec<Vec<u8>> = self.pipe.db.prepare("SELECT data FROM blocks ORDER BY id").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
        let p = Parsers::load(&self.cfg.parsers_dir).unwrap();
        let lines = blocks.iter().flat_map(|b| store::unpack(b).unwrap());
        lines.map(|(at, l)| p.parse("acme", "1".into(), at, &l)).map(|e| (e.origin.map_or(String::new(), |o| o.path), e.raw)).collect()
    }
    fn lines(&mut self, name: &str) -> Vec<String> {
        let path = self.log(name).display().to_string();
        self.stored().into_iter().filter(|(p, _)| *p == path).map(|(_, l)| l).collect()
    }
    fn wait_lines(&mut self, n: usize) {
        let end = Instant::now() + Duration::from_secs(30);
        while self.stored().len() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn problems(&self) -> String {
        let mut w = agents::Watch::open(&self.cfg.data_dir, self.board.clone(), Default::default(), self.wal.clone(), 300, 0).unwrap();
        w.step(1).unwrap();
        self.pipe.db.query_row("SELECT state||' '||report FROM agents", [], |r| r.get(0)).unwrap_or_default()
    }
}
fn has_position(d: &Path) -> bool {
    fs::read_dir(d).is_ok_and(|mut d| d.any(|e| e.is_ok_and(|e| e.path().extension().is_some_and(|x| x == "done" || x == "batch"))))
}
fn wait(what: &str, mut f: impl FnMut() -> bool) {
    // Generous, because build machines can be very busy.
    let end = Instant::now() + Duration::from_secs(90);
    while !f() {
        assert!(Instant::now() < end, "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Running {
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
fn numbered(from: usize, to: usize) -> Vec<String> {
    (from..to).map(|i| format!("line {i:06}")).collect()
}
fn text(from: usize, to: usize) -> String {
    numbered(from, to).iter().map(|l| format!("{l}\n")).collect()
}

#[test]
fn every_kind_of_outage_ends_with_each_line_stored_once() {
    let mut s = Site::new();
    let a = s.start();
    let mut n = 0;
    for f in [Fault::None, Fault::Busy, Fault::ReplyLost, Fault::LoginPage, Fault::Redirect, Fault::BadProxy, Fault::ReplyLost] {
        s.fault(f);
        let before = s.middle.calls.load(Ordering::Relaxed);
        s.add("a.log", &text(n, n + 50));
        n += 50;
        wait("a few attempts", || s.middle.calls.load(Ordering::Relaxed) > before + 1);
        s.fault(Fault::None);
        s.wait_lines(n);
        assert!(s.lines("a.log") == numbered(0, n), "after {f:?}: {} of {n} lines", s.stored().len());
    }
    a.stop();
    assert!(s.problems().starts_with("stopped"), "{}", s.problems());
}

#[test]
fn an_entry_of_several_lines_is_one_event_on_the_server() {
    let mut s = Site::new();
    s.agent.join_indented = vec![s.log("a.log").display().to_string()];
    let a = s.start();
    let entry = "10:00 boom\n\tat a.b(C.java:1)\n    at d.e(F.java:2)";
    s.add("a.log", &format!("{entry}\n10:01 fine\n"));
    s.wait_lines(2);
    assert_eq!(s.lines("a.log"), [entry, "10:01 fine"]);
    a.stop();
}

#[test]
fn a_replaced_token_works_without_a_restart() {
    let mut s = Site::new();
    let good = fs::read_to_string(&s.agent.token_file).unwrap();
    let a = s.start();
    s.set_token("naba_wrong");
    s.add("a.log", &text(0, 10));
    std::thread::sleep(Duration::from_secs(2));
    assert!(s.stored().is_empty());
    a.stop();
    // Stopped while refused: the lines wait on disk.
    s.add("a.log", &text(10, 20));
    s.set_token(good.trim());
    let a = s.start();
    s.wait_lines(20);
    assert_eq!(s.lines("a.log"), numbered(0, 20));
    a.stop();
}

#[test]
fn a_small_size_limit_only_costs_what_cannot_fit() {
    let mut s = Site::new();
    s.fault(Fault::Limit(4_000));
    let a = s.start();
    // Random text does not compress, so this line can never pass the proxy.
    let mut x = 1u64;
    let noise: String = (0..20_000).map(|_| { x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407); char::from(b'!' + ((x >> 40) % 90) as u8) }).collect();
    s.add("a.log", &format!("{}{noise}\n{}", text(0, 3000), text(3000, 6000)));
    s.wait_lines(6000);
    assert_eq!(s.lines("a.log"), numbered(0, 6000));
    wait("the refusal to be reported", || s.problems().contains("refused 1 lines"));
    assert_eq!(fs::read_dir(s.agent.state_dir.join("refused")).unwrap().count(), 1, "kept for a person to look at");
    a.stop();
}

#[test]
fn a_long_outage_fills_the_buffer_but_loses_nothing() {
    let mut s = Site::new();
    s.agent.buffer_mb = 1;
    s.fault(Fault::Busy);
    let a = s.start();
    // Eight files of lines that barely compress, 1 MB each, each rotated away.
    let mut x = 7u64;
    let mut want = 0;
    for _ in 0..8 {
        let block: String = (0..8_000).map(|_| { x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(99); want += 1; format!("line {want:06} {:016x}{:016x}{:016x}{:016x}{:016x}{:016x}{:016x}\n", x, x.rotate_left(7) ^ 0x5bd1, x.wrapping_mul(31), x.wrapping_mul(1_000_003), x ^ (x >> 9), x.wrapping_mul(77), x.wrapping_mul(x)) }).collect();
        s.add("a.log", &block);
        std::thread::sleep(Duration::from_millis(400));
        for k in (1..9).rev() {
            let _ = fs::rename(s.log(&format!("a.log.{k}")), s.log(&format!("a.log.{}", k + 1)));
        }
        fs::rename(s.log("a.log"), s.log("a.log.1")).unwrap();
        s.add("a.log", "");
        std::thread::sleep(Duration::from_millis(200));
    }
    let held: u64 = fs::read_dir(&s.agent.state_dir).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum();
    assert!(held < 4 << 20, "{held} bytes on disk");
    s.fault(Fault::None);
    // Counting takes longer the more there is, so wait for progress and not for a time.
    let (mut before, mut idle) = (usize::MAX, 0);
    while idle < 6 {
        std::thread::sleep(Duration::from_secs(5));
        let n = s.stored().len();
        if n >= want {
            break;
        }
        idle = if n == before { idle + 1 } else { 0 };
        before = n;
    }
    let mut got: Vec<String> = s.lines("a.log").iter().map(|l| l[..11].to_string()).collect();
    got.sort();
    if got.len() != want {
        let have: std::collections::BTreeSet<&String> = got.iter().collect();
        let lost: Vec<String> = numbered(1, want + 1).into_iter().filter(|l| !have.contains(l)).collect();
        println!("{} of {want}, missing {:?} to {:?}. {}", got.len(), lost.first(), lost.last(), s.problems());
        fs::read_dir(s.dir.path().join("log")).unwrap().for_each(|e| println!("{:?}", e.map(|e| (e.file_name(), e.metadata().map(|m| m.len()).ok()))));
    }
    assert_eq!(got.len(), want);
    got.dedup();
    assert_eq!(got.len(), want, "each once");
    a.stop();
}

#[cfg(unix)]
#[test]
fn a_state_folder_that_cannot_be_written_pauses_the_agent() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let mut s = Site::new();
    let a = s.start();
    fs::set_permissions(&s.agent.state_dir, fs::Permissions::from_mode(0o500)).unwrap();
    s.add("a.log", &text(0, 10));
    wait("the problem to be reported", || s.problems().contains("Cannot write"));
    assert!(s.stored().is_empty(), "nothing is sent that could be sent twice");
    fs::set_permissions(&s.agent.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    s.wait_lines(10);
    assert_eq!(s.lines("a.log"), numbered(0, 10));
    a.stop();
}

/// A stand-in for journalctl: entries are lines of a file, and the cursor is the
/// line number.
#[cfg(unix)]
fn fake_journal(s: &mut Site) -> PathBuf {
    let (prog, data) = (s.dir.path().join("journalctl"), s.dir.path().join("journal"));
    fs::write(&data, "").unwrap();
    let script = format!("#!/bin/sh\nn=1\nfor a in \"$@\"; do case \"$a\" in --after-cursor=*) n=$((${{a#--after-cursor=}} + 1));; esac; done\nexec tail -n \"+$n\" -f '{}'\n", data.display());
    fs::write(&prog, script).unwrap();
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o755)).unwrap();
    s.agent.journal = true;
    s.agent.journalctl = prog;
    data
}

#[cfg(unix)]
#[test]
fn an_attack_in_the_journal_becomes_an_incident_even_across_restarts() {
    let mut s = Site::new();
    let data = fake_journal(&mut s);
    let now = nabasiem::model::now_ms() - 60_000;
    let mut f = OpenOptions::new().append(true).open(&data).unwrap();
    let mut n = 0;
    let mut say = |msg: &str| {
        n += 1;
        writeln!(f, r#"{{"__CURSOR":"{n}","__REALTIME_TIMESTAMP":"{}000","_HOSTNAME":"web01","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"9","SYSLOG_FACILITY":"10","PRIORITY":"6","MESSAGE":"{msg}"}}"#, now + n * 1000).unwrap();
    };
    let a = s.start();
    for i in 0..6 {
        say(&format!("Failed password for deploy from 203.0.113.9 port {} ssh2", 4000 + i));
    }
    s.wait_lines(6);
    a.stop();
    for i in 6..12 {
        say(&format!("Failed password for deploy from 203.0.113.9 port {} ssh2", 4000 + i));
    }
    let a = s.start();
    say("Accepted password for deploy from 203.0.113.9 port 4100 ssh2");
    s.wait_lines(13);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(s.stored().len(), 13, "none twice");
    let title: String = s.pipe.db.query_row("SELECT title FROM incidents WHERE status='open'", [], |r| r.get(0)).unwrap();
    assert_eq!(title, "Login Succeeded After Password Guessing");
    a.stop();
}

#[test]
fn killed_at_any_moment_the_agent_neither_loses_nor_repeats() {
    let mut s = Site::new();
    let conf = s.dir.path().join("agent.yml");
    let text = format!("server: {}\ntoken_file: '{}'\nhost: web01\nfiles: ['{}/log/*.log']\nstate_dir: '{}'\nmin_free_mb: 0\n",
        s.agent.server, s.agent.token_file.display(), s.dir.path().display(), s.agent.state_dir.display());
    fs::write(&conf, text).unwrap();
    let start = || Command::new(env!("CARGO_BIN_EXE_nabasiem-agent")).args(["run", "--config"]).arg(&conf).stderr(std::process::Stdio::null()).spawn().unwrap();
    let mut child = start();
    wait("the agent to start", || has_position(&s.agent.state_dir));
    let done = AtomicBool::new(false);
    let log = s.log("a.log");
    let mut n = 0usize;
    std::thread::scope(|sc| {
        // A program that logs all the time, with rotation by renaming and by copying.
        let writer = sc.spawn(|| {
            let mut f = OpenOptions::new().append(true).create(true).open(&log).unwrap();
            let mut round = 0;
            while !done.load(Ordering::Relaxed) {
                for _ in 0..200 {
                    writeln!(f, "line {n:06}").unwrap();
                    n += 1;
                }
                std::thread::sleep(Duration::from_millis(15));
                round += 1;
                if round % 60 == 0 {
                    for k in (1..30).rev() {
                        let _ = fs::rename(log.with_extension(format!("log.{k}")), log.with_extension(format!("log.{}", k + 1)));
                    }
                    fs::rename(&log, log.with_extension("log.1")).unwrap();
                    f = OpenOptions::new().append(true).create(true).open(&log).unwrap();
                }
            }
        });
        for i in 0..20u64 {
            std::thread::sleep(Duration::from_millis(150 + (i * 137) % 700));
            s.fault(if i % 3 == 1 { Fault::ReplyLost } else { Fault::None });
            child.kill().unwrap(); // SIGKILL: no chance to clean up
            child.wait().unwrap();
            child = start();
        }
        done.store(true, Ordering::Relaxed);
        writer.join().unwrap();
    });
    s.fault(Fault::None);
    s.wait_lines(n);
    std::thread::sleep(Duration::from_millis(1500));
    #[cfg(unix)]
    {
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        assert!(child.wait().unwrap().success(), "an orderly stop");
    }
    #[cfg(windows)]
    {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let mut got = s.lines("a.log");
    got.sort();
    let lost: Vec<_> = numbered(0, n).into_iter().filter(|l| got.binary_search(l).is_err()).take(5).collect();
    assert_eq!((got.len(), lost), (n, vec![]), "20 kills");
    println!("{n} lines, 20 kills");
}

/// What the agent makes of an event log entry is what the server's rules look for.
#[test]
fn windows_events_mean_the_same_on_the_server() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let p = Parsers::load(&root.join("parsers")).unwrap();
    let entry = |channel: &str, provider: &str, id: u32, data: &str| {
        let xml = format!("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-22T09:00:00.1234567Z'/><EventRecordID>7</EventRecordID><Channel>{channel}</Channel><Computer>pc1.corp.example</Computer></System><EventData>{data}</EventData></Event>");
        serde_json::to_value(p.parse("acme", "1".into(), 1_797_930_005_000, &nabasiem_agent::eventlog::to_json(&xml).unwrap().to_string())).unwrap()
    };
    let v = entry("Security", "Microsoft-Windows-Security-Auditing", 4625, "<Data Name='TargetUserName'>ann</Data><Data Name='IpAddress'>203.0.113.9</Data><Data Name='LogonType'>10</Data>");
    let text = v.to_string();
    assert!(text.contains("pc1.corp.example") && text.contains("203.0.113.9") && text.contains("ann") && v["time"] == 1_797_930_000_123i64, "{v:#}");
    let v = entry("Security", "Microsoft-Windows-Security-Auditing", 4688, "<Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data><Data Name='CommandLine'>whoami /all</Data><Data Name='NewProcessId'>0x1f4</Data>");
    assert!(v.to_string().contains("whoami /all"), "{v:#}");
}

/// Needs the real event log and an administrator. Wine has neither.
#[cfg(windows)]
#[test]
fn the_windows_event_log_is_read_once_even_across_restarts() {
    if std::env::var("WINEPREFIX").is_ok() {
        return;
    }
    let write = |text: &str| {
        let ok = Command::new("eventcreate").args(["/T", "INFORMATION", "/ID", "100", "/L", "APPLICATION", "/SO", "nabasiem-test", "/D", text]).status().unwrap();
        assert!(ok.success(), "run this as administrator");
    };
    let mark = format!("mark-{}", std::process::id());
    let mut s = Site::new();
    s.agent.files.clear();
    s.agent.event_logs = vec!["Application".into(), "No-Such-Log/Operational?".into()];
    let count = |s: &mut Site, text: &str| s.stored().iter().filter(|(p, l)| p == "Application" && l.contains(text)).count();
    let until = |s: &mut Site, text: &str| {
        let end = Instant::now() + Duration::from_secs(30);
        while count(s, text) == 0 {
            assert!(Instant::now() < end, "{text} did not arrive. {}", s.problems());
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    let a = s.start();
    std::thread::sleep(Duration::from_secs(3));
    write(&format!("{mark}-one"));
    until(&mut s, &format!("{mark}-one"));
    a.stop();
    write(&format!("{mark}-two"));
    let a = s.start();
    until(&mut s, &format!("{mark}-two"));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!((count(&mut s, &format!("{mark}-one")), count(&mut s, &format!("{mark}-two"))), (1, 1));
    assert!(!s.problems().contains("No-Such-Log"), "it was marked as one that may be missing");
    a.stop();
}

/// Started as another program by the test below.
#[cfg(windows)]
#[test]
#[ignore]
fn sleeper() {
    std::thread::sleep(Duration::from_secs(120));
}

#[cfg(windows)]
#[test]
fn programs_connections_files_and_facts_are_seen_on_windows() {
    let mut s = Site::new();
    let home = s.dir.path().to_path_buf();
    let watched = home.join("watched");
    fs::create_dir(&watched).unwrap();
    fs::write(watched.join("settings"), "safe").unwrap();
    s.agent.files.clear();
    s.agent.monitor = Monitor { programs: true, connections: true, integrity: true, inventory: true, paths: vec![watched.display().to_string()], ..Default::default() };
    let a = s.start();
    let raw = |s: &mut Site, what: &str, name: &str| -> Vec<Value> {
        s.stored().iter().filter_map(|(_, l)| serde_json::from_str::<Value>(l).ok()).filter(|v| (what.is_empty() || v["nabasiem_event"] == what) && v.to_string().contains(name)).collect()
    };
    let until = |s: &mut Site, what: &str, name: &str| {
        let end = Instant::now() + Duration::from_secs(25);
        loop {
            if let Some(v) = raw(s, what, name).pop() {
                return v;
            }
            if Instant::now() > end {
                raw(s, "", "process").iter().chain(&raw(s, what, "")).for_each(|v| println!("{v}"));
                panic!("no {what} for {name}. {:?}", s.problems());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    until(&mut s, "baseline", "");
    for part in ["system", "users", "autoruns", "ports"] {
        let v = until(&mut s, "inventory", &format!("\"part\":\"{part}\""));
        println!("{part}: {}", v.to_string().chars().take(300).collect::<String>());
    }
    std::thread::sleep(Duration::from_secs(4));

    let run = |mark: &str| {
        let tool = home.join(format!("{mark}.exe"));
        fs::copy(std::env::current_exe().unwrap(), &tool).unwrap();
        Command::new(&tool).args(["--ignored", "--exact", "sleeper", "secret plan"]).stdout(std::process::Stdio::null()).spawn().unwrap()
    };
    let mut child = run("mark77");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    fs::write(watched.join("settings"), "changed").unwrap();
    let v = until(&mut s, "process_start", "mark77");
    println!("{v}");
    assert_eq!((v["ProcessId"].as_u64().unwrap(), v["ParentProcessId"].as_u64().unwrap()), (child.id() as u64, std::process::id() as u64));
    assert!(v["Image"].as_str().unwrap().to_lowercase().ends_with("mark77.exe") && v["sha256"].as_str().unwrap().len() == 64 && v["ParentImage"].is_string(), "{v}");
    // Wine does not know how to ask for this.
    assert!(v["CommandLine"].as_str().is_some_and(|c| c.contains("secret plan")) || std::env::var("WINEPREFIX").is_ok(), "{v}");
    let v = until(&mut s, "file_changed", "settings");
    assert!(v["sha256"] != v["PreviousSha256"], "{v}");
    drop(l);
    println!("port {port}");

    // The program goes on while the agent restarts, and another one starts meanwhile.
    a.stop();
    let mut late = run("mark78");
    fs::remove_file(watched.join("settings")).unwrap();
    let a = s.start();
    until(&mut s, "process_start", "mark78");
    until(&mut s, "file_removed", "settings");
    // The end of a program is only worth a line if it ran for a while.
    std::thread::sleep(Duration::from_secs(5));
    late.kill().unwrap();
    late.wait().unwrap();
    until(&mut s, "process_end", &format!("\"ProcessId\":{}", late.id()));
    let mut count = |what: &str, name: &str| raw(&mut s, what, name).len();
    assert_eq!((count("file_changed", "settings"), count("process_start", "mark77"), count("baseline", "")), (1, 1, 1));
    a.stop();
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs with or without root rights: with them the kernel reports, without them the
/// agent looks once a second. Either way the same story must arrive.
#[cfg(unix)]
#[test]
fn a_running_program_its_connection_and_its_files_are_seen() {
    let mut s = Site::new();
    let home = fs::canonicalize(s.dir.path()).unwrap();
    let watched = home.join("watched");
    fs::create_dir(&watched).unwrap();
    fs::write(watched.join("settings"), "safe").unwrap();
    s.agent.files.clear();
    s.agent.monitor = Monitor { programs: true, connections: true, integrity: true, inventory: true, paths: vec![watched.display().to_string()], ignore: vec![], ..Default::default() };
    let a = s.start();
    let raw = |s: &mut Site, what: &str, name: &str| -> Vec<Value> {
        s.stored().iter().filter_map(|(_, l)| serde_json::from_str::<Value>(l).ok()).filter(|v| v["nabasiem_event"] == what && v.to_string().contains(name)).collect()
    };
    let until = |s: &mut Site, what: &str, name: &str| {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(v) = raw(s, what, name).pop() {
                return v;
            }
            assert!(Instant::now() < end, "no {what} for {name}. {:?}", s.problems());
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    until(&mut s, "baseline", "");
    until(&mut s, "inventory", "\"part\":\"system\"");
    // Give the first look at sockets a moment, so the next one is new.
    std::thread::sleep(Duration::from_secs(4));

    let tool = home.join("implant");
    fs::copy("/bin/sleep", &tool).unwrap();
    let mut child = Command::new("/bin/bash").args(["-c", &format!("{} 77 & wait", tool.display())]).spawn().unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    // Another program connects, because the agent, which runs in this one, is silent about its own connections.
    let mut caller = Command::new("/bin/bash").args(["-c", &format!("exec 3<>/dev/tcp/127.0.0.1/{port}; read -t 300 <&3")]).spawn().unwrap();
    fs::write(watched.join("settings"), "changed").unwrap();

    // Not the shell, whose own command line names it too.
    let v = until(&mut s, "process_start", &format!("\"Image\":\"{}\"", tool.display()));
    assert_eq!((v["Image"].as_str().unwrap(), v["ParentProcessId"].as_u64().unwrap()), (tool.to_str().unwrap(), child.id() as u64));
    assert!(v["ParentImage"].as_str().unwrap().ends_with("/bash") && v["sha256"].as_str().unwrap().len() == 64 && v["CurrentDirectory"].is_string(), "{v}");
    let v = until(&mut s, "connect", &format!("\"DestinationPort\":{port}"));
    assert_eq!((v["ProcessId"].as_u64().unwrap(), v["DestinationIp"].as_str().unwrap()), (caller.id() as u64, "127.0.0.1"));
    until(&mut s, "listen", &format!("\"SourcePort\":{port}"));
    let v = until(&mut s, "file_changed", "settings");
    assert!(v["sha256"] != v["PreviousSha256"] && v["PackageUpdate"].is_boolean(), "{v}");

    // The program goes on while the agent restarts, and another one starts meanwhile.
    a.stop();
    let mut late = Command::new(&tool).arg("78").spawn().unwrap();
    fs::remove_file(watched.join("settings")).unwrap();
    let a = s.start();
    until(&mut s, "process_start", "implant 78");
    until(&mut s, "file_removed", "settings");
    let mut count = |what: &str, name: &str| raw(&mut s, what, name).len();
    assert_eq!((count("file_changed", "settings"), count("process_start", "/implant 77\",\"Cur"), count("baseline", "")), (1, 1, 1));
    a.stop();
    for c in [&mut child, &mut late, &mut caller] {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = Command::new("pkill").args(["-f", &format!("{} 77", tool.display())]).status();
}

/// From the alert to the undone measure, with nothing played: the real server, its real
/// plan, and the part of the agent that carries out orders.
#[cfg(target_os = "linux")]
#[test]
fn an_approved_plan_is_carried_out_and_undone() {
    let mut s = Site::new();
    // The plan knows this folder as one that programs do not belong in.
    let place = tempfile::tempdir_in("/tmp").unwrap();
    let evil = fs::canonicalize(place.path()).unwrap().join("implant");
    fs::copy("/bin/sleep", &evil).unwrap();
    let mut child = Ends(Command::new(&evil).arg("300").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap());
    s.agent.respond.allow = vec!["all".into()];
    s.agent.respond.dir = fs::canonicalize(s.dir.path()).unwrap().join("respond");
    let (cfg, stop) = (s.agent.clone(), Arc::new(AtomicBool::new(false)));
    let (halt, cfg2) = (stop.clone(), cfg.clone());
    let hands = std::thread::spawn(move || nabasiem_agent::respond::run(&cfg2, halt).unwrap());

    let (now, pid) = (store_time(), child.0.id());
    let seen = |kind: &str, v: Value| {
        let mut v = v;
        v["os"] = "linux".into();
        (v["nabasiem_event"], v["Time"], v["ProcessId"], v["Image"], v["User"]) = (kind.into(), now.into(), pid.into(), evil.display().to_string().into(), "root".into());
        nabasiem::parse::wrap("web01", "nabasiem-agent", 0, &v.to_string())
    };
    let lines = vec![
        seen("process_start", serde_json::json!({"ParentProcessId": 1, "CommandLine": format!("{} 300", evil.display())})),
        seen("connect", serde_json::json!({"DestinationIp": "203.0.113.9", "DestinationPort": 4444, "Initiated": "true"})),
    ];
    s.wal.append_blocking(&nabasiem::wal::Batch { tenant: "acme".into(), batch_id: "x".into(), received: now, sender: "test".into(), lines }).unwrap();
    while s.pipe.step().unwrap() > 0 {}
    let db = &s.pipe.db;
    let incident: i64 = db.query_row("SELECT id FROM incidents WHERE status='open' ORDER BY score DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    let boss = store::Identity { tenant: "acme".into(), name: "bob".into(), role: Role::Approver, expires: i64::MAX };
    let parsers = Parsers::load(&s.cfg.parsers_dir).unwrap();
    let desk = || {
        s.desk.save(db).unwrap();
        s.desk.refresh(db).unwrap();
    };
    let approve = |start: &str| {
        let case = nabasiem::investigate::incident(db, &parsers, "acme", incident).unwrap().unwrap();
        let steps: Vec<(String, String)> = nabasiem::plan::build(db, &s.cfg.policy, "acme", incident, &case).unwrap().into_iter().map(|s| (s.key, s.mark)).collect();
        let (key, mark) = steps.iter().find(|s| s.0.starts_with(start)).unwrap_or_else(|| panic!("no {start} in {steps:?}"));
        let r = nabasiem::plan::act(db, &s.cfg.policy, &boss, incident, &case, key, "approve", "", mark).unwrap();
        assert!(matches!(&r, policy::Outcome::Done(m) if m.contains("sent to web01")), "{key}: {r:?}");
        desk();
    };
    let settled = |action: &str, want: &str| {
        wait(&format!("{action} to be {want}"), || {
            desk();
            let (state, text): (String, String) = db.query_row("SELECT o.state,o.text FROM orders o JOIN actions a ON a.id=o.action_id WHERE a.action=?1 AND o.undo_of IS NULL ORDER BY o.id DESC LIMIT 1", [action], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert!(state != "failed", "{action}: {text}");
            state == want
        });
    };
    wait("the agent to say what it may do", || {
        desk();
        nabasiem::respond::responder(db, "acme", "web01", "stop_process").unwrap().is_ok()
    });

    // An examination takes its time, so the rest goes on beside it.
    if cfg!(feature = "dfir") {
        approve("examine_host:web01");
    }
    approve("stop_process:web01:");
    settled("stop_process", "done");
    assert!(child.0.wait().unwrap().code().is_none(), "ended by a signal");
    if cfg!(feature = "dfir") {
        settled("collect_evidence", "done");
        let clues: String = db.query_row("SELECT clues FROM exhibits WHERE kind='snapshot'", [], |r| r.get(0)).unwrap();
        assert!(clues.contains(evil.to_str().unwrap()), "the picture was taken before the program was stopped: {clues}");
    }

    approve("quarantine_file:web01:");
    settled("quarantine_file", "done");
    assert!(!evil.exists() && nabasiem_agent::respond::list(&cfg).unwrap().len() == 1);
    let action: i64 = db.query_row("SELECT id FROM actions WHERE action='quarantine_file'", [], |r| r.get(0)).unwrap();
    assert!(matches!(nabasiem::respond::undo(db, &s.cfg.policy, &boss, action).unwrap(), policy::Outcome::Done(_)));
    settled("quarantine_file", "undone");
    assert_eq!(fs::read(&evil).unwrap(), fs::read("/bin/sleep").unwrap());
    assert!(nabasiem_agent::respond::list(&cfg).unwrap().is_empty());

    // Someone at the machine takes it back without the server. The server hears of it.
    db.execute("UPDATE actions SET status='undone' WHERE action='quarantine_file'", []).unwrap();
    approve("quarantine_file:web01:");
    settled("quarantine_file", "done");
    assert_eq!(nabasiem_agent::respond::undo_here(&cfg, None).unwrap().len(), 1);
    assert!(evil.exists());
    settled("quarantine_file", "undone");
    if cfg!(feature = "dfir") {
        settled("examine_host", "done");
        let (clues, summary): (String, String) = db.query_row("SELECT clues,summary FROM exhibits WHERE kind='examination'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let summary: Value = serde_json::from_str(&summary).unwrap();
        assert!(summary["parts"].as_array().unwrap().len() == 6 && !clues.contains("could not be read"), "{clues} {summary}");
    }
    stop.store(true, Ordering::Relaxed);
    hands.join().unwrap();
}
/// Nothing stays running when a test fails.
#[cfg(target_os = "linux")]
struct Ends(std::process::Child);
#[cfg(target_os = "linux")]
impl Drop for Ends {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[cfg(target_os = "linux")]
fn store_time() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

#[test]
fn unsafe_or_useless_settings_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| if cfg!(windows) { format!(r"C:\logs\{name}") } else { format!("/var/log/{name}") };
    let ok = |f: &dyn Fn(&mut Config)| {
        let mut c = Config { server: "https://siem.example.com:7443".into(), host: "web01".into(), files: vec![at("x.log")], ..Default::default() };
        f(&mut c);
        c.check().is_ok()
    };
    assert!(ok(&|_| {}));
    assert!(ok(&|c| c.server = "http://127.0.0.1:7443/".into()));
    assert!(ok(&|c| c.server = "http://[::1]:7443".into()));
    assert!(ok(&|c| (c.server, c.allow_insecure_http) = ("http://10.0.0.1".into(), true)));
    for bad in ["", "siem.example.com", "http://siem.example.com", "http://localhost.evil.com", "https://user:pw@siem", "https://siem/path", "ftp://siem"] {
        assert!(!ok(&|c| c.server = bad.into()), "{bad}");
    }
    assert!(!ok(&|c| c.host = "localhost".into()), "many machines would share this name");
    assert!(!ok(&|c| c.files = vec![]));
    assert!(!ok(&|c| c.files = vec!["log/*.log".into()]));
    assert!(!ok(&|c| c.files = vec![at("[")]));

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let c = Config::load(&root.join(if cfg!(windows) { "agent.windows.example.yml" } else { "agent.example.yml" })).unwrap();
    assert!(c.monitor.programs && c.monitor.connections && c.monitor.integrity && c.monitor.inventory);
    assert_eq!(ok(&|c| c.journal = true), cfg!(unix));
    assert_eq!(ok(&|c| c.event_logs = vec!["Security".into()]), cfg!(windows));

    let c = Config { token_file: dir.path().join("t"), ..Default::default() };
    #[cfg(windows)]
    {
        fs::write(&c.token_file, "naba_abc\r\n").unwrap();
        assert_eq!(c.token().unwrap(), "naba_abc");
    }
    #[cfg(unix)]
    let token = |text: &str, mode| {
        fs::write(&c.token_file, text).unwrap();
        fs::set_permissions(&c.token_file, fs::Permissions::from_mode(mode)).unwrap();
        c.token().ok()
    };
    #[cfg(unix)]
    {
        assert_eq!(token("naba_abc\n", 0o640).as_deref(), Some("naba_abc"));
        assert_eq!(token("naba_abc", 0o644), None, "readable by everyone");
        assert_eq!(token("two\nlines", 0o600), None);
        assert_eq!(token("", 0o600), None);
    }
    let _ = File::open(&c.token_file);
}

#[test]
#[cfg_attr(windows, allow(unused_mut))]
fn a_new_machine_joins_and_takes_what_its_group_shares() {
    let d = tempfile::tempdir().unwrap();
    let (groups, logs) = (d.path().join("agents.yml"), d.path().join("shared"));
    fs::create_dir(&logs).unwrap();
    fs::write(&groups, format!("groups: [{{ name: web, machines: ['web*'], settings: {{ files: ['{}/*.log', '/etc/hostname'] }} }}]", logs.display())).unwrap();
    let mut s = Site::with(|c| c.agent_settings = groups.clone());
    let key = nabasiem::fleet::join_key(&s.pipe.db, "acme", "mia", 1, 1).unwrap();
    let at = d.path().join("etc/agent.yml");
    use nabasiem_agent::central::join;
    let e = join(&at, &s.agent.server, "nabaj_wrong", None, true).unwrap_err().to_string();
    assert!(e.contains("does not take this join key"), "{e}");
    let text = fs::read_to_string(&at).unwrap();
    #[cfg(windows)]
    {
        assert!(text.contains("allow: true") && text.contains(&s.agent.server), "{text}");
        let said = join(&at, &s.agent.server, &key, None, true).unwrap().concat();
        assert!(said.contains("has a token of its own") && fs::read_to_string(at.with_file_name("token")).unwrap().starts_with("naba_"), "{said}");
        assert!(join(&at, "https://other.example", &key, None, true).unwrap_err().to_string().contains("another server"));
    }
    #[cfg(unix)]
    {
        let mine = text.replace("# host: web01", "host: web02").replace("within: [/var/log]", &format!("within: ['{}']", logs.display())).replace("/var/lib/nabasiem-agent", &d.path().join("state").display().to_string())
            .replace("journal: true", "journal: false").lines().map(|l| if l.starts_with("  programs:") || l.starts_with("  connections:") || l.starts_with("  integrity:") || l.starts_with("  inventory:") { "".into() } else { l.to_string() + "\n" }).collect::<String>().replace("monitor:\n", "monitor: {}\n").replace("min_free_mb: 500", "min_free_mb: 0");
        fs::write(&at, &mine).unwrap();
        let said = join(&at, &s.agent.server, &key, None, true).unwrap();
        assert!(said.concat().contains("web02 has a token of its own"), "{said:?}");
        assert_eq!(fs::metadata(at.with_file_name("token")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(join(&at, "https://other.example", &key, None, true).unwrap_err().to_string().contains("another server"));

        let stop = Arc::new(AtomicBool::new(false));
        let (asked, path) = (stop.clone(), at.clone());
        let run = Running { stop, thread: Some(std::thread::spawn(move || run::keep(|| Config::load(&path), &asked).unwrap())) };
        fs::write(logs.join("a.log"), "").unwrap();
        // The answer to the first sign of life brings them.
        wait("the shared settings", || fs::read_to_string(d.path().join("state/central.json")).is_ok_and(|t| t.contains("shared")));
        let end = Instant::now() + Duration::from_secs(20);
        let mut n = 0;
        while Instant::now() < end && !s.stored().iter().any(|l| l.0.ends_with("a.log")) {
            n += 1;
            OpenOptions::new().append(true).open(logs.join("a.log")).unwrap().write_all(format!("line {n}\n").as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
        }
        assert!(s.stored().iter().any(|l| l.0.ends_with("a.log")), "read after the new start");
        wait("the report", || { let mut w = agents::Watch::open(&s.cfg.data_dir, s.board.clone(), Default::default(), s.wal.clone(), 300, 0).unwrap(); w.step(1).unwrap(); s.pipe.db.query_row("SELECT report FROM agents WHERE host='web02'", [], |r| r.get::<_, String>(0)).is_ok_and(|r| r.contains("/etc/hostname")) });
        run.stop();
    }
}
