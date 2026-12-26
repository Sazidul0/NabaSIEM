//! Real servers on this machine, as a cluster. They are killed, stopped in the middle of their
//! work, cut off and wiped, while others go on sending events and asking questions.
use rusqlite::config::DbConfig;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_nabasiem");
/// Machines that run tests for others are slow and shared. A wait ends as soon as it can, so this only
/// makes it longer until something counts as stuck.
const PATIENCE: u32 = 6;

struct Cluster {
    dir: tempfile::TempDir,
    ports: Vec<[u16; 3]>,
    nodes: Value,
    tokens: BTreeMap<String, String>,
    run: Vec<Option<Child>>,
    timeout: u64,
}
impl Drop for Cluster {
    fn drop(&mut self) {
        let states: Vec<Value> = if std::thread::panicking() { (0..self.run.len()).map(|i| self.status(i)).collect() } else { vec![] };
        for c in self.run.iter_mut().flatten() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if !std::thread::panicking() {
            // Whatever else a test looks at: no server may ever have missed a part of the log.
            for i in 0..self.run.len() {
                let log = std::fs::read_to_string(self.home(i).join("log")).unwrap_or_default();
                let bad = ["is gone. Reading goes on", "panicked", "error in the program", "cannot be read at byte", "is damaged"];
                assert!(!bad.iter().any(|b| log.contains(b)), "n{i} said:\n{log}");
            }
        }
        if std::thread::panicking() || std::env::var_os("NABASIEM_TEST_LOGS").is_some() {
            for i in 0..self.run.len() {
                let log = std::fs::read_to_string(self.home(i).join("log")).unwrap_or_default();
                let last: Vec<&str> = log.lines().rev().take(60).collect();
                eprintln!("===== n{i}\n{}\n{}", last.into_iter().rev().collect::<Vec<_>>().join("\n"), states.get(i).unwrap_or(&Value::Null));
            }
        }
    }
}
/// Ports that nobody uses at the moment, and each only once: nodes come and go here, and another
/// test must not get the port of one that is down. The system gives none of these to others.
fn ports(n: usize) -> Vec<[u16; 3]> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 12_000 + (std::process::id() % 60) as u16 * 300;
    let mut free = std::iter::repeat_with(|| first + NEXT.fetch_add(1, Ordering::Relaxed) % 300).filter(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok());
    (0..n).map(|_| [0; 3].map(|_| free.next().unwrap())).collect()
}

impl Cluster {
    fn new(n: usize, witness: Option<usize>) -> Self {
        let mut c = Self { dir: tempfile::tempdir().unwrap(), ports: ports(n), nodes: json!([]), tokens: BTreeMap::new(), run: (0..n).map(|_| None).collect(), timeout: 1000 };
        let mut nodes = vec![];
        for i in 0..n {
            std::fs::create_dir_all(c.home(i)).unwrap();
            c.write(i);
            nodes.push(json!({"name": format!("n{i}"), "address": format!("127.0.0.1:{}", c.ports[i][1]), "key": c.good(i, &["cluster", "key"]).trim(), "witness": witness == Some(i)}));
        }
        c.nodes = json!(nodes);
        (0..n).for_each(|i| c.write(i));
        c.tokens = c.good(0, &["init"]).lines().filter_map(|l| l.split_once(' ')).map(|(r, t)| (r.to_string(), t.trim().to_string())).collect();
        // It has fetched logs from somewhere, and knows how far.
        Connection::open(c.data(0).join("sources.db")).unwrap().execute_batch(&format!("{}; INSERT INTO marks VALUES('cloud','',42)", nabasiem::sources::TABLES)).unwrap();
        c.good(0, &["cluster", "start"]);
        (0..n).for_each(|i| c.up(i));
        c.until("everybody has come in", 40, |c| c.leader().is_some_and(|l| {
            let s = c.status(l);
            let all = s["nodes"].as_array().unwrap();
            all.len() == n && all.iter().all(|x| x["member"] == true && (x["ready"] == true || x["witness"] == true))
        }));
        c
    }
    fn home(&self, i: usize) -> PathBuf {
        self.dir.path().join(format!("n{i}"))
    }
    fn data(&self, i: usize) -> PathBuf {
        self.home(i).join("data")
    }
    fn write(&self, i: usize) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let p = self.ports[i];
        let mut s = json!({"listen": format!("127.0.0.1:{}", p[0]), "syslog_listen": format!("127.0.0.1:{}", p[2]), "data_dir": self.data(i), "rules_dir": root.join("rules"), "parsers_dir": root.join("parsers"),
            "vulnerabilities": {"enabled": false}, "min_free_mb": 50, "workers": 1});
        if self.nodes != json!([]) {
            s["cluster"] = json!({"listen": format!("127.0.0.1:{}", p[1]), "nodes": self.nodes, "timeout_ms": self.timeout});
        }
        std::fs::write(self.home(i).join("c.yml"), s.to_string()).unwrap();
    }
    fn command(&self, i: usize, args: &[&str]) -> (bool, String) {
        let o = Command::new(PROGRAM).args(args).arg("--config").arg(self.home(i).join("c.yml")).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    }
    fn good(&self, i: usize, args: &[&str]) -> String {
        let (ok, said) = self.command(i, args);
        assert!(ok, "{args:?} on n{i}: {said}");
        said
    }
    fn up(&mut self, i: usize) {
        let mut log = std::fs::OpenOptions::new().create(true).append(true).open(self.home(i).join("log")).unwrap();
        let (says, its) = std::io::pipe().unwrap();
        self.run[i] = Some(Command::new(PROGRAM).args(["serve", "--config"]).arg(self.home(i).join("c.yml")).stdin(Stdio::null()).stdout(its.try_clone().unwrap()).stderr(its).spawn().unwrap());
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(says).lines().map_while(Result::ok) {
                let _ = writeln!(log, "{} {l}", chrono::Utc::now().format("%M:%S%.3f"));
            }
        });
    }
    fn signal(&self, i: usize, what: &str) {
        let pid = self.run[i].as_ref().unwrap().id().to_string();
        assert!(Command::new("kill").args([what, &pid]).status().unwrap().success());
    }
    fn down(&mut self, i: usize, what: &str) {
        self.signal(i, what);
        self.run[i].take().unwrap().wait().unwrap();
    }
    fn says(&self, i: usize, what: &str) {
        self.until(&format!("n{i} says '{what}'"), 15, |c| std::fs::read_to_string(c.home(i).join("log")).unwrap_or_default().contains(what));
    }
    fn status(&self, i: usize) -> Value {
        nabasiem::cluster::desk::ask(&self.data(i), "status").unwrap_or_default()
    }
    /// The node that leads and serves.
    fn leader(&self) -> Option<usize> {
        (0..self.run.len()).filter(|i| self.run[*i].is_some()).find(|i| {
            let s = self.status(*i);
            s["in_office"] == true && s["open"] == true
        })
    }
    fn until(&self, what: &str, secs: u64, f: impl Fn(&Self) -> bool) {
        let began = Instant::now();
        while !f(self) {
            assert!(began.elapsed() < Duration::from_secs(secs) * PATIENCE, "not within {:?}: {what}", Duration::from_secs(secs) * PATIENCE);
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn wait_leader(&self) -> usize {
        self.until("somebody leads", 20, |c| c.leader().is_some());
        self.leader().unwrap()
    }
    fn ask(&self, i: usize) -> Asks {
        Asks { url: format!("http://127.0.0.1:{}", self.ports[i][0]), tokens: self.tokens.clone() }
    }
    fn count(&self, i: usize, sql: &str) -> i64 {
        look(&self.data(i)).and_then(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap_or(-1)
    }
    /// Until all databases are the same, down to the byte.
    fn all_same(&self, who: &[usize]) {
        self.until("all databases are the same", 30, |c| {
            let all: Vec<_> = who.iter().map(|i| image(&c.data(*i))).collect();
            all[0].is_some() && all.iter().all(|a| *a == all[0])
        });
    }
}

fn look(data: &Path) -> anyhow::Result<Connection> {
    let c = Connection::open(data.join("nabasiem.db"))?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    c.pragma_update(None, "query_only", "ON")?;
    c.busy_timeout(Duration::from_secs(5))?;
    Ok(c)
}
/// A fingerprint of all pages. The first page counts how often it was written, on each node for itself.
fn image(data: &Path) -> Option<(i64, String)> {
    let c = look(data).ok()?;
    let mut st = c.prepare("SELECT pgno,data FROM sqlite_dbpage").ok()?;
    let mut rows = st.query([]).ok()?;
    let (mut h, mut n) = (Sha256::new(), 0);
    while let Some(r) = rows.next().ok()? {
        let mut page: Vec<u8> = r.get(1).ok()?;
        if r.get::<_, i64>(0).ok()? == 1 {
            page[24..28].fill(0);
            page[92..100].fill(0);
        }
        h.update(&page);
        n += 1;
    }
    Some((n, hex::encode(h.finalize())))
}

#[derive(Clone)]
struct Asks {
    url: String,
    tokens: BTreeMap<String, String>,
}
impl Asks {
    fn call(&self, role: &str, method: &str, path: &str, head: &[(&str, &str)], body: Option<&str>, secs: u64) -> Result<(u16, String), String> {
        let http = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(secs))).http_status_as_error(false).build().new_agent();
        let mut r = ureq::http::Request::builder().method(method).uri(format!("{}{path}", self.url)).header("authorization", format!("Bearer {}", self.tokens[role]));
        for (k, v) in head {
            r = r.header(*k, *v);
        }
        let r = http.run(r.body(body.unwrap_or("").to_string()).unwrap()).map_err(|e| e.to_string())?;
        let status = r.status().as_u16();
        Ok((status, r.into_body().read_to_string().map_err(|e| e.to_string())?))
    }
    fn send(&self, id: &str, lines: &str) -> Result<(u16, String), String> {
        self.call("ingest", "POST", "/v1/ingest", &[("x-batch-id", id), ("content-type", "text/plain")], Some(lines), 10)
    }
    fn get(&self, path: &str) -> Result<(u16, String), String> {
        self.call("analyst", "GET", path, &[], None, 15)
    }
}
fn line(who: &str, n: usize) -> String {
    format!("<38>1 {} {who} sshd 7 - - Accepted publickey for user{n} from 10.0.0.9 port 22 ssh2", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"))
}

/// Sends batches until told to stop, each to another node, and each until somebody confirms it.
fn senders(c: &Cluster, n: usize, stop: &Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<(usize, Duration)>> {
    (0..n).map(|s| {
        let (all, stop): (Vec<Asks>, _) = ((0..c.ports.len()).map(|i| c.ask(i)).collect(), stop.clone());
        std::thread::spawn(move || {
            let (mut sent, mut longest, mut to) = (0, Duration::ZERO, s);
            while !stop.load(Ordering::Relaxed) {
                let (id, began) = (format!("s{s}-{sent}"), Instant::now());
                let mut tries = vec![];
                let text: Vec<String> = (0..3).map(|k| line(&format!("sender{s}"), sent * 3 + k)).collect();
                loop {
                    let r = all[to % all.len()].send(&id, &text.join("\n"));
                    if matches!(r, Ok((202, _))) {
                        break;
                    }
                    tries.push(format!("{} {:?} n{}: {r:?}", chrono::Utc::now().format("%M:%S%.3f"), began.elapsed(), to % all.len()));
                    to += 1;
                    std::thread::sleep(Duration::from_millis(50));
                    assert!(began.elapsed() < Duration::from_secs(40) * PATIENCE, "nobody takes {id}");
                }
                if began.elapsed() > Duration::from_secs(2) {
                    println!("sender {s} waited {:?}: {tries:#?}", began.elapsed());
                }
                (sent, to, longest) = (sent + 1, to + 1, longest.max(began.elapsed()));
                std::thread::sleep(Duration::from_millis(5));
            }
            (sent, longest)
        })
    }).collect()
}
/// Every event that was confirmed is there, and none of them twice.
fn exactly_once(c: &Cluster, on: usize, sent: &[(usize, Duration)]) {
    let total: usize = sent.iter().map(|s| s.0 * 3).sum();
    c.until(&format!("all {total} events are stored"), 40, |c| c.count(on, "SELECT COUNT(*) FROM events WHERE host LIKE 'sender%'") >= total as i64);
    for (s, (n, _)) in sent.iter().enumerate() {
        assert_eq!(c.count(on, &format!("SELECT COUNT(*) FROM events WHERE host='sender{s}'")), *n as i64 * 3, "sender {s}");
        assert_eq!(c.count(on, &format!("SELECT COUNT(*) FROM batches WHERE batch_id LIKE 's{s}-%'")), *n as i64);
    }
    println!("{total} events, and the longest that a sender had to wait was {:?}", sent.iter().map(|s| s.1).max().unwrap());
}

#[test]
fn nothing_is_lost_or_doubled_when_leaders_die() {
    let mut c = Cluster::new(3, None);
    let stop = Arc::new(AtomicBool::new(false));
    let all = senders(&c, 4, &stop);
    std::thread::sleep(Duration::from_secs(2));
    for round in 0..3 {
        let l = c.wait_leader();
        c.down(l, "-KILL");
        let next = c.wait_leader();
        assert_ne!(l, next);
        std::thread::sleep(Duration::from_millis(700));
        c.up(l);
        std::thread::sleep(Duration::from_millis(1500));
        println!("round {round}: n{next} took over from n{l}");
    }
    // Everybody at once, as when the power fails.
    for i in 0..3 {
        c.signal(i, "-KILL");
    }
    for i in 0..3 {
        c.run[i].take().unwrap().wait().unwrap();
        c.up(i);
    }
    c.wait_leader();
    std::thread::sleep(Duration::from_secs(1));
    stop.store(true, Ordering::Relaxed);
    let sent: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
    let l = c.wait_leader();
    exactly_once(&c, l, &sent);
    c.all_same(&[0, 1, 2]);
    for i in 0..3 {
        assert!(c.good(i, &["audit"]).starts_with("Intact"), "n{i}");
    }
}

#[test]
fn weeks_of_work_fill_neither_memory_nor_disk() {
    let c = Cluster::new(3, Some(2));
    let l = c.wait_leader();
    let wide = "x".repeat(15_000);
    for n in 0..40 {
        let text: Vec<String> = (0..60).map(|k| format!("{} {wide}", line("wide", n * 60 + k))).collect();
        c.until("somebody takes it", 20, |c| matches!(c.ask(l).send(&format!("wide-{n}"), &text.join("\n")), Ok((202, _))));
    }
    c.until("everything is stored", 60, |c| c.count(1 - l, "SELECT COUNT(*) FROM events WHERE host='wide'") == 2400);
    // A node that does not lead still takes syslog, however much went through the log since it began.
    let from = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    from.send_to(line("switch", 1).as_bytes(), ("127.0.0.1", c.ports[1 - l][2])).unwrap();
    c.until("syslog comes in through the other node", 10, |c| c.count(l, "SELECT COUNT(*) FROM events WHERE host='switch'") == 1);
    for i in 0..3 {
        let parts = || std::fs::read_dir(c.data(i).join("wal")).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "wal")).count();
        assert!(c.status(l)["end"]["segment"].as_u64().unwrap() > 20, "{}", c.status(l));
        c.until(&format!("n{i} forgets what nobody needs, and has {} parts and {}", parts(), c.status(i)["in_memory"]), 25, |c| parts() < 8 && c.status(i)["in_memory"].as_u64().unwrap() < 4 << 20);
    }
}

#[test]
fn a_leader_that_slept_does_not_go_on_as_if_nothing_happened() {
    let c = Cluster::new(3, None);
    let l = c.wait_leader();
    let stop = Arc::new(AtomicBool::new(false));
    let all = senders(&c, 2, &stop);
    std::thread::sleep(Duration::from_secs(1));
    let asleep = Instant::now();
    c.signal(l, "-STOP");
    c.until("another node leads", 15, |c| (0..3).any(|i| i != l && c.status(i)["in_office"] == true && c.status(i)["open"] == true));
    let new = (0..3).find(|i| *i != l && c.status(*i)["in_office"] == true).unwrap();
    // Something that the old leader cannot know.
    let id = "only-the-new-one-knows";
    assert_eq!(c.ask(new).send(id, &line("news", 1)).unwrap().0, 202);
    c.until("it is stored", 10, |c| c.count(new, "SELECT COUNT(*) FROM events WHERE host='news'") == 1);
    c.signal(l, "-CONT");
    let slept = asleep.elapsed();
    // Whatever it answers from now on is what the cluster knows.
    let (mut answers, mut others) = (0, vec![]);
    let began = Instant::now();
    while answers <= 20 && began.elapsed() < Duration::from_secs(15) * PATIENCE {
        match c.ask(l).get("/api/events?host=news") {
            Ok((200, text)) => {
                assert!(text.contains("user1"), "an old answer: {text}");
                answers += 1;
            }
            other => others.push(format!("{} {other:?}", chrono::Utc::now().format("%M:%S%.3f"))),
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(answers > 20, "only {answers} answers, and {others:#?}");
    std::thread::sleep(Duration::from_secs(1));
    stop.store(true, Ordering::Relaxed);
    let sent: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
    // A leader that hangs keeps its lines open. Nobody may go on waiting for it. Whoever asked the leader
    // itself waits until it wakes up, and that takes longer where the disk is slow to keep a vote. A request
    // that hangs ends after 10 seconds.
    let longest = sent.iter().map(|s| s.1).max().unwrap();
    assert!(longest < slept + Duration::from_secs(7), "somebody waited {longest:?}, and the leader slept {slept:?}");
    println!("the leader slept {slept:?}, and the longest that a sender had to wait was {longest:?}");
    exactly_once(&c, new, &sent);
    c.all_same(&[0, 1, 2]);
}

#[test]
fn a_planned_change_of_the_leader_is_hardly_noticed() {
    let mut c = Cluster::new(3, None);
    let stop = Arc::new(AtomicBool::new(false));
    let (l, all) = (c.wait_leader(), senders(&c, 3, &stop));
    std::thread::sleep(Duration::from_secs(1));
    // Not from a follower.
    assert!(!c.command((l + 1) % 3, &["cluster", "hand-over"]).0);
    // If a disk hangs just then, the old one goes on or takes over again, and the command says so. That is
    // right, but not each time.
    let next = (0..3).find_map(|_| {
        c.until("everybody has everything", 15, |c| c.status(l)["nodes"].as_array().is_some_and(|a| a.iter().all(|n| n["ready"] == true)));
        let (ok, said) = c.command(l, &["cluster", "hand-over"]);
        assert!(said.contains(if ok { "leads now" } else { "nobody took over" }), "{said}");
        Some(c.wait_leader()).filter(|n| *n != l)
    }).expect("another node leads");
    c.until("the old leader is back", 15, |c| c.status(next)["nodes"].as_array().is_some_and(|a| a.iter().all(|n| n["ready"] == true)));
    // A server that is told to end hands over before it does.
    let began = Instant::now();
    c.down(next, "-TERM");
    c.wait_leader();
    println!("a new leader served {:?} after the last one was told to end", began.elapsed());
    std::thread::sleep(Duration::from_secs(1));
    stop.store(true, Ordering::Relaxed);
    let sent: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
    let now = c.wait_leader();
    exactly_once(&c, now, &sent);
}

#[test]
fn two_servers_and_a_witness_survive_the_loss_of_one() {
    let mut c = Cluster::new(3, Some(2));
    let l = c.wait_leader();
    assert!(!c.data(2).join("nabasiem.db").exists(), "a witness has no database");
    // The witness takes requests as well, and passes them on.
    assert_eq!(c.ask(2).send("w", &line("witnessed", 1)).unwrap().0, 202);
    c.down(l, "-KILL");
    let next = c.wait_leader();
    assert_eq!(next, 1 - l);
    c.until("it is stored", 10, |c| c.count(next, "SELECT COUNT(*) FROM events WHERE host='witnessed'") == 1);
    assert_eq!(c.ask(2).send("x", &line("witnessed", 2)).unwrap().0, 202);
    // Now only one is left with the witness. Without that, nobody confirms anything.
    c.down(2, "-KILL");
    c.until("it notices", 10, |c| c.leader().is_none());
    assert_ne!(c.ask(next).send("y", &line("witnessed", 3)).map_or(0, |r| r.0), 202);
    c.up(2);
    c.wait_leader();
    // An empty disk: the node is somebody new and takes everything again.
    let data = c.data(l);
    for e in std::fs::read_dir(&data).unwrap().flatten().filter(|e| e.file_name() != "cluster") {
        if e.path().is_dir() { std::fs::remove_dir_all(e.path()).unwrap() } else { std::fs::remove_file(e.path()).unwrap() }
    }
    for f in std::fs::read_dir(data.join("cluster")).unwrap().flatten().filter(|f| f.file_name() != "node.key") {
        std::fs::remove_file(f.path()).unwrap();
    }
    c.up(l);
    c.until("it is back", 30, |c| c.status(next)["nodes"].as_array().is_some_and(|a| a.len() == 3 && a.iter().all(|n| n["member"] == true && (n["ready"] == true || n["witness"] == true))));
    c.all_same(&[0, 1]);
}

#[test]
fn what_people_do_is_safe_before_they_hear_of_it() {
    let mut c = Cluster::new(3, None);
    let l = c.wait_leader();
    let follower = (l + 1) % 3;
    // An incident, sent to one follower and closed through the other.
    let attack: Vec<String> = (0..12).map(|i| format!("<38>1 {} web01 sshd 7 - - Failed password for deploy from 203.0.113.9 port {} ssh2", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), 4000 + i)).collect();
    assert_eq!(c.ask(follower).send("attack", &attack.join("\n")).unwrap().0, 202);
    c.until("an incident", 15, |c| c.count(l, "SELECT COUNT(*) FROM incidents WHERE status='open'") == 1);
    let other = c.ask((l + 2) % 3);
    for n in 0..20 {
        let r = other.call("analyst", "POST", "/api/incidents/1/notes", &[("content-type", "application/json")], Some(&json!({"note": format!("note {n}")}).to_string()), 10).unwrap();
        assert_eq!(r.0, 200, "{}", r.1);
    }
    // The leader dies at once. Whatever people were told is on the next.
    c.down(l, "-KILL");
    let next = c.wait_leader();
    let all = c.ask(next).get("/api/incidents/1").unwrap().1;
    assert!((0..20).all(|n| all.contains(&format!("note {n}\""))), "{all}");
    // A command that changes something works on the leader only, and is known everywhere.
    let f = (0..3).find(|i| *i != l && *i != next).unwrap();
    let (ok, said) = c.command(f, &["token", "add", "default", "new-one", "analyst"]);
    assert!(!ok && said.contains(&format!("n{next}")), "{said}");
    c.good(next, &["token", "add", "default", "new-one", "analyst"]);
    c.until("the follower has it", 5, |c| c.good(f, &["token", "list"]).contains("new-one"));
}

#[test]
fn only_the_nodes_themselves_can_talk_to_nodes() {
    let c = Cluster::new(3, None);
    let l = c.wait_leader();
    // Another program with a key of its own, which nobody knows.
    let stranger = Cluster { dir: tempfile::tempdir().unwrap(), ports: ports(1), nodes: json!([]), tokens: BTreeMap::new(), run: vec![None], timeout: 1000 };
    std::fs::create_dir_all(stranger.home(0)).unwrap();
    stranger.write(0);
    let key = stranger.good(0, &["cluster", "key"]);
    let mut stranger = stranger;
    let mut nodes = c.nodes.as_array().unwrap().clone();
    nodes.push(json!({"name": "x", "address": format!("127.0.0.1:{}", stranger.ports[0][1]), "key": key.trim()}));
    stranger.nodes = json!(nodes);
    stranger.write(0);
    stranger.up(0);
    c.says(l, "had no valid key");
    std::thread::sleep(Duration::from_secs(1));
    let s = c.status(l);
    assert_eq!(s["nodes"].as_array().unwrap().len(), 3, "{s}");
    assert!(stranger.status(0)["leader"].is_null() && stranger.count(0, "SELECT COUNT(*) FROM tokens") <= 0);
    // Neither does the port answer somebody who shows no key at all, nor one who speaks no TLS.
    let mut plain = std::net::TcpStream::connect(("127.0.0.1", c.ports[l][1])).unwrap();
    plain.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    plain.write_all(b"POST /-/copy HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n").unwrap();
    let mut got = vec![];
    let _ = plain.read_to_end(&mut got);
    assert!(!got.starts_with(b"HTTP"), "{}", String::from_utf8_lossy(&got));
    // What is meant for nodes does not exist for everybody else. And nobody can claim an address.
    let f = (l + 1) % 3;
    for i in [l, f] {
        // Through a follower as well, which passes requests on over the line between the nodes.
        for path in ["/-/copy", "/-/append", "/-/evidence/00", "/-/", "//-/copy", "/%2D/copy", "/x/../-/copy"] {
            for head in [&[][..], &[("x-nabasiem-for", "127.0.0.1:1")]] {
                let said = c.ask(i).call("approver", "POST", path, head, Some(""), 5);
                assert!(matches!(said, Ok((404 | 405, _))), "{path} on n{i}: {said:?}");
            }
        }
        let bad = Asks { tokens: [("x".to_string(), "wrong".to_string())].into(), ..c.ask(i) };
        for path in ["/api/stats", "/api/search?q=x", "/api/events"] {
            assert_eq!(bad.call("x", "GET", path, &[("x-nabasiem-for", "198.51.100.77:1")], None, 5).unwrap().0, 401);
        }
    }
    c.until("failed sign-ins are written down", 5, |c| c.count(l, "SELECT COUNT(*) FROM audit WHERE what='signin.failed'") > 0);
    assert_eq!(c.count(l, "SELECT COUNT(*) FROM audit WHERE detail LIKE '%198.51.100.77%'"), 0);
}

#[test]
fn strangers_cannot_keep_nodes_or_people_out() {
    let mut c = Cluster::new(3, None);
    let l = c.wait_leader();
    let f = (l + 1) % 3;
    let run = tokio::runtime::Runtime::new().unwrap();
    // From another address, more lines to the port of the nodes than may prove a key at once.
    let (port, stop) = (c.ports[f][1], Arc::new(AtomicBool::new(false)));
    let stops = stop.clone();
    let quiet = run.spawn(async move {
        while !stops.load(Ordering::Relaxed) {
            let mut all = vec![];
            for _ in 0..80 {
                let s = tokio::net::TcpSocket::new_v4().unwrap();
                s.bind("127.0.0.2:0".parse().unwrap()).unwrap();
                all.push(s.connect(([127, 0, 0, 1], port).into()).await.unwrap());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    std::thread::sleep(Duration::from_millis(500));
    // A node that starts now still finds the others.
    c.down(l, "-KILL");
    let new = c.wait_leader();
    c.up(l);
    c.until("everybody is back", 20, |c| (0..3).all(|i| c.status(i)["nodes"].as_array().is_some_and(|a| a.iter().all(|n| n["line"] == true))));
    stop.store(true, Ordering::Relaxed);
    run.block_on(quiet).unwrap();
    // Requests that never end, at a node that does not lead.
    let other = (new + 1) % 3;
    let slow: Vec<_> = (0..120).map(|_| {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", c.ports[other][0])).unwrap();
        write!(s, "POST /v1/ingest HTTP/1.1\r\nhost: a\r\ncontent-length: 9\r\n\r\na").unwrap();
        s
    }).collect();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(c.ask(other).send("x", &line("others", 1)).unwrap().0, 202);
    drop(slow);
}

#[test]
fn hundreds_of_agents_wait_at_a_node_that_does_not_lead() {
    let c = Cluster::new(3, None);
    let l = c.wait_leader();
    let at = c.ports[(l + 1) % 3][0];
    let post = |path: &str, token: &str, more: &str, body: &str| {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", at)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(40))).unwrap();
        // Whoever is turned away may hear of it before everything is sent.
        let _ = s.write_all(format!("POST {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\nauthorization: Bearer {token}\r\n{more}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes());
        s
    };
    let answer = |mut s: std::net::TcpStream| {
        let mut b = [0; 12];
        s.read_exact(&mut b).map(|_| String::from_utf8_lossy(&b[9..]).into_owned()).unwrap_or_else(|e| e.to_string())
    };
    let asks = r#"{"host":"web01","can":[],"problems":[],"results":[]}"#;
    let lines = || std::fs::read_dir(format!("/proc/{}/fd", c.run[l].as_ref().unwrap().id())).unwrap().flatten()
        .filter(|f| std::fs::read_link(f.path()).is_ok_and(|p| p.to_string_lossy().starts_with("socket"))).count();
    let said = c.good(l, &["token", "add", "default", "web01", "agent"]);
    let agent = said.split_whitespace().max_by_key(|w| w.len()).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let before = lines();
    let wait: Vec<_> = (0..400).map(|_| post("/v1/orders", agent, "", asks)).collect();
    // Strangers whose requests nobody reads to the end do not break the line of the others.
    std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| {
                let much = "x".repeat(100_000);
                (0..150).for_each(|_| assert_ne!(answer(post("/v1/ingest", "nobody", "", &much)), "503"));
            });
        }
    });
    // Neither do long headers, which the leader would take.
    assert_eq!(answer(post("/v1/ingest", &c.tokens["ingest"], &format!("x-batch-id: long\r\ncookie: {}\r\n", "c".repeat(100_000)), r#"{"message":"hello"}"#)), "202");
    assert!(lines() < before + 50, "the leader has {} open lines, and {before} before", lines());
    let mut all: Vec<_> = wait.into_iter().map(answer).collect();
    all.sort();
    all.dedup();
    assert_eq!(all, ["200"]);
}

#[test]
fn a_lone_node_does_not_throw_a_damaged_log_away() {
    let mut c = Cluster::new(1, None);
    assert_eq!(c.ask(0).send("a", &line("lone", 1)).unwrap().0, 202);
    c.until("it is stored", 10, |c| c.count(0, "SELECT COUNT(*) FROM events WHERE host='lone'") == 1);
    // The first log part with pages of the database, all of it, and where they begin.
    let pages = |c: &Cluster| {
        let mut all: Vec<_> = std::fs::read_dir(c.data(0).join("wal")).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "wal")).collect();
        all.sort();
        all.into_iter().find_map(|p| {
            let b = std::fs::read(&p).ok()?;
            let at = b.windows(5).position(|w| w == nabasiem::cluster::pages::PAGES).filter(|at| at + 100 < b.len())?;
            Some((p, b, at))
        })
    };
    c.until("pages are in the log", 10, |c| pages(c).is_some());
    c.down(0, "-KILL");
    // A disk that loses something in the middle of the pages.
    let (path, mut b, at) = pages(&c).unwrap();
    b[at + 100] ^= 1;
    std::fs::write(&path, &b).unwrap();
    for says in ["is damaged at byte", "no other node has it"] {
        c.up(0);
        c.says(0, says);
        let _ = c.run[0].take().unwrap().wait();
        assert_eq!(std::fs::read(&path).unwrap(), b, "nothing is cut off");
    }
    // Somebody orders it. Whether that works depends on how far the database was when the damage was found:
    // it is still whole, or half of what the log would have to finish.
    let (ok, said) = c.command(0, &["cluster", "alone", "yes"]);
    if ok {
        let db = rusqlite::Connection::open(c.data(0).join("nabasiem.db")).unwrap();
        assert_eq!(db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok", "{said}");
        assert!(!said.contains("The others have it"), "{said}");
    } else {
        assert!(said.contains("bring back a backup") && std::fs::read(&path).unwrap() == b, "{said}");
    }
    // It may say this time that something is damaged.
    std::fs::remove_file(c.home(0).join("log")).unwrap();
}

#[test]
fn a_node_that_was_removed_is_out() {
    let c = Cluster::new(3, None);
    let l = c.wait_leader();
    let out = (l + 1) % 3;
    c.good(l, &["cluster", "remove", &format!("n{out}")]);
    c.until("it is no member", 10, |c| c.status(l)["nodes"].as_array().unwrap().iter().filter(|n| n["member"] == true).count() == 2);
    c.until("it hears nothing", 10, |c| c.status(out)["nodes"].as_array().is_some_and(|a| a.iter().all(|n| n["line"] != true || n["me"] == true)));
    assert_ne!(c.ask(out).send("a", &line("lost", 1)).map_or(0, |r| r.0), 202, "it cannot pass anything on");
    assert_eq!(c.ask(l).send("b", &line("kept", 1)).unwrap().0, 202);
    c.good(l, &["cluster", "add", &format!("n{out}")]);
    c.until("it is back", 20, |c| c.status(l)["nodes"].as_array().unwrap().iter().filter(|n| n["member"] == true && n["ready"] == true).count() == 3);
    let audit = c.good(l, &["audit", "show", "cluster"]);
    assert!(["cluster.started", "cluster.removed", "cluster.added"].iter().all(|w| audit.contains(w)), "{audit}");
}

#[test]
fn a_single_server_becomes_a_cluster_and_a_node_a_single_server_again() {
    let mut c = Cluster::new(3, None);
    let l = c.wait_leader();
    for n in 0..5 {
        assert_eq!(c.ask(l).send(&format!("b{n}"), &line("before", n)).unwrap().0, 202);
    }
    c.until("stored everywhere", 15, |c| (0..3).all(|i| c.count(i, "SELECT COUNT(*) FROM events WHERE host='before'") == 5));
    // The log changes the same pages that leaving the cluster changes later.
    c.good(l, &["token", "add", "default", "last", "analyst"]);
    c.until("everybody has it", 10, |c| (0..3).all(|i| c.count(i, "SELECT COUNT(*) FROM tokens WHERE name='last'") == 1));
    // Two of three are lost for good.
    (0..3).for_each(|i| c.down(i, "-KILL"));
    let left = (l + 1) % 3;
    let (_, said) = c.command(left, &["cluster", "alone"]);
    assert!(said.contains("cluster alone yes") && c.data(left).join("cluster/state.json").exists(), "{said}");
    let (state, label) = (c.data(left).join("cluster/state.json"), c.data(left).join("cluster/label.json"));
    let before = (std::fs::read(&state).unwrap(), std::fs::read(&label).unwrap());
    c.good(left, &["cluster", "alone", "yes"]);
    // As if the power had failed just before the end. The log is older than the database by now.
    std::fs::write(&state, before.0).unwrap();
    std::fs::write(&label, before.1).unwrap();
    std::fs::write(c.data(left).join("cluster/leaving"), "1").unwrap();
    let (ok, said) = c.command(left, &["serve"]);
    assert!(!ok && said.contains("was interrupted"), "{said}");
    c.good(left, &["cluster", "alone", "yes"]);
    assert_eq!(c.count(left, "SELECT COUNT(*) FROM audit WHERE what='cluster.left'"), 2);
    assert!(c.good(left, &["audit"]).starts_with("Intact"));
    let nodes = std::mem::replace(&mut c.nodes, json!([]));
    c.write(left);
    c.up(left);
    c.until("it serves alone", 15, |c| c.ask(left).send("alone", &line("before", 9)).is_ok_and(|r| r.0 == 202));
    c.until("nothing is lost", 15, |c| c.count(left, "SELECT COUNT(*) FROM events WHERE host='before'") == 6);
    c.down(left, "-TERM");
    // And a new cluster begins with it. A node with the old data does not come in.
    c.nodes = nodes;
    c.write(left);
    c.good(left, &["cluster", "start"]);
    c.up(left);
    c.wait_leader();
    c.up(l);
    c.says(l, "belongs to another cluster");
    assert_eq!(c.status(left)["nodes"].as_array().unwrap().iter().filter(|n| n["member"] == true).count(), 1);
    assert_eq!(c.count(left, "SELECT COUNT(*) FROM events WHERE host='before'"), 6);
}

/// Puts the names of all evidence that lies on the shelf of a node together.
#[cfg(feature = "dfir")]
fn shelf(data: &Path) -> Vec<String> {
    let mut all: Vec<_> = std::fs::read_dir(data.join("evidence")).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".zst")).collect();
    all.sort();
    all
}

#[cfg(feature = "dfir")]
#[test]
fn evidence_and_the_key_of_packages_survive_the_leader() {
    let mut c = Cluster::new(3, None);
    let l = c.wait_leader();
    let (f, g) = ((l + 1) % 3, (l + 2) % 3);
    let said = c.good(l, &["token", "add", "default", "web01", "agent"]);
    let token = said.split_whitespace().max_by_key(|w| w.len()).unwrap().to_string();
    c.tokens.insert("web01".into(), token);
    let key = c.good(l, &["key"]);
    assert!(!c.data(l).join("signing.key").exists());

    let agent = c.ask(f);
    let orders = |a: &Asks| -> Vec<Value> {
        let (code, text) = a.call("web01", "POST", "/v1/orders", &[("content-type", "application/json")], Some(&json!({"host": "web01", "can": ["collect_evidence", "block_ip"], "problems": [], "results": []}).to_string()), 60).unwrap();
        assert_eq!(code, 200, "{text}");
        serde_json::from_str::<Value>(&text).unwrap()["orders"].as_array().unwrap().clone()
    };
    let attack: Vec<String> = (0..12).map(|i| format!("<38>1 {} web01 sshd 7 - - Failed password for deploy from 203.0.113.9 port {} ssh2", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), 4000 + i)).collect();
    assert_eq!(c.ask(g).send("attack", &attack.join("\n")).unwrap().0, 202);
    c.until("an incident", 15, |c| c.count(l, "SELECT COUNT(*) FROM incidents WHERE status='open'") == 1);
    // The agent waits for orders at one node, and somebody decides at another.
    let waits = std::thread::spawn(move || (0..10).map(|_| orders(&agent)).find(|o| !o.is_empty()).expect("an order"));
    c.until("the agent is known", 10, |c| c.count(l, "SELECT COUNT(*) FROM responders") == 1);
    let bob = c.ask(g);
    let plan: Value = serde_json::from_str(&bob.call("approver", "GET", "/api/incidents/1/response", &[], None, 10).unwrap().1).unwrap();
    let step = plan["steps"].as_array().unwrap().iter().find(|s| s["key"] == "collect_evidence:web01").unwrap_or_else(|| panic!("{plan}"));
    let r = bob.call("approver", "POST", "/api/incidents/1/steps", &[("content-type", "application/json")], Some(&json!({"key": step["key"], "do": "approve", "mark": step["mark"]}).to_string()), 10).unwrap();
    assert_eq!(r.0, 200, "{}", r.1);
    let order = waits.join().unwrap()[0]["id"].as_i64().unwrap();

    let picture = json!({"system": "linux", "parts": {"processes": [], "connections": []}}).to_string();
    let sha = hex::encode(Sha256::digest(picture.as_bytes()));
    let about = hex::encode(json!({"order": order, "host": "web01", "kind": "snapshot", "name": "x", "sha256": sha, "size": picture.len()}).to_string());
    let http = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).http_status_as_error(false).build().new_agent();
    let r = http.post(format!("{}/v1/evidence", c.ask(f).url)).header("authorization", format!("Bearer {}", c.tokens["web01"])).header("x-about", about).send(&zstd::bulk::compress(picture.as_bytes(), 3).unwrap()[..]).unwrap();
    assert_eq!(r.status().as_u16(), 200, "{:?}", r.into_body().read_to_string());
    // Whoever hears that it arrived may delete his own copy. So by then a second node has it.
    let name = format!("{sha}.zst");
    let have = (0..3).filter(|i| shelf(&c.data(*i)).contains(&name)).count();
    assert!(have >= 2, "only {have} nodes have it");
    c.down(l, "-KILL");
    let next = c.wait_leader();
    c.until("both that are left have it", 20, |c| [f, g].iter().all(|i| shelf(&c.data(*i)) == [name.clone()]));
    assert_eq!(c.good(next, &["key"]), key, "all nodes sign alike");
    assert_eq!(c.count(next, "SELECT COUNT(*) FROM exhibits"), 1);
}

#[test]
fn a_backup_of_a_node_becomes_a_single_server() {
    let mut c = Cluster::new(3, None);
    let l = c.wait_leader();
    let f = (l + 1) % 3;
    // Logs that a device sends to a node that does not lead.
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", c.ports[f][2])).unwrap();
    for n in 0..30 {
        writeln!(tcp, "{}", line("switch", n)).unwrap();
    }
    drop(tcp);
    c.until("they are stored on all", 15, |c| (0..3).all(|i| c.count(i, "SELECT COUNT(*) FROM events WHERE host='switch'") == 30));
    let to = c.dir.path().join("backups");
    #[cfg(feature = "dfir")]
    let key = c.good(l, &["key"]);
    let made = c.good(l, &["backup", to.to_str().unwrap()]);
    let made = made.trim();
    c.good(l, &["backup", "check", made]);
    // From a node that is down as well, and that changes nothing in its files. It holds what had reached it,
    // and a majority without it was enough for the new key.
    #[cfg(feature = "dfir")]
    c.until("the key has reached it", 10, |c| c.count(f, "SELECT COUNT(*) FROM meta WHERE key='signing_key'") == 1);
    c.down(f, "-KILL");
    std::thread::sleep(Duration::from_millis(1100));
    let second = c.good(f, &["backup", to.to_str().unwrap()]);
    c.up(f);

    let single = Cluster { dir: tempfile::tempdir().unwrap(), ports: ports(1), nodes: json!([]), tokens: c.tokens.clone(), run: vec![None], timeout: 1000 };
    let mut single = single;
    for backup in [made, second.trim()] {
        let _ = std::fs::remove_dir_all(single.home(0));
        std::fs::create_dir_all(single.home(0)).unwrap();
        single.write(0);
        let said = single.good(0, &["restore", backup]);
        assert!(said.contains("intact"), "{said}");
        let mark: i64 = Connection::open(single.data(0).join("sources.db")).unwrap().query_row("SELECT mark FROM marks WHERE source='cloud'", [], |r| r.get(0)).unwrap();
        assert_eq!(mark, 42);
        #[cfg(feature = "dfir")]
        assert_eq!(single.good(0, &["key"]), key);
        single.up(0);
        single.until("it serves", 15, |s| s.ask(0).send("new", &line("switch", 99)).is_ok_and(|r| r.0 == 202));
        single.until("everything is there", 15, |s| s.count(0, "SELECT COUNT(*) FROM events WHERE host='switch'") == 31);
        single.down(0, "-TERM");
    }
    // Never into the folder of a node.
    let (ok, said) = c.command(l, &["restore", made]);
    assert!(!ok && said.contains("there already"), "{said}");
    c.wait_leader();
    c.all_same(&[0, 1, 2]);
    // A node that has just started knows nothing before it hears a majority, and its file may be old.
    (0..3).for_each(|i| c.down(i, "-KILL"));
    c.up(f);
    c.until("it is up", 10, |c| c.status(f)["me"].is_string());
    let (ok, said) = c.command(f, &["backup", to.to_str().unwrap()]);
    assert!(!ok && said.contains("not whole at present"), "{said}");
}

#[test]
fn a_cluster_without_work_writes_next_to_nothing() {
    let c = Cluster::new(3, None);
    let l = c.wait_leader();
    std::thread::sleep(Duration::from_secs(5));
    let end = |c: &Cluster| {
        let e = &c.status(l)["end"];
        (e["segment"].as_u64().unwrap(), e["offset"].as_u64().unwrap())
    };
    let before = end(&c);
    std::thread::sleep(Duration::from_secs(10));
    let after = end(&c);
    println!("log in 10 quiet seconds: {before:?} to {after:?}");
    assert!(after.0 == before.0 && after.1 - before.1 < 8000, "{before:?} to {after:?}");
}

#[test]
fn followers_answer_searches_from_their_own_copy() {
    let mut c = Cluster::new(3, None);
    c.timeout = 1000;
    let l = c.wait_leader();
    let f = (l + 1) % 3;
    let said = c.good(l, &["token", "add", "default", "eve", "analyst"]);
    c.tokens.insert("eve".into(), said.split_whitespace().max_by_key(|w| w.len()).unwrap().to_string());
    let text: Vec<String> = (0..50).map(|n| line("db07", n)).collect();
    assert_eq!(c.ask(f).send("a", &text.join("\n")).unwrap().0, 202);
    c.until("it is stored there", 15, |c| c.count(f, "SELECT COUNT(*) FROM events WHERE host='db07'") == 50);
    let asks = [c.ask(l), c.ask(f)];
    let search = |a: &Asks, who: &str| a.call(who, "GET", "/api/search?q=user17", &[], None, 12).unwrap();
    // The same answer everywhere, but for the time it took.
    let events = |t: &str| serde_json::from_str::<Value>(t).unwrap()["events"].clone();
    let (one, two) = (search(&asks[0], "eve"), search(&asks[1], "eve"));
    assert!(one.0 == 200 && two.0 == 200 && events(&one.1) == events(&two.1) && events(&one.1).as_array().unwrap().len() == 1, "{one:?} {two:?}");
    // With a leader that hangs, a follower can still say it at once.
    std::thread::sleep(Duration::from_millis(600));
    c.signal(l, "-STOP");
    let began = Instant::now();
    let r = search(&asks[1], "eve");
    let took = began.elapsed();
    c.signal(l, "-CONT");
    assert!(r.0 == 200 && took < Duration::from_millis(500), "{took:?} {r:?}");
    println!("a follower answered a search in {took:?} while the leader hung");
    // Whoever loses his token loses it everywhere, and as fast as on a single server.
    std::thread::sleep(Duration::from_secs(4));
    let l = c.wait_leader();
    let f = (l + 1) % 3;
    c.until("both know her", 10, |c| [l, f].iter().all(|i| search(&c.ask(*i), "eve").0 == 200));
    c.good(l, &["token", "revoke", "default", "eve"]);
    let began = Instant::now();
    c.until("it is over", 10, |c| (0..3).all(|i| search(&c.ask(i), "eve").0 == 401));
    println!("a token that was taken back stopped working after {:?}", began.elapsed());
}
