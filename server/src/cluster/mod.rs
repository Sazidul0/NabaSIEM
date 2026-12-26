//! Several servers that hold the same data. One leads and does the work. The others keep a copy
//! of everything, down to the byte, and one of them takes over when the leader fails.
//!
//! * `core`: who leads, and what is safe. Only rules, without clock, disk or network.
//! * `disk`: the files of the log, and what a node must not forget.
//! * `link`: the lines between the nodes, and who may use them.
//! * `node`: the thread that brings these three together.
//! * `pages` and `db`: the database, from the leader to the log and from there to the others.
//! * `evidence`: the files that are too large for the log.
//! * `front`: takes requests on every node.
//! * `desk`: the commands for the people who run it.
pub mod core;
pub mod db;
pub mod desk;
pub mod disk;
pub mod evidence;
pub mod front;
pub mod link;
pub mod node;
pub mod pages;

use self::core::Key;
use crate::config::Config;
use crate::pipeline::Stats;
use crate::wal::{Pos, Wal, BUSY};
use anyhow::{ensure, Context, Result};
use axum::body::Body;
use disk::{Label, State};
use link::Links;
use node::{Known, Node, Told};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub use disk::clustered;

/// This node, for every part of the program.
pub struct Here {
    pub node: Arc<Node>,
    pub links: Arc<Links>,
    pub data: PathBuf,
    pub label: Arc<Mutex<Label>>,
    needs: Arc<AtomicU64>,
    fresh: Arc<AtomicU64>,
    /// Its rules and parsers can be used, so it can take over.
    pub fit: Arc<AtomicBool>,
    asks: Sender<Told>,
    /// What comes in through other nodes has the same limits as everything else.
    pub log: OnceLock<Wal>,
    /// It leads, and its database is open for changes.
    pub open: AtomicBool,
    /// The database makes sense, and may be read.
    pub readable: Arc<AtomicBool>,
    known: Known,
    run: tokio::runtime::Handle,
}
static HERE: OnceLock<Arc<Here>> = OnceLock::new();

/// How long somebody waits for a majority before he hears that it is not sure.
const SURE: Duration = Duration::from_secs(10);

pub fn here() -> Option<&'static Arc<Here>> {
    HERE.get()
}

/// Waits until everything that was written to the database before is safe on a majority. Only
/// then may anybody outside hear of it, or act on it. Without a cluster it is safe already.
pub async fn confirmed() -> Result<(), String> {
    let Some(h) = here() else { return Ok(()) };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _ = h.asks.send(Box::new(move |r| drop(tx.send(r))));
    answer(tokio::time::timeout(SURE, rx).await.ok().and_then(|r| r.ok()))
}
/// The same for a thread that may wait.
pub fn confirmed_here() -> Result<()> {
    let Some(h) = here() else { return Ok(()) };
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = h.asks.send(Box::new(move |r| drop(tx.send(r))));
    answer(rx.recv_timeout(SURE).ok()).map_err(anyhow::Error::msg)
}
fn answer(r: Option<Result<Pos, String>>) -> Result<(), String> {
    r.unwrap_or_else(|| Err("no majority of the servers answers, so nobody knows whether this was kept".into())).map(|_| ())
}

/// Whether this program may change the database in this folder.
pub fn may_write(data: &Path) -> Result<()> {
    if !clustered(data) {
        return Ok(());
    }
    match here() {
        Some(h) => ensure!(h.open.load(Ordering::Acquire), "this node does not lead the cluster"),
        None => {
            let s = desk::ask(data, "status").context("The database of a cluster can only be changed while its server runs")?;
            ensure!(s["in_office"] == true && s["open"] == true, "This node does not lead the cluster. Do this on {}", s["leader"].as_str().unwrap_or("the node that leads. At present there is none"));
        }
    }
    Ok(())
}

/// The keys that people have removed. It stands in the database, so every node knows it.
pub fn removed(db: &Connection) -> Result<Vec<Key>> {
    Ok(crate::store::meta_get(db, "cluster_removed")?.map(|s| serde_json::from_str(&s)).transpose()?.unwrap_or_default())
}

/// The secret of this node.
pub fn secret(cfg: &Config) -> Result<Vec<u8>> {
    link::secret(&cfg.cluster.key_file.clone().unwrap_or_else(|| disk::dir(&cfg.data_dir).join("node.key")))
}
/// The key of this node, which has to be one of those in the settings.
fn own_key(cfg: &Config, secret: &[u8]) -> Result<Key> {
    let key = link::public(secret)?;
    ensure!(known(cfg).contains_key(&key), "'cluster.nodes' does not name this node. Its key is {key}");
    Ok(key)
}
fn known(cfg: &Config) -> Known {
    cfg.cluster.nodes.iter().filter_map(|n| Some((n.key.parse().ok()?, (n.name.clone(), n.witness)))).collect()
}

/// Everything about this node that has to run before it knows whether it leads.
pub struct Began {
    pub here: Arc<Here>,
    pub db: db::Db,
    pub confirms: db::Confirms,
    pub log: Wal,
}

pub fn begin(cfg: &Config) -> Result<Began> {
    let data = &cfg.data_dir;
    crate::store::private(data)?;
    ensure!(!disk::leaving(data), "'nabasiem cluster alone yes' was interrupted here. Run it again");
    ensure!(pages::can(), "this program was built without the part of SQLite that a cluster needs. Build it in the folder of the source, so that .cargo/config.toml is used");
    let secret = secret(cfg)?;
    let key = own_key(cfg, &secret)?;
    let label = Label::load(data)?;
    let (state, label) = match State::load(data)? {
        Some(s) => (s, label.unwrap_or_default()),
        None => {
            let path = db::file(data);
            ensure!(!path.exists(), "{} holds the data of a single server, and the settings name a cluster. If the cluster shall begin with this data, run 'nabasiem cluster start' here, and only here. If this node shall take the data of the others, stop it, move this file away and start it again", path.display());
            let s = State::new(None);
            // All the others know, and this node has nothing yet.
            let witness = known(cfg).get(&key).is_some_and(|k| k.1);
            let l = Label { copying: !witness, ..Default::default() };
            l.save(data)?;
            s.save(data)?;
            (s, l)
        }
    };
    let node = Node::start(data, key, known(cfg), state, label, cfg.cluster.timeout_ms, cfg.min_free_mb << 20)?;
    let addresses = cfg.cluster.nodes.iter().filter_map(|n| Some((n.key.parse().ok()?, (n.name.clone(), n.address.clone())))).collect();
    let links = Links::new(node.clone(), &secret, addresses)?;
    let run = tokio::runtime::Handle::current();
    let label = Arc::new(Mutex::new(label));
    let (asks, confirms) = std::sync::mpsc::channel();
    let here = Arc::new(Here { node: node.clone(), links: links.clone(), data: data.clone(), label: label.clone(), needs: Default::default(), fresh: Default::default(), fit: Default::default(), asks, log: OnceLock::new(), open: Default::default(), readable: Default::default(), known: known(cfg), run: run.clone() });
    ensure!(HERE.set(here.clone()).is_ok(), "one node for each process");
    let log = Wal::elsewhere(node.safe.clone(), node.writing.clone(), {
        let here = here.clone();
        move |b, told| here.clone().take(b, told)
    })?;
    Ok(Began { db: db::Db { node, links, data: data.clone(), label, readable: here.readable.clone(), needs: here.needs.clone(), processed: log.processed.clone(), fresh: here.fresh.clone(), fit: here.fit.clone(), run }, here, confirms, log })
}

/// In milliseconds. Together with the time for which a node remembers a token, it stays below
/// the 10 seconds within which a token that was taken back stops working.
const FRESH: u64 = 3000;
const LAST_WORDS: Duration = Duration::from_millis(300);
/// More than this is never on its way to the leader.
const ON_THE_WAY: usize = 32 << 20;

impl Here {
    /// Whether the database here is hardly behind the one of the leader.
    pub fn is_fresh(&self) -> bool {
        node::clock().saturating_sub(self.fresh.load(Ordering::Acquire)) < FRESH
    }
    /// Records with events, from this node.
    fn take(self: Arc<Self>, b: Vec<u8>, told: Box<dyn FnOnce(Result<(), String>) + Send>) {
        static OPEN: AtomicUsize = AtomicUsize::new(0);
        if self.node.view.borrow().leads {
            return self.node.append(b, false, move |r| told(r.map(|_| ()).map_err(|_| BUSY.into())));
        }
        let n = b.len();
        if OPEN.fetch_add(n, Ordering::Relaxed) > ON_THE_WAY {
            OPEN.fetch_sub(n, Ordering::Relaxed);
            return told(Err(BUSY.into()));
        }
        self.run.clone().spawn(async move {
            let r = self.send_on(b).await;
            OPEN.fetch_sub(n, Ordering::Relaxed);
            told(r.map_err(|_| BUSY.into()));
        });
    }
    /// Asks the leader, for as long as it leads. One that hangs keeps its lines open, and whoever
    /// waited for its answer would wait in vain.
    async fn ask_leader(&self, to: Key, small: bool, req: hyper::Request<Body>) -> Result<hyper::Response<hyper::body::Incoming>, (anyhow::Error, Option<hyper::Request<Body>>)> {
        let mut view = self.node.view.clone();
        let replaced = async {
            if view.wait_for(|v| v.leader.is_some_and(|l| l.key != to)).await.is_err() {
                std::future::pending::<()>().await;
            }
            // One that only handed over still says what became of the request.
            tokio::time::sleep(LAST_WORDS).await;
        };
        let ask = async { if small { self.links.ask_small(to, req).await } else { self.links.ask(to, req).await } };
        tokio::select! {
            r = ask => r,
            _ = replaced => Err((anyhow::anyhow!("another node leads by now"), None)),
        }
    }
    async fn send_on(&self, b: Vec<u8>) -> Result<()> {
        let leader = self.node.view.borrow().leader.context("nobody leads")?;
        let req = hyper::Request::post(front::APPEND).header(hyper::header::HOST, "node").body(Body::from(b))?;
        let r = tokio::time::timeout(SURE, self.ask_leader(leader.key, false, req)).await?.map_err(|e| e.0)?;
        ensure!(r.status().is_success(), "the leader answered {}", r.status());
        Ok(())
    }
    /// Waits until this process has to start anew, and says why.
    pub async fn over(&self) -> String {
        let mut view = self.node.view.clone();
        let r = view.wait_for(|v| v.over.is_some()).await.ok().and_then(|v| v.over.clone());
        r.unwrap_or("the node has stopped".into())
    }
    /// Before the server ends. Whoever leads hands over first.
    pub async fn leave(&self) {
        if self.node.view.borrow().leads {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.node.send(node::Event::HandOver(tx));
            if rx.await.unwrap_or(false) {
                let _ = tokio::time::timeout(Duration::from_secs(5), self.over()).await;
            }
        }
    }
    pub fn name(&self) -> &str {
        self.known.get(&self.node.me.id.key).map_or("?", |k| &k.0)
    }
    /// Tells people what they have to know about the other nodes, as long as this one leads.
    pub fn watch(self: Arc<Self>, stats: Arc<Stats>) {
        let run = self.run.clone();
        run.spawn(async move {
            let (mut told, began) = (HashMap::<(Key, &str), bool>::new(), Instant::now());
            // What was confirmed at each look, for one minute.
            let mut past = std::collections::VecDeque::from([crate::wal::Pos::default(); 12]);
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                past.push_back(*self.node.safe.lock().unwrap_or_else(|p| p.into_inner()));
                let minute = past.pop_front().unwrap_or_default();
                let mine = self.links.info.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let infos = self.links.infos.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let banned = self.links.banned();
                for (key, (name, witness)) in self.known.iter().filter(|(k, _)| **k != self.node.me.id.key && !banned.contains(k)) {
                    let info = infos.get(key).filter(|(at, _)| node::clock().saturating_sub(*at) < 30_000);
                    let away = info.is_none() && began.elapsed() > Duration::from_secs(60);
                    let differs = |f: fn(&link::Info) -> &String| info.is_some_and(|(_, i)| !witness && !f(i).is_empty() && !f(&mine).is_empty() && f(i) != f(&mine));
                    let late = info.is_some_and(|(at, i)| (i.time + (node::clock() - at) as i64 - crate::model::now_ms()).abs() > 10_000);
                    for (what, is, text) in [
                        ("away", away, format!("The node '{name}' of the cluster does not answer. If more nodes fail, no events are taken in")),
                        ("rules", differs(|i| &i.rules), format!("The node '{name}' has other detection rules than this one. If it takes over, other things are found")),
                        ("parsers", differs(|i| &i.parsers), format!("The node '{name}' has other parsers than this one. If it takes over, events are read differently")),
                        ("behind", info.is_some_and(|(_, i)| !witness && i.applied < minute), format!("The database of the node '{name}' is more than a minute behind. If it has to take over, that takes longer")),
                        ("clock", late, format!("The clocks of '{name}' and of this node differ by more than 10 seconds")),
                    ] {
                        if told.insert((*key, what), is) != Some(is) && is {
                            stats.trouble(text);
                        }
                    }
                }
            }
        });
    }
    /// Records with events, from another node.
    pub async fn append(&self, b: Vec<u8>) -> Result<(), String> {
        self.log.get().map_or(Ok(()), Wal::takes).map_err(|e| format!("{e:?}"))?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.node.append(b, false, move |r| drop(tx.send(r)));
        rx.await.unwrap_or(Err("the node has stopped".into())).map(|_| ())
    }
    /// Keeps what the others hear about this node up to date.
    pub async fn describe(self: Arc<Self>, cfg: Config) {
        loop {
            let c = cfg.clone();
            let marks = tokio::task::spawn_blocking(move || (contents(&c.rules_dir), contents(&c.parsers_dir))).await.unwrap_or_default();
            for _ in 0..12 {
                {
                    let mut i = self.links.info.lock().unwrap_or_else(|p| p.into_inner());
                    (i.time, i.format, i.program) = (crate::model::now_ms(), crate::store::VERSION, env!("CARGO_PKG_VERSION").into());
                    (i.rules, i.parsers) = marks.clone();
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// A fingerprint of all files in a folder. Dates do not count, because they differ on each machine.
fn contents(dir: &Path) -> String {
    let mut all: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml")).collect();
    all.sort();
    let mut h = Sha256::new();
    for p in all {
        h.update(p.file_name().unwrap_or_default().as_encoded_bytes());
        h.update([0]);
        h.update(std::fs::read(&p).unwrap_or_default());
        h.update([0]);
    }
    hex::encode(&h.finalize()[..8])
}
