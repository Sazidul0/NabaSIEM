//! The commands for the people who run a cluster, and the socket through which they reach the
//! server on the same machine. The socket lies in the data folder, where only the service
//! account and the administrator can go.
use super::core::{Key, Kept, Part};
use super::disk::{dir, Files, Label, State};
use super::{clustered, db, own_key, removed, secret, Here};
use crate::config::Config;
use crate::pipeline::{place, Pipeline};
use crate::wal::{seg_path, segments, Pos};
use crate::{audit, store};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

fn socket(data: &Path) -> PathBuf {
    dir(data).join("control.sock")
}

/// Asks the server on this machine.
pub fn ask(data: &Path, what: &str) -> Result<Value> {
    let mut s = UnixStream::connect(socket(data)).context("no server runs here")?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    writeln!(s, "{what}")?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    let v: Value = serde_json::from_str(&line).context("the server gave no answer")?;
    if let Some(e) = v["error"].as_str() {
        bail!("{e}");
    }
    Ok(v)
}

/// Answers there.
pub async fn listen(here: Arc<Here>) -> Result<()> {
    let path = socket(&here.data);
    let _ = std::fs::remove_file(&path);
    let l = tokio::net::UnixListener::bind(&path).with_context(|| format!("listening on {}", path.display()))?;
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let here = here.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut line = String::new();
                if tokio::io::BufReader::new(r.take(100)).read_line(&mut line).await.is_ok() {
                    let a = match line.trim() {
                        "status" => here.status().await,
                        "confirm" => super::confirmed().await.map(|_| json!({})).unwrap_or_else(|e| json!({"error": e})),
                        "hand-over" => {
                            let (tx, rx) = tokio::sync::oneshot::channel();
                            here.node.send(super::node::Event::HandOver(tx));
                            if rx.await.unwrap_or(false) { json!({}) } else { json!({"error": "this node does not lead, or no other node has everything yet"}) }
                        }
                        _ => json!({"error": "unknown"}),
                    };
                    let _ = w.write_all(format!("{a}\n").as_bytes()).await;
                }
            });
        }
    });
    Ok(())
}

impl Here {
    pub async fn status(&self) -> Value {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.node.send(super::node::Event::Status(tx));
        let Ok(mut s) = rx.await else { return json!({"error": "the node has stopped"}) };
        s["open"] = self.open.load(Ordering::Acquire).into();
        let own = json!(*self.links.info.lock().unwrap_or_else(|p| p.into_inner()));
        s["applied"] = own["applied"].clone();
        s["nodes"].as_array_mut().into_iter().flatten().filter(|n| n["me"] == true).for_each(|n| n["info"] = own.clone());
        let infos = self.links.infos.lock().unwrap_or_else(|p| p.into_inner());
        for n in s["nodes"].as_array_mut().into_iter().flatten() {
            let key = n["id"].as_str().and_then(|i| i.get(..64)?.parse::<Key>().ok());
            if let Some((at, i)) = key.and_then(|k| infos.get(&k)) {
                n["info"] = json!(i);
                n["info_ms"] = super::node::clock().saturating_sub(*at).into();
            }
        }
        s
    }
}

pub fn run(cfg: &Config, what: &[&str]) -> Result<()> {
    let data = &cfg.data_dir;
    match what {
        ["key"] => println!("{}", super::link::public(&secret(cfg)?)?),
        ["start"] => println!("{}", start(cfg)?),
        ["status"] => print!("{}", describe(&ask(data, "status")?)),
        ["hand-over"] => {
            let from = ask(data, "status")?;
            ask(data, "hand-over")?;
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(100));
                // It starts anew and is away for a moment.
                if let Ok(s) = ask(data, "status") {
                    if let Some(l) = s["leader"].as_str().filter(|_| s["term"] != from["term"]) {
                        println!("{l} leads now.");
                        return Ok(());
                    }
                }
            }
            bail!("nobody took over within 10 seconds. See 'nabasiem cluster status'");
        }
        ["remove", name] => change(cfg, name, true)?,
        ["add", name] => change(cfg, name, false)?,
        ["alone", sure @ ..] => println!("{}", alone(cfg, sure == ["yes"])?),
        _ => bail!("the commands are: cluster key, start, status, hand-over, remove NAME, add NAME, alone"),
    }
    Ok(())
}

/// Takes a node out for good, or lets it in again.
fn change(cfg: &Config, name: &str, out: bool) -> Result<()> {
    let key: Key = cfg.cluster.nodes.iter().find(|n| n.name == name).with_context(|| format!("'cluster.nodes' has no '{name}'"))?.key.parse()?;
    super::may_write(&cfg.data_dir)?;
    let s = ask(&cfg.data_dir, "status")?;
    ensure!(!out || s["me"] != name, "This node leads. Run 'nabasiem cluster hand-over' first, and then this on the new leader");
    let mut c = store::open(&cfg.data_dir)?;
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut all = removed(&tx)?;
    ensure!(all.contains(&key) != out, "{name} is {} already", if out { "removed" } else { "allowed" });
    all.retain(|k| *k != key);
    if out {
        all.push(key);
    }
    store::meta_set(&tx, "cluster_removed", &serde_json::to_string(&all)?)?;
    audit::record(&tx, "-", "console", if out { "cluster.removed" } else { "cluster.added" }, json!({"node": name, "key": key}))?;
    tx.commit()?;
    ask(&cfg.data_dir, "confirm")?;
    if out {
        println!("{name} is removed. Its key is refused from now on. Take it out of 'cluster.nodes' on every node when you change the settings next.");
    } else {
        println!("{name} may come in again.");
    }
    Ok(())
}

fn describe(s: &Value) -> String {
    let text = |v: &Value| v.as_str().unwrap_or("-").to_string();
    let mut out = format!("This is {}. {}\n\n{:<16} {:<9} {:<9} {:<8} {:<8} LOG\n", text(&s["me"]),
        match s["leader"].as_str() {
            None => "Nobody leads at present, so nothing is taken in. A majority of the members has to run and reach each other.".to_string(),
            Some(l) if s["leads"] == true && s["in_office"] != true => format!("{l} leads, but hears from no majority just now."),
            Some(l) => format!("{l} leads, in term {}.", s["term"]),
        }, "NODE", "ROLE", "LINE", "READY", "FORMAT");
    let pos = |v: &Value| v.as_object().map_or("-".into(), |p| format!("{}:{}", p["segment"], p["offset"]));
    let nodes = s["nodes"].as_array().cloned().unwrap_or_default();
    for n in &nodes {
        let role = if n["leads"] == true { "leader" } else if n["member"] != true { "waiting" } else if n["witness"] == true { "witness" } else { "follower" };
        let line = if n["me"] == true { "this node".into() } else if n["line"] != true { "none".into() } else { n["heard_ms"].as_u64().filter(|_| s["leads"] == true).map_or("open".into(), |ms| format!("{ms} ms ago")) };
        // Only the leader knows how far the others are.
        let knows = s["leads"] == true || n["me"] == true;
        out += &format!("{:<16} {:<9} {:<9} {:<8} {:<8} {}\n", text(&n["name"]), role, line, if !knows { "-" } else if n["ready"] == true || n["witness"] == true { "yes" } else { "no" },
            n["info"]["format"].as_i64().map_or("-".into(), |f| f.to_string()), if knows { pos(&n["has"]) } else { "-".into() });
    }
    let voters = nodes.iter().filter(|n| n["member"] == true).count();
    let up = nodes.iter().filter(|n| n["member"] == true && (n["me"] == true || n["line"] == true)).count();
    out += &match up.checked_sub(voters / 2 + 1) {
        None => "\nToo few members can be reached from here.\n".to_string(),
        Some(0) => "\nIf one more of them fails, nothing is taken in until it is back.\n".to_string(),
        Some(n) => format!("\n{n} more of them may fail.\n"),
    };
    out
}

/// Makes a cluster of one from a single server. The others come in by themselves.
fn start(cfg: &Config) -> Result<String> {
    let data = &cfg.data_dir;
    ensure!(cfg.cluster.on(), "Name all nodes in the settings first, in 'cluster.nodes'");
    cfg.check_exposure()?;
    let key = own_key(cfg, &secret(cfg)?)?;
    ensure!(!cfg.cluster.nodes.iter().any(|n| n.witness && n.key.parse::<Key>().ok() == Some(key)), "A witness has no database, so a cluster cannot start with it. Run this on another node");
    ensure!(!clustered(data), "This node belongs to a cluster already. See 'nabasiem cluster status'");
    ensure!(super::db::file(data).exists(), "There is no database here. Run 'nabasiem init' first");
    let _only = crate::wal::only_one(data)?;
    std::fs::create_dir_all(data.join("wal"))?;
    // What is still in the log goes into the database, because the new log begins empty.
    let mut p = Pipeline::open(cfg.clone(), Default::default())?;
    while p.step()? > 0 {}
    let db = store::open(data)?;
    let size: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    ensure!(size == super::pages::PAGE as i64, "The pages of this database have {size} bytes, and a cluster needs {}", super::pages::PAGE);
    crate::sources::move_in(data, &db)?;
    #[cfg(feature = "dfir")]
    crate::dfir::bundle::move_in(data, &db)?;
    let old = segments(&data.join("wal"))?;
    // Others that begin with an empty disk must not think that they can have the log from the
    // first part on. They need the database as well.
    let n = old.last().copied().unwrap_or(1).max(place(&db)?.segment) + 1;
    let state = State { kept: Kept { term: 1, base: Some(n), ..Default::default() }, ..State::new(Some(hex::encode(rand::random::<[u8; 16]>()))) };
    let me = super::core::Member { id: super::core::Id { key, disk: state.disk }, witness: false };
    let head = Part { n, term: 1, members: vec![me], before: None, len: 0 }.head();
    let begin = Pos { segment: n, offset: 0 };
    store::meta_set(&db, "wal_pos", &serde_json::to_string(&begin)?)?;
    audit_start(&db, cfg, key)?;
    drop(p);
    let (busy, left): (i64, i64) = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    ensure!(busy == 0 && left <= 0, "Another program uses the database. Close it and try again");
    drop(db);
    std::fs::File::open(db::file(data))?.sync_all()?;
    super::disk::put(&seg_path(&data.join("wal"), n), &head)?;
    super::disk::clean(data)?;
    Label { from: begin, through: begin, ..Default::default() }.save(data)?;
    for o in old {
        std::fs::remove_file(seg_path(&data.join("wal"), o))?;
    }
    // From now on it is a cluster.
    state.save(data)?;
    // These are in the database now. Old copies would only be mistaken for the ones in use.
    for f in ["signing.key", "sources.db", "sources.db-wal", "sources.db-shm"] {
        match std::fs::remove_file(data.join(f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(format!("The cluster begins with this node and its data. Start the server here, and then on the other nodes, with an empty data folder each. They take a copy and come in by themselves. 'nabasiem cluster status' shows how far they are.\nThe key of this node is {key}."))
}
fn audit_start(db: &rusqlite::Connection, cfg: &Config, key: Key) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let names: Vec<_> = cfg.cluster.nodes.iter().map(|n| &n.name).collect();
    // Whoever was removed from the last cluster is not removed from this one.
    store::meta_set(&tx, "cluster_removed", "[]")?;
    audit::record(&tx, "-", "console", "cluster.started", json!({"first": key, "nodes": names}))?;
    Ok(tx.commit()?)
}

/// Makes a single server from this node again.
fn alone(cfg: &Config, sure: bool) -> Result<String> {
    let data = &cfg.data_dir;
    let state = State::load(data)?.context("This node belongs to no cluster")?;
    let label = Label::load(data)?.unwrap_or_default();
    ensure!(!label.copying && db::file(data).exists(), "This node has no whole copy of the database. Do this on another node");
    let _only = crate::wal::only_one(data).context("Stop the server on this node first")?;
    let key = own_key(cfg, &secret(cfg)?)?;
    let files = Files::open(data)?;
    let me = super::core::Id { key, disk: state.disk };
    let me_alone = |p: &Part| p.members.len() == 1 && p.members[0].id == me;
    let (parts, lost) = files.scan(false, label.damaged, me_alone)?;
    let end = parts.last().map_or(Pos::default(), Part::end);
    ensure!(end >= label.through, "The log of this node does not reach far enough to repair its database. Do this on another node, or bring back a backup");
    if !sure {
        return Ok(format!("This makes a single server from this node, with everything that it has: term {}, log up to {}:{}.\n\
            It is meant for the case that a majority of the nodes is lost for good, or that you do not want a cluster any more.\n\
            - Compare 'log up to' with the other nodes that are left. The one with the highest term, and then the furthest log, has the most.\n\
            - What the others took in and this node never got is lost{}.\n\
            - None of the other nodes may run any more with the old data. Otherwise there are two servers that both think they are right.\n\
            If you want that, run: nabasiem cluster alone yes\n\
            To begin a new cluster from it, run 'nabasiem cluster start' after that.", state.kept.term, end.segment, end.offset, if lost.is_some() { ". This node knows that it lacks something" } else { "" }));
    }
    if !super::disk::leaving(data) {
        files.scan(true, label.damaged, me_alone)?;
        db::repair(data, label.from, end)?;
        // From here on the database is ahead of the log. If this is interrupted, it must not be
        // repaired again.
        super::disk::set_leaving(data)?;
    }
    let c = store::open_unasked(data)?;
    let tx = c.unchecked_transaction()?;
    audit::record(&tx, "-", "console", "cluster.left", json!({"node": key, "term": state.kept.term, "log": end}))?;
    tx.commit()?;
    crate::sources::move_out(data, &c)?;
    #[cfg(feature = "dfir")]
    crate::dfir::bundle::move_out(data, &c)?;
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    drop(c);
    super::disk::leave(data)?;
    Ok("This node is a single server now. Take 'cluster' out of its settings before you start it, or run 'nabasiem cluster start' to begin a new cluster with its data.".into())
}
