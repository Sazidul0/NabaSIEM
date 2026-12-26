//! Embedded storage for a single server. Original lines are kept compressed, and
//! only searchable values are indexed. Larger sites will keep events in ClickHouse
//! behind these same functions; incidents and the audit log stay here.
use crate::model::{sha256_hex, Event};
use crate::parse::Parsers;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
-- Original lines, compressed together. This is the source of truth: a full event
-- is rebuilt by parsing its line again.
-- `senders` says whose tokens handed the lines in: [[name, number of lines], ...].
CREATE TABLE IF NOT EXISTS blocks(id INTEGER PRIMARY KEY AUTOINCREMENT, tid INTEGER NOT NULL, received INTEGER NOT NULL, data BLOB NOT NULL,
  senders TEXT NOT NULL DEFAULT '[]');
CREATE INDEX IF NOT EXISTS bl_time ON blocks(received);
-- Or a search of a small tenant walks through the blocks of a large one.
CREATE INDEX IF NOT EXISTS bl_tid ON blocks(tid, id);
-- Only what searches need.
CREATE TABLE IF NOT EXISTS events(
  block INTEGER NOT NULL, idx INTEGER NOT NULL, tid INTEGER NOT NULL, time INTEGER NOT NULL, class_uid INTEGER NOT NULL,
  outcome TEXT, host TEXT, src_ip TEXT, dst_ip TEXT, pid INTEGER, PRIMARY KEY(block, idx)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ev_time ON events(tid, time);
CREATE INDEX IF NOT EXISTS ev_host ON events(tid, host, time, class_uid) WHERE host IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_src ON events(tid, src_ip, time, class_uid) WHERE src_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_dst ON events(tid, dst_ip, time, class_uid) WHERE dst_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_pid ON events(tid, host, pid, time) WHERE pid IS NOT NULL;
-- Which words a block holds, so a search opens only blocks that can match.
CREATE TABLE IF NOT EXISTS filters(block INTEGER PRIMARY KEY, tid INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, data BLOB NOT NULL);
-- One row per program start. A number is reused later, so the time belongs to the key.
CREATE TABLE IF NOT EXISTS procs(tid INTEGER NOT NULL, host TEXT NOT NULL, pid INTEGER NOT NULL, start INTEGER NOT NULL, block INTEGER NOT NULL,
  idx INTEGER NOT NULL, ppid INTEGER, image TEXT, PRIMARY KEY(tid, host, pid, start, block, idx)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS pr_parent ON procs(tid, host, ppid, start) WHERE ppid IS NOT NULL;
CREATE INDEX IF NOT EXISTS pr_block ON procs(block);
-- Where a user, program, file or domain was seen, and when first. Updated at most hourly.
CREATE TABLE IF NOT EXISTS sightings(tid INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT NOT NULL,
  first INTEGER NOT NULL, last INTEGER NOT NULL, hours INTEGER NOT NULL, PRIMARY KEY(tid, kind, value, host)) WITHOUT ROWID;
-- The latest description of each machine, in parts.
CREATE TABLE IF NOT EXISTS inventory(tid INTEGER NOT NULL, host TEXT NOT NULL, part TEXT NOT NULL, time INTEGER NOT NULL, data TEXT NOT NULL,
  PRIMARY KEY(tid, host, part)) WITHOUT ROWID;
-- Lines that back an alert outlive the retention period.
CREATE TABLE IF NOT EXISTS pinned(block INTEGER NOT NULL, idx INTEGER NOT NULL, PRIMARY KEY(block, idx)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS evidence(block INTEGER NOT NULL, idx INTEGER NOT NULL, tid INTEGER NOT NULL, received INTEGER NOT NULL, raw TEXT NOT NULL,
  sender TEXT NOT NULL DEFAULT '', PRIMARY KEY(block, idx)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS daily(tid INTEGER NOT NULL, day INTEGER NOT NULL, events INTEGER NOT NULL, PRIMARY KEY(tid, day)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL,
  merged_into INTEGER, score INTEGER NOT NULL DEFAULT 0, score_parts TEXT NOT NULL DEFAULT '{}',
  final_score INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL,
  rescore_at INTEGER, disposition TEXT, closed_by TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS inc_queue ON incidents(tenant, status, score);
CREATE INDEX IF NOT EXISTS inc_rescore ON incidents(rescore_at) WHERE rescore_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL REFERENCES incidents(id),
  rule_id TEXT NOT NULL, title TEXT NOT NULL, author TEXT NOT NULL, level TEXT NOT NULL, tags TEXT NOT NULL,
  dedupe_key TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL,
  entities TEXT NOT NULL, evidence TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS al_dedupe ON alerts(tenant, dedupe_key, last_seen);
CREATE INDEX IF NOT EXISTS al_inc ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS al_new ON alerts(tenant, created);
CREATE INDEX IF NOT EXISTS al_rule ON alerts(tenant, rule_id, created);
CREATE INDEX IF NOT EXISTS al_seen ON alerts(tenant, rule_id, incident_id, created);
CREATE TABLE IF NOT EXISTS incident_entities(
  incident_id INTEGER NOT NULL, tenant TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  last_seen INTEGER NOT NULL, linking INTEGER NOT NULL, PRIMARY KEY(incident_id, kind, value)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ie_lookup ON incident_entities(tenant, kind, value, last_seen);
CREATE TABLE IF NOT EXISTS entity_peers(
  tenant TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, peer TEXT NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY(tenant, kind, value, peer)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS related(a INTEGER NOT NULL, b INTEGER NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(a, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL, brief_hash TEXT NOT NULL,
  mode TEXT NOT NULL, model TEXT NOT NULL, verdict TEXT NOT NULL, problems TEXT NOT NULL, brief TEXT NOT NULL,
  raw_output TEXT NOT NULL, in_tokens INTEGER NOT NULL, out_tokens INTEGER NOT NULL, ms INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS vd_inc ON verdicts(incident_id, id);
CREATE INDEX IF NOT EXISTS vd_day ON verdicts(tenant, created);
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL, action TEXT NOT NULL,
  kind TEXT NOT NULL, target TEXT NOT NULL, impact TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL,
  requested_by TEXT NOT NULL, requested_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, approvals TEXT NOT NULL DEFAULT '[]',
  step TEXT NOT NULL DEFAULT '', hosts TEXT NOT NULL DEFAULT '[]', args TEXT NOT NULL DEFAULT '{}', minutes INTEGER NOT NULL DEFAULT 0,
  by_hand INTEGER NOT NULL DEFAULT 0, result TEXT, done_at INTEGER);
CREATE INDEX IF NOT EXISTS ac_inc ON actions(incident_id);
-- What one agent was told to do for an action. Numbers are never used twice, even after a restore from backup.
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, action_id INTEGER NOT NULL, incident_id INTEGER NOT NULL, agent TEXT NOT NULL, host TEXT NOT NULL,
  verb TEXT NOT NULL, args TEXT NOT NULL, minutes INTEGER NOT NULL, undo_of INTEGER, state TEXT NOT NULL, text TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, expires INTEGER NOT NULL, finished INTEGER);
CREATE INDEX IF NOT EXISTS or_open ON orders(tenant, agent, host) WHERE state='open';
CREATE INDEX IF NOT EXISTS or_action ON orders(action_id);
CREATE INDEX IF NOT EXISTS or_inc ON orders(incident_id, host);
CREATE INDEX IF NOT EXISTS or_host ON orders(host, state);
-- Agents that ask for orders, and what their settings allow.
CREATE TABLE IF NOT EXISTS responders(tenant TEXT NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL, verbs TEXT NOT NULL, problems TEXT NOT NULL,
  seen INTEGER NOT NULL, PRIMARY KEY(tenant, host, name)) WITHOUT ROWID;
-- What agents handed in. The contents are files named by their fingerprint.
CREATE TABLE IF NOT EXISTS exhibits(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL, order_id INTEGER NOT NULL UNIQUE, host TEXT NOT NULL, agent TEXT NOT NULL,
  kind TEXT NOT NULL, name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, received INTEGER NOT NULL, clues TEXT NOT NULL DEFAULT '[]',
  alive TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS ex_inc ON exhibits(incident_id, id);
-- A picture that is fresh enough also counts for another incident on the same machine.
CREATE TABLE IF NOT EXISTS lent(incident_id INTEGER NOT NULL, order_id INTEGER NOT NULL, PRIMARY KEY(incident_id, order_id)) WITHOUT ROWID;
CREATE VIEW IF NOT EXISTS evidence_of AS SELECT id,tenant,incident_id,host,agent,kind,name,sha256,size,received,clues,alive,summary FROM exhibits
  UNION ALL SELECT x.id,x.tenant,l.incident_id,x.host,x.agent,x.kind,x.name,x.sha256,x.size,x.received,x.clues,x.alive,x.summary FROM lent l JOIN exhibits x ON x.order_id=l.order_id;
-- Steps of a response plan that people do themselves.
CREATE TABLE IF NOT EXISTS steps(incident_id INTEGER NOT NULL, key TEXT NOT NULL, state TEXT NOT NULL, actor TEXT NOT NULL, time INTEGER NOT NULL, note TEXT NOT NULL,
  PRIMARY KEY(incident_id, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS studies(
  id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, incident_id INTEGER NOT NULL, state TEXT NOT NULL, facts TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '{}', problems TEXT NOT NULL DEFAULT '[]', in_tokens INTEGER NOT NULL DEFAULT 0,
  out_tokens INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0, asked_by TEXT NOT NULL, created INTEGER NOT NULL, finished INTEGER);
CREATE INDEX IF NOT EXISTS st_inc ON studies(incident_id, id);
CREATE INDEX IF NOT EXISTS st_due ON studies(id) WHERE state='waiting';
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY, time INTEGER NOT NULL, tenant TEXT NOT NULL, actor TEXT NOT NULL,
  what TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS au_what ON audit(tenant, what, time);
CREATE INDEX IF NOT EXISTS au_seq ON audit(tenant, seq);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER, UNIQUE(tenant, name));
CREATE TABLE IF NOT EXISTS agents(tenant TEXT NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL, first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, state TEXT NOT NULL, report TEXT NOT NULL, PRIMARY KEY(tenant, name, host)) WITHOUT ROWID;
-- Incidents that people were told about, with the score they had (-1 = also that it is over).
CREATE TABLE IF NOT EXISTS told_to(receiver TEXT NOT NULL, incident INTEGER NOT NULL, score INTEGER NOT NULL, ticket TEXT, PRIMARY KEY(receiver, incident)) WITHOUT ROWID;
-- What others said about a file or an address.
CREATE TABLE IF NOT EXISTS reputation(value TEXT NOT NULL, service TEXT NOT NULL, time INTEGER NOT NULL, level TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(value, service)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS token_use(tenant TEXT NOT NULL, name TEXT NOT NULL, last INTEGER NOT NULL, PRIMARY KEY(tenant, name)) WITHOUT ROWID;
-- Whoever sends events without being an agent: other programs with a token, and syslog.
-- `first` is when it began to send without a long pause, `quiet` that its silence was reported.
CREATE TABLE IF NOT EXISTS senders(tenant TEXT NOT NULL, name TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
  quiet INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant, name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches(tenant TEXT NOT NULL, sender TEXT NOT NULL, batch_id TEXT NOT NULL, received INTEGER NOT NULL,
  PRIMARY KEY(tenant, sender, batch_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ba_time ON batches(received);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
"#;

pub const VERSION: i64 = 7;
const UPGRADE_3: &str = "ALTER TABLE actions ADD COLUMN step TEXT NOT NULL DEFAULT '';
ALTER TABLE actions ADD COLUMN hosts TEXT NOT NULL DEFAULT '[]';
ALTER TABLE actions ADD COLUMN args TEXT NOT NULL DEFAULT '{}';
ALTER TABLE actions ADD COLUMN minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN by_hand INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN result TEXT;
ALTER TABLE actions ADD COLUMN done_at INTEGER;
UPDATE actions SET step=action||':'||target;
UPDATE actions SET by_hand=1 WHERE status='approved';";
const UPGRADE_4: &str = "ALTER TABLE exhibits ADD COLUMN summary TEXT NOT NULL DEFAULT '{}'";
const UPGRADE_5: &str = "ALTER TABLE blocks ADD COLUMN senders TEXT NOT NULL DEFAULT '[]';
ALTER TABLE evidence ADD COLUMN sender TEXT NOT NULL DEFAULT ''";
/// Before version 7 only one place could be told.
const UPGRADE_7: &str = "CREATE TABLE IF NOT EXISTS told(incident INTEGER PRIMARY KEY, score INTEGER NOT NULL);
CREATE TABLE told_to(receiver TEXT NOT NULL, incident INTEGER NOT NULL, score INTEGER NOT NULL, ticket TEXT, PRIMARY KEY(receiver, incident)) WITHOUT ROWID;
INSERT INTO told_to SELECT '',incident,score,NULL FROM told;
DROP TABLE told";
/// Lines per compressed block. Bigger saves disk, smaller makes one lookup faster.
pub const BLOCK_LINES: usize = 1000;

fn connect(data_dir: &Path, cache_kib: i64) -> Result<Connection> {
    let c = Connection::open(data_dir.join("nabasiem.db"))?;
    c.busy_timeout(std::time::Duration::from_secs(15))?;
    c.pragma_update(None, "cache_size", -cache_kib)?;
    c.pragma_update(None, "foreign_keys", "ON")?;
    c.set_prepared_statement_cache_capacity(64);
    Ok(c)
}

pub fn open(data_dir: &Path) -> Result<Connection> {
    crate::cluster::may_write(data_dir)?;
    open_unasked(data_dir)
}
/// Logs hold personal data and secrets. Only the service account may read them.
pub fn private(data_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(data_dir)?;
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(data_dir)?;
    Ok(())
}
/// The same for whoever knows that nobody else writes.
pub(crate) fn open_unasked(data_dir: &Path) -> Result<Connection> {
    private(data_dir)?;
    let c = connect(data_dir, 32_000)?;
    let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tables: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
    if tables == 0 {
        c.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    } else if (2..VERSION).contains(&version) {
        // All steps or none, so that a power cut cannot leave half an upgrade behind.
        let tx = c.unchecked_transaction()?;
        if version == 2 {
            // Older blocks have no word filter, so searches simply open them.
            tx.execute_batch("ALTER TABLE events ADD COLUMN pid INTEGER")?;
        }
        // Before version 4 there was no evidence to upgrade.
        match version {
            2 | 3 => tx.execute_batch(UPGRADE_3)?,
            4 => tx.execute_batch(UPGRADE_4)?,
            _ => {}
        }
        if version < 6 {
            tx.execute_batch(UPGRADE_5)?;
            bind_agents(&tx)?;
        }
        tx.execute_batch(UPGRADE_7)?;
        tx.pragma_update(None, "user_version", VERSION)?;
        tx.commit()?;
    } else if version != VERSION {
        bail!("the database in {} was made by a different preview version (format {version}, this build needs {VERSION})", data_dir.display());
    }
    c.pragma_update(None, "journal_mode", "WAL")?;
    // FULL, because the ingest checkpoint and approvals must survive power loss.
    c.pragma_update(None, "synchronous", "FULL")?;
    // Copy the journal into the main file every 64 MB instead of every 4 MB. The
    // same index pages change again and again, so this writes far less to disk.
    c.pragma_update(None, "wal_autocheckpoint", 16_000)?;
    c.pragma_update(None, "journal_size_limit", 80 << 20)?;
    if crate::cluster::clustered(data_dir) {
        // Safe is what a majority has in its log, and not what is on this disk. And only the
        // node may copy the journal into the main file, after everybody has it.
        c.pragma_update(None, "synchronous", "NORMAL")?;
        c.pragma_update(None, "wal_autocheckpoint", 0)?;
        c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    }
    c.execute_batch(SCHEMA)?;
    c.execute_batch(crate::signin::SCHEMA)?;
    c.execute_batch(crate::fleet::SCHEMA)?;
    c.execute_batch(crate::work::SCHEMA)?;
    c.execute_batch(crate::charts::SCHEMA)?;
    if version != VERSION {
        c.pragma_update(None, "user_version", VERSION)?;
    }
    Ok(c)
}

/// Before version 6 agents used the same kind of token as any other sender. Those that
/// spoke only for the machine they are named after become its agent's token. The others
/// have to be replaced by hand, because one token for many machines proves nothing.
fn bind_agents(c: &Connection) -> Result<()> {
    let used: Vec<(String, String, String)> = c
        .prepare("SELECT t.tenant,t.name,a.host FROM tokens t JOIN agents a ON a.tenant=t.tenant AND a.name=t.name WHERE t.role='ingest'")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut own: BTreeMap<(&str, &str), bool> = BTreeMap::new();
    for (tenant, name, host) in &used {
        *own.entry((tenant, name)).or_insert(true) &= belongs(name, host);
    }
    for ((tenant, name), own) in own {
        if own {
            c.execute("UPDATE tokens SET role='agent' WHERE tenant=?1 AND name=?2", [tenant, name])?;
        } else {
            eprintln!("The token '{name}' of '{tenant}' serves several machines. Give each its own: nabasiem token add {tenant} <machine> agent");
        }
    }
    Ok(())
}

/// For commands that only show something. On a node of a cluster nothing may change the database
/// from the side.
pub fn look(data_dir: &Path) -> Result<Connection> {
    if crate::cluster::clustered(data_dir) { open_reader(data_dir) } else { open(data_dir) }
}
/// A connection that cannot change anything. Readers never wait for the writer.
pub fn open_reader(data_dir: &Path) -> Result<Connection> {
    let c = connect(data_dir, 4_000)?;
    c.pragma_update(None, "query_only", "ON")?;
    if crate::cluster::clustered(data_dir) {
        c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    }
    Ok(c)
}

pub fn meta_get(c: &Connection, key: &str) -> Result<Option<String>> {
    Ok(c.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).optional()?)
}
pub fn meta_set(c: &Connection, key: &str, value: &str) -> Result<()> {
    c.prepare_cached("INSERT INTO meta VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2")?.execute([key, value])?;
    Ok(())
}

pub fn tenant_id(c: &Connection, name: &str) -> Result<Option<i64>> {
    Ok(c.prepare_cached("SELECT id FROM tenants WHERE name=?1")?.query_row([name], |r| r.get(0)).optional()?)
}
pub fn ensure_tenant(c: &Connection, name: &str) -> Result<i64> {
    if let Some(id) = tenant_id(c, name)? {
        return Ok(id);
    }
    c.execute("INSERT INTO tenants(name) VALUES(?1)", [name])?;
    Ok(c.last_insert_rowid())
}

/// The first block number that has never been used, even by deleted blocks.
/// Someone else was writing for too long. Trying again later is safe, because nothing was changed.
pub fn is_busy(e: &anyhow::Error) -> bool {
    e.chain().any(|c| matches!(c.downcast_ref(), Some(rusqlite::Error::SqliteFailure(f, _)) if matches!(f.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)))
}

/// For work that comes round again by itself. A busy database is no reason to end the server.
pub fn patient<T>(what: &str, r: Result<T>) -> Result<Option<T>> {
    match r {
        Err(e) if is_busy(&e) => {
            eprintln!("{what} waits, because the database is busy");
            Ok(None)
        }
        r => r.map(Some),
    }
}

pub fn next_block(c: &Connection) -> Result<i64> {
    let last: Option<i64> = c.query_row("SELECT seq FROM sqlite_sequence WHERE name='blocks'", [], |r| r.get(0)).optional()?;
    Ok(last.unwrap_or(0) + 1)
}

pub type Line = (i64, String);

pub fn pack(lines: &[Line]) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(lines.iter().map(|l| l.1.len() + 12).sum());
    for (received, l) in lines {
        b.extend_from_slice(&received.to_le_bytes());
        b.extend_from_slice(&(l.len() as u32).to_le_bytes());
        b.extend_from_slice(l.as_bytes());
    }
    Ok(zstd::bulk::compress(&b, 3)?)
}

pub fn open_block(data: &[u8]) -> Result<Vec<u8>> {
    zstd::stream::decode_all(data).context("decompressing a block")
}
/// The lines of an opened block, without copying them.
pub fn lines(mut b: &[u8]) -> impl Iterator<Item = Result<(i64, std::borrow::Cow<'_, str>)>> {
    std::iter::from_fn(move || {
        if b.is_empty() {
            return None;
        }
        let mut next = || {
            let (time, rest) = b.split_first_chunk::<8>()?;
            let (n, rest) = rest.split_first_chunk::<4>()?;
            let (text, rest) = rest.split_at_checked(u32::from_le_bytes(*n) as usize)?;
            b = rest;
            Some((i64::from_le_bytes(*time), String::from_utf8_lossy(text)))
        };
        let line = next();
        if line.is_none() {
            b = &[];
        }
        Some(line.context("damaged block"))
    })
}
pub fn unpack(data: &[u8]) -> Result<Vec<Line>> {
    lines(&open_block(data)?).map(|l| l.map(|(t, s)| (t, s.into_owned()))).collect()
}

/// Whose tokens handed in the lines of a block, in their order.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Senders(Vec<(String, usize)>);
impl Senders {
    pub fn add(&mut self, name: &str, lines: usize) {
        match self.0.last_mut() {
            _ if lines == 0 => {}
            Some(l) if l.0 == name => l.1 += lines,
            _ => self.0.push((name.into(), lines)),
        }
    }
    pub fn of(&self, mut line: usize) -> Option<&str> {
        self.0.iter().find(|(_, n)| line < *n || { line -= n; false }).map(|(name, _)| name.as_str())
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|x| x.0.as_str())
    }
    /// Cuts off the first lines, like `Vec::split_off` keeps them here and returns the rest.
    pub fn split_off(&mut self, at: usize) -> Self {
        let (mut first, mut rest) = (Self::default(), Self::default());
        for (name, n) in &self.0 {
            let here = (*n).min(at - first.0.iter().map(|x| x.1).sum::<usize>());
            first.add(name, here);
            rest.add(name, n - here);
        }
        *self = first;
        rest
    }
}

pub fn insert_event(c: &Connection, tid: i64, block: i64, idx: usize, e: &Event) -> Result<()> {
    let host = e.host.as_ref().map(|h| h.to_lowercase());
    c.prepare_cached("INSERT INTO events VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?
        .execute(params![block, idx as i64, tid, e.time, e.class_uid, e.outcome, host, e.src_ip, e.dst_ip, e.pid])?;
    if let (true, Some(h), Some(pid)) = (e.starts_process(), &host, e.pid) {
        // A process cannot be its own parent. Some sources repeat the number when they do not know.
        let ppid = e.ppid.filter(|p| *p != pid);
        c.prepare_cached("INSERT OR IGNORE INTO procs VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?
            .execute(params![tid, h, pid, e.time, block, idx as i64, ppid, e.process])?;
    }
    Ok(())
}

/// Remembers where things were seen. Writes each fact at most once an hour, which
/// keeps this cheap however busy a machine is.
#[derive(Default)]
pub struct Sightings(std::collections::HashMap<u64, i64>);

impl Sightings {
    const REMEMBER: usize = 200_000;
    const HOUR: i64 = 3_600_000;

    pub fn note(&mut self, c: &Connection, tid: i64, e: &Event) -> Result<()> {
        // A sensor in the network knows only the address of a machine.
        let Some(host) = e.host.as_ref().or(e.src_ip.as_ref()) else { return Ok(()) };
        let program = e.process.as_deref().filter(|_| e.starts_process());
        let known = |k: &'static str, v: Option<&str>| v.filter(|v| !v.is_empty() && v.len() <= 1024).map(|v| (k, v.to_lowercase()));
        for (kind, value) in [known("user", e.user.as_deref()), known("program", program), known("hash", e.hash.as_deref()), known("domain", e.domain.as_deref())].into_iter().flatten() {
            let host = host.to_lowercase();
            let key = crate::filter::hash(&format!("{tid}\0{kind}\0{value}\0{host}"));
            let hour = e.time.div_euclid(Self::HOUR);
            if self.0.get(&key) == Some(&hour) {
                continue;
            }
            if self.0.len() >= Self::REMEMBER {
                self.0.clear();
            }
            self.0.insert(key, hour);
            c.prepare_cached(
                "INSERT INTO sightings VALUES(?1,?2,?3,?4,?5,?5,1) ON CONFLICT DO UPDATE SET
                   hours=hours+(last/3600000<>?5/3600000), first=MIN(first,?5), last=MAX(last,?5)")?
                .execute(params![tid, kind, value, host, e.time])?;
        }
        Ok(())
    }
}

/// Forgets what was not seen since then, in small steps. Looking for it means reading the
/// whole table, so that happens before anything is locked.
pub fn forget(c: &mut Connection, before: i64) -> Result<bool> {
    const STEP: usize = 5_000;
    let mut more = false;
    for (table, key, time) in [("sightings", "tid,kind,value,host", "last"), ("entity_peers", "tenant,kind,value,peer", "last_seen")] {
        let old: Vec<[rusqlite::types::Value; 4]> = c
            .prepare_cached(&format!("SELECT {key} FROM {table} WHERE {time}<?1 LIMIT {STEP}"))?
            .query_map([before], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))?
            .collect::<rusqlite::Result<_>>()?;
        more |= old.len() == STEP;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for k in old {
            tx.prepare_cached(&format!("DELETE FROM {table} WHERE ({key})=(?1,?2,?3,?4) AND {time}<?5"))?.execute(params![k[0], k[1], k[2], k[3], before])?;
        }
        tx.commit()?;
    }
    Ok(more)
}

/// Gives free pages at the end of the file back to the disk, about 16 MB at a time.
pub fn shrink(c: &Connection) -> Result<()> {
    // Each row that is read frees one page.
    let mut st = c.prepare("PRAGMA incremental_vacuum(4000)")?;
    let mut rows = st.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

pub fn save_inventory(c: &Connection, tid: i64, e: &Event) -> Result<()> {
    let (Some(host), Some(part), Some(data)) = (&e.host, e.fields.get("part").and_then(|v| v.as_str()), e.fields.get("data")) else { return Ok(()) };
    // A long list comes in pieces: "packages", "packages 2". When it got shorter, the last ones are out of date.
    c.prepare_cached("DELETE FROM inventory WHERE tid=?1 AND host=?2 AND part>?3||' ' AND part<?3||'!' AND time<?4")?.execute(params![tid, host.to_lowercase(), part, e.time])?;
    c.prepare_cached("INSERT INTO inventory VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO UPDATE SET time=?4,data=?5 WHERE time<=?4")?
        .execute(params![tid, host.to_lowercase(), part, e.time, data.to_string()])?;
    Ok(())
}

/// The first bytes of a text, without cutting a character in half.
pub fn cut(s: &str, max: usize) -> &str {
    let mut n = max.min(s.len());
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

pub fn split_id(id: &str) -> Option<(i64, usize)> {
    let (b, i) = id.split_once('-')?;
    Some((b.parse().ok()?, i.parse().ok()?))
}

/// Full events in time order. IDs from another tenant are ignored.
pub fn events_by_id(c: &Connection, parsers: &Parsers, tenant: &str, ids: &[String]) -> Result<Vec<Event>> {
    let Some(tid) = tenant_id(c, tenant)? else { return Ok(vec![]) };
    let mut wanted: BTreeMap<i64, BTreeSet<usize>> = BTreeMap::new();
    for (b, i) in ids.iter().filter_map(|i| split_id(i)) {
        wanted.entry(b).or_default().insert(i);
    }
    let mut out = Vec::new();
    for (block, idxs) in wanted {
        let data: Option<(Vec<u8>, String)> = c
            .prepare_cached("SELECT data,senders FROM blocks WHERE id=?1 AND tid=?2")?
            .query_row([block, tid], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        // A damaged block costs its lines, not the whole incident. Some may be kept as evidence.
        let lines = data.and_then(|(d, s)| Some((unpack(&d).ok()?, serde_json::from_str::<Senders>(&s).unwrap_or_default())));
        for i in idxs {
            let line = match &lines {
                Some((l, from)) => l.get(i).cloned().map(|(t, raw)| (t, raw, from.of(i).unwrap_or("").to_string())),
                None => c
                    .prepare_cached("SELECT received,raw,sender FROM evidence WHERE block=?1 AND idx=?2 AND tid=?3")?
                    .query_row(params![block, i as i64, tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .optional()?,
            };
            if let Some((received, raw, sender)) = line {
                let e = parsers.parse(tenant, format!("{block}-{i}"), received, &raw);
                out.push(Event { sender: Some(sender).filter(|s| !s.is_empty()), ..e });
            }
        }
    }
    out.sort_by_key(|e| e.time);
    Ok(out)
}

/// Keeps a line that backs an alert, whatever the retention period.
pub fn pin(c: &Connection, ids: &[String]) -> Result<()> {
    let mut st = c.prepare_cached("INSERT OR IGNORE INTO pinned VALUES(?1,?2)")?;
    for (b, i) in ids.iter().filter_map(|i| split_id(i)) {
        st.execute([b, i as i64])?;
    }
    Ok(())
}

/// Deletes a few expired blocks. Small steps, so writers never wait long.
pub fn retire(c: &Connection, before: i64, max_blocks: i64) -> Result<usize> {
    let old: Vec<(i64, i64)> = c
        .prepare_cached("SELECT id,tid FROM blocks WHERE received<?1 ORDER BY received LIMIT ?2")?
        .query_map([before, max_blocks], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, tid) in &old {
        let keep: Vec<i64> = c.prepare_cached("SELECT idx FROM pinned WHERE block=?1")?.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        if !keep.is_empty() {
            let (data, from): (Vec<u8>, String) = c.query_row("SELECT data,senders FROM blocks WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let (lines, from): (_, Senders) = (unpack(&data).unwrap_or_default(), serde_json::from_str(&from).unwrap_or_default());
            for i in keep {
                if let Some((received, raw)) = lines.get(i as usize) {
                    c.prepare_cached("INSERT OR IGNORE INTO evidence VALUES(?1,?2,?3,?4,?5,?6)")?.execute(params![id, i, tid, received, raw, from.of(i as usize).unwrap_or("")])?;
                }
            }
        }
        c.prepare_cached("DELETE FROM events WHERE block=?1")?.execute([id])?;
        c.prepare_cached("DELETE FROM filters WHERE block=?1")?.execute([id])?;
        c.prepare_cached("DELETE FROM procs WHERE block=?1")?.execute([id])?;
        c.prepare_cached("DELETE FROM blocks WHERE id=?1")?.execute([id])?;
    }
    Ok(old.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Can only send log lines, about any machine. For log forwarders and scripts.
    Ingest,
    /// Speaks for the one machine it is named after, and takes orders for it.
    Agent,
    /// Can only ask how the server is, for monitoring programs.
    Monitor,
    /// Can only fetch the list of blocked addresses and names.
    Firewall,
    /// Can read, close incidents and request actions.
    Analyst,
    /// Can also approve or deny actions.
    Approver,
}
impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ingest" => Self::Ingest,
            "agent" => Self::Agent,
            "monitor" => Self::Monitor,
            "firewall" => Self::Firewall,
            "analyst" => Self::Analyst,
            "approver" => Self::Approver,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Agent => "agent",
            Self::Monitor => "monitor",
            Self::Firewall => "firewall",
            Self::Analyst => "analyst",
            Self::Approver => "approver",
        }
    }
    /// How long a token lasts unless something else is asked for.
    pub fn usual_days(self) -> i64 {
        if self.person() { 90 } else { 365 }
    }
    pub fn sends(self) -> bool {
        matches!(self, Self::Ingest | Self::Agent)
    }
    /// Belongs to a person. All others sit on machines.
    pub fn person(self) -> bool {
        matches!(self, Self::Analyst | Self::Approver)
    }
}

/// Root may give commands, too. A file made that way goes to the owner of the data folder,
/// because the server runs as that one and has to read it.
pub fn hand_over(f: &std::fs::File, data_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (mine, owner) = (f.metadata()?, std::fs::metadata(data_dir)?);
        if mine.uid() != owner.uid() {
            rustix::fs::fchown(f, Some(rustix::fs::Uid::from_raw(owner.uid())), Some(rustix::fs::Gid::from_raw(owner.gid())))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (f, data_dir);
    Ok(())
}

/// Whether a token was made for this machine. Every sender can claim any name, so without
/// this, one stolen token could speak for all machines and take their orders.
pub fn belongs(token: &str, host: &str) -> bool {
    let t = token.to_lowercase();
    same_host(t.strip_prefix("agent-").unwrap_or(&t), host)
}
/// Every machine that sent something and is still remembered.
pub fn hosts(c: &Connection) -> Result<Vec<String>> {
    Ok(c.prepare("SELECT DISTINCT host FROM inventory UNION SELECT DISTINCT host FROM agents UNION SELECT DISTINCT host FROM events WHERE host IS NOT NULL")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}
/// Whether two names can mean one machine: web01 and web01.example.com.
pub fn same_host(a: &str, b: &str) -> bool {
    let (t, h) = (a.to_lowercase(), b.to_lowercase());
    let first = |s: &str| s.split('.').next().unwrap_or("").to_string();
    // One of them may be the short form. Two different long names are two machines.
    !t.is_empty() && (t == h || (t.contains('.') != h.contains('.') && first(&t) == first(&h) && !h.chars().all(|c| c.is_ascii_digit() || c == '.')))
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub tenant: String,
    pub name: String,
    pub role: Role,
    pub expires: i64,
}

/// These appear in the audit log as actors, so nobody may borrow them.
const RESERVED: &[&str] = &["system", "rules", "local", "syslog", "rejected", "ai", "model", "console", "unknown"];

const DAY_MS: i64 = 86_400_000;
fn check_days(days: i64) -> Result<()> {
    if !(1..=3650).contains(&days) {
        bail!("a token must last between 1 and 3650 days");
    }
    Ok(())
}

/// Creates a token and returns it once. Only its hash is stored. Names are unique
/// because approvals and retry detection both rely on them.
pub fn is_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
}
pub fn is_reserved(name: &str) -> bool {
    RESERVED.contains(&name.to_lowercase().as_str())
}
pub fn create_token(c: &Connection, tenant: &str, name: &str, role: Role, days: i64) -> Result<String> {
    if !is_name(tenant) || !is_name(name) {
        bail!("names may use letters, digits and - _ . @, up to 64 characters");
    }
    if is_reserved(name) {
        bail!("'{name}' is reserved");
    }
    check_days(days)?;
    let used: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 COLLATE NOCASE)", [tenant, name], |r| r.get(0))?;
    if used {
        bail!("'{name}' already exists in '{tenant}'. For a new token with the same name use 'nabasiem token renew {tenant} {name}'. For someone or something else pick another name, so the audit log stays clear");
    }
    let (token, now) = (new_secret(), crate::model::now_ms());
    c.execute(
        "INSERT INTO tokens VALUES(?1,?2,?3,?4,?5,?6,NULL)",
        params![sha256_hex(&[&token]), tenant, name, role.as_str(), now, now + days * DAY_MS],
    )?;
    Ok(token)
}

pub(crate) fn new_secret() -> String {
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
    format!("naba_{}", hex::encode(b))
}

/// A new secret for the same name and role. The old one ends. Without this, a machine
/// whose token ran out could never again have one with its own name.
pub fn renew_token(c: &Connection, tenant: &str, name: &str, days: Option<i64>) -> Result<Option<(String, Role)>> {
    let role: Option<String> = c.query_row("SELECT role FROM tokens WHERE tenant=?1 AND name=?2", [tenant, name], |r| r.get(0)).optional()?;
    let Some(role) = role.as_deref().and_then(Role::parse) else { return Ok(None) };
    let days = days.unwrap_or(role.usual_days());
    check_days(days)?;
    let (token, now) = (new_secret(), crate::model::now_ms());
    c.execute("UPDATE tokens SET hash=?3,created=?4,expires=?5,revoked=NULL WHERE tenant=?1 AND name=?2",
        params![tenant, name, sha256_hex(&[&token]), now, now + days * DAY_MS])?;
    Ok(Some((token, role)))
}

/// Finds a live token by its hash. Expired and revoked ones do not count.
pub fn identify(c: &Connection, hash: &str) -> Result<Option<Identity>> {
    let row: Option<(String, String, String, i64)> = c
        .prepare_cached("SELECT tenant,name,role,expires FROM tokens WHERE hash=?1 AND revoked IS NULL AND expires>?2")?
        .query_row(params![hash, crate::model::now_ms()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?;
    Ok(row.and_then(|(tenant, name, role, expires)| Some(Identity { tenant, name, role: Role::parse(&role)?, expires })))
}

pub fn revoke_token(c: &Connection, tenant: &str, name: &str) -> Result<bool> {
    Ok(c.execute("UPDATE tokens SET revoked=?3 WHERE tenant=?1 AND name=?2 AND revoked IS NULL", params![tenant, name, crate::model::now_ms()])? > 0)
}

pub struct TokenInfo {
    pub tenant: String,
    pub name: String,
    pub role: String,
    pub created: i64,
    pub expires: i64,
    pub revoked: bool,
    pub used: Option<i64>,
}
pub fn list_tokens(c: &Connection) -> Result<Vec<TokenInfo>> {
    Ok(c.prepare("SELECT tenant,name,role,created,expires,revoked IS NOT NULL,(SELECT last FROM token_use u WHERE u.tenant=tokens.tenant AND u.name=tokens.name) FROM tokens ORDER BY tenant,name")?
        .query_map([], |r| Ok(TokenInfo { tenant: r.get(0)?, name: r.get(1)?, role: r.get(2)?, created: r.get(3)?, expires: r.get(4)?, revoked: r.get(5)?, used: r.get(6)? }))?
        .collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_takes_orders_only_for_the_machine_it_is_named_after() {
        for (token, host) in [("web01", "WEB01"), ("web01", "web01.example.com"), ("web01.example.com", "web01"), ("agent-web01", "web01"), ("web01.example.com", "web01.example.com"), ("10.0.0.5", "10.0.0.5")] {
            assert!(belongs(token, host), "{token} {host}");
        }
        for (token, host) in [("web01", "dc01"), ("web01", "web011"), ("web01.a.com", "web01.b.com"), ("sender", "web01"), ("", ""), ("agent-", ""), ("", ".x"), ("10", "10.0.0.5")] {
            assert!(!belongs(token, host), "{token} {host}");
        }
    }
}
