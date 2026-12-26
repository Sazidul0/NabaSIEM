//! The forensic module of the server. It turns what agents hand in into a few clear
//! observations, one timeline and one package that others can check. Leave it out with
//! `--no-default-features`, or switch it off with `dfir: {enabled: false}`.
//!
//! All of it is plain code. A model sees only what is left afterwards, some hundred
//! words instead of megabytes, and can ask for a little more (see `crate::lookup`).
pub mod bundle;
pub mod deep;
pub mod file;
pub mod timeline;
pub mod web;

use crate::forensics::{self, Clue};
use crate::parse::Parsers;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::io::{BufReader, Read};
use std::path::Path;

/// Unpacked size of a picture or an examination of a machine.
pub const MAX_READ: u64 = 64 << 20;
/// Values in one picture of a machine, or in one line of an examination.
const MAX_VALUES: usize = 500_000;
/// Larger files are kept, but not taken apart.
const MAX_FILE: u64 = 128 << 20;
/// All rules together. They travel with each order.
const MAX_RULES: usize = 600 << 10;

/// What is known about something after reading it once.
#[derive(Debug, Default)]
pub struct Reading {
    pub clues: Vec<Clue>,
    /// Number and start of every program that was running.
    pub alive: Vec<(i64, i64)>,
    pub summary: Value,
}

/// Opens something that is kept packed.
pub fn unpack(path: &Path) -> Result<impl Read> {
    let mut z = zstd::stream::Decoder::new(std::fs::File::open(path)?)?;
    z.window_log_max(24)?;
    Ok(z)
}

/// Reads JSON from outside. Five bytes such as `{"":0}` take hundreds once they are read,
/// so the values are counted before. Commas inside of texts count, too, which does no harm.
pub fn json(b: &[u8]) -> Result<Value> {
    ensure!(b.iter().filter(|c| matches!(c, b',' | b'[' | b'{')).count() <= MAX_VALUES, "it holds too many values");
    Ok(serde_json::from_slice(b)?)
}
pub fn json_from(from: impl Read) -> Result<Value> {
    let mut b = Vec::new();
    from.take(MAX_READ).read_to_end(&mut b)?;
    json(&b)
}

/// `path` leads to the packed contents, whose fingerprint was checked already.
pub fn read(kind: &str, path: &Path, name: &str, parsers: &Parsers, rules: &Path) -> Result<Reading> {
    let z = unpack(path)?;
    Ok(match kind {
        "snapshot" => {
            let v = json_from(z)?;
            Reading { clues: forensics::read(&v), alive: forensics::alive(&v), summary: json!({"missing": v["missing"], "took_ms": v["took_ms"]}) }
        }
        "examination" => deep::read(BufReader::new(z.take(MAX_READ)), parsers, rules)?,
        "file" => {
            let mut b = Vec::new();
            z.take(MAX_FILE).read_to_end(&mut b)?;
            let (clues, summary) = file::look(name, &b);
            Reading { clues, summary, ..Default::default() }
        }
        _ => Reading::default(),
    })
}

/// The rules in a folder as one text, for the agents that look for them.
pub fn yara_rules(dir: &Path) -> Result<String> {
    let mut files: Vec<_> = std::fs::read_dir(dir).with_context(|| format!("reading YARA rules from {}", dir.display()))?.filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yar" || e == "yara")).collect();
    files.sort();
    let mut all = String::new();
    for f in files {
        all += &std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
        all.push('\n');
        ensure!(all.len() <= MAX_RULES, "the YARA rules in {} are larger than {} KB together. Choose those that matter to you", dir.display(), MAX_RULES >> 10);
    }
    Ok(all)
}

/// Deletes the evidence of incidents that were closed long ago. Returns how many pieces.
pub fn retire(c: &rusqlite::Connection, shelf: &Path, before: i64) -> Result<usize> {
    let old: Vec<(i64, String, String, i64)> = c
        .prepare_cached(
            "SELECT x.id,x.tenant,x.sha256,x.incident_id FROM exhibits x JOIN incidents i ON i.id=x.incident_id
             WHERE i.status='closed' AND i.updated<?1 AND json_extract(x.summary,'$.removed') IS NULL
               AND NOT EXISTS(SELECT 1 FROM lent l JOIN incidents o ON o.id=l.incident_id WHERE l.order_id=x.order_id AND (o.status='open' OR o.updated>=?1)) LIMIT 50")?
        .query_map([before], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, tenant, sha, incident) in &old {
        c.execute("UPDATE exhibits SET summary=json_set(summary,'$.removed',?2) WHERE id=?1", rusqlite::params![id, crate::model::now_ms()])?;
        // The same contents may belong to another incident, too.
        let used: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM exhibits WHERE sha256=?1 AND json_extract(summary,'$.removed') IS NULL)", [sha], |r| r.get(0))?;
        if !used {
            match std::fs::remove_file(shelf.join(format!("{sha}.zst"))) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        crate::audit::record(c, tenant, "system", "evidence.deleted", json!({"exhibit": id, "incident": incident, "sha256": sha, "reason": "dfir.keep_days"}))?;
    }
    Ok(old.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_goes_when_its_time_is_up_and_its_fingerprint_stays() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::store::open(d.path()).unwrap();
        for (id, status) in [(1, "closed"), (2, "open")] {
            c.execute("INSERT INTO incidents(id,tenant,title,status,first_seen,last_seen,created,updated) VALUES(?1,'t','x',?2,1,1,1,1)", rusqlite::params![id, status]).unwrap();
        }
        for (order, incident, sha) in [(1, 1, "aa"), (2, 1, "bb"), (3, 2, "bb")] {
            c.execute("INSERT INTO exhibits(tenant,incident_id,order_id,host,agent,kind,name,sha256,size,received) VALUES('t',?2,?1,'h','a','file','',?3,1,1)", rusqlite::params![order, incident, sha]).unwrap();
            std::fs::write(d.path().join(format!("{sha}.zst")), "x").unwrap();
        }
        assert_eq!((retire(&c, d.path(), 1000).unwrap(), retire(&c, d.path(), 1000).unwrap()), (2, 0));
        assert!(!d.path().join("aa.zst").exists() && d.path().join("bb.zst").exists());
        assert_eq!(c.query_row("SELECT COUNT(*) FROM audit WHERE what='evidence.deleted'", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        assert_eq!(c.query_row("SELECT COUNT(*) FROM exhibits", [], |r| r.get::<_, i64>(0)).unwrap(), 3);
    }
}
