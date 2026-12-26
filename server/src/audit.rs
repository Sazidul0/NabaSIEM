//! Append-only record of who did what. Each row carries a hash of the row before
//! it, so an edit or deletion in the middle is detectable. Someone who can rewrite
//! the whole file can still rebuild the chain, so copy the latest hash off the
//! server regularly.
use crate::model::{now_ms, sha256_hex};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

fn digest(seq: i64, time: i64, tenant: &str, actor: &str, what: &str, detail: &str, prev: &str) -> String {
    sha256_hex(&[&seq.to_string(), &time.to_string(), tenant, actor, what, detail, prev])
}

pub fn head(c: &Connection) -> Result<Option<(i64, String)>> {
    Ok(c.prepare_cached("SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1")?.query_row([], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
}

/// Whether an entry that was taken out of the log is still as it was written.
pub fn matches(e: &Value) -> bool {
    let t = |k: &str| e[k].as_str().unwrap_or("");
    digest(e["seq"].as_i64().unwrap_or(0), e["time"].as_i64().unwrap_or(0), t("tenant"), t("actor"), t("what"), t("detail"), t("prev")) == t("hash")
}

/// Call inside the same transaction as the change being recorded.
pub fn record(c: &Connection, tenant: &str, actor: &str, what: &str, detail: Value) -> Result<()> {
    let last = head(c)?;
    let (seq, prev) = last.map_or((1, String::new()), |(s, h)| (s + 1, h));
    let (time, detail) = (now_ms(), detail.to_string());
    let hash = digest(seq, time, tenant, actor, what, &detail, &prev);
    c.prepare_cached("INSERT INTO audit VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?
        .execute(params![seq, time, tenant, actor, what, detail, prev, hash])?;
    Ok(())
}

/// The newest entries of everyone, oldest first, for the person at the server's console.
pub fn newest(c: &Connection, words: &str, most: usize) -> Result<Vec<String>> {
    let mut st = c.prepare("SELECT seq,time,tenant,actor,what,detail FROM audit WHERE ?1='' OR INSTR(LOWER(tenant||' '||actor||' '||what||' '||detail),?1)>0 ORDER BY seq DESC LIMIT ?2")?;
    let mut all = st
        .query_map(params![words.trim().to_lowercase(), most as i64], |r| {
            let at = chrono::DateTime::from_timestamp_millis(r.get(1)?).map_or("?".into(), |d| d.format("%Y-%m-%d %H:%M:%S").to_string());
            Ok(format!("{} {at} {} {} {} {}", r.get::<_, i64>(0)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    all.reverse();
    Ok(all)
}

pub enum Check {
    Intact { rows: i64, head: String },
    Broken { seq: i64 },
}

pub fn verify(c: &Connection) -> Result<Check> {
    let mut st = c.prepare("SELECT seq,time,tenant,actor,what,detail,prev,hash FROM audit ORDER BY seq")?;
    let mut rows = st.query([])?;
    let (mut n, mut prev) = (0i64, String::new());
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let s = |i| r.get::<_, String>(i);
        let want = digest(seq, r.get(1)?, &s(2)?, &s(3)?, &s(4)?, &s(5)?, &prev);
        if seq != n + 1 || s(6)? != prev || s(7)? != want {
            return Ok(Check::Broken { seq });
        }
        (n, prev) = (seq, want);
    }
    Ok(Check::Intact { rows: n, head: prev })
}
