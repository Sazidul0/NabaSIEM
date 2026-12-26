//! What people decided about incidents like this one. Most alerts of a company come again and
//! again, and somebody has judged them before. Finding those costs a few look-ups and no
//! tokens, and it is the best hint there is. It stays a hint: nothing is closed by it.
use crate::model::now_ms;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

/// Older decisions say little about how things are today.
const REMEMBER_MS: i64 = 180 * 86_400_000;
const MAX_COMPARED: i64 = 200;
const MAX_SHOWN: usize = 5;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Like {
    pub id: i64,
    pub disposition: String,
    pub closed_by: String,
    pub closed: i64,
    pub note: String,
    /// The same rules, about the same machines, people and addresses, for the same deed.
    /// Otherwise only the rules are the same.
    pub same: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Before {
    /// Closed as harmless, with exactly the same things and with the same rules only.
    pub same_harmless: usize,
    pub like_harmless: usize,
    /// Closed as real attacks, with the same rules at least.
    pub attacks: usize,
    /// The newest ones, those with the same things first.
    pub latest: Vec<Like>,
}

/// Closed incidents that show at least all that this one shows.
pub fn find(c: &Connection, tenant: &str, incident: i64) -> Result<Before> {
    let one = |sql: &str| c.prepare_cached(sql)?.query_row([incident], |r| r.get::<_, i64>(0));
    let (rules, things) = (one("SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE incident_id=?1")?, one("SELECT COUNT(DISTINCT dedupe_key) FROM alerts WHERE incident_id=?1")?);
    // What is only counted together says nothing about what it was.
    let vague = one("SELECT EXISTS(SELECT 1 FROM alerts WHERE incident_id=?1 AND (dedupe_key LIKE '%:many' OR dedupe_key LIKE 'more:%' OR rule_id='nabasiem:flood'))")? > 0;
    let mut out = Before::default();
    if rules == 0 {
        return Ok(out);
    }
    // The rule that led to the fewest other incidents leaves the fewest to compare.
    let since = now_ms() - REMEMBER_MS;
    let rarest: String = c
        .prepare_cached("SELECT r.rule_id FROM (SELECT DISTINCT rule_id FROM alerts WHERE incident_id=?1 LIMIT 50) r
             ORDER BY (SELECT COUNT(*) FROM (SELECT DISTINCT incident_id FROM alerts WHERE tenant=?2 AND rule_id=r.rule_id AND created>=?3 LIMIT ?4)), r.rule_id LIMIT 1")?
        .query_row(params![incident, tenant, since, MAX_COMPARED], |r| r.get(0))?;
    let all: Vec<(Like, i64)> = c
        .prepare_cached(
            "SELECT i.id,i.disposition,COALESCE(i.closed_by,''),i.updated,COALESCE(i.note,''),
               (SELECT COUNT(DISTINCT o.rule_id) FROM alerts o WHERE o.incident_id=i.id AND o.rule_id IN (SELECT rule_id FROM alerts WHERE incident_id=?1)),
               (SELECT COUNT(DISTINCT o.dedupe_key) FROM alerts o WHERE o.incident_id=i.id AND o.dedupe_key IN (SELECT dedupe_key FROM alerts WHERE incident_id=?1)),
               (SELECT SUM(count) FROM alerts WHERE incident_id=?1) > 10 + 10*(SELECT SUM(count) FROM alerts WHERE incident_id=i.id)
             FROM incidents i WHERE i.tenant=?2 AND i.status='closed' AND i.id<>?1 AND i.updated>=?3
               AND i.id IN (SELECT DISTINCT incident_id FROM alerts WHERE tenant=?2 AND rule_id=?4 AND created>=?3)
             ORDER BY i.updated DESC LIMIT ?5")?
        .query_map(params![incident, tenant, since, rarest, MAX_COMPARED], |r| {
            let same = !vague && r.get::<_, i64>(6)? == things && !r.get::<_, bool>(7)?;
            Ok((Like { id: r.get(0)?, disposition: r.get(1)?, closed_by: r.get(2)?, closed: r.get(3)?, note: r.get(4)?, same }, r.get(5)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (l, n) in all {
        if n < rules {
            continue;
        }
        match (l.disposition == "true_positive", l.same) {
            (true, _) => out.attacks += 1,
            (_, true) => out.same_harmless += 1,
            _ => out.like_harmless += 1,
        }
        out.latest.push(l);
    }
    out.latest.sort_by_key(|l| !l.same);
    out.latest.truncate(MAX_SHOWN);
    Ok(out)
}

impl Before {
    /// Judged often enough, always as harmless, and nothing about it is new.
    pub fn settled(&self, times: usize) -> bool {
        times > 0 && self.same_harmless >= times && self.attacks == 0
    }

    /// One line for people and models. None when nobody has decided about such a thing yet.
    /// `keep_back` says which notes are left out. "Do not escalate" is a fine note, but no
    /// text for a model.
    pub fn told(&self, keep_back: &dyn Fn(&str) -> bool) -> Option<String> {
        let last = self.latest.first()?;
        let mut parts = Vec::new();
        for (n, what) in [(self.same_harmless, "with exactly the same as harmless"), (self.like_harmless, "with the same rules but other machines, people or deeds as harmless"), (self.attacks, "with the same rules as a real attack")] {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        }
        let note = if last.note.trim().is_empty() || keep_back(&last.note) { String::new() } else { format!(". The note on number {}: {}", last.id, last.note.trim()) };
        Some(format!("People closed {}{note}", parts.join(", and ")))
    }
}
