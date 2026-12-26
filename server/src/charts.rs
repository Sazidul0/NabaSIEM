//! Charts of a team's own: a search that is counted instead of listed, over time or by the
//! most common values of one field.
//!
//! Stored blocks never change, so each is opened once for a chart. Later only new ones are
//! counted. A long time is counted in portions, the newest first, so that no request takes long.
use crate::audit;
use crate::model::now_ms;
use crate::parse::Parsers;
use crate::policy::Outcome;
use crate::search::{self, Query};
use crate::store::{self, Identity};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS charts(id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, title TEXT NOT NULL, q TEXT NOT NULL, field TEXT NOT NULL, hours INTEGER NOT NULL,
  made_by TEXT NOT NULL, created INTEGER NOT NULL);
";
const HOUR: i64 = 3_600_000;
/// Hours that a chart can cover, and how many columns they make.
const SPANS: [(i64, i64); 3] = [(24, 24), (168, 28), (720, 30)];
const MOST: i64 = 24;
/// Different values that one chart remembers. The rest is only counted.
const VALUES: usize = 5_000;
const SHOWN: usize = 15;
/// Counts that nobody looked at for so long are forgotten.
const KEPT: Duration = Duration::from_secs(6 * 3600);

#[derive(Deserialize)]
pub struct Ask {
    title: String,
    q: String,
    /// Empty = over time.
    #[serde(default)]
    field: String,
    hours: i64,
}

#[derive(Default)]
struct Counts {
    /// Newest block that is counted or waits in `todo`.
    newest: i64,
    /// Blocks that still have to be counted, after the one and before the other. The newest last.
    todo: Vec<(i64, i64)>,
    slots: BTreeMap<i64, u64>,
    values: HashMap<String, BTreeMap<i64, u64>>,
    /// Events whose value was one too many.
    others: BTreeMap<i64, u64>,
    damaged: usize,
    used: Option<Instant>,
}
/// What was counted so far, by chart.
#[derive(Default)]
pub struct Board(Mutex<HashMap<i64, Arc<Mutex<Counts>>>>);

pub fn list(c: &Connection, tenant: &str) -> Result<Vec<Value>> {
    let v = c.prepare_cached("SELECT id,title,q,field,hours,made_by,created FROM charts WHERE tenant=?1 ORDER BY id")?
        .query_map([tenant], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "q": r.get::<_, String>(2)?, "field": r.get::<_, String>(3)?,
            "hours": r.get::<_, i64>(4)?, "by": r.get::<_, String>(5)?, "created": r.get::<_, i64>(6)?})))?.collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

pub fn add(c: &Connection, who: &Identity, a: &Ask) -> Result<Outcome> {
    let title = crate::respond::clean(a.title.trim(), 100);
    let no = |why: String| Ok(Outcome::Refused(why));
    if title.is_empty() {
        return no("the chart needs a title".into());
    }
    if a.q.len() > 2000 {
        return no("the search is too long".into());
    }
    if let Err(e) = Query::parse(&a.q) {
        return no(format!("the search cannot be understood: {e}"));
    }
    if a.field.len() > 200 || a.field.contains(|c: char| c.is_control()) {
        return no("this is no name of a field".into());
    }
    if !SPANS.iter().any(|s| s.0 == a.hours) {
        return no(format!("a chart covers {} hours", SPANS.map(|s| s.0.to_string()).join(", ")));
    }
    if c.query_row("SELECT COUNT(*) FROM charts WHERE tenant=?1", [&who.tenant], |r| r.get::<_, i64>(0))? >= MOST {
        return no(format!("there are {MOST} charts already. Remove one first"));
    }
    c.execute("INSERT INTO charts(tenant,title,q,field,hours,made_by,created) VALUES(?1,?2,?3,?4,?5,?6,?7)", params![who.tenant, title, a.q.trim(), a.field.trim(), a.hours, who.name, now_ms()])?;
    audit::record(c, &who.tenant, &who.name, "chart.added", json!({"chart": c.last_insert_rowid(), "title": title, "search": a.q}))?;
    Ok(Outcome::Done(format!("'{title}' was added")))
}

pub fn remove(c: &Connection, who: &Identity, id: i64) -> Result<Outcome> {
    let title: Option<String> = c.query_row("DELETE FROM charts WHERE id=?1 AND tenant=?2 RETURNING title", params![id, who.tenant], |r| r.get(0)).optional()?;
    let Some(title) = title else { return Ok(Outcome::NotFound) };
    audit::record(c, &who.tenant, &who.name, "chart.removed", json!({"chart": id, "title": title}))?;
    Ok(Outcome::Done(format!("'{title}' was removed")))
}

/// The numbers of a chart. `done` is false while older blocks wait: ask again for the rest.
pub fn numbers(c: &Connection, parsers: &Parsers, board: &Board, tenant: &str, id: i64, time: Duration, now: i64) -> Result<Option<Value>> {
    let row = c.query_row("SELECT q,field,hours FROM charts WHERE id=?1 AND tenant=?2", params![id, tenant], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))).optional()?;
    let Some((q, field, hours)) = row else { return Ok(None) };
    let q = Query::parse(&q)?;
    let columns = SPANS.iter().find(|s| s.0 == hours).map_or(24, |s| s.1);
    let width = hours * HOUR / columns;
    let from = now / width * width - (columns - 1) * width;
    let mine = {
        let mut all = board.0.lock().unwrap_or_else(|p| p.into_inner());
        all.retain(|_, n| n.try_lock().map_or(true, |n| n.used.is_none_or(|u| u.elapsed() < KEPT)));
        all.entry(id).or_default().clone()
    };
    let mut n = mine.lock().unwrap_or_else(|p| p.into_inner());
    n.used = Some(Instant::now());
    let old = |m: &mut BTreeMap<i64, u64>| m.retain(|t, _| *t >= from);
    old(&mut n.slots);
    old(&mut n.others);
    n.values.retain(|_, m| {
        old(m);
        !m.is_empty()
    });
    if let Some(tid) = store::tenant_id(c, tenant)? {
        let newest = c.query_row("SELECT MAX(id) FROM blocks WHERE tid=?1", [tid], |r| r.get::<_, Option<i64>>(0))?.unwrap_or(0);
        if newest > n.newest {
            let after = n.newest;
            n.todo.push((after, newest + 1));
            n.newest = newest;
        }
    }
    let started = Instant::now();
    while let Some((after, before)) = n.todo.pop() {
        // Kept apart until the portion is complete, or an error would count it twice.
        let mut found: Vec<(i64, Option<String>)> = vec![];
        let part = search::Part { from, to: i64::MAX, after, before, time: time.saturating_sub(started.elapsed()) };
        let s = search::scan(c, parsers, tenant, &q, &part, &mut |e| {
            found.push((e.time / width * width, if field.is_empty() { None } else { search::value(&e, &field) }));
            true
        });
        let s = match s {
            Ok(s) => s,
            Err(e) => {
                n.todo.push((after, before));
                return Err(e);
            }
        };
        n.damaged += s.damaged;
        for (slot, v) in found {
            *n.slots.entry(slot).or_default() += 1;
            let Some(v) = v else { continue };
            let known = n.values.len() < VALUES || n.values.contains_key(&v);
            let to = if known { n.values.entry(v).or_default() } else { &mut n.others };
            *to.entry(slot).or_default() += 1;
        }
        if let Some(next) = s.next {
            n.todo.push((after, next));
            break;
        }
    }
    let mut top: Vec<(&String, u64)> = n.values.iter().map(|(v, m)| (v, m.values().sum())).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    Ok(Some(json!({
        "total": n.slots.values().sum::<u64>(), "damaged": n.damaged, "done": n.todo.is_empty(), "different": top.len(), "left_out": n.others.values().sum::<u64>(),
        "columns": (0..columns).map(|i| from + i * width).map(|t| json!({"from": t, "events": n.slots.get(&t).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "top": top.iter().take(SHOWN).map(|(v, k)| json!({"value": v, "events": k})).collect::<Vec<_>>(),
    })))
}
