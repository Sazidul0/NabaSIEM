//! Groups alerts into incidents by the entities they share.
//!
//! The danger is the opposite of missing a link: one NAT address or domain
//! controller can pull every alert into a single useless incident. Five guards
//! stop that: short windows for weak entities, a list of shared infrastructure,
//! automatic demotion of entities with many peers, a limit on noisy rules, and a
//! cap on incident size. When a guard stops a merge, the incidents are marked as
//! related, so nothing is lost.
use crate::config::Correlation;
use crate::detect::Hit;
use crate::model::{now_ms, Entity, Event, Level};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};

const HOUR: i64 = 3_600_000;
const MAX_EVIDENCE: usize = 25;
/// Of these, the first ones always stay. The others make room for newer ones.
const FIRST: usize = 10;
/// Different things that one rule reports about the same machine, person and address before
/// the rest is counted together.
const MAX_KINDS: i64 = 30;
/// Repeats are gathered for this many windows. After that a new alert begins, so that
/// something steady cannot stretch one alert over weeks.
const LONGEST: i64 = 4;
/// Alerts one by one in one incident. More are only counted, by how serious they are.
const MAX_ALERTS: i64 = 500;
/// Open incidents compared per entity, newest first.
const MAX_CANDIDATES: i64 = 20;
/// Past this many other incidents a rule counts as common, so counting stops.
const COMMON: i64 = 20;

fn window_ms(kind: &str) -> i64 {
    match kind {
        "ip" => 8 * HOUR,
        "domain" => 12 * HOUR,
        _ => 24 * HOUR,
    }
}

/// Files an alert and returns its incident. The caller must then call `score` once
/// per incident touched. Every step here has a fixed upper cost: if it grew with
/// the number of alerts, one noisy rule could slow detection for everyone.
pub fn on_hit(c: &Connection, cfg: &Correlation, settle_ms: i64, ev: &Event, hit: &Hit, crowd: &mut Crowd) -> Result<i64> {
    let now = now_ms();
    let entities = ev.entities();
    let claimed = |e: &Entity| e.kind == "user" && ev.only_claims_user();
    note_peers(c, ev, &entities.iter().filter(|e| !claimed(e)).cloned().collect::<Vec<_>>())?;

    let mut key_parts: Vec<String> = if hit.group.is_empty() {
        entities.iter().map(|e| format!("{}={}", e.kind, e.value)).collect()
    } else {
        hit.group.iter().map(|(k, v)| format!("{k}={v}")).collect()
    };
    key_parts.sort();
    let about = crate::model::sha256_hex(&[&hit.rule_id, &key_parts.join("\n")]);
    // What a counting rule found is the same thing each time.
    let deed = if hit.group.is_empty() { crate::model::sha256_hex(&[&ev.deed()])[..16].to_string() } else { String::new() };
    let mut dedupe_key = format!("{about}:{deed}");
    let window = cfg.dedupe_secs * 1000;

    // A repeat inside the window becomes a counter on the existing alert.
    let find = |key: &str| {
        c.prepare_cached(
            "SELECT a.id,a.incident_id,a.evidence,a.first_seen,a.last_seen FROM alerts a JOIN incidents i ON i.id=a.incident_id
             WHERE a.tenant=?1 AND a.dedupe_key=?2 AND i.status='open' AND a.last_seen>=?3 AND a.first_seen<=?4 AND a.first_seen>=?5
             ORDER BY a.last_seen DESC LIMIT 1")?
            .query_row(params![ev.tenant, key, ev.time - window, ev.time + window, ev.time - LONGEST * window], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .optional()
    };
    let mut existing: Option<Alert> = find(&dedupe_key)?;
    if existing.is_none() && !deed.is_empty() {
        let kinds: i64 = c
            .prepare_cached("SELECT COUNT(*) FROM (SELECT 1 FROM alerts WHERE tenant=?1 AND dedupe_key>=?2||':' AND dedupe_key<?2||';' AND last_seen>=?3 LIMIT ?4)")?
            .query_row(params![ev.tenant, about, ev.time - LONGEST * window, MAX_KINDS], |r| r.get(0))?;
        if kinds >= MAX_KINDS {
            dedupe_key = format!("{about}:many");
            existing = find(&dedupe_key)?;
        }
    }
    if let Some(a) = existing {
        return repeat(c, a, ev, hit, now, settle_ms);
    }
    if !crowd.admit(&ev.tenant, hit) {
        return on_hit(c, cfg, settle_ms, ev, &crowd.instead_of(hit), crowd);
    }
    let mut linking = Vec::new();
    let mut busy = Vec::new();
    for e in &entities {
        let may = !claimed(e) && can_link(c, cfg, &ev.tenant, e, ev.time)?;
        if !may && !claimed(e) && !is_shared(cfg, e) {
            busy.push(e.clone());
        }
        linking.push((e.clone(), may));
    }
    let noisy: i64 = c
        .prepare_cached("SELECT COUNT(*) FROM (SELECT 1 FROM alerts WHERE tenant=?1 AND rule_id=?2 AND created>=?3 LIMIT ?4)")?
        .query_row(params![ev.tenant, hit.rule_id, now - 24 * HOUR, cfg.noisy_rule_per_day as i64], |r| r.get(0))?;
    let bridging = (noisy as usize) < cfg.noisy_rule_per_day;

    let mut found = BTreeSet::new();
    for (e, _) in linking.iter().filter(|(_, l)| *l) {
        let w = window_ms(&e.kind);
        let mut st = c.prepare_cached(
            "SELECT ie.incident_id FROM incident_entities ie JOIN incidents i ON i.id=ie.incident_id
             WHERE ie.tenant=?1 AND ie.kind=?2 AND ie.value=?3 AND ie.linking=1 AND i.status='open'
               AND ie.last_seen>=?4 AND i.first_seen<=?5 ORDER BY ie.last_seen DESC LIMIT ?6",
        )?;
        for id in st.query_map(params![ev.tenant, e.kind, e.value, ev.time - w, ev.time + w, MAX_CANDIDATES], |r| r.get::<_, i64>(0))? {
            found.insert(id?);
        }
    }

    let mut candidates = found.into_iter();
    let incident = match candidates.next() {
        Some(first) => {
            let mut target = first;
            for other in candidates {
                // Joining two incidents needs a quiet rule and a small enough result.
                let small = union_size(c, target, other, &entities)? <= cfg.max_entities && alerts_in(c, target)? + alerts_in(c, other)? <= MAX_ALERTS;
                if bridging && small {
                    merge(c, &ev.tenant, target, other, now)?;
                } else {
                    let why = if bridging { "together they would be too large" } else { "linked only by a noisy rule" };
                    relate(c, target, other, why)?;
                }
            }
            if union_size(c, target, target, &entities)? > cfg.max_entities {
                let fresh = create(c, ev, hit, now)?;
                relate(c, target, fresh, "the earlier incident reached the entity limit")?;
                target = fresh;
            }
            target
        }
        None => create(c, ev, hit, now)?,
    };

    let mut hit = std::borrow::Cow::Borrowed(hit);
    if alerts_in(c, incident)? >= MAX_ALERTS {
        dedupe_key = format!("more:{incident}:{}", hit.level.as_str());
        let more = c
            .prepare_cached("SELECT id,incident_id,evidence,first_seen,last_seen FROM alerts WHERE tenant=?1 AND dedupe_key=?2 AND incident_id=?3 LIMIT 1")?
            .query_row(params![ev.tenant, dedupe_key, incident], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .optional()?;
        if let Some(a) = more {
            return repeat(c, a, ev, &hit, now, settle_ms);
        }
        let h = hit.to_mut();
        (h.rule_id, h.title) = (format!("nabasiem:more-{}", h.level.as_str()), format!("Further Alerts Of Severity {}, Only Counted", h.level.as_str()));
    }
    let evidence = &hit.evidence[..hit.evidence.len().min(MAX_EVIDENCE)];
    crate::store::pin(c, evidence)?;
    c.prepare_cached(
        "INSERT INTO alerts(tenant,incident_id,rule_id,title,author,level,tags,dedupe_key,first_seen,last_seen,count,entities,evidence,created)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,1,?10,?11,?12)",
    )?
    .execute(params![
        ev.tenant, incident, hit.rule_id, hit.title, hit.author, hit.level.as_str(), serde_json::to_string(&hit.tags)?,
        dedupe_key, ev.time, serde_json::to_string(&entities)?, serde_json::to_string(evidence)?, now
    ])?;
    for (e, link) in &linking {
        // A name that someone only typed in says nothing against the account that is known already.
        c.prepare_cached(
            "INSERT INTO incident_entities VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen,?5), linking=CASE WHEN ?7 THEN linking ELSE ?6 END",
        )?
        .execute(params![incident, ev.tenant, e.kind, e.value, ev.time, link, claimed(e)])?;
    }
    // Too many others share it to join incidents by it. People should still see the connection.
    for e in &busy {
        let others: Vec<i64> = c
            .prepare_cached("SELECT ie.incident_id FROM incident_entities ie JOIN incidents i ON i.id=ie.incident_id
                 WHERE ie.tenant=?1 AND ie.kind=?2 AND ie.value=?3 AND i.status='open' AND ie.last_seen>=?4 AND ie.incident_id<>?5 ORDER BY ie.last_seen DESC LIMIT 5")?
            .query_map(params![ev.tenant, e.kind, e.value, ev.time - window_ms(&e.kind), incident], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for o in others {
            relate(c, incident, o, &format!("both are about {}, which many others use, too", e.value))?;
        }
    }
    touch(c, incident, ev.time, now, settle_ms, hit.level == Level::Critical)?;
    Ok(incident)
}

/// New alerts that one sender may set off per minute with one rule, and with all rules of
/// about the same weight. A new alert costs a hundred times more than storing an event, so
/// without this one sender could hold up the alerts of all others. Repeats cost little.
const PER_RULE: usize = 300;
const PER_SENDER: usize = 600;
/// Rules and senders counted in one minute.
const MAX_COUNTED: usize = 50_000;
const FLOOD: &str = "nabasiem:flood";

#[derive(Default)]
pub struct Crowd {
    sender: String,
    minute: i64,
    seen: HashMap<(String, String, String), usize>,
}
impl Crowd {
    /// Whose event comes next, and when it was received.
    pub fn next(&mut self, sender: &str, received: i64) {
        if self.sender != sender {
            self.sender = sender.into();
        }
        if self.minute != received / 60_000 {
            (self.minute, self.seen) = (received / 60_000, Default::default());
        }
    }

    fn admit(&mut self, tenant: &str, hit: &Hit) -> bool {
        if hit.rule_id == FLOOD {
            return true;
        }
        let all = if hit.level >= Level::High { "\0serious" } else { "\0other" };
        for (what, most) in [(hit.rule_id.as_str(), PER_RULE), (all, PER_SENDER)] {
            if self.seen.len() >= MAX_COUNTED {
                return false;
            }
            let n = self.seen.entry((tenant.into(), self.sender.clone(), what.into())).or_default();
            *n += 1;
            if *n > most {
                return false;
            }
        }
        true
    }

    /// One alert for all that is too much. Its counter says how many there were.
    fn instead_of(&self, hit: &Hit) -> Hit {
        Hit {
            rule_id: FLOOD.into(),
            title: format!("More Alerts Of Severity {} From One Sender Than Can Be Listed", hit.level.as_str()),
            author: "NabaSIEM".into(),
            level: hit.level,
            tags: vec![],
            group: vec![("level".into(), hit.level.as_str().into()), ("sender".into(), self.sender.clone())],
            evidence: hit.evidence.clone(),
        }
    }
}

/// An alert that exists: its number, its incident, its evidence, first and last time.
type Alert = (i64, i64, String, i64, i64);
/// Counts one more of the same thing.
fn repeat(c: &Connection, (id, incident, evidence, first, last): Alert, ev: &Event, hit: &Hit, now: i64, settle_ms: i64) -> Result<i64> {
    let mut ids: Vec<String> = serde_json::from_str(&evidence)?;
    let mut new = Vec::new();
    for e in hit.evidence.iter().filter(|e| !ids.contains(e)).collect::<Vec<_>>() {
        if ids.len() >= MAX_EVIDENCE {
            // Once a minute is enough. Every line kept here is also kept on disk for good.
            if ev.time / 60_000 <= last / 60_000 {
                break;
            }
            ids.remove(FIRST);
        }
        ids.push(e.clone());
        new.push(e.clone());
    }
    crate::store::pin(c, &new)?;
    c.prepare_cached("UPDATE alerts SET count=count+1, evidence=?2, first_seen=?3, last_seen=?4 WHERE id=?1")?.execute(
        params![id, serde_json::to_string(&ids)?, first.min(ev.time), last.max(ev.time)],
    )?;
    touch(c, incident, ev.time, now, settle_ms, false)?;
    Ok(incident)
}

fn alerts_in(c: &Connection, incident: i64) -> Result<i64> {
    Ok(c.prepare_cached("SELECT COUNT(*) FROM (SELECT 1 FROM alerts WHERE incident_id=?1 LIMIT ?2)")?.query_row([incident, MAX_ALERTS], |r| r.get(0))?)
}

/// Remembers which entities appear together, only for events that raised an alert.
fn note_peers(c: &Connection, ev: &Event, entities: &[Entity]) -> Result<()> {
    let mut st = c.prepare_cached(
        "INSERT INTO entity_peers VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen,?5)",
    )?;
    for e in entities {
        for p in entities.iter().filter(|p| *p != e && matches!(p.kind.as_str(), "host" | "user")) {
            st.execute(params![ev.tenant, e.kind, e.value, format!("{}={}", p.kind, p.value), ev.time])?;
        }
    }
    Ok(())
}

fn is_shared(cfg: &Correlation, e: &Entity) -> bool {
    cfg.shared_entities.iter().any(|s| s.kind == e.kind && s.value.eq_ignore_ascii_case(&e.value))
}

fn can_link(c: &Connection, cfg: &Correlation, tenant: &str, e: &Entity, at: i64) -> Result<bool> {
    if is_shared(cfg, e) {
        return Ok(false);
    }
    // Attackers also touch many hosts, but usually from outside. Demoting only
    // internal addresses and names keeps an external sweep in one incident.
    if e.kind == "ip" && crate::model::is_external_ip(&e.value) {
        return Ok(true);
    }
    // Many people work on one server. Only where very many do, as on a domain controller,
    // does the machine say little about what belongs together.
    let most = (cfg.degree_limit * if e.kind == "host" { 4 } else { 1 }) as i64;
    let peers: i64 = c
        .prepare_cached("SELECT COUNT(*) FROM (SELECT 1 FROM entity_peers WHERE tenant=?1 AND kind=?2 AND value=?3 AND last_seen>=?4 LIMIT ?5)")?
        .query_row(params![tenant, e.kind, e.value, at - window_ms(&e.kind), most + 1], |r| r.get(0))?;
    Ok(peers <= most)
}

fn create(c: &Connection, ev: &Event, hit: &Hit, now: i64) -> Result<i64> {
    c.prepare_cached(
        "INSERT INTO incidents(tenant,title,status,first_seen,last_seen,created,updated) VALUES(?1,?2,'open',?3,?3,?4,?4)",
    )?
    .execute(params![ev.tenant, hit.title, ev.time, now])?;
    Ok(c.last_insert_rowid())
}

pub fn relate(c: &Connection, a: i64, b: i64, reason: &str) -> Result<()> {
    if a != b {
        c.prepare_cached("INSERT OR IGNORE INTO related VALUES(?1,?2,?3)")?.execute(params![a.min(b), a.max(b), reason])?;
    }
    Ok(())
}

fn union_size(c: &Connection, a: i64, b: i64, extra: &[Entity]) -> Result<usize> {
    let mut st = c.prepare_cached("SELECT kind,value FROM incident_entities WHERE incident_id IN (?1,?2)")?;
    let mut set: BTreeSet<Entity> = st
        .query_map([a, b], |r| Ok(Entity { kind: r.get(0)?, value: r.get(1)? }))?
        .collect::<rusqlite::Result<_>>()?;
    set.extend(extra.iter().cloned());
    Ok(set.len())
}

fn merge(c: &Connection, tenant: &str, into: i64, from: i64, now: i64) -> Result<()> {
    c.execute("UPDATE alerts SET incident_id=?1 WHERE incident_id=?2", [into, from])?;
    // Evidence, approvals and what agents were told go along. Otherwise the measures in force
    // would belong to an incident that nobody opens any more.
    for table in ["actions", "orders", "exhibits"] {
        c.execute(&format!("UPDATE {table} SET incident_id=?1 WHERE incident_id=?2"), [into, from])?;
    }
    c.execute("INSERT OR IGNORE INTO lent SELECT ?1,order_id FROM lent WHERE incident_id=?2 AND order_id NOT IN (SELECT id FROM orders WHERE incident_id=?1)", [into, from])?;
    c.execute("DELETE FROM lent WHERE incident_id=?2 OR (incident_id=?1 AND order_id IN (SELECT id FROM orders WHERE incident_id=?1))", [into, from])?;
    c.execute(
        "INSERT INTO steps SELECT ?1,key,state,actor,time,note FROM steps WHERE incident_id=?2
         ON CONFLICT DO UPDATE SET state=excluded.state,actor=excluded.actor,time=excluded.time,note=excluded.note WHERE excluded.time>steps.time", [into, from])?;
    c.execute("DELETE FROM steps WHERE incident_id=?1", [from])?;
    crate::work::join(c, into, from)?;
    // One explanation at a time is enough.
    c.execute("UPDATE studies SET incident_id=?1 WHERE incident_id=?2 AND state='waiting' AND NOT EXISTS(SELECT 1 FROM studies WHERE incident_id=?1 AND state='waiting')", [into, from])?;
    c.execute("DELETE FROM studies WHERE incident_id=?1 AND state='waiting'", [from])?;
    c.execute(
        "INSERT INTO incident_entities SELECT ?1,tenant,kind,value,last_seen,linking FROM incident_entities WHERE incident_id=?2
         ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen), linking=MAX(linking,excluded.linking)",
        [into, from],
    )?;
    c.execute("DELETE FROM incident_entities WHERE incident_id=?1", [from])?;
    c.execute(
        "UPDATE incidents SET first_seen=MIN(first_seen,(SELECT first_seen FROM incidents WHERE id=?2)),
           last_seen=MAX(last_seen,(SELECT last_seen FROM incidents WHERE id=?2)), updated=?3 WHERE id=?1",
        [into, from, now],
    )?;
    c.execute("UPDATE incidents SET status='merged', merged_into=?1, rescore_at=NULL, updated=?3 WHERE id=?2", [into, from, now])?;
    crate::audit::record(c, tenant, "system", "incident.merge", json!({"into": into, "from": from}))
}

fn touch(c: &Connection, id: i64, time: i64, now: i64, settle_ms: i64, urgent: bool) -> Result<()> {
    let at = if urgent { now } else { now + settle_ms };
    // Keep the earliest pending time, or a long attack would never be reviewed.
    c.prepare_cached(
        "UPDATE incidents SET first_seen=MIN(first_seen,?2), last_seen=MAX(last_seen,?2), updated=?3,
           rescore_at=MIN(COALESCE(rescore_at,?4),?4) WHERE id=?1",
    )?
    .execute(params![id, time, now, at])?;
    Ok(())
}

/// How many different steps of an attack the rules of an incident show, by their ATT&CK
/// tactics. A rule may name several, but it saw one thing and so counts for one at most.
/// That covers every combination of rules, without a rule for each.
fn stages(rules: &[Vec<String>]) -> usize {
    // Which rule stands for which step. When its only step is taken, the other rule may have another.
    fn place<'a>(r: usize, rules: &'a [Vec<String>], by: &mut HashMap<&'a str, usize>, tried: &mut HashSet<&'a str>) -> bool {
        rules[r].iter().any(|t| {
            tried.insert(t) && by.get(t.as_str()).copied().is_none_or(|other| place(other, rules, by, tried)) && {
                by.insert(t, r);
                true
            }
        })
    }
    let mut by = HashMap::new();
    (0..rules.len()).filter(|r| place(*r, rules, &mut by, &mut HashSet::new())).count()
}

/// Starting weights come from a 2026 evaluation of risk-based alerting (variety
/// 44, accumulation 24, severity 12, rarity 10), rescaled. The curves are our own
/// and need tuning on real data. Severity floors keep one serious alert from
/// sinking because it was alone, and several steps of an attack from sinking because
/// each of them was small.
pub fn score(c: &Connection, id: i64) -> Result<i64> {
    let (rules, total, tenant): (i64, i64, String) = c
        .prepare_cached("SELECT COUNT(DISTINCT rule_id), COALESCE(SUM(count),0), MIN(tenant) FROM alerts WHERE incident_id=?1")?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default())))?;
    let mut levels = c.prepare_cached("SELECT DISTINCT level FROM alerts WHERE incident_id=?1")?;
    let mut top = Level::Informational;
    for l in levels.query_map([id], |r| r.get::<_, String>(0))? {
        top = top.max(Level::parse(&l?));
    }
    // How often the rarest rule here has fired in other incidents this month.
    let mut rule_ids = c.prepare_cached("SELECT DISTINCT rule_id FROM alerts WHERE incident_id=?1 LIMIT 100")?;
    let mut elsewhere = c.prepare_cached(
        "SELECT COUNT(*) FROM (SELECT DISTINCT incident_id FROM alerts WHERE tenant=?1 AND rule_id=?2 AND incident_id<>?3 AND created>=?4 LIMIT ?5)",
    )?;
    let mut seen = if rules == 0 { 0 } else { COMMON };
    for r in rule_ids.query_map([id], |r| r.get::<_, String>(0))? {
        seen = seen.min(elsewhere.query_row(params![tenant, r?, id, now_ms() - 30 * 24 * HOUR, COMMON], |r| r.get(0))?);
        if seen == 0 {
            break;
        }
    }

    let mut serious = c.prepare_cached("SELECT MAX(tags) FROM alerts WHERE incident_id=?1 AND level IN ('medium','high','critical') GROUP BY rule_id LIMIT 100")?;
    let steps = serious.query_map([id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let steps: Vec<Vec<String>> = steps.iter().map(|t| serde_json::from_str::<Vec<String>>(t).unwrap_or_default().iter().filter_map(|t| crate::overview::tactic(t)).collect()).collect();
    let stages = stages(&steps);

    let variety = 1.0 - 0.6f64.powi((rules - 1).max(0) as i32);
    let accumulation = ((total.max(1) as f64).log10() / 3.0).min(1.0);
    let severity = [0.05, 0.2, 0.5, 0.8, 1.0][top as usize];
    let rarity = 1.0 - (seen as f64 / COMMON as f64).min(1.0);
    let raw = (0.44 * variety + 0.24 * accumulation + 0.12 * severity + 0.10 * rarity) / 0.90;
    let floor = match top {
        Level::Critical => 90,
        Level::High => 50,
        _ => 0,
    }
    .max(match stages { 0..=2 => 0, 3 => 60, 4 => 75, _ => 90 });
    let s = ((raw * 100.0).round() as i64).clamp(floor, 100);
    let parts = json!({
        "variety": variety, "accumulation": accumulation, "severity": severity, "rarity": rarity,
        "distinct_rules": rules, "stages": stages, "alert_events": total, "highest_level": top, "floor": floor,
    });
    // Name the incident after its most serious alert, not whichever came first.
    c.prepare_cached(
        "UPDATE incidents SET score=?2, score_parts=?3, title=COALESCE((SELECT title FROM alerts WHERE incident_id=?1
           ORDER BY CASE level WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,
           first_seen, id LIMIT 1), title) WHERE id=?1",
    )?
    .execute(params![id, s, parts.to_string()])?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(all: &[&[&str]]) -> usize {
        stages(&all.iter().map(|r| r.iter().map(|t| t.to_string()).collect()).collect::<Vec<_>>())
    }

    #[test]
    fn a_rule_counts_for_one_step_of_an_attack_at_most() {
        assert_eq!(steps(&[]), 0);
        assert_eq!(steps(&[&["a", "b", "c"]]), 1, "it saw one thing");
        assert_eq!(steps(&[&["a"], &["a"], &["a"]]), 1);
        assert_eq!(steps(&[&["a", "b"], &["a"]]), 2, "the first makes room");
        assert_eq!(steps(&[&["a", "b"], &["b", "c"], &["a"], &["b"]]), 3);
        assert_eq!(steps(&[&[], &["a"]]), 1);
        // Many rules with many steps do not take long.
        let names: Vec<String> = (0..14).map(|n| n.to_string()).collect();
        assert_eq!(stages(&vec![names; 100]), 14);
    }

    #[test]
    fn several_small_steps_make_one_large_incident() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::store::open(d.path()).unwrap();
        let tactics = ["initial-access", "execution", "persistence", "credential-access", "exfiltration"];
        let mut seen = vec![];
        for (level, many) in [("medium", 2), ("medium", 3), ("medium", 4), ("medium", 5), ("low", 5)] {
            let id = seen.len() as i64 + 1;
            c.execute("INSERT INTO incidents(id,tenant,title,status,first_seen,last_seen,created,updated) VALUES(?1,'t','x','open',0,0,0,0)", [id]).unwrap();
            for t in &tactics[..many] {
                c.execute(
                    "INSERT INTO alerts(tenant,incident_id,rule_id,title,author,level,tags,dedupe_key,first_seen,last_seen,count,entities,evidence,created) VALUES('t',?1,?2,'x','',?3,?4,'',0,0,1,'[]','[]',0)",
                    params![id, format!("{t}{id}"), level, format!("[\"attack.{t}\"]")],
                )
                .unwrap();
            }
            seen.push(score(&c, id).unwrap());
        }
        assert!(seen[0] < 60 && seen[1] >= 60 && seen[2] >= 75 && seen[3] >= 90, "{seen:?}");
        assert!(seen[4] < 75, "low alerts are often ordinary work: {seen:?}");
    }
}
