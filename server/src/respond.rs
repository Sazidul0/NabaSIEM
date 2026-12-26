//! Hands approved measures to the agents, and records what came of them.
//!
//! An order belongs to one agent: the token it signs in with and the machine it
//! speaks for. It is offered again until that agent reports a result, and the
//! agent carries out each number once.
use crate::config::Policy;
use crate::model::{now_ms, Entity};
use crate::policy::{self, Ask, Impact, Outcome};
use crate::store::{Identity, Role};
use crate::{audit, reach};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use tokio::sync::watch;

/// An agent that has not asked for orders this long cannot be counted on.
const PRESENT_MS: i64 = 10 * 60_000;
/// Orders are numbered by the second from here on. After a restore from an old
/// backup, a number is therefore never given out a second time.
const EPOCH: i64 = 1_735_689_600;

/// What an agent sends when it asks for orders.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Asking {
    pub host: String,
    pub can: Vec<String>,
    pub problems: Vec<String>,
    pub results: Vec<Outcomes>,
}
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Outcomes {
    pub id: i64,
    pub state: String,
    pub text: String,
}

/// Tenant, token name and machine.
type Key = (String, String, String);
pub fn key(who: &Identity, host: &str) -> Key {
    (who.tenant.clone(), who.name.clone(), host.to_lowercase())
}

struct Seen {
    verbs: String,
    problems: String,
    at: i64,
}

/// What waits for whom, in memory, so that a thousand agents that ask all the time
/// cost nothing.
pub struct Desk {
    open: Mutex<HashSet<Key>>,
    seen: Mutex<HashMap<Key, Seen>>,
    bell: watch::Sender<u64>,
}
impl Default for Desk {
    fn default() -> Self {
        Self { open: Default::default(), seen: Default::default(), bell: watch::channel(0).0 }
    }
}
impl Desk {
    pub fn listen(&self) -> watch::Receiver<u64> {
        self.bell.subscribe()
    }
    pub fn has(&self, k: &Key) -> bool {
        self.open.lock().unwrap().contains(k)
    }
    /// Reads who has something waiting, and wakes the agents that are asking.
    pub fn refresh(&self, c: &Connection) -> Result<()> {
        let now: HashSet<Key> = c
            .prepare_cached("SELECT DISTINCT tenant,agent,host FROM orders WHERE state='open' AND expires>?1")?
            .query_map([now_ms()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut open = self.open.lock().unwrap();
        let news = now.iter().any(|k| !open.contains(k));
        *open = now;
        drop(open);
        if news {
            self.bell.send_modify(|n| *n += 1);
        }
        Ok(())
    }
    pub fn note(&self, k: &Key, a: &Asking, now: i64) {
        let verbs: Vec<&str> = policy::MEASURES.iter().filter(|m| m.agent && a.can.iter().any(|v| v == m.name)).map(|m| m.name).collect();
        let problems: Vec<String> = a.problems.iter().take(20).map(|p| clean(p, 300)).collect();
        self.seen.lock().unwrap().insert(k.clone(), Seen { verbs: json!(verbs).to_string(), problems: json!(problems).to_string(), at: now });
    }
    /// Writes down who asked since the last time.
    pub fn save(&self, c: &Connection) -> Result<()> {
        for ((tenant, name, host), s) in std::mem::take(&mut *self.seen.lock().unwrap()) {
            // "web01" may also be web01.example.com, but not a thousand machines.
            if c.prepare_cached("SELECT COUNT(*) FROM responders WHERE tenant=?1 AND name=?2 AND host<>?3")?.query_row(params![tenant, name, host], |r| r.get::<_, i64>(0))? >= 5 {
                continue;
            }
            c.prepare_cached("INSERT INTO responders VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO UPDATE SET verbs=?4,problems=?5,seen=?6")?
                .execute(params![tenant, name, host, s.verbs, s.problems, s.at])?;
        }
        Ok(())
    }
}

pub fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The agent that can do something on a machine, or why there is none.
pub fn responder(c: &Connection, tenant: &str, host: &str, verb: &str) -> Result<std::result::Result<String, String>> {
    let all: Vec<(String, String, i64)> = c
        .prepare_cached(
            "SELECT r.name,r.verbs,r.seen FROM responders r JOIN tokens t ON t.tenant=r.tenant AND t.name=r.name
             WHERE r.tenant=?1 AND r.host=?2 AND t.revoked IS NULL ORDER BY r.seen DESC")?
        .query_map(params![tenant, host.to_lowercase()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let recent: Vec<_> = all.iter().filter(|a| a.2 > now_ms() - PRESENT_MS).collect();
    Ok(match (recent.as_slice(), all.len()) {
        // One of them may be an intruder with a stolen token who wants to receive the orders.
        ([_, _, ..], _) => Err(format!("{} agents with different tokens say they are {host}. Find out which one is real", recent.len())),
        ([a], _) if serde_json::from_str::<Vec<String>>(&a.1)?.iter().any(|v| v == verb) => Ok(a.0.clone()),
        ([_], _) => Err(format!("the settings of the agent on {host} do not allow this")),
        ([], 0) => Err(format!("no agent on {host} takes orders")),
        ([], _) => Err(format!("the agent on {host} has not been heard from lately")),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn order(c: &Connection, cfg: &Policy, tenant: &str, action: i64, incident: i64, agent: &str, host: &str, verb: &str, args: &Value, minutes: i64, undo_of: Option<i64>) -> Result<i64> {
    let now = now_ms();
    let last: i64 = c.query_row("SELECT COALESCE(MAX(id),0) FROM orders", [], |r| r.get(0))?;
    let id = (now / 1000 - EPOCH).max(last + 1);
    c.execute(
        "INSERT INTO orders(id,tenant,action_id,incident_id,agent,host,verb,args,minutes,undo_of,state,created,expires) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'open',?11,?12)",
        params![id, tenant, action, incident, agent, host.to_lowercase(), verb, args.to_string(), minutes, undo_of, now, now + cfg.order_ttl_secs.max(60) * 1000],
    )?;
    Ok(id)
}

struct Action {
    incident: i64,
    verb: String,
    hosts: Vec<String>,
    args: Value,
    minutes: i64,
}
fn action(c: &Connection, tenant: &str, id: i64) -> Result<Action> {
    let r = c.query_row("SELECT incident_id,action,hosts,args,minutes FROM actions WHERE id=?1 AND tenant=?2", params![id, tenant], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get(4)?))
    })?;
    Ok(Action { incident: r.0, verb: r.1, hosts: serde_json::from_str(&r.2)?, args: serde_json::from_str(&r.3)?, minutes: r.4 })
}

/// Sends an approved action to the agents that can do it. Says so when nobody can.
pub fn issue(c: &Connection, cfg: &Policy, tenant: &str, id: i64) -> Result<String> {
    let a = action(c, tenant, id)?;
    let agents = policy::MEASURES.iter().any(|m| m.name == a.verb && m.agent);
    let (mut sent, mut not) = (Vec::new(), Vec::new());
    for h in a.hosts.iter().filter(|h| reach::outside(h)) {
        // The settings may have changed since it was asked for.
        if cfg.reach.who(tenant, &a.verb).contains(h) {
            order(c, cfg, tenant, id, a.incident, h, h, &a.verb, &a.args, a.minutes, None)?;
            sent.push(reach::called(h));
        } else {
            not.push(format!("{} is no longer in the settings", reach::called(h)));
        }
    }
    for h in a.hosts.iter().filter(|h| agents && !reach::outside(h)) {
        match responder(c, tenant, h, &a.verb)? {
            Ok(agent) => {
                // The first change on a machine destroys traces. So take a picture first.
                if !policy::only_reads(&a.verb) {
                    ensure_evidence(c, cfg, tenant, a.incident, h, "Recorded before anything is changed")?;
                }
                order(c, cfg, tenant, id, a.incident, &agent, h, &a.verb, &a.args, a.minutes, None)?;
                sent.push(h.clone());
            }
            Err(why) => not.push(why),
        }
    }
    let text = if sent.is_empty() {
        c.execute("UPDATE actions SET by_hand=1, result=?2 WHERE id=?1", params![id, not.join(". ")])?;
        format!("approved. Do it by hand and mark it as done{}", if not.is_empty() { String::new() } else { format!(": {}", not.join(". ")) })
    } else {
        c.execute("UPDATE actions SET result=?2 WHERE id=?1", params![id, not.join(". ")])?;
        format!("approved and sent to {}{}", sent.join(", "), if not.is_empty() { String::new() } else { format!(". Not sent elsewhere: {}", not.join(". ")) })
    };
    Ok(text)
}

/// How long a picture of a machine is as good as a new one, and how many are taken by
/// themselves within an hour. Whoever causes many alerts must not keep an agent busy.
const FRESH_MS: i64 = 15 * 60_000;
const AUTO_PER_HOUR: i64 = 4;

/// Records the state of a machine, unless that was done for this incident. Returns true if it was asked for now.
pub fn ensure_evidence(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, host: &str, reason: &str) -> Result<bool> {
    let since: i64 = c.query_row("SELECT first_seen FROM incidents WHERE id=?1", [incident], |r| r.get(0)).optional()?.unwrap_or(0);
    once(c, cfg, tenant, incident, host, evidence_ask(host, since), reason)
}
fn once(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, host: &str, ask: Ask, reason: &str) -> Result<bool> {
    let host = &host.to_lowercase();
    let has: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM orders WHERE incident_id=?1 AND host=?2 AND verb=?3 AND state IN ('open','done'))
             OR EXISTS(SELECT 1 FROM lent l JOIN orders o ON o.id=l.order_id WHERE l.incident_id=?1 AND o.host=?2 AND o.verb=?3 AND o.state IN ('open','done'))", params![incident, host, ask.action], |r| r.get(0))?;
    if has {
        return Ok(false);
    }
    let hour = now_ms() - 3_600_000;
    let newest: Option<(i64, i64)> = c
        .prepare_cached("SELECT id,created FROM orders WHERE tenant=?1 AND host=?2 AND verb=?3 AND undo_of IS NULL AND state IN ('open','done') AND created>?4 ORDER BY id DESC LIMIT 1")?
        .query_row(params![tenant, host, ask.action, hour], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let lately: i64 = c
        .prepare_cached("SELECT COUNT(*) FROM orders o JOIN actions a ON a.id=o.action_id WHERE o.tenant=?1 AND o.host=?2 AND o.verb=?3 AND o.created>?4 AND a.requested_by='policy'")?
        .query_row(params![tenant, host, ask.action, hour], |r| r.get(0))?;
    if let Some((order, _)) = newest.filter(|n| n.1 > now_ms() - FRESH_MS || lately >= AUTO_PER_HOUR) {
        c.execute("INSERT OR IGNORE INTO lent VALUES(?1,?2)", [incident, order])?;
        audit::record(c, tenant, "policy", "evidence.shared", json!({"incident": incident, "order": order, "host": host, "note": reason}))?;
        return Ok(false);
    }
    if lately >= AUTO_PER_HOUR || policy::refusal(cfg, &ask.action, &ask.target, &[]).is_some() || responder(c, tenant, host, &ask.action)?.is_err() {
        return Ok(false);
    }
    let now = now_ms();
    // Low impact and changes nothing there, so it needs no person.
    c.execute(
        "INSERT INTO actions(tenant,incident_id,action,kind,target,impact,status,reason,requested_by,requested_at,expires_at,approvals,step,hosts,args)
         VALUES(?1,?2,?3,'host',?4,'low','approved',?5,'policy',?6,?6,'[\"policy\"]',?7,?8,?9)",
        params![tenant, incident, ask.action, ask.target.value, reason, now, ask.step, serde_json::to_string(&ask.hosts)?, ask.args.to_string()],
    )?;
    let id = c.last_insert_rowid();
    audit::record(c, tenant, "policy", "evidence.requested", json!({"id": id, "incident": incident, "action": ask.action, "target": ask.target, "note": reason}))?;
    issue(c, cfg, tenant, id)?;
    Ok(true)
}

pub fn evidence_ask(host: &str, first_seen: i64) -> Ask {
    Ask {
        step: format!("collect_evidence:{}", host.to_lowercase()), action: "collect_evidence".into(), target: Entity::new("host", host), hosts: vec![host.to_lowercase()],
        // Preparations often start before the first alert.
        args: json!({"since": first_seen - 6 * 3_600_000}), minutes: 0,
    }
}

/// A deep examination. The server has the logs of this machine from some time on, so
/// the agent sends only those that are older. The time of arrival counts: one line with a
/// false date must not make it look as if everything were here.
pub fn examine_ask(c: &Connection, cfg: &Policy, tenant: &str, host: &str, first_seen: i64) -> Result<Ask> {
    let host = host.to_lowercase();
    let known: Option<i64> = match crate::store::tenant_id(c, tenant)? {
        Some(tid) => c.prepare_cached("SELECT received FROM blocks WHERE id=(SELECT MIN(block) FROM events WHERE tid=?1 AND host=?2)")?.query_row(params![tid, host], |r| r.get(0)).optional()?,
        None => None,
    };
    Ok(Ask {
        step: format!("examine_host:{host}"), action: "examine_host".into(), target: Entity::new("host", &host), hosts: vec![host],
        args: json!({"since": first_seen - cfg.dfir.days_back.clamp(1, 3650) * 86_400_000, "logs_until": known.unwrap_or(0)}), minutes: 0,
    })
}

/// Has a machine examined, unless that was done for this incident.
pub fn ensure_examined(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, host: &str, reason: &str) -> Result<bool> {
    let first: i64 = c.query_row("SELECT first_seen FROM incidents WHERE id=?1", [incident], |r| r.get(0)).optional()?.unwrap_or(0);
    let ask = examine_ask(c, cfg, tenant, host, first)?;
    once(c, cfg, tenant, incident, host, ask, reason)
}

/// What waits for one agent. Measures that protect come first, together with the picture that
/// is taken before them. Other evidence comes after that. The rules for an examination are added here and nowhere
/// else, because they are large.
pub fn waiting(c: &Connection, k: &Key, yara: &str) -> Result<Vec<Value>> {
    let now = now_ms();
    let rows = c
        .prepare_cached("SELECT id,verb,args,minutes,expires FROM orders WHERE tenant=?1 AND agent=?2 AND host=?3 AND state='open' AND expires>?4
             ORDER BY verb IN ('collect_evidence','examine_host','collect_file','collect_memory')
               AND NOT EXISTS(SELECT 1 FROM orders l WHERE l.incident_id=orders.incident_id AND l.host=orders.host AND l.state='open' AND l.id>orders.id
                 AND l.verb NOT IN ('collect_evidence','examine_host','collect_file','collect_memory')), id LIMIT 20")?
        .query_map(params![k.0, k.1, k.2, now], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "host": k.2, "verb": r.get::<_, String>(1)?, "args": crate::api::js(r, 2)?, "minutes": r.get::<_, i64>(3)?,
                "valid_secs": ((r.get::<_, i64>(4)? - now) / 1000).max(1)}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rows = rows;
    // One examination at a time runs there, so the first one is enough.
    if let Some(o) = rows.iter_mut().find(|o| o["verb"] == "examine_host" && !yara.is_empty()) {
        o["yara"] = yara.into();
    }
    Ok(rows)
}

/// Takes down what an agent reports. Reports about orders of others are ignored.
pub fn record(c: &Connection, k: &Key, results: &[Outcomes]) -> Result<()> {
    for r in results.iter().take(100) {
        if !["done", "failed", "undone", "ended"].contains(&r.state.as_str()) {
            continue;
        }
        let text = clean(&r.text, 1000);
        let found: Option<(i64, i64, String, Option<i64>)> = c
            .prepare_cached("SELECT action_id,incident_id,verb,undo_of FROM orders WHERE id=?1 AND tenant=?2 AND agent=?3 AND host=?4 AND state<>?5")?
            .query_row(params![r.id, k.0, k.1, k.2, r.state], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        let Some((action, incident, verb, undo_of)) = found else { continue };
        let now = now_ms();
        c.execute("UPDATE orders SET state=?2,text=?3,finished=?4 WHERE id=?1", params![r.id, r.state, text, now])?;
        audit::record(c, &k.0, &format!("agent {}", k.1), &format!("order.{}", r.state), json!({"order": r.id, "action": action, "incident": incident, "host": k.2, "verb": verb, "undo_of": undo_of, "text": text}))?;
        if let (Some(first), "failed") = (undo_of, r.state.as_str()) {
            c.execute("UPDATE orders SET text=?2 WHERE id=?1", params![first, format!("Still in force. Undoing it failed: {text}")])?;
        }
        settle(c, action)?;
    }
    Ok(())
}

/// Sums up what happened on the machines of one action.
fn settle(c: &Connection, action: i64) -> Result<()> {
    let all: Vec<(String, String, String)> = c
        .prepare_cached("SELECT host,state,text FROM orders WHERE action_id=?1 AND undo_of IS NULL ORDER BY host,id")?
        .query_map([action], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let n = |s: &str| all.iter().filter(|o| o.1 == s).count();
    let status = if n("open") > 0 {
        "approved"
    } else if n("done") == all.len() {
        "done"
    } else if n("done") > 0 {
        "partly"
    } else if n("undone") > 0 {
        "undone"
    } else if n("ended") > 0 {
        "ended"
    } else if n("cancelled") > 0 && n("failed") == 0 {
        "cancelled"
    } else {
        "failed"
    };
    let text = all.iter().filter(|o| !o.2.is_empty()).map(|o| if all.len() > 1 { format!("{}: {}", o.0, o.2) } else { o.2.clone() }).collect::<Vec<_>>().join(". ");
    c.execute("UPDATE actions SET status=?2, result=?3, done_at=CASE WHEN ?2 IN ('done','partly') THEN COALESCE(done_at,?4) ELSE done_at END WHERE id=?1", params![action, status, text, now_ms()])?;
    Ok(())
}

/// Orders nobody fetched in time. The agent refuses them too, by its own clock.
pub fn expire(c: &Connection, now: i64) -> Result<()> {
    let late: Vec<(i64, String, i64, String)> = c
        .prepare_cached("SELECT id,tenant,action_id,host FROM orders WHERE state='open' AND expires<=?1")?
        .query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    reach::expire(c, now)?;
    for (id, tenant, action, host) in late {
        let why = match host.as_str() {
            reach::LIST => "No firewall fetched the list in time, so it is off the list again. Look whether they still can",
            h if reach::outside(h) => "It did not work in time. Ask again if it is still needed",
            _ => "The agent did not report back in time. Ask again if it is still needed",
        };
        // What went wrong before stays readable.
        c.execute("UPDATE orders SET state='expired',text=?3||CASE WHEN text='' THEN '' ELSE '. '||text END,finished=?2 WHERE id=?1", params![id, now, why])?;
        audit::record(c, &tenant, "system", "order.expired", json!({"order": id, "action": action, "host": host}))?;
        settle(c, action)?;
    }
    Ok(())
}

/// Takes back orders that no agent has reported on. One that fetched its order a moment ago may
/// still carry it out. Its report then says so, and the measure can be undone.
pub fn cancel(c: &Connection, tenant: &str, action: i64, by: &str, why: &str) -> Result<()> {
    let n = c.execute("UPDATE orders SET state='cancelled',text=?2,finished=?3 WHERE action_id=?1 AND state='open' AND undo_of IS NULL", params![action, format!("Taken back before the agent reported: {why}"), now_ms()])?;
    if n > 0 {
        settle(c, action)?;
    } else {
        c.execute("UPDATE actions SET status='cancelled',result=?2 WHERE id=?1 AND status IN ('pending','approved')", params![action, format!("Taken back: {why}")])?;
    }
    audit::record(c, tenant, by, "action.withdrawn", json!({"id": action, "orders": n, "note": why}))
}

/// An approver changes their mind, or takes back what someone else approved.
pub fn withdraw(c: &Connection, who: &Identity, id: i64, note: &str) -> Result<Outcome> {
    let row: Option<(String, String, i64)> = c
        .query_row("SELECT status,requested_by,(SELECT COUNT(*) FROM orders WHERE action_id=a.id AND state='open' AND undo_of IS NULL) FROM actions a WHERE id=?1 AND tenant=?2", params![id, who.tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((status, by, open)) = row else { return Ok(Outcome::NotFound) };
    if who.role != Role::Approver && !(status == "pending" && by == who.name) {
        return Ok(Outcome::Refused("only an approver can take back what was approved".into()));
    }
    if !["pending", "approved"].contains(&status.as_str()) && open == 0 {
        return Ok(Outcome::Refused("nothing of this waits any more. Undo it instead".into()));
    }
    cancel(c, &who.tenant, id, &who.name, if note.is_empty() { "someone changed their mind" } else { note })?;
    Ok(Outcome::Done(if open > 0 { "taken back. An agent that is at it already will still report, and then it can be undone".into() } else { "taken back".into() }))
}

/// Takes back what an action did, on every machine where it is in force.
pub fn undo(c: &Connection, cfg: &Policy, who: &Identity, id: i64) -> Result<Outcome> {
    if who.role != Role::Approver {
        return Ok(Outcome::Refused("only an approver can undo a measure".into()));
    }
    let row: Option<(String, i64, String)> = c.query_row("SELECT action,incident_id,status FROM actions WHERE id=?1 AND tenant=?2", params![id, who.tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let Some((verb, incident, status)) = row else { return Ok(Outcome::NotFound) };
    if policy::only_reads(&verb) || verb == "stop_process" {
        return Ok(Outcome::Refused("this cannot be undone".into()));
    }
    let done: Vec<(i64, String, String)> = c
        .prepare_cached("SELECT id,agent,host FROM orders o WHERE action_id=?1 AND undo_of IS NULL AND state='done' AND NOT EXISTS(SELECT 1 FROM orders u WHERE u.undo_of=o.id AND u.state='open')")?
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let by_hand: bool = c.query_row("SELECT by_hand FROM actions WHERE id=?1", [id], |r| r.get(0))?;
    if by_hand && status == "done" {
        c.execute("UPDATE actions SET status='undone' WHERE id=?1", [id])?;
        audit::record(c, &who.tenant, &who.name, "action.undone", json!({"id": id, "incident": incident, "action": verb, "by_hand": true}))?;
        return Ok(Outcome::Done("marked as undone".into()));
    }
    if done.is_empty() {
        return Ok(Outcome::Refused("nothing of this is in force, or it is being undone already".into()));
    }
    let mut hosts = Vec::new();
    for (order_id, agent, host) in done {
        hosts.push(reach::called(&host));
        if host == reach::LIST {
            reach::unlist(c, &who.tenant, order_id, "undone", "Taken off the list. Firewalls notice at their next fetch")?;
            continue;
        }
        order(c, cfg, &who.tenant, id, incident, &agent, &host, "undo", &json!({"order": order_id}), 0, Some(order_id))?;
    }
    audit::record(c, &who.tenant, &who.name, "action.undo", json!({"id": id, "incident": incident, "action": verb, "hosts": hosts}))?;
    Ok(Outcome::Done(format!("undoing it on {}", hosts.join(", "))))
}

/// A person did it, or could not.
pub fn by_hand(c: &Connection, who: &Identity, id: i64, worked: bool, note: &str) -> Result<Outcome> {
    let now = now_ms();
    let n = c.execute(
        "UPDATE actions SET status=?3, result=?4, done_at=?5 WHERE id=?1 AND tenant=?2 AND by_hand=1 AND status='approved'",
        params![id, who.tenant, if worked { "done" } else { "failed" }, note, now],
    )?;
    if n == 0 {
        return Ok(Outcome::Refused("only an approved action that waits for a person can be marked".into()));
    }
    audit::record(c, &who.tenant, &who.name, if worked { "action.done_by_hand" } else { "action.failed_by_hand" }, json!({"id": id, "note": note}))?;
    Ok(Outcome::Done("noted".into()))
}

/// What changes how machines behave right now. `host` or `incident` narrow it down.
pub fn in_force(c: &Connection, tenant: &str, host: &str, incident: Option<i64>) -> Result<Vec<Value>> {
    let rows = c
        .prepare_cached(
            "SELECT o.id,o.action_id,o.incident_id,o.host,o.verb,a.target,o.finished,o.minutes,o.text,EXISTS(SELECT 1 FROM orders u WHERE u.undo_of=o.id AND u.state='open')
             FROM orders o JOIN actions a ON a.id=o.action_id
             WHERE o.tenant=?1 AND o.state='done' AND o.undo_of IS NULL AND o.verb NOT LIKE 'collect_%' AND o.verb NOT IN ('examine_host','stop_process')
               AND (?2='' OR o.host=?2) AND (?3 IS NULL OR o.incident_id=?3) ORDER BY o.id DESC LIMIT 500")?
        .query_map(params![tenant, host.to_lowercase(), incident], |r| {
            let (at, minutes): (i64, i64) = (r.get(6)?, r.get(7)?);
            Ok(json!({"order": r.get::<_, i64>(0)?, "action": r.get::<_, i64>(1)?, "incident": r.get::<_, i64>(2)?, "host": r.get::<_, String>(3)?, "verb": r.get::<_, String>(4)?,
                "target": r.get::<_, String>(5)?, "since": at, "until": (minutes > 0).then_some(at + minutes * 60_000), "text": r.get::<_, String>(8)?, "undoing": r.get::<_, bool>(9)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The machines of one action and how far each is, for the console.
pub fn orders_of(c: &Connection, action: i64) -> Result<Vec<Value>> {
    let one = |r: &Row| {
        Ok(json!({"id": r.get::<_, i64>(0)?, "host": r.get::<_, String>(1)?, "state": r.get::<_, String>(2)?, "text": r.get::<_, String>(3)?, "undo_of": r.get::<_, Option<i64>>(4)?,
            "created": r.get::<_, i64>(5)?, "finished": r.get::<_, Option<i64>>(6)?, "expires": r.get::<_, i64>(7)?}))
    };
    let rows = c.prepare_cached("SELECT id,host,state,text,undo_of,created,finished,expires FROM orders WHERE action_id=?1 ORDER BY id")?.query_map([action], one)?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Agents that take orders, for the console.
pub fn responders(c: &Connection, tenant: &str, host: &str) -> Result<Vec<Value>> {
    let rows = c
        .prepare_cached("SELECT r.name,r.host,r.verbs,r.problems,r.seen FROM responders r JOIN tokens t ON t.tenant=r.tenant AND t.name=r.name
             WHERE r.tenant=?1 AND (?2='' OR r.host=?2) AND t.revoked IS NULL ORDER BY r.host,r.name LIMIT 5000")?
        .query_map(params![tenant, host.to_lowercase()], |r| {
            Ok(json!({"name": r.get::<_, String>(0)?, "host": r.get::<_, String>(1)?, "can": crate::api::js(r, 2)?, "problems": crate::api::js(r, 3)?, "seen": r.get::<_, i64>(4)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The measure that brings in evidence of this kind.
pub fn verb_for(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "snapshot" => "collect_evidence",
        "examination" => "examine_host",
        "file" => "collect_file",
        "memory" => "collect_memory",
        _ => return None,
    })
}

/// The order that something handed in belongs to: the incident and what was asked for.
pub fn expects(c: &Connection, k: &Key, order: i64, kind: &str) -> Result<Option<i64>> {
    let Some(verb) = verb_for(kind) else { return Ok(None) };
    Ok(c.query_row("SELECT incident_id FROM orders WHERE id=?1 AND tenant=?2 AND agent=?3 AND host=?4 AND verb=?5 AND state IN ('open','expired','cancelled')", params![order, k.0, k.1, k.2, verb], |r| r.get(0)).optional()?)
}

pub struct Exhibit<'a> {
    pub order: i64,
    pub kind: &'a str,
    pub name: &'a str,
    pub sha256: &'a str,
    pub size: i64,
    pub clues: Value,
    /// Number and start of every program that was running.
    pub alive: Value,
    /// What is known about it from reading it once.
    pub summary: Value,
}

/// Notes what an agent handed in. The fingerprint in the audit log proves later that nobody changed it.
pub fn exhibit(c: &Connection, k: &Key, x: &Exhibit) -> Result<bool> {
    let known: Option<String> = c.query_row("SELECT sha256 FROM exhibits WHERE order_id=?1", [x.order], |r| r.get(0)).optional()?;
    if let Some(h) = known {
        return Ok(h == x.sha256);
    }
    let Some(incident) = expects(c, k, x.order, x.kind)? else { return Ok(false) };
    c.execute(
        "INSERT INTO exhibits(tenant,incident_id,order_id,host,agent,kind,name,sha256,size,received,clues,alive,summary) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![k.0, incident, x.order, k.2, k.1, x.kind, clean(x.name, 1000), x.sha256, x.size, now_ms(), x.clues.to_string(), x.alive.to_string(), x.summary.to_string()],
    ).context("noting what was handed in")?;
    audit::record(c, &k.0, &format!("agent {}", k.1), "evidence.stored",
        json!({"exhibit": c.last_insert_rowid(), "incident": incident, "order": x.order, "host": k.2, "kind": x.kind, "name": clean(x.name, 300), "sha256": x.sha256, "size": x.size}))?;
    Ok(true)
}

/// Whether an action may be started by an analyst alone.
pub fn harmless(action: &str) -> bool {
    policy::MEASURES.iter().any(|m| m.name == action && m.impact == Impact::Low)
}
