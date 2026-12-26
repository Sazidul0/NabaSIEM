//! What may be done, to what, and who must agree. None of this is visible to a
//! model or can be changed by one.
use crate::config::Policy;
use crate::model::{is_external_ip, now_ms, sha256_hex, Entity};
use crate::store::{Identity, Role};
use crate::{audit, reach, respond, store};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
    /// Changes nothing on the machine. An analyst may start it alone.
    Low,
    /// Touches one address, file or program.
    Medium,
    /// Can stop a person or a machine from working.
    High,
}
impl Impact {
    pub fn as_str(self) -> &'static str {
        match self {
            Impact::Low => "low",
            Impact::Medium => "medium",
            Impact::High => "high",
        }
    }
}

pub struct Measure {
    pub name: &'static str,
    /// What it is aimed at.
    pub kind: &'static str,
    pub impact: Impact,
    /// An agent can do it. Otherwise it is always work for a person.
    pub agent: bool,
    /// A model may suggest it. The others come from the response plan, which is code.
    pub model: bool,
}
const fn measure(name: &'static str, kind: &'static str, impact: Impact, agent: bool, model: bool) -> Measure {
    Measure { name, kind, impact, agent, model }
}

/// The complete list. A name outside it cannot become an action.
pub const MEASURES: &[Measure] = &[
    measure("collect_evidence", "host", Impact::Low, true, false),
    measure("examine_host", "host", Impact::Low, true, false),
    // Both may hold anything, such as private documents or passwords, so an approver decides.
    measure("collect_file", "file", Impact::Medium, true, false),
    measure("collect_memory", "process", Impact::Medium, true, false),
    measure("stop_process", "process", Impact::Medium, true, false),
    measure("block_ip", "ip", Impact::Medium, true, true),
    measure("block_domain", "domain", Impact::Medium, false, true),
    measure("isolate_host", "host", Impact::High, true, true),
    measure("disable_user", "user", Impact::High, true, true),
    measure("quarantine_file", "file", Impact::Medium, true, false),
    measure("disable_autorun", "autorun", Impact::Medium, true, false),
];

pub fn lookup(action: &str, kind: &str) -> Option<&'static Measure> {
    MEASURES.iter().find(|m| m.name == action && m.kind == kind)
}

/// Reads something and leaves the machine as it is. Part of the forensic module.
pub fn only_reads(action: &str) -> bool {
    ["collect_evidence", "examine_host", "collect_file", "collect_memory"].contains(&action)
}

/// A reason to refuse outright, whoever asks. `hosts` are the machines it would happen on.
pub fn refusal(cfg: &Policy, action: &str, target: &Entity, hosts: &[String]) -> Option<String> {
    let Some(m) = lookup(action, &target.kind) else {
        return Some(format!("'{action}' is not an allowed action for a {}", target.kind));
    };
    if only_reads(action) && !cfg.dfir.on() {
        return Some("the forensic module is switched off".into());
    }
    // A machine may be listed by its short name and report its long one, or the other way round.
    // An address may stand there as part of a network, and a name as part of a longer one.
    let covers = |p: &Entity, v: &str| match p.kind.as_str() {
        "host" => store::same_host(&p.value, v),
        "ip" => crate::auth::Net::parse(&p.value).is_some_and(|n| v.parse().is_ok_and(|a| n.contains(a))),
        "domain" => v.len() > p.value.len() && v.to_lowercase().ends_with(&format!(".{}", p.value.to_lowercase())),
        _ => false,
    };
    let listed = |kind: &str, v: &str| cfg.protected.iter().any(|p| p.kind == kind && (p.value.eq_ignore_ascii_case(v) || covers(p, v)));
    // An account can be written as name, name@machine or DOMAIN\name.
    let base = target.value.split('@').next().unwrap_or("").rsplit('\\').next().unwrap_or("");
    if listed(&target.kind, &target.value) || (target.kind == "user" && listed("user", base)) {
        return Some(format!("{} is on the protected list", target.value));
    }
    // Blocking one address on a protected machine does not stop its work. The rest could.
    if m.impact > Impact::Low && action != "block_ip" && !only_reads(action) {
        if let Some(h) = hosts.iter().find(|h| listed("host", h)) {
            return Some(format!("{h} is on the protected list"));
        }
    }
    if target.kind == "ip" && !is_external_ip(&target.value) {
        return Some(format!("{} is an internal address; isolate the host instead", target.value));
    }
    if hosts.iter().any(|h| reach::outside(h)) {
        return reach::refusal(cfg, target);
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done(String),
    NotFound,
    Refused(String),
}

/// Something that could be done, with all an agent needs to do it. Made by code from
/// the server's own data. Neither a model nor a web request can fill in `args`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Ask {
    /// The same for the same measure, so that it is never asked for twice.
    pub step: String,
    pub action: String,
    pub target: Entity,
    pub hosts: Vec<String>,
    pub args: Value,
    /// Undone by itself after this time. 0 = stays.
    pub minutes: i64,
}
impl Ask {
    /// Stands for exactly this measure on exactly these machines. Whoever agrees sends back
    /// the mark of what was on the screen, so nobody agrees to something else.
    pub fn mark(&self) -> String {
        sha256_hex(&[&self.action, &self.target.kind, &self.target.value, &json!(self.hosts).to_string(), &self.args.to_string(), &self.minutes.to_string()])[..16].into()
    }
    /// What an agent would be told, in words.
    pub fn details(&self) -> String {
        let text = |k: &str| self.args[k].as_str().filter(|t| !t.is_empty());
        let mut all = Vec::new();
        if let Some(pid) = self.args["pid"].as_i64() {
            let start = chrono::DateTime::from_timestamp_millis(self.args["start"].as_i64().unwrap_or(0)).unwrap_or_default().format("%Y-%m-%d %H:%M:%S UTC");
            all.push(format!("process {pid}, {}, there since {start}", text("image").unwrap_or("unknown program")));
        }
        for (k, what) in [("path", "file"), ("sha256", "fingerprint"), ("name", "entry"), ("value", "which starts"), ("ip", "address"), ("user", "account")] {
            all.extend(text(k).map(|t| format!("{what} {t}")));
        }
        if !self.hosts.is_empty() {
            let more = if self.hosts.len() > 10 { format!(" and {} more", self.hosts.len() - 10) } else { String::new() };
            all.push(format!("{} {}{more}", if reach::outside(&self.hosts[0]) { "through" } else { "on" }, self.hosts.iter().take(10).map(|h| reach::called(h)).collect::<Vec<_>>().join(", ")));
        }
        if self.minutes > 0 {
            all.push(if self.minutes % 1440 == 0 { format!("for {} days", self.minutes / 1440) } else { format!("for {} minutes", self.minutes) });
        }
        all.join(", ")
    }
}

/// A measure aimed at something the incident itself names.
/// Where no agent can do it, another system may, see `reach`.
pub fn simple(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, action: &str, target: &Entity) -> Result<Ask> {
    let hosts: Vec<String> = c
        .prepare_cached("SELECT value FROM incident_entities WHERE incident_id=?1 AND tenant=?2 AND kind='host' ORDER BY value LIMIT 50")?
        .query_map(params![incident, tenant], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let (hosts, args, minutes) = match action {
        "block_ip" => (hosts, json!({"ip": target.value}), 7 * 24 * 60),
        "block_domain" => (cfg.reach.who(tenant, action), json!({}), 0),
        "isolate_host" if respond::responder(c, tenant, &target.value, action)?.is_err() && !cfg.reach.who(tenant, action).is_empty() => (cfg.reach.who(tenant, action), json!({}), 0),
        "isolate_host" | "collect_evidence" => (vec![target.value.clone()], json!({}), 0),
        "disable_user" => {
            // Only where this account is a local one. An agent cannot change a directory.
            let on: Vec<String> = hosts.into_iter().filter(|h| local_name(&target.value, h).is_some()).collect();
            if on.is_empty() {
                return Ok(Ask { step: format!("{action}:{}", target.value), action: action.into(), target: target.clone(), hosts: cfg.reach.who(tenant, action), args: json!({}), minutes: 0 });
            }
            let name = on.first().and_then(|h| local_name(&target.value, h)).unwrap_or_default();
            (on, json!({"user": name}), 0)
        }
        _ => (vec![], json!({}), 0),
    };
    Ok(Ask { step: format!("{action}:{}", target.value), action: action.into(), target: target.clone(), hosts, args, minutes })
}

/// The name of an account as the machine itself knows it. None = it belongs elsewhere.
pub fn local_name(user: &str, host: &str) -> Option<String> {
    let short = host.split('.').next().unwrap_or(host);
    let here = |s: &str| s.eq_ignore_ascii_case(host) || s.eq_ignore_ascii_case(short);
    if let Some((domain, name)) = user.split_once('\\') {
        return here(domain).then(|| name.to_string());
    }
    match user.rsplit_once('@') {
        Some((name, at)) => here(at).then(|| name.to_string()),
        None => Some(user.to_string()),
    }
}

/// Files a request for something the incident names. Nothing happens until a person approves it.
#[allow(clippy::too_many_arguments)]
pub fn request(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, action: &str, target: &Entity, reason: &str, by: &str) -> Result<Outcome> {
    // The target must belong to the incident, so approval is always in context.
    let known: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM incident_entities WHERE incident_id=?1 AND tenant=?2 AND kind=?3 AND value=?4)",
        params![incident, tenant, target.kind, target.value],
        |r| r.get(0),
    )?;
    if !known {
        return Ok(Outcome::NotFound);
    }
    let ask = simple(c, cfg, tenant, incident, action, target)?;
    Ok(file(c, cfg, tenant, incident, &ask, reason, by)?.0)
}

/// The same for a step of the plan. Returns the number of the request, too.
pub fn file(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, ask: &Ask, reason: &str, by: &str) -> Result<(Outcome, Option<i64>)> {
    let open: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2 AND status='open')", params![incident, tenant], |r| r.get(0))?;
    if !open {
        return Ok((Outcome::NotFound, None));
    }
    let now = now_ms();
    expire(c, now)?;
    let refused = refusal(cfg, &ask.action, &ask.target, &ask.hosts);
    let before: Option<(i64, String, String, String, i64)> = c
        .query_row("SELECT id,status,hosts,args,minutes FROM actions WHERE tenant=?1 AND incident_id=?2 AND step=?3 ORDER BY id DESC LIMIT 1", params![tenant, incident, ask.step],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .optional()?;
    let machine = ["rules", "local"].contains(&by);
    if let Some((id, status, hosts, args, minutes)) = before {
        let same = (hosts, args, minutes) == (json!(ask.hosts).to_string(), ask.args.to_string(), ask.minutes);
        let answer = match status.as_str() {
            // The person looked at the plan of now. What waits there is from before, perhaps for fewer machines.
            "pending" if !machine && !same && !only_reads(&ask.action) => {
                c.execute("UPDATE actions SET status='cancelled', result='A newer request took its place' WHERE id=?1", [id])?;
                audit::record(c, tenant, by, "action.replaced", json!({"id": id, "incident": incident}))?;
                ""
            }
            "pending" | "approved" => "already requested",
            "blocked" if refused.is_some() => "already refused by policy",
            // Evidence may be collected again. For the rest, what is done is done.
            "done" | "partly" if !only_reads(&ask.action) => "already done",
            // A person said no. A machine does not ask twice.
            "denied" | "undone" | "cancelled" if machine => "already decided",
            _ => "",
        };
        if !answer.is_empty() {
            return Ok((Outcome::Done(answer.into()), Some(id)));
        }
    }
    let impact = lookup(&ask.action, &ask.target.kind).map_or(Impact::High, |m| m.impact);
    let (status, why) = match refused {
        Some(r) => ("blocked", format!("{reason} (blocked by policy: {r})")),
        None => ("pending", reason.to_string()),
    };
    c.execute(
        "INSERT INTO actions(tenant,incident_id,action,kind,target,impact,status,reason,requested_by,requested_at,expires_at,step,hosts,args,minutes)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![tenant, incident, ask.action, ask.target.kind, ask.target.value, impact.as_str(), status, why, by, now, now + cfg.approval_ttl_secs * 1000,
            ask.step, serde_json::to_string(&ask.hosts)?, ask.args.to_string(), ask.minutes],
    )?;
    let id = c.last_insert_rowid();
    audit::record(c, tenant, by, &format!("action.{}", if status == "blocked" { "blocked" } else { "requested" }),
        json!({"id": id, "incident": incident, "action": ask.action, "target": ask.target, "hosts": ask.hosts, "args": ask.args, "reason": why}))?;
    Ok((if status == "blocked" { Outcome::Refused(why) } else { Outcome::Done("waiting for approval".into()) }, Some(id)))
}

/// Unanswered requests lapse. Silence is never consent.
pub fn expire(c: &Connection, now: i64) -> Result<()> {
    let mut st = c.prepare_cached("SELECT id,tenant FROM actions WHERE status='pending' AND expires_at<=?1")?;
    let late: Vec<(i64, String)> = st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
    for (id, tenant) in late {
        c.execute("UPDATE actions SET status='expired' WHERE id=?1", [id])?;
        audit::record(c, &tenant, "system", "action.expired", json!({"id": id}))?;
    }
    Ok(())
}

pub fn decide(c: &Connection, cfg: &Policy, who: &Identity, id: i64, approve: bool, note: &str) -> Result<Outcome> {
    let now = now_ms();
    expire(c, now)?;
    let row: Option<(String, String, String, String, String, String, String, i64, String)> = c
        .query_row(
            "SELECT action,kind,target,impact,status,requested_by,approvals,incident_id,hosts FROM actions WHERE id=?1 AND tenant=?2",
            params![id, who.tenant],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
        )
        .optional()?;
    let low = row.as_ref().is_some_and(|r| r.3 == "low");
    if who.role != Role::Approver && !(low && who.role == Role::Analyst) {
        return Ok(Outcome::Refused("your role cannot decide on actions".into()));
    }
    let Some((action, kind, value, impact, status, requested_by, approvals, incident, hosts)) = row else { return Ok(Outcome::NotFound) };
    if status != "pending" {
        return Ok(Outcome::Refused(format!("this request is already {status}")));
    }
    let target = Entity { kind, value };
    if !approve {
        c.execute("UPDATE actions SET status='denied' WHERE id=?1", [id])?;
        audit::record(c, &who.tenant, &who.name, "action.denied", json!({"id": id, "note": note}))?;
        return Ok(Outcome::Done("denied".into()));
    }
    // Check policy again: the protected list may have changed since the request.
    if let Some(r) = refusal(cfg, &action, &target, &serde_json::from_str::<Vec<String>>(&hosts)?) {
        return Ok(Outcome::Refused(r));
    }
    let high = impact == "high";
    if high && requested_by == who.name {
        return Ok(Outcome::Refused("a high-impact action needs someone other than the requester".into()));
    }
    if !low {
        let before: Vec<(String, String, String)> = c
            .prepare_cached("SELECT kind,target,hosts FROM actions WHERE tenant=?1 AND action NOT IN ('collect_file','collect_memory') AND id IN (SELECT json_extract(detail,'$.id') FROM audit WHERE tenant=?1 AND what='action.approved' AND time>=?2)")?
            .query_map(params![who.tenant, now - 3_600_000], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut all: BTreeSet<String> = before.iter().flat_map(|(k, v, h)| affected(k, v, h)).collect();
        let n = all.len();
        all.extend(affected(&target.kind, &target.value, &hosts));
        if all.len() > n && all.len() > cfg.max_affected_per_hour {
            return Ok(Outcome::Refused(format!("this would be more than {} machines, accounts and addresses per hour (policy.max_affected_per_hour)", cfg.max_affected_per_hour)));
        }
    }
    let mut names: Vec<String> = serde_json::from_str(&approvals)?;
    if names.contains(&who.name) {
        return Ok(Outcome::Refused("you already approved this; a second person is needed".into()));
    }
    names.push(who.name.clone());
    let need = if high && cfg.two_person_high { 2 } else { 1 };
    let complete = names.len() >= need;
    c.execute(
        "UPDATE actions SET approvals=?2, status=?3 WHERE id=?1",
        params![id, serde_json::to_string(&names)?, if complete { "approved" } else { "pending" }],
    )?;
    let what = if low { "evidence.requested" } else if complete { "action.approved" } else { "action.first_approval" };
    audit::record(c, &who.tenant, &who.name, what,
        json!({"id": id, "incident": incident, "action": action, "target": target, "note": note}))?;
    if !complete {
        return Ok(Outcome::Done("first approval recorded; a second person is needed".into()));
    }
    Ok(Outcome::Done(respond::issue(c, cfg, &who.tenant, id)?))
}

/// What a measure touches: its machines, and the account or address it is about.
fn affected(kind: &str, target: &str, hosts: &str) -> Vec<String> {
    let mut all: Vec<String> = serde_json::from_str::<Vec<String>>(hosts).unwrap_or_default().into_iter().map(|h| format!("host:{}", h.to_lowercase())).collect();
    if matches!(kind, "host" | "user" | "ip" | "domain") {
        all.push(format!("{kind}:{}", target.to_lowercase()));
    }
    all
}

/// Changes when an alert joins the incident. More of the same kind changes nothing.
pub fn seen_mark(c: &Connection, incident: i64) -> Result<String> {
    Ok(c.prepare_cached("SELECT COUNT(*)||'-'||COALESCE(MAX(id),0) FROM alerts WHERE incident_id=?1")?.query_row([incident], |r| r.get(0))?)
}

/// `seen` is the mark of the alerts that were on the screen.
pub fn close(c: &Connection, cfg: &Policy, who: &Identity, incident: i64, disposition: &str, note: &str, seen: &str) -> Result<Outcome> {
    if !["true_positive", "false_positive", "benign_expected"].contains(&disposition) {
        return Ok(Outcome::Refused("disposition must be true_positive, false_positive or benign_expected".into()));
    }
    let score: Option<i64> = c.query_row("SELECT MAX(score,final_score) FROM incidents WHERE id=?1 AND tenant=?2 AND status='open'", params![incident, who.tenant], |r| r.get(0)).optional()?;
    let Some(score) = score else { return Ok(Outcome::NotFound) };
    if seen != seen_mark(c, incident)? {
        return Ok(Outcome::Refused("alerts were added since you looked at it. Look at them first".into()));
    }
    let attack = disposition == "true_positive";
    if !attack && cfg.approver_closes_score > 0 && score >= cfg.approver_closes_score && who.role != Role::Approver {
        return Ok(Outcome::Refused(format!("an incident with a score of {score} can only be closed as harmless by an approver (policy.approver_closes_score)")));
    }
    c.execute(
        "UPDATE incidents SET status='closed', disposition=?2, closed_by=?3, note=?4, updated=?5, rescore_at=NULL WHERE id=?1",
        params![incident, disposition, who.name, note, now_ms()],
    )?;
    c.execute("UPDATE actions SET status='cancelled' WHERE incident_id=?1 AND status='pending'", [incident])?;
    audit::record(c, &who.tenant, &who.name, "incident.closed", json!({"incident": incident, "disposition": disposition, "note": note}))?;
    let mut said = String::from("closed");
    let on_the_way: Vec<i64> = c
        .prepare_cached("SELECT id FROM actions a WHERE incident_id=?1 AND (status='approved' OR EXISTS(SELECT 1 FROM orders o WHERE o.action_id=a.id AND o.state='open' AND o.undo_of IS NULL))")?
        .query_map([incident], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if !on_the_way.is_empty() && attack {
        said += &format!(". {} approved measure(s) are still on their way", on_the_way.len());
    } else if !on_the_way.is_empty() {
        for id in &on_the_way {
            respond::cancel(c, &who.tenant, *id, &who.name, "the incident was closed as harmless")?;
        }
        said += &format!(". {} approved measure(s) that nobody had carried out yet were taken back", on_the_way.len());
    }
    let left = respond::in_force(c, &who.tenant, "", Some(incident))?.len();
    if left > 0 {
        said += &format!(". {left} measure(s) stay in force on the machines until someone undoes them");
    }
    Ok(Outcome::Done(said))
}

/// People make mistakes, and new facts turn up.
pub fn reopen(c: &Connection, who: &Identity, incident: i64, note: &str) -> Result<Outcome> {
    let was: Option<(String, Option<String>, Option<String>)> = c
        .query_row("SELECT status,disposition,closed_by FROM incidents WHERE id=?1 AND tenant=?2", params![incident, who.tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((status, disposition, closed_by)) = was else { return Ok(Outcome::NotFound) };
    if status != "closed" {
        return Ok(Outcome::Refused(format!("this incident is {status}, not closed")));
    }
    let now = now_ms();
    c.execute("UPDATE incidents SET status='open', disposition=NULL, closed_by=NULL, note=NULL, updated=?2, rescore_at=?2 WHERE id=?1", params![incident, now])?;
    audit::record(c, &who.tenant, &who.name, "incident.reopened", json!({"incident": incident, "was": disposition, "closed_by": closed_by, "note": note}))?;
    Ok(Outcome::Done("open again".into()))
}

/// Used by `init` to create the first people and senders.
pub fn seed(c: &Connection, tenant: &str) -> Result<Vec<(Role, String)>> {
    [("sender", Role::Ingest), ("analyst", Role::Analyst), ("approver", Role::Approver)]
        .into_iter()
        .map(|(n, r)| Ok((r, new_token(c, tenant, n, r, r.usual_days())?)))
        .collect()
}

pub fn new_token(c: &Connection, tenant: &str, name: &str, role: Role, days: i64) -> Result<String> {
    let t = store::create_token(c, tenant, name, role, days)?;
    audit::record(c, tenant, "console", "token.created", json!({"name": name, "role": role.as_str(), "days": days}))?;
    Ok(t)
}

pub fn renew_token(c: &Connection, tenant: &str, name: &str, days: Option<i64>) -> Result<Option<String>> {
    let Some((token, role)) = store::renew_token(c, tenant, name, days)? else { return Ok(None) };
    audit::record(c, tenant, "console", "token.renewed", json!({"name": name, "role": role.as_str(), "days": days.unwrap_or(role.usual_days())}))?;
    Ok(Some(token))
}

/// Returns how many approvals of this person were taken back, because they had no effect yet.
/// None = there is no such token.
pub fn revoke_token(c: &Connection, tenant: &str, name: &str) -> Result<Option<usize>> {
    // Somebody who signs in through the company has sessions, but no token.
    let sessions = crate::signin::end_all(c, tenant, name)?;
    if !store::revoke_token(c, tenant, name)? && sessions == 0 {
        return Ok(None);
    }
    audit::record(c, tenant, "console", "token.revoked", json!({"name": name}))?;
    let theirs: Vec<(i64, String, String)> = c
        .prepare_cached("SELECT id,status,approvals FROM actions a WHERE tenant=?1 AND EXISTS(SELECT 1 FROM json_each(a.approvals) WHERE value=?2)
             AND (status IN ('pending','approved') OR EXISTS(SELECT 1 FROM orders o WHERE o.action_id=a.id AND o.state='open' AND o.undo_of IS NULL))")?
        .query_map([tenant, name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, status, approvals) in &theirs {
        if status == "pending" {
            let rest: Vec<String> = serde_json::from_str::<Vec<String>>(approvals)?.into_iter().filter(|n| n != name).collect();
            c.execute("UPDATE actions SET approvals=?2 WHERE id=?1", params![id, json!(rest).to_string()])?;
            audit::record(c, tenant, "console", "action.approval_removed", json!({"id": id, "name": name}))?;
        } else {
            respond::cancel(c, tenant, *id, "console", &format!("the token of {name}, who approved it, was revoked"))?;
        }
    }
    Ok(Some(theirs.len()))
}
