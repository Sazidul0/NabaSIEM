//! Turns an investigation into a response plan: record evidence, contain, clean up,
//! recover, learn (NIST SP 800-61r3). The steps come from code and the server's own
//! data. A person decides on each of them.
use crate::config::Policy;
use crate::forensics::{self, Clue, Fix};
use crate::investigate::{is_agent, is_starter, odd_place, Case, Lead};
use crate::model::{is_external_ip, now_ms, user_entity, Entity, Level};
use crate::policy::{self, Ask, Impact, Outcome};
use crate::store::{Identity, Role};
use crate::search::base_name;
use crate::{audit, reach, respond, store};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const HOUR: i64 = 3_600_000;
/// After this long without a word from a machine, its silence says nothing.
const BLIND: i64 = 6 * HOUR;
/// How long to look for signs that the attacker is back.
const WATCH: i64 = 72 * HOUR;
const MAX_STEPS: usize = 60;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Step {
    pub key: String,
    /// evidence, contain, eradicate, recover or learn
    pub phase: &'static str,
    pub title: String,
    pub why: String,
    /// Events that show it.
    pub evidence: Vec<String>,
    pub cost: String,
    pub undo: String,
    /// The facts speak for it. The others are possible, and a person has to weigh them.
    pub advised: bool,
    /// open, pending, approved, done, partly, failed, denied, expired, blocked, undone, ended, skipped, waiting or alarm
    pub state: String,
    pub note: String,
    /// The latest request for this step.
    pub action: Option<i64>,
    /// None = work for a person.
    pub ask: Option<Ask>,
    /// Taking back this earlier action is what the step does.
    pub undoes: Option<i64>,
    /// Exactly what would be ordered, and the mark that has to come back with an approval.
    pub details: String,
    pub mark: String,
}

fn cost(verb: &str) -> (&'static str, &'static str) {
    match verb {
        "collect_evidence" => ("Reads for some seconds. Changes nothing", "Nothing to undo"),
        "examine_host" => ("Reads for some minutes at the lowest priority. Changes nothing", "Nothing to undo"),
        "collect_memory" => ("Copies the memory of one program to the server while it runs. It may hold passwords and private data", "Nothing to undo"),
        "collect_file" => ("Copies one file to the server. It may hold private data", "Nothing to undo"),
        "stop_process" => ("Work that the program had not saved is lost", "Cannot be undone. Start the program again if it was needed"),
        "block_ip" => ("Nothing on these machines can reach that address, for 7 days", "The agents remove the block"),
        "block_domain" => ("Nobody can reach that name", "Remove the entry again"),
        "isolate_host" => ("The machine can talk to nothing but this server. Whatever it does for others stops", "The agent connects it again"),
        "disable_user" => ("The person cannot sign in, and their programs on the machine end", "The agent switches the account on again"),
        "quarantine_file" => ("Whatever needs the file stops working", "The agent puts the file back as it was"),
        "disable_autorun" => ("The program no longer starts by itself", "The agent puts the entry back as it was"),
        _ => ("", ""),
    }
}

struct Maker<'a> {
    c: &'a Connection,
    cfg: &'a Policy,
    tenant: &'a str,
    incident: i64,
    steps: Vec<Step>,
}
impl Maker<'_> {
    fn push(&mut self, s: Step) {
        // The first reason counts. More evidence for the same step is added to it.
        if let Some(old) = self.steps.iter_mut().find(|x| x.key == s.key) {
            old.advised |= s.advised;
            old.evidence.extend(s.evidence.into_iter().filter(|e| !old.evidence.contains(e)).collect::<Vec<_>>());
        } else if self.steps.len() < MAX_STEPS {
            self.steps.push(s);
        }
    }
    fn measure(&mut self, phase: &'static str, title: String, why: String, evidence: Vec<String>, advised: bool, ask: Ask) {
        let (cost, undo) = cost(&ask.action);
        let far = ask.hosts.first().is_some_and(|h| reach::outside(h));
        let cost = if far && ask.action == "block_ip" { "Nobody behind the firewalls can reach that address, for 7 days. Others may share it" } else { cost };
        let undo = if far { "This server takes it back the same way" } else { undo };
        self.push(Step { key: ask.step.clone(), phase, title, why, evidence, cost: cost.into(), undo: undo.into(), advised, details: ask.details(), mark: ask.mark(), ask: Some(ask), ..Default::default() });
    }
    fn simple(&mut self, phase: &'static str, action: &str, target: &Entity, title: String, why: String, evidence: Vec<String>, advised: bool) -> Result<()> {
        let ask = policy::simple(self.c, self.cfg, self.tenant, self.incident, action, target)?;
        self.measure(phase, title, why, evidence, advised, ask);
        Ok(())
    }
    fn person(&mut self, phase: &'static str, key: &str, title: String, why: String, evidence: Vec<String>) {
        self.push(Step { key: key.into(), phase, title, why, evidence, advised: true, ..Default::default() });
    }
    fn fix(&mut self, host: &str, f: &Fix, why: String, evidence: Vec<String>, advised: bool) {
        let t = &f.target.value;
        let (phase, title) = match f.action.as_str() {
            "collect_memory" => ("evidence", format!("Copy the memory of {t} on {host}")),
            "collect_file" => ("evidence", format!("Get a copy of {t} from {host}")),
            "stop_process" => ("contain", format!("Stop {t} on {host}, with everything it started")),
            "quarantine_file" => ("eradicate", format!("Take {t} on {host} out of use")),
            _ => ("eradicate", format!("Stop {t} on {host} from starting by itself")),
        };
        self.measure(phase, title, why, evidence, advised, f.ask(host));
    }
}

/// When it was taken, what stood out, what was running, and what could not be read.
type Picture = (i64, Vec<Clue>, Vec<(i64, i64)>, Unread);

/// Parts of a picture or examination that are missing or not complete.
enum Unread {
    These(BTreeSet<String>),
    /// It broke off. Only these were read in full.
    AllBut(BTreeSet<String>),
}
impl Unread {
    fn of(kind: &str, s: &Value) -> Self {
        let list = |k: &str| s[k].as_array().cloned().unwrap_or_default();
        let name = |v: &Value| v.as_str().map(String::from);
        if kind == "snapshot" {
            // A picture that nobody could read says nothing at all.
            return if s["missing"].is_array() { Self::These(list("missing").iter().filter_map(|m| name(&m[0])).collect()) } else { Self::AllBut(Default::default()) };
        }
        let (short, full): (Vec<Value>, Vec<Value>) = list("parts").into_iter().partition(|p| p["short"].is_string());
        let names = |l: Vec<Value>| l.iter().filter_map(|p| name(&p["part"])).collect();
        if s["complete"] == true { Self::These(names(short)) } else { Self::AllBut(names(full)) }
    }
    fn has(&self, part: &str) -> bool {
        match self {
            Self::These(p) => p.contains(part),
            Self::AllBut(p) => !p.contains(part),
        }
    }
}
/// What a comparison says, and whether it settles the matter.
fn verdict(what: &str, first: &Picture, last: &Picture) -> (String, bool) {
    let d = forensics::compare(&first.1, &last.1, |p| last.3.has(p));
    let mut why = format!("Compared with the first {what}: {} gone, {} still there, {} new", d.gone.len(), d.still.len(), d.new.len());
    if !d.unsure.is_empty() {
        let parts: BTreeSet<&str> = d.unsure.iter().map(|c| c.part.as_str()).collect();
        why += &format!(". {} could not be checked, because this time these parts were not read in full: {}", d.unsure.len(), parts.into_iter().collect::<Vec<_>>().join(", "));
    }
    if let Some(c) = d.still.iter().chain(&d.new).max_by_key(|c| c.level) {
        why += &format!(". Look at: {}", c.text);
    }
    (why, d.unsure.is_empty())
}

/// All pictures or examinations of each machine, oldest first.
fn pictures(c: &Connection, tenant: &str, incident: i64, kind: &str) -> Result<BTreeMap<String, Vec<Picture>>> {
    let mut out: BTreeMap<String, Vec<Picture>> = BTreeMap::new();
    let mut st = c.prepare_cached("SELECT host,received,clues,alive,summary FROM evidence_of WHERE incident_id=?1 AND tenant=?2 AND kind=?3 ORDER BY id")?;
    for r in st.query_map(params![incident, tenant, kind], |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?)))? {
        let (host, at, clues, alive, summary) = r?;
        let unread = Unread::of(kind, &serde_json::from_str(&summary).unwrap_or_default());
        out.entry(host).or_default().push((at, serde_json::from_str(&clues).unwrap_or_default(), serde_json::from_str(&alive).unwrap_or_default(), unread));
    }
    Ok(out)
}

/// Why something that starts by itself is in the plan. Of a longer list only the new lines.
fn what_is_new(value: &str, was: &str) -> String {
    let how = if was.is_empty() { "Appeared" } else { "Changed" };
    if value.starts_with("content ") {
        return format!("{how} during the incident. Look at what it holds first, because it is too long to show here");
    }
    let old: BTreeSet<&str> = was.lines().map(str::trim).collect();
    let new: Vec<&str> = value.lines().map(str::trim).filter(|l| !old.contains(l)).collect();
    format!("{how} during the incident and starts: {}", forensics::middle(&if new.is_empty() { value.to_string() } else { new.join("; ") }, 200))
}

/// Works out the plan anew each time, so it follows what became known since.
pub fn build(c: &Connection, cfg: &Policy, tenant: &str, incident: i64, case: &Case) -> Result<Vec<Step>> {
    let first_seen: i64 = c.query_row("SELECT first_seen FROM incidents WHERE id=?1 AND tenant=?2", params![incident, tenant], |r| r.get(0)).optional()?.unwrap_or(0);
    let entities: Vec<Entity> = c
        .prepare_cached("SELECT kind,value FROM incident_entities WHERE incident_id=?1 AND tenant=?2 ORDER BY linking DESC,kind,value LIMIT 100")?
        .query_map(params![incident, tenant], |r| Ok(Entity { kind: r.get(0)?, value: r.get(1)? }))?
        .collect::<rusqlite::Result<_>>()?;
    let worst: Level = c
        .prepare_cached("SELECT DISTINCT level FROM alerts WHERE incident_id=?1 AND tenant=?2")?
        .query_map(params![incident, tenant], |r| Ok(Level::parse(&r.get::<_, String>(0)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?.into_iter().max().unwrap_or_default();
    let hosts: Vec<String> = entities.iter().filter(|e| e.kind == "host").map(|e| e.value.clone()).take(10).collect();
    let (deep, pictures) = (pictures(c, tenant, incident, "examination")?, pictures(c, tenant, incident, "snapshot")?);
    let dfir = cfg.dfir.on();
    let actions = latest(c, tenant, incident)?;
    let mut m = Maker { c, cfg, tenant, incident, steps: vec![] };

    // 1. Evidence, before anything is changed.
    for h in hosts.iter().filter(|_| dfir) {
        let why = "Running programs, connections and temporary files disappear when a machine is changed or restarted. This picture is taken first, also when you approve something else before it";
        m.measure("evidence", format!("Record the state of {h}"), why.into(), vec![], true, respond::evidence_ask(h, first_seen));
    }
    for l in case.leads.iter().filter(|_| dfir) {
        if let Lead::Elsewhere { host, hash } = l {
            m.measure("evidence", format!("Record the state of {host}"), format!("The same program was seen there (fingerprint {}…). It is not part of this incident yet", &hash.chars().take(12).collect::<String>()), vec![], true, respond::evidence_ask(host, first_seen));
        }
    }

    for h in hosts.iter().filter(|_| dfir) {
        let odd = pictures.get(h).and_then(|p| p.last()).is_some_and(|p| p.1.iter().any(|c| c.level >= Level::High));
        let blind = case.gaps.iter().any(|g| g.starts_with(&format!("Nothing was recorded on {h} ")));
        let why = format!("It looks for code that hides in memory, altered software, traces of programs that ran and logs from before this server had them, up to {} days back.{}", cfg.dfir.days_back,
            if odd { " The recorded state shows something that does not belong there, so look deeper" } else if blind { " Nobody was watching there, so this is the only way to know what happened" } else { "" });
        m.measure("evidence", format!("Examine {h} in depth"), why, vec![], worst >= Level::High && (odd || blind), respond::examine_ask(c, cfg, tenant, h, first_seen)?);
    }

    let again = |h: &str, n: usize| {
        let mut ask = respond::evidence_ask(h, first_seen);
        ask.step = format!("collect_evidence:{h}:{n}");
        ask
    };

    // 2. Contain.
    let mut talking: BTreeSet<&str> = BTreeSet::new();
    // The program, and its start as the picture gives it.
    let mut tops: BTreeMap<usize, Option<i64>> = BTreeMap::new();
    // None = there is no picture. Otherwise the start, when it was still running.
    let runs = |p: &crate::investigate::Proc| -> Option<Option<i64>> {
        let last = pictures.get(&p.host).and_then(|a| a.last()).filter(|x| x.0 > p.start)?;
        Some(last.2.iter().find(|(pid, start)| *pid == p.pid && (start - p.start).abs() < 3000).map(|x| x.1))
    };
    for (i, p) in case.processes.iter().enumerate() {
        let odd = odd_place(&p.image).is_some() && p.start >= case.from;
        if odd && p.connections > 0 && p.end.is_none() && !matches!(runs(p), Some(None)) {
            talking.insert(&p.host);
        }
        if !(p.alerted || odd) || is_starter(&p.image) || is_agent(&p.image) || p.end.is_some() || p.pid <= 1 || p.start <= 0 {
            continue;
        }
        match runs(p) {
            // Short programs leave no record of their end. Suggest only what can matter.
            None if odd || p.connections > 0 => drop(tops.insert(i, None)),
            None | Some(None) => {}
            Some(at) => drop(tops.insert(i, at)),
        }
        if !matches!(runs(p), Some(Some(_))) {
            continue;
        }
        // Its parents belong to it when they are part of the incident themselves.
        // A web server that has run for weeks was attacked, but is not the attacker.
        let mut top = i;
        for _ in 0..15 {
            match case.processes[top].parent.filter(|q| case.processes[*q].start >= case.from && !is_starter(&case.processes[*q].image) && !is_agent(&case.processes[*q].image) && case.processes[*q].pid > 1 && matches!(runs(&case.processes[*q]), Some(Some(_)))) {
                Some(q) => top = q,
                None => break,
            }
        }
        if top != i {
            tops.remove(&i);
            tops.insert(top, runs(&case.processes[top]).flatten());
        }
    }
    for (i, at) in tops.into_iter().take(8) {
        let p = &case.processes[i];
        let newer = at.is_none() && pictures.contains_key(&p.host);
        let known = if at.is_some() { "it was still running when the state was recorded" } else if newer { "it started after the state was recorded, so it may have ended since" } else { "nobody saw it end" };
        if newer && dfir {
            m.measure("evidence", format!("Record the state of {} once more", p.host), "Programs that belong to the incident started after the last picture. A new one shows which of them still run".into(), vec![p.event.clone()], true, again(&p.host, pictures[&p.host].len() + 1));
        }
        let line = if p.cmdline.is_empty() { &p.image } else { &p.cmdline };
        // Stopping it helps little while something starts it again a minute later.
        let again_by = case.leads.iter().find_map(|l| match l {
            Lead::Autorun { host, name, value, gone: false, .. } if *host == p.host && value.contains(&p.image) => Some(name.as_str()),
            _ => None,
        }).map(|n| format!(". {n} starts it again, so switch that off right after this")).unwrap_or_default();
        m.fix(&p.host.clone(), &forensics::stop(p.pid, at.unwrap_or(p.start), &p.image), format!("It is part of what the alerts describe, and {known}{again_by}: {}", line.chars().take(200).collect::<String>()), vec![p.event.clone()], worst >= Level::High && !newer);
    }
    for (h, all) in &pictures {
        let last = &all[all.len() - 1].1;
        for clue in last.iter().filter(|c| c.level >= Level::High) {
            let Some(f) = &clue.ask else { continue };
            m.fix(h, f, format!("Found in the recorded state: {}", clue.text), vec![], true);
        }
        if last.iter().any(|c| c.level >= Level::High && c.part == "processes") {
            talking.insert(h);
        }
    }
    // A later examination no longer names what is gone, so only the last one counts.
    for (h, all) in &deep {
        for clue in all[all.len() - 1].1.iter().filter(|c| c.level >= Level::High) {
            for f in clue.ask.iter().chain(&clue.more) {
                m.fix(h, f, format!("Found when the machine was examined: {}", clue.text), vec![], true);
            }
            if clue.part == "memory" || clue.part == "network" {
                talking.insert(h);
            }
        }
    }
    if worst >= Level::Medium {
        for e in entities.iter().filter(|e| e.kind == "ip" && is_external_ip(&e.value)).take(10) {
            m.simple("contain", "block_ip", e, format!("Block {}", e.value), "This outside address takes part in the incident. The agents block it on the machines of the incident only. Block it on your firewall, too, if others can reach it".into(), vec![], true)?;
            let everywhere = cfg.reach.who(tenant, "block_ip");
            if !everywhere.is_empty() && policy::refusal(cfg, "block_ip", e, &everywhere).is_none() {
                let ask = Ask { step: format!("block_everywhere:{}", e.value), action: "block_ip".into(), target: e.clone(), hosts: everywhere, args: json!({"ip": e.value}), minutes: 7 * 24 * 60 };
                m.measure("contain", format!("Block {} for everybody", e.value), "The step before covers the machines of this incident. This one covers all, also those without an agent".into(), vec![], worst >= Level::High, ask);
            }
        }
        for e in entities.iter().filter(|e| e.kind == "domain").take(5) {
            m.simple("contain", "block_domain", e, format!("Block the name {}", e.value), "This name takes part in the incident. Block it on your name server or web filter".into(), vec![], false)?;
        }
    }
    let moved: BTreeSet<&str> = case.leads.iter().filter_map(|l| if let Lead::Moved { from, .. } = l { Some(from.as_str()) } else { None }).collect();
    let root: BTreeMap<&str, &str> = case.leads.iter().filter_map(|l| if let Lead::Root { host, event } = l { Some((host.as_str(), event.as_str())) } else { None }).collect();
    if worst >= Level::High {
        for h in &hosts {
            let why = if moved.contains(h.as_str()) {
                "From here someone went on to another machine"
            } else if talking.contains(h.as_str()) {
                "Something that does not belong there is running and may be controlled from outside"
            } else {
                "Weigh this if the attacker is still active or you cannot tell"
            };
            let strong = moved.contains(h.as_str()) || talking.contains(h.as_str()) || root.contains_key(h.as_str());
            m.simple("contain", "isolate_host", &Entity::new("host", h), format!("Cut {h} off from the network"), why.into(), root.get(h.as_str()).map(|e| e.to_string()).into_iter().collect(), strong)?;
        }
    }
    let mut people: BTreeSet<String> = BTreeSet::new();
    let mut forced = None;
    for l in &case.leads {
        let (host, user, why, event, new) = match l {
            Lead::SignIn { host, user, ip, forced: f, event } => {
                if *f {
                    forced = Some((ip.clone(), host.clone(), event.clone()));
                } else if !is_external_ip(ip) {
                    continue;
                }
                (host, user, if *f { format!("Someone guessed the password from {ip}") } else { format!("Signed in from {ip}, which takes part in the incident") }, event, false)
            }
            Lead::Account { host, user, event } => (host, user, "The account was made during the incident. If nobody here made it, the attacker did".to_string(), event, true),
            Lead::Moved { to, user, event, .. } => (to, user, "Used to go on to this machine from one that was broken into".to_string(), event, false),
            _ => continue,
        };
        let Some(e) = user_entity(user, Some(host)) else { continue };
        people.insert(e.value.clone());
        // Switching off root locks everybody out. Its password has to change instead.
        if e.value.starts_with("root@") || policy::lookup("disable_user", "user").is_none() {
            continue;
        }
        let mut ask = policy::simple(c, cfg, tenant, incident, "disable_user", &e)?;
        if ask.hosts.iter().all(|h| reach::outside(h)) && policy::local_name(&e.value, host).is_some() {
            (ask.hosts, ask.args) = (vec![host.clone()], json!({"user": policy::local_name(&e.value, host)}));
        }
        m.measure(if new { "eradicate" } else { "contain" }, format!("Switch off the account {}", e.value), why, vec![event.clone()], !new || worst >= Level::High, ask);
    }

    // 3. Clean up.
    // systemd marks a service that starts by itself with a link. The step for the service removes it.
    let linked = |host: &str, name: &str| name.contains(".wants/") && case.leads.iter().any(|x| matches!(x, Lead::Autorun { host: h, name: n, .. } if h == host && !n.contains(".wants/") && n.contains("/systemd/") && base_name(n) == base_name(name)));
    // Gone again, unless it also came back.
    let mut gone: BTreeSet<String> = BTreeSet::new();
    for l in &case.leads {
        match l {
            Lead::Autorun { host, name, gone: g, .. } => drop(if *g { gone.insert(format!("disable_autorun:{host}:{name}")) } else { gone.remove(&format!("disable_autorun:{host}:{name}")) }),
            Lead::File { host, path, gone: g, .. } => for verb in ["disable_autorun", "quarantine_file"] {
                let key = format!("{verb}:{host}:{path}");
                if !*g {
                    gone.remove(&key);
                } else if !case.leads.iter().any(|x| matches!(x, Lead::Autorun { host: h, name, gone: false, .. } if h == host && name == path)) {
                    gone.insert(key);
                }
            },
            _ => {}
        }
        match l {
            Lead::Autorun { host, name, .. } if linked(host, name) => {}
            Lead::Autorun { host, name, value, was, event, .. } => m.fix(host, &forensics::no_autorun(name, value, was), what_is_new(value, was), vec![event.clone()], worst >= Level::High || forensics::odd_start(value).is_some()),
            Lead::File { host, path, by, event, shared: true, gone: false, .. } if !case.leads.iter().any(|x| matches!(x, Lead::Autorun { host: h, name, .. } if h == host && name == path)) =>
                m.person("eradicate", &format!("clean:{host}:{path}"), format!("Take the attacker's lines out of {path} on {host}"), format!("{by} changed it during the incident. It holds other things as well, so compare it with a backup instead of removing it"), vec![event.clone()]),
            Lead::File { shared: true, .. } => {}
            Lead::File { host, path, by, event, .. } if !case.leads.iter().any(|x| matches!(x, Lead::Autorun { host: h, name, .. } if h == host && name == path)) =>
                // Taking away the file of a service would leave the service running.
                m.fix(host, &if path.contains("/systemd/system/") { forensics::no_autorun(path, "", "") } else { forensics::take_away(path, "") }, format!("{by} wrote it during the incident, and what is in it starts by itself"), vec![event.clone()], worst >= Level::High),
            _ => {}
        }
    }
    for p in case.processes.iter().filter(|p| p.start >= case.from && odd_place(&p.image).is_some() && !p.image.starts_with("memfd:") && !p.image.starts_with("/memfd:")) {
        let hash = p.hash.clone().unwrap_or_default();
        m.fix(&p.host, &forensics::take_away(p.image.trim_end_matches(" (deleted)"), &hash), "It ran during the incident from a folder that anyone can write to".into(), vec![p.event.clone()], worst >= Level::High);
    }
    if !people.is_empty() {
        let list = people.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
        m.person("eradicate", "passwords", format!("Give new passwords and keys to {list}"), "Whoever got in may know the old ones. Switching an account on again without this lets them back in. Think of keys and passwords stored on the machines, too".into(), vec![]);
    }
    if let Some((ip, host, event)) = &forced {
        m.person("eradicate", "way_in", format!("Close the way in: guessing passwords on {host}"), format!("{ip} tried until one worked. Allow sign-ins with keys or a second factor only, and only from addresses that need them"), vec![event.clone()]);
    } else if let Some((service, p)) = case.processes.iter().filter(|p| p.alerted || odd_place(&p.image).is_some()).find_map(|p| came_through(case, p)) {
        m.person("eradicate", "way_in", format!("Close the way in: {service} on {}", p.host), format!("{service} started programs that belong to the incident. Look in its access log shortly before, update it and what runs on it, and fix the weakness that was used"), vec![p.event.clone()]);
    } else {
        m.person("eradicate", "way_in", "Find out how they came in, and close it".into(), "The records do not show it. If the way in stays open, everything else here has to be done again".into(), vec![]);
    }
    let sunk = |h: &str| root.contains_key(h) || pictures.get(h).is_some_and(|a| a.iter().any(|p| p.1.iter().any(|c| c.level == Level::Critical && (c.id.starts_with("hidden") || c.id.starts_with("module")))))
        || deep.get(h).is_some_and(|a| a.iter().any(|p| p.1.iter().any(|c| c.level == Level::Critical && c.id.starts_with("altered"))));
    for h in hosts.iter().filter(|h| sunk(h)) {
        m.person("eradicate", &format!("rebuild:{h}"), format!("Set {h} up again from a clean image"), "Someone had full rights there or something hides in it, so nothing it says about itself can be trusted. Cleaning up is not enough".into(), root.get(h.as_str()).map(|e| e.to_string()).into_iter().collect());
    }

    // 4. Recover.
    let changed: Vec<&Last> = actions.values().filter(|a| matches!(a.1.as_str(), "done" | "partly" | "undone") && !policy::only_reads(&a.4)).collect();
    let mut done: BTreeSet<String> = BTreeSet::new();
    let since = changed.iter().filter_map(|a| a.3).max();
    for h in &hosts {
        let since = changed.iter().filter(|a| a.5.contains(&json!(h).to_string())).filter_map(|a| a.3).max();
        let Some(first) = pictures.get(h).and_then(|p| p.first()).filter(|p| dfir && since.is_some_and(|s| s > p.0)) else { continue };
        let all = &pictures[h];
        // One more is needed when something was changed after the last one.
        let fresh = all.len() > 1 && since.is_some_and(|s| s <= all[all.len() - 1].0);
        let (why, sure) = if all.len() > 1 { verdict("picture", first, &all[all.len() - 1]) } else { ("A second picture shows whether everything is gone".to_string(), false) };
        let ask = again(h, if fresh && sure { all.len() } else { all.len() + 1 });
        if fresh && sure && !actions.contains_key(&ask.step) {
            done.insert(ask.step.clone());
        }
        m.measure("recover", format!("Check that {h} is clean"), why, vec![], true, ask);
    }
    // What only an examination can see, only another one can clear.
    for h in hosts.iter().filter(|_| dfir) {
        let since = changed.iter().filter(|a| a.5.contains(&json!(h).to_string())).filter_map(|a| a.3).max();
        let Some(all) = deep.get(h).filter(|p| since.is_some_and(|s| s > p[0].0) && p[0].1.iter().any(|c| c.level >= Level::High)) else { continue };
        let last = &all[all.len() - 1];
        let fresh = all.len() > 1 && since.is_some_and(|s| s <= last.0);
        let mut ask = respond::examine_ask(c, cfg, tenant, h, first_seen)?;
        let (why, sure) = if all.len() > 1 { verdict("examination", &all[0], last) } else {
            ("The examination found things that a picture of the machine cannot show. A second one shows whether they are gone".into(), false)
        };
        ask.step += &format!(":{}", if fresh && sure { all.len() } else { all.len() + 1 });
        if fresh && sure && !actions.contains_key(&ask.step) {
            done.insert(ask.step.clone());
        }
        m.measure("recover", format!("Examine {h} once more"), why, vec![], true, ask);
    }
    for (key, a) in &actions {
        if matches!(a.1.as_str(), "done" | "partly") && (a.4 == "isolate_host" || a.4 == "disable_user") {
            let what = if a.4 == "isolate_host" { format!("Connect {} again", a.2) } else { format!("Switch the account {} on again", a.2) };
            m.push(Step {
                key: format!("undo:{key}"), phase: "recover", title: what, advised: false, undoes: Some(a.0), cost: "If something was missed, the attacker is back in".into(), undo: "The same measure can be taken again".into(),
                why: if a.4 == "isolate_host" { "Once it is clean and the way in is closed".into() } else { "Once it has a new password".into() }, ..Default::default()
            });
        }
    }
    if let Some(since) = since {
        let (state, note) = watch(c, tenant, &hosts, &entities, since)?;
        m.push(Step { key: "watch".into(), phase: "recover", title: "Watch for 72 hours that nothing comes back".into(), why: "The server does this by itself: new alerts on these machines, and any contact with the outside addresses of this incident".into(), advised: true, state, note, ..Default::default() });
    }

    // 5. Learn.
    let blind: Vec<&String> = case.gaps.iter().filter(|g| g.starts_with("Nothing was recorded") || g.contains("stopped reporting")).collect();
    if !blind.is_empty() {
        m.person("learn", "telemetry", "Record what was missing this time".into(), blind.iter().take(5).map(|g| g.as_str()).collect::<Vec<_>>().join(" "), vec![]);
    }
    m.person("learn", "lessons", "Write down the cause, what worked and what did not".into(), "The report of this incident holds the timeline, the evidence and every decision. Add what the logs cannot know".into(), vec![]);

    let mut steps = m.steps;
    for s in steps.iter_mut().filter(|s| done.contains(&s.key)) {
        s.state = "done".into();
    }
    // One file, one step: an entry that starts something is switched off, not just taken away.
    let entries: BTreeSet<String> = steps.iter().map(|s| &s.key).chain(actions.keys()).filter_map(|k| k.strip_prefix("disable_autorun:").map(String::from)).collect();
    steps.retain(|s| actions.contains_key(&s.key) || !gone.contains(&s.key) && s.key.strip_prefix("quarantine_file:").is_none_or(|k| !entries.contains(k)));
    fill(c, incident, &actions, &mut steps)?;
    let order = ["evidence", "contain", "eradicate", "recover", "learn"];
    steps.sort_by_key(|s| (order.iter().position(|p| *p == s.phase), !s.advised));
    Ok(steps)
}

/// The service that the first program of the incident came from.
fn came_through<'a>(case: &'a Case, p: &'a crate::investigate::Proc) -> Option<(String, &'a crate::investigate::Proc)> {
    let mut at = p;
    for _ in 0..15 {
        let parent = &case.processes[at.parent?];
        let name = base_name(&parent.image).to_lowercase();
        if ["php-fpm", "nginx", "apache2", "httpd", "java", "tomcat", "node", "gunicorn", "uwsgi", "w3wp.exe", "php-cgi", "postgres", "mysqld", "redis-server", "sqlservr.exe", "beam.smp", "caddy", "lighttpd"].iter().any(|s| name.starts_with(s)) {
            return Some((base_name(&parent.image).to_string(), parent));
        }
        at = parent;
    }
    None
}

/// Number, status, target, when done, action, machines.
type Last = (i64, String, String, Option<i64>, String, String);
/// The newest request for each step.
type Latest = BTreeMap<String, Last>;
fn latest(c: &Connection, tenant: &str, incident: i64) -> Result<Latest> {
    let rows = c
        .prepare_cached("SELECT step,id,CASE WHEN status='pending' AND expires_at<=?3 THEN 'expired' ELSE status END,target,MAX(done_at,COALESCE((SELECT MAX(finished) FROM orders WHERE action_id=actions.id),0)),action,hosts FROM actions WHERE incident_id=?1 AND tenant=?2 ORDER BY id")?
        .query_map(params![incident, tenant, now_ms()], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

fn fill(c: &Connection, incident: i64, actions: &Latest, steps: &mut [Step]) -> Result<()> {
    let marks: BTreeMap<String, (String, String)> = c
        .prepare_cached("SELECT key,state,actor||CASE WHEN note='' THEN '' ELSE ': '||note END FROM steps WHERE incident_id=?1")?
        .query_map([incident], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
        .collect::<rusqlite::Result<_>>()?;
    for s in steps.iter_mut().filter(|s| s.state.is_empty()) {
        let over = |a: &str| ["denied", "expired", "failed", "blocked", "undone", "ended", "cancelled"].contains(&a);
        if let Some(a) = actions.get(&s.key).filter(|a| !over(&a.1) || !marks.contains_key(&s.key)) {
            (s.state, s.action) = (a.1.clone(), Some(a.0));
        } else if let Some((state, note)) = marks.get(&s.key) {
            (s.state, s.note) = (state.clone(), note.clone());
        } else {
            s.state = "open".into();
        }
    }
    Ok(())
}

/// Signs that it is not over.
fn watch(c: &Connection, tenant: &str, hosts: &[String], entities: &[Entity], since: i64) -> Result<(String, String)> {
    let mut signs = Vec::new();
    let machines = hosts;
    let hosts = serde_json::to_string(hosts)?;
    // Some minutes for lines that were still on their way.
    let from = since + 5 * 60_000;
    let alerts: Vec<(String, String)> = c
        .prepare_cached(
            "SELECT DISTINCT a.title,e.value FROM alerts a JOIN incident_entities e ON e.incident_id=a.incident_id AND e.kind='host'
             WHERE a.tenant=?1 AND a.first_seen>?2 AND a.level IN ('medium','high','critical') AND e.value IN (SELECT value FROM json_each(?3))
               AND EXISTS(SELECT 1 FROM json_each(a.entities) x WHERE json_extract(x.value,'$.kind')='host' AND json_extract(x.value,'$.value')=e.value) LIMIT 5")?
        .query_map(params![tenant, from, hosts], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    signs.extend(alerts.into_iter().map(|(t, h)| format!("{t} on {h}")));
    let tid = store::tenant_id(c, tenant)?.unwrap_or(-1);
    for ip in entities.iter().filter(|e| e.kind == "ip" && is_external_ip(&e.value)).take(20) {
        let seen: Option<(String, i64)> = c
            .prepare_cached("SELECT COALESCE(host,'a machine'),time FROM events WHERE tid=?1 AND dst_ip=?2 AND time>?3 AND class_uid=4001 UNION ALL SELECT COALESCE(host,'a machine'),time FROM events WHERE tid=?1 AND src_ip=?2 AND time>?3 AND outcome='success' LIMIT 1")?
            .query_row(params![tid, ip.value, from], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        signs.extend(seen.map(|(h, _)| format!("{} was in contact with {h} again", ip.value)));
    }
    let (now, end) = (now_ms(), since + WATCH);
    // Quiet means something only where somebody is listening.
    let mut blind = Vec::new();
    for h in machines {
        let last: Option<i64> = c.prepare_cached("SELECT MAX(time) FROM events WHERE tid=?1 AND host=?2 AND time<=?3")?.query_row(params![tid, h, now], |r| r.get(0))?;
        let last = last.max(c.prepare_cached("SELECT MAX(last_seen) FROM agents WHERE tenant=?1 AND host=?2 COLLATE NOCASE")?.query_row(params![tenant, h], |r| r.get(0))?);
        if last.is_none_or(|t| t < now.min(end) - BLIND) {
            blind.push(h.as_str());
        }
    }
    Ok(if !signs.is_empty() {
        ("alarm".into(), format!("It is not over: {}", signs.join(". ")))
    } else if !blind.is_empty() {
        ("waiting".into(), format!("Nobody can tell. Nothing has arrived for hours from {}", blind.join(", ")))
    } else if now >= end {
        ("done".into(), "Nothing came back".into())
    } else {
        ("waiting".into(), format!("Quiet so far. Watching for {} more hours", (end - now) / HOUR + 1))
    })
}

/// What a person does with one step.
#[allow(clippy::too_many_arguments)]
pub fn act(c: &Connection, cfg: &Policy, who: &Identity, incident: i64, case: &Case, key: &str, what: &str, note: &str, mark: &str) -> Result<Outcome> {
    let open: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2 AND status='open')", params![incident, who.tenant], |r| r.get(0))?;
    // Looked up again here. What the console sent is only a name.
    let Some(s) = build(c, cfg, &who.tenant, incident, case)?.into_iter().find(|s| s.key == key).filter(|_| open) else { return Ok(Outcome::NotFound) };
    match (what, &s.ask) {
        ("request" | "approve", _) if s.undoes.is_some() => respond::undo(c, cfg, who, s.undoes.unwrap_or(0)),
        ("request" | "approve", Some(ask)) => {
            let low = policy::lookup(&ask.action, &ask.target.kind).is_some_and(|m| m.impact == Impact::Low);
            let decides = what == "approve" && who.role == Role::Approver || low;
            // The plan is worked out anew each time. By now the step may stand for more machines.
            if !low && mark != s.mark {
                return Ok(Outcome::Refused(if mark.is_empty() { "send the 'mark' of the step as you saw it".into() } else { format!("this step has changed since you looked at it. Now it means: {}", s.details) }));
            }
            let reason = if note.is_empty() { s.why.clone() } else { note.to_string() };
            // Where the facts speak for it, the plan proposed it, and the approver is a second pair
            // of eyes. A step that the plan leaves open, or that someone refused, is the person's own idea.
            let proposed = s.advised && !["denied", "undone"].contains(&s.state.as_str());
            let by = if decides && !low && proposed { "plan" } else { &who.name };
            let (o, id) = policy::file(c, cfg, &who.tenant, incident, ask, &reason, by)?;
            match (o, id) {
                (Outcome::Done(m), Some(id)) if decides => match policy::decide(c, cfg, who, id, true, note)? {
                    Outcome::Refused(r) if m == "waiting for approval" && r.contains("other than the requester") => Ok(Outcome::Done(format!("asked for. The plan does not call for it, and {r}"))),
                    Outcome::Refused(r) if m != "waiting for approval" => Ok(Outcome::Refused(if r.contains("already") { m } else { r })),
                    o => Ok(o),
                },
                (o, _) => Ok(o),
            }
        }
        ("done" | "skip" | "open", _) if !["pending", "approved", "done", "partly"].contains(&s.state.as_str()) || s.action.is_none() => {
            if s.ask.is_some() && what == "done" {
                return Ok(Outcome::Refused("ask for this step instead of marking it, so that the approval is on record".into()));
            }
            if s.key == "watch" {
                return Ok(Outcome::Refused("the server works this out by itself".into()));
            }
            let state = match what { "done" => "done", "skip" => "skipped", _ => "open" };
            c.execute("INSERT INTO steps VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO UPDATE SET state=?3,actor=?4,time=?5,note=?6", params![incident, key, state, who.name, now_ms(), note])?;
            audit::record(c, &who.tenant, &who.name, &format!("step.{state}"), json!({"incident": incident, "step": key, "note": note}))?;
            Ok(Outcome::Done(format!("marked as {state}")))
        }
        _ => Ok(Outcome::Refused("this cannot be done with this step".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(kind: &str, clues: &[(&str, &str)], summary: Value) -> Picture {
        let clue = |(part, id): &(&str, &str)| Clue { level: Level::High, part: (*part).into(), text: format!("text of {id}"), id: (*id).into(), ask: None, more: vec![] };
        (0, clues.iter().map(clue).collect(), vec![], Unread::of(kind, &summary))
    }

    #[test]
    fn what_could_not_be_read_again_does_not_count_as_gone() {
        let first = picture("snapshot", &[("autoruns", "a"), ("processes", "p")], json!({"missing": []}));
        let (why, sure) = verdict("picture", &first, &picture("snapshot", &[], json!({"missing": []})));
        assert!(sure && why.contains("2 gone"), "{why}");
        let (why, sure) = verdict("picture", &first, &picture("snapshot", &[], json!({"missing": [["autoruns", "no time"]]})));
        assert!(!sure && why.contains("1 gone") && why.contains("1 could not be checked") && why.ends_with("autoruns"), "{why}");
        assert!(!verdict("picture", &first, &picture("snapshot", &[], json!({"unreadable": "x"}))).1, "a broken picture settles nothing");

        let first = picture("examination", &[("memory", "m")], json!({}));
        let part = |short: bool| if short { json!({"part": "memory", "short": "no time"}) } else { json!({"part": "memory"}) };
        for (parts, complete, sure) in [(json!([part(false)]), true, true), (json!([part(true)]), true, false), (json!([]), false, false), (json!([part(false)]), false, true), (json!([part(true)]), false, false)] {
            assert_eq!(verdict("examination", &first, &picture("examination", &[], json!({"parts": parts, "complete": complete}))).1, sure, "{parts} {complete}");
        }
    }

    #[test]
    fn silence_counts_only_while_the_machine_reports() {
        let d = tempfile::tempdir().unwrap();
        let c = store::open(d.path()).unwrap();
        let now = now_ms();
        c.execute("INSERT INTO agents VALUES('t','web01','WEB01',0,?1,'ok','{}')", [now - HOUR]).unwrap();
        let look = |hosts: &[&str], since| {
            let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
            watch(&c, "t", &hosts, &[], since).unwrap()
        };
        assert_eq!(look(&["web01"], now - HOUR).0, "waiting");
        assert_eq!(look(&["web01"], now - 80 * HOUR), ("done".into(), "Nothing came back".into()));
        let (state, note) = look(&["web01", "db01"], now - 80 * HOUR);
        assert!(state == "waiting" && note.contains("Nobody can tell") && note.contains("db01") && !note.contains("web01"), "{note}");
        c.execute("UPDATE agents SET last_seen=?1", [now - 40 * HOUR]).unwrap();
        assert_eq!(look(&["web01"], now - 80 * HOUR).0, "waiting");
    }
}
