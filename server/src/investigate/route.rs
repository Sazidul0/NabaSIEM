//! Follows an intruder from machine to machine: from where somebody came in, how the next
//! machine was reached, and which other incidents are a part of the same story. Records of
//! two machines are tied together by address and time, so nobody has to do it by eye.
use super::*;

/// Ports that serve to give another machine orders.
const ORDERS: [&str; 9] = ["22", "23", "135", "139", "445", "3389", "5985", "5986", "47001"];
/// Programs that start others because another machine asked for it.
const SERVANTS: [&str; 9] = ["services.exe", "wmiprvse.exe", "wsmprovhost.exe", "winrshost.exe", "mmc.exe", "dllhost.exe", "psexesvc.exe", "sshd", "sshd-session"];
/// What a machine was told to start begins within this time.
const SOON: i64 = 2 * 60_000;
/// Clocks of two machines differ by this much at most, or nothing can be tied together.
const CLOCKS: i64 = 5_000;
/// A sign-in from another machine this long before the first alert may be how it began.
const BEFORE: i64 = 15 * 60_000;
const MAX_HOPS: usize = 6;

#[derive(Clone, Debug, Serialize)]
pub struct Hop {
    pub time: i64,
    /// A machine, or an address outside.
    pub from: String,
    pub to: String,
    pub how: String,
    pub event: String,
}

/// A connection of the incident to an address inside the network.
pub(super) struct Inside {
    pub program: String,
    pub host: String,
    pub ip: String,
    pub port: String,
    pub time: i64,
    pub event: String,
}

impl Digger<'_> {
    /// Which machine has which address. One that several call their own at the same time, such
    /// as that of a bridge for containers, tells nothing. A machine that was heard of last long
    /// before another one had the address does not have it any more.
    pub(super) fn machines(&self) -> Result<HashMap<String, String>> {
        const GONE: i64 = 3 * 86_400_000;
        let mut out: HashMap<String, (Option<String>, i64)> = HashMap::new();
        let mut st = self.c.prepare_cached("SELECT i.host,i.data,MAX(i.time,COALESCE((SELECT MAX(a.last_seen) FROM agents a WHERE a.tenant=(SELECT name FROM tenants WHERE id=?1) AND a.host=i.host COLLATE NOCASE),0)) FROM inventory i WHERE i.tid=?1 AND i.part='network' LIMIT 50000")?;
        let mut rows = st.query([self.tid])?;
        while let Some(r) = rows.next()? {
            let (host, data, seen): (String, String, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) else { continue };
            for a in v["addresses"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).take(50).filter(|a| !a.starts_with("127.") && *a != "::1" && !a.starts_with("fe80:")) {
                let o = out.entry(a.into()).or_insert_with(|| (Some(host.clone()), seen));
                if seen > o.1 + GONE {
                    *o = (Some(host.clone()), seen);
                } else if o.1 <= seen + GONE && o.0.as_ref() != Some(&host) {
                    *o = (None, o.1.max(seen));
                }
            }
        }
        Ok(out.into_iter().filter_map(|(a, h)| Some((a, h.0?))).collect())
    }

    pub(super) fn hop(&mut self, e: &Event, from: &str, to: &str, how: String) {
        self.case.route.push(Hop { time: e.time, from: from.into(), to: to.into(), how, event: e.id.clone() });
    }

    /// Somebody who came from another machine of the company around the time when it began
    /// on this one. What happened elsewhere before says nothing about who signs in here.
    pub(super) fn came_from(&mut self, h: &str, ok: &[Event], hosts: &[String]) {
        let mut first: BTreeMap<(String, String), &Event> = BTreeMap::new();
        let began = self.began.get(h).copied().unwrap_or(self.first);
        for e in ok.iter().filter(|e| e.time >= began - BEFORE && e.time <= self.last) {
            let (Some(ip), Some(user)) = (&e.src_ip, &e.user) else { continue };
            // Those of the incident itself are told by `spread`.
            let Some(from) = self.machines.get(ip).filter(|m| m.as_str() != h && !hosts.contains(m)) else { continue };
            let f = first.entry((from.clone(), base_user(user).to_string())).or_insert(e);
            if e.time < f.time {
                *f = e;
            }
        }
        for ((from, user), e) in first.into_iter().take(3) {
            let when = if e.time <= began { format!("{} before this began", span(began - e.time)) } else { "while this went on".into() };
            self.finding(Level::Medium, format!("{user} signed in to {h} from {from}, another of your machines, {when}. It may have begun there."), vec![e.id.clone()], Some(format!("host:{from}")), &[("host", h), ("host", &from), ("user", or(&e.user))]);
            self.hop(e, &from, h, format!("{user} signed in"));
        }
    }

    /// A program of the incident reached another machine, and there something was started for
    /// somebody far away. No sign-in needs to be on record for this.
    fn started_elsewhere(&mut self) -> Result<()> {
        let mut asked = HashSet::new();
        for i in std::mem::take(&mut self.inside) {
            let Some(to) = self.machines.get(&i.ip).filter(|m| **m != i.host).cloned() else { continue };
            if !ORDERS.contains(&i.port.as_str()) || asked.len() >= 20 || !asked.insert((i.host.clone(), to.clone(), i.port.clone(), i.time / SOON)) {
                continue;
            }
            let rows: Vec<(String, i64, i64)> = self.c
                .prepare_cached("SELECT e.block,e.idx,p.ppid,p.start FROM events e JOIN procs p ON p.block=e.block AND p.idx=e.idx
                    WHERE e.tid=?1 AND e.host=?2 AND e.time BETWEEN ?3 AND ?4 AND e.class_uid=1007 AND p.ppid IS NOT NULL ORDER BY e.time LIMIT 300")?
                .query_map(params![self.tid, to, i.time - CLOCKS, i.time + SOON], |r| Ok((format!("{}-{}", r.get::<_, i64>(0)?, r.get::<_, i64>(1)?), r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut ids = Vec::new();
            for (id, ppid, start) in rows {
                let by = self.owner(&to, ppid, start)?.map(|r| base_name(&r.image).to_lowercase()).unwrap_or_default();
                if SERVANTS.contains(&by.as_str()) {
                    ids.push((id, by));
                }
            }
            let events = self.events(&ids.iter().map(|x| x.0.clone()).take(5).collect::<Vec<_>>())?;
            // Services start and stop on their own, and a sign-in brings a shell. The first one that is neither counts.
            let Some(e) = events.iter().filter(|e| e.process.as_deref().is_some_and(|p| !is_starter(p))).min_by_key(|e| e.time) else { continue };
            let by = ids.iter().find(|x| x.0 == e.id).map_or("", |x| x.1.as_str()).to_string();
            let what = crate::forensics::middle(&describe(e).1, 200);
            self.finding(Level::High, format!("{} on {} connected to port {} of {to}. {} later {by} on {to} started: {what}", i.program, i.host, i.port, span((e.time - i.time).max(0))), vec![e.id.clone(), i.event.clone()],
                Some(format!("host:{to} pid:{}", e.pid.unwrap_or(0))), &[("host", &i.host), ("host", &to)]);
            self.hop(e, &i.host, &to, format!("{} gave orders through port {}", i.program, i.port));
            if let Some(hash) = &e.hash {
                self.case.leads.push(Lead::Elsewhere { host: to.clone(), hash: hash.to_lowercase() });
            }
            self.moment(e, None);
        }
        Ok(())
    }

    /// Puts the steps in order, and looks for other incidents on the way.
    pub(super) fn route(&mut self, hosts: &[String]) -> Result<()> {
        self.started_elsewhere()?;
        let mut all = std::mem::take(&mut self.case.route);
        all.sort_by_key(|h| h.time);
        let mut seen = HashSet::new();
        all.retain(|h| seen.insert((h.from.clone(), h.to.clone())));

        let away: BTreeSet<&String> = all.iter().flat_map(|h| [&h.from, &h.to]).filter(|m| !hosts.contains(m) && m.parse::<std::net::IpAddr>().is_err()).collect();
        let mut others = Vec::new();
        for m in away {
            let other: Option<(i64, String)> = self.c
                .prepare_cached("SELECT i.id,i.title FROM incident_entities ie JOIN incidents i ON i.id=ie.incident_id
                    WHERE ie.tenant=?1 AND ie.kind='host' AND ie.value=?2 AND ie.last_seen>=?3 AND i.status='open' AND i.id<>?4 ORDER BY i.score DESC LIMIT 1")?
                .query_row(params![self.tenant, m, self.case.from - DAY, self.id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            others.extend(other.map(|(id, title)| (m.clone(), id, title)));
        }
        for (m, id, title) in others {
            self.finding(Level::High, format!("{m} is on the way of this incident and has an open one of its own, number {id}: {title}."), vec![], Some(format!("host:{m}")), &[("host", &m)]);
            if !self.case.related.iter().any(|r| r.0 == id) {
                self.case.related.push((id, format!("somebody went from one to the other, through {m}")));
            }
        }

        // Two steps or more make a way. It is told in one line, which says more than all their records.
        let mut on: BTreeSet<&str> = BTreeSet::new();
        let joined = all.iter().any(|h| { let j = on.contains(h.from.as_str()); on.insert(&h.to); j });
        if joined {
            let at = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).map(|d| d.format("%m-%d %H:%M:%S").to_string()).unwrap_or_default();
            let steps: Vec<String> = all.iter().take(MAX_HOPS).map(|h| format!("{} to {} ({}, {})", h.from, h.to, h.how, at(h.time))).collect();
            let more = if all.len() > MAX_HOPS { format!(", and {} more", all.len() - MAX_HOPS) } else { String::new() };
            let names: Vec<(&str, &str)> = all.iter().take(MAX_HOPS).flat_map(|h| [h.from.as_str(), h.to.as_str()]).map(|n| (if n.parse::<std::net::IpAddr>().is_ok() { "ip" } else { "host" }, n)).collect();
            self.finding(Level::High, format!("The way through the network: {}{more}.", steps.join(", then ")), all.iter().take(MAX_HOPS).map(|h| h.event.clone()).collect(), None, &names);
        }
        self.case.route = all;
        Ok(())
    }
}

/// 45 seconds, 3 minutes, 2 hours.
fn span(ms: i64) -> String {
    let (n, what) = match ms / 1000 { s @ 0..=119 => (s, "second"), s @ 120..=7199 => (s / 60, "minute"), s => (s / 3600, "hour") };
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}
