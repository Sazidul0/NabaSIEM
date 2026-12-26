//! Questions in plain words: "who failed to sign in on web01 yesterday?" becomes
//! `activity:logon outcome:failure host:web01`. Code does this, so it costs nothing and gives
//! the same search each time. Words that it does not know are said, and only then, and only
//! if the person wants it, a model translates. Either way a person sees the search that ran.
use crate::analyst::{form, Analyst, Answer};
use crate::brief::{alias, hide_from, reveal};
use crate::model::Entity;
use crate::{search, store};
use anyhow::{ensure, Context, Result};
use chrono::{Datelike, Duration, TimeZone, Utc};
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Instant;

const HOUR: i64 = 3_600_000;
pub const MOST: usize = 500;

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Words {
    pub q: String,
    pub from: i64,
    pub to: i64,
    /// Words that mean nothing to us.
    pub left: Vec<String>,
}

/// What people say, and the search for it. The first that fits takes the words away.
static PHRASES: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    const SIGN_IN: &str = r"(?:log-?ins?|logons?|sign(?:ed)?[ -]?ins?|log(?:ged)?[ -]?(?:in|on)s?|authentications?)";
    let failed = r"(?:failed|failing|unsuccessful|wrong|bad|denied|rejected)";
    [
        (format!(r"{failed} (?:to )?(?:ssh |rdp |remote )?(?:{SIGN_IN}|passwords?)(?: attempts?)?|{SIGN_IN} (?:failures?|failed|denied)|could(?: not|n't) {SIGN_IN}|password guess(?:es|ing)|brute[ -]?force"), "activity:logon outcome:failure"),
        (format!(r"(?:successful(?:ly)?|succeeded|good) (?:ssh |rdp |remote )?{SIGN_IN}|{SIGN_IN} (?:success(?:ful(?:ly)?|es)?|succeeded)|(?:signed|logged)[ -]?(?:in|on)"), "activity:logon outcome:success"),
        (SIGN_IN.into(), "activity:logon"),
        (r"(?:signed|logged|log|sign)[ -]?(?:out|off)s?|logoffs?".into(), "activity:logoff"),
        (r"(?:new|created|added|creat(?:es?|ing)) (?:an? |new |any )*(?:local |user )?(?:users?|accounts?)|(?:users?|accounts?) (?:(?:was|were|been|got) )?(?:created|added)".into(), "activity:create_user"),
        (r"(?:deleted|removed) (?:an? |any )*(?:user )?(?:users?|accounts?)|(?:users?|accounts?) (?:(?:was|were|been|got) )?(?:deleted|removed)".into(), "activity:delete_user"),
        (r"password (?:changes?|resets?)|(?:changed|reset) (?:an? |the |any |their )*passwords?|passwords? (?:(?:was|were|been|got) )?(?:changed|reset)".into(), "(activity:change_password OR activity:reset_password)"),
        (r"(?:locked[ -]out|lockouts?|locked)(?: accounts?| users?)?".into(), "activity:lockout"),
        (r"(?:added|adding) (?:\w+ )?to (?:an? |the |any )*(?:admin(?:istrator)?s? )?groups?|group (?:changes?|members? added)|(?:new|became) admin(?:istrator)?s?".into(), "activity:add_to_group"),
        (r"(?:became|become|got|get) root|root (?:rights|shells?)|elevat(?:ed|ions?)|privilege escalations?".into(), "(activity:became_root OR activity:elevate)"),
        (r"dns(?: quer(?:y|ies)| requests?| lookups?)?|names? looked up|resolved".into(), "activity:dns"),
        (r"(?:new|installed|added) (?:an? |new |any )*services?|services? (?:(?:was|were|been|got) )?installed".into(), "activity:install_service"),
        (r"(?:new|created|added) (?:an? |new |any )*(?:scheduled )?(?:tasks?|cron ?jobs?)|(?:scheduled )?tasks? (?:(?:was|were|been|got) )?created".into(), "(activity:create_task OR activity:autorun_added)"),
        (r"(?:cleared|deleted|emptied|wiped) (?:the |an? |any |their |his |her )*(?:(?:shell|bash|command) )?history|(?:(?:shell|bash|command) )?history (?:(?:was|been|got) )?(?:cleared|deleted|emptied|wiped)".into(), "activity:history_*"),
        (r"(?:cleared|deleted|emptied|wiped) (?:the |an? |any )*(?:event ?)?logs?|(?:event ?)?logs? (?:(?:was|were|been|got) )?(?:cleared|deleted|emptied|wiped)".into(), "(activity:clear_log OR activity:log_deleted OR activity:log_emptied)"),
        (r"(?:installed|new|added|updated) (?:any )?(?:software|packages?)|(?:software|packages?) (?:(?:was|were|been|got) )?(?:installed|added|updated|changed)".into(), "(activity:package_added OR activity:package_changed)"),
        (r"(?:opened|new|open) ports?|ports? (?:(?:was|were|been|got) )?opened".into(), "activity:port_opened"),
        (r"(?:found |detected )?(?:malware|virus(?:es)?|trojans?)(?: (?:(?:was|were) )?(?:found|detected))?".into(), "(activity:threat_found OR activity:threat_handled OR activity:threat_left OR activity:malware_found)"),
        (r"(?:deleted|removed) (?:an? |the |any )*files?|files? (?:(?:was|were|been|got) )?(?:deleted|removed)".into(), "(activity:delete OR activity:removed)"),
        (r"(?:changed|wrote|written|modified|created|edited|touched) (?:an? |the |any )*files?|files? (?:(?:was|were|been|got) )?(?:changed|written|modified|created|edited|changes?)|(?:changed|wrote|modified|edited)".into(), "(activity:write OR activity:create OR activity:changed OR activity:added OR activity:rename)"),
        (r"(?:network )?connections?|connect(?:ed|ing|s)?|talk(?:ed|ing|s)?|contact(?:ed|s)?|communicat(?:ed|es|ing)".into(), "activity:connect"),
        (r"(?:programs?|process(?:es)?|commands?) (?:(?:was|were|been|got|that|which) )*(?:started|ran|run|executed|launched|starts?)|(?:started|ran|run|runs|running|executed|launched)(?: (?:an? |the |any )*(?:programs?|process(?:es)?|commands?))?|programs?|process(?:es)?|commands?".into(), "activity:launch"),
        (r"firewall|(?:was |were )?blocked".into(), "(outcome:failure OR activity:deny OR activity:waf_block)"),
        (format!(r"{failed}|failures?"), "outcome:failure"),
        (r"successful(?:ly)?|succeeded".into(), "outcome:success"),
    ]
    .into_iter()
    .map(|(r, q)| (Regex::new(&format!(r"\b(?:{r})\b")).unwrap(), q))
    .collect()
});

const EMPTY: &str = " a an the this that these those there here it its and or of for in into with within over during i me my we us our you please can could would should did do does done was were is are am be been being has have had \
 any all some every everything something anything anybody anyone somebody someone everybody who whom what which when where why how many much often show list find give tell see look search get happened happen happens \
 events event logs log machines machine hosts host computers computer servers server systems system users people times time most more than then from to on at by as via using off out if user account accounts address addresses ip ips \
 attempt attempts activity activities ever recently lately just only also seen see new ";

/// Finds the time that a question is about, and takes it out. `zone` is the clock of whoever
/// asks, in minutes east of Greenwich.
fn time(text: &mut String, now: i64, zone: i64) -> (i64, i64) {
    static LAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:in |within |over |during |for )?(?:the )?(?:last|past|previous) (?:(\d{1,4}) ?)?(minute|min|hour|h|day|d|week|month|year)s?\b").unwrap());
    static AGO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:since )?(\d{1,4}) (hour|day|week|month)s? ago\b").unwrap());
    static DAY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(since |on |from )?(last )?(today|tonight|yesterday|this week|this month|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b").unwrap());
    let long = |n: i64, unit: &str| n * match unit { "minute" | "min" => HOUR / 60, "hour" | "h" => HOUR, "day" | "d" => 24 * HOUR, "week" => 168 * HOUR, "month" => 720 * HOUR, _ => 8760 * HOUR };
    if let Some(c) = LAST.captures(text) {
        let n = c.get(1).map_or(1, |n| n.as_str().parse().unwrap_or(1)).max(1);
        let from = now - long(n, &c[2]);
        *text = LAST.replace(text, " ").into();
        return (from, now);
    }
    if let Some(c) = AGO.captures(text) {
        let from = now - long(c[1].parse().unwrap_or(1), &c[2]);
        let to = if c[0].starts_with("since") { now } else { (from + long(1, &c[2])).min(now) };
        *text = AGO.replace(text, " ").into();
        return (from, to);
    }
    static NIGHT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:(?:in|during|over) )?(?:the )?(?:last night|overnight|(this morning))\b").unwrap());
    if let Some(c) = NIGHT.captures(text) {
        let today = (now + zone * 60_000).div_euclid(24 * HOUR) * 24 * HOUR - zone * 60_000;
        let (from, to) = if c.get(1).is_some() { (today, today + 12 * HOUR) } else { (today - 6 * HOUR, today + 6 * HOUR) };
        *text = NIGHT.replace(text, " ").into();
        return (from, to.min(now));
    }
    if let Some(c) = DAY.captures(text) {
        let here = Utc.timestamp_millis_opt(now + zone * 60_000).single().unwrap_or_default();
        let today = here.date_naive();
        let back = |days: i64| today - Duration::days(days);
        let (first, days) = match &c[3] {
            "today" | "tonight" => (today, 1),
            "yesterday" => (back(1), 1),
            "this week" => (back(i64::from(today.weekday().num_days_from_monday())), 7),
            "this month" => (back(i64::from(today.day0())), 31),
            name => {
                let n = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].iter().position(|d| *d == name).unwrap_or(0) as i64;
                let ago = (i64::from(today.weekday().num_days_from_monday()) - n).rem_euclid(7);
                // "Last Monday" said on a Monday is a week ago.
                (back(if ago == 0 && c.get(2).is_some() { 7 } else { ago }), 1)
            }
        };
        let from = first.and_hms_opt(0, 0, 0).map_or(now, |t| t.and_utc().timestamp_millis()) - zone * 60_000;
        let since = c.get(1).is_some_and(|s| s.as_str() != "on ");
        *text = DAY.replace(text, " ").into();
        return (from, if since { now } else { (from + days * 24 * HOUR).min(now) });
    }
    (now - 24 * HOUR, now)
}

/// Which words of a question are the names of machines, accounts and programs here.
#[derive(Default)]
pub struct Known {
    hosts: HashMap<String, String>,
    users: HashSet<String>,
    programs: HashSet<String>,
    /// There was no time to look at everything.
    pub partly: bool,
}
impl Known {
    /// Reads the names once for all words together.
    pub fn find(c: &Connection, tenant: &str, question: &str) -> Result<Self> {
        let (mut k, end) = (Self::default(), Instant::now() + std::time::Duration::from_secs(5));
        let Some(tid) = store::tenant_id(c, tenant)? else { return Ok(k) };
        let words: HashSet<String> = pieces(question).into_iter().map(|(_, w)| w.to_lowercase()).collect();
        let mut st = c.prepare_cached("SELECT host FROM (SELECT DISTINCT host FROM sightings WHERE tid=?1 UNION SELECT host FROM agents WHERE tenant=?2) ORDER BY length(host)")?;
        let mut rows = st.query(params![tid, tenant])?;
        let mut n = 0u32;
        let mut late = move || { n += 1; n.is_multiple_of(1000) && Instant::now() > end };
        while let Some(r) = rows.next()? {
            let host: String = r.get(0)?;
            let low = host.to_lowercase();
            for name in [low.as_str(), low.split('.').next().unwrap_or("")] {
                if words.contains(name) {
                    k.hosts.entry(name.into()).or_insert_with(|| host.clone());
                }
            }
            if late() {
                k.partly = true;
                return Ok(k);
            }
        }
        let mut st = c.prepare_cached("SELECT DISTINCT kind,value FROM sightings WHERE tid=?1 AND kind IN ('user','program')")?;
        let mut rows = st.query([tid])?;
        while let Some(r) = rows.next()? {
            let (user, value) = (r.get_ref(0)?.as_str()? == "user", r.get_ref(1)?.as_str()?.to_lowercase());
            let base = value.rsplit(['\\', '/']).next().unwrap_or("");
            let short = if user { base.split('@').next() } else { base.strip_suffix(".exe") }.unwrap_or(base);
            for name in [value.as_str(), base, short] {
                if words.contains(name) {
                    if user { &mut k.users } else { &mut k.programs }.insert(name.into());
                }
            }
            if late() {
                k.partly = true;
                return Ok(k);
            }
        }
        Ok(k)
    }
    /// How a name is written, if it is one.
    pub fn is(&self, kind: &str, word: &str) -> Option<String> {
        let w = word.to_lowercase();
        match kind {
            "host" => self.hosts.get(&w).cloned(),
            "user" => self.users.contains(&w).then_some(w),
            _ => self.programs.contains(&w).then_some(w),
        }
    }
}

/// Everything in a question that could be a name, with the word before it: whole words such
/// as CORP\\mia and mia@web01, and their parts.
fn pieces(question: &str) -> Vec<(String, String)> {
    let (mut out, mut before) = (Vec::new(), String::new());
    for w in question.split(|c: char| !(c.is_alphanumeric() || "._-$@\\/".contains(c))).take(MOST) {
        let w = w.trim_matches(|c: char| !c.is_alphanumeric() && !"_$/".contains(c));
        if w.is_empty() {
            continue;
        }
        out.push((before.clone(), w.to_string()));
        out.extend(w.split(['@', '\\', '/']).filter(|p| !p.is_empty() && *p != w).map(|p| (String::new(), p.to_string())));
        before = w.to_lowercase();
    }
    out
}

/// `is` says whether a word is the name of a host, user or program, and how it is written.
pub fn read(question: &str, now: i64, zone: i64, is: &dyn Fn(&str, &str) -> Result<Option<String>>) -> Result<Words> {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]+)""#).unwrap());
    let question: String = question.chars().filter(|c| !c.is_control()).take(MOST).collect();
    // Of one field any will do, of different ones all have to fit.
    let mut fields: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut add = |field: &'static str, term: String| match fields.iter_mut().find(|f| f.0 == field && field != "text" && field != "not") {
        Some(f) => {
            if !f.1.contains(&term) {
                f.1.push(term);
            }
        }
        None => fields.push((field, vec![term])),
    };
    let quote = |v: &str| if v.chars().all(|c| c.is_alphanumeric() || "._-/@".contains(c)) { v.to_string() } else { format!("\"{}\"", v.replace('"', "")) };
    for c in QUOTED.captures_iter(&question) {
        add("text", format!("\"{}\"", &c[1]));
    }
    let mut text = QUOTED.replace_all(&question, " ").to_lowercase().replace('’', "'");
    let (from, to) = time(&mut text, now, zone.clamp(-900, 900));
    for (i, (re, q)) in PHRASES.iter().enumerate() {
        // "sign-ins and connections" asks for both, but "failed" goes with whatever it stands next to.
        if re.is_match(&text) {
            add(if q.starts_with("outcome:") { "outcome" } else { "activity" }, q.to_string());
            text = re.replace_all(&text, format!(" \u{1}{i} ")).into_owned();
        }
    }
    let (mut left, mut before, mut not) = (Vec::new(), String::new(), false);
    for word in text.split_whitespace() {
        let w = word.trim_matches(|c: char| !c.is_alphanumeric() && !"/\\_*\u{1}~".contains(c));
        let w = w.strip_suffix("'s").unwrap_or(w);
        if w.is_empty() {
            continue;
        }
        if let Some(i) = w.strip_prefix('\u{1}') {
            before = if PHRASES[i.parse::<usize>()?].1 == "activity:launch" { "ran".into() } else { "\u{1}".into() };
            continue;
        }
        let after = std::mem::replace(&mut before, w.to_string());
        let host = || is("host", w);
        let term: Option<(&'static str, String)> = if w.parse::<std::net::IpAddr>().is_ok() || crate::auth::Net::parse(w).is_some() && w.contains('/') {
            let f = match after.as_str() { "from" => "src_ip", "to" => "dst_ip", _ => "ip" };
            Some((f, format!("{f}:{w}")))
        } else if after == "port" && w.parse::<u16>().is_ok() {
            Some(("port", format!("(DestinationPort:{w} OR dest_port:{w})")))
        } else if matches!(w, "not" | "except" | "without" | "excluding" | "no" | "never" | "didn't" | "port") {
            not = w != "port";
            continue;
        } else if ["user", "account", "username"].contains(&after.as_str()) && !EMPTY.contains(&format!(" {w} ")) {
            Some(("user", format!("user:{}", quote(w))))
        } else if EMPTY.contains(&format!(" {w} ")) {
            if ["the", "a", "an", "user", "any"].contains(&w) && !after.is_empty() && !["user"].contains(&w) {
                before = after;
            }
            continue;
        } else if let Some(h) = host()? {
            Some(("host", format!("host:{}", quote(&h))))
        } else if w.starts_with('/') || w.get(1..3) == Some(":\\") {
            Some(if after == "ran" { ("process", format!("process:{}", quote(w))) } else { ("text", format!("\"{w}\"")) })
        } else if matches!(w.len(), 32 | 40 | 64) && w.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(("hash", format!("hash:{w}")))
        } else if after != "ran" && is("user", w)?.is_some() {
            Some(("user", format!("user:{}", quote(w))))
        } else if after == "ran" || is("program", w)?.is_some() {
            Some(("process", format!("process:{}", quote(w))))
        } else if w.contains('.') && !w.ends_with('.') {
            // A domain or the name of a file.
            Some(("text", format!("\"{w}\"")))
        } else {
            None
        };
        match term {
            Some((_, t)) if not => add("not", format!("-{t}")),
            Some((f, t)) => add(f, t),
            None => left.push(w.to_string()),
        }
        not = false;
    }
    let q = fields.into_iter().map(|(_, t)| if t.len() == 1 { t[0].clone() } else { format!("({})", t.iter().map(|x| if x.contains(' ') && !x.starts_with('(') { format!("({x})") } else { x.clone() }).collect::<Vec<_>>().join(" OR ")) }).collect::<Vec<_>>().join(" ");
    search::Query::parse(&q).or_else(|e| if q.is_empty() { search::Query::parse("x") } else { Err(e) }).with_context(|| format!("'{q}' came out of the question, which is no search"))?;
    left.dedup();
    Ok(Words { q, from, to, left })
}

/// The machines, accounts and addresses in a question, which a model does not get to see.
pub fn names(question: &str, is: &dyn Fn(&str, &str) -> Result<Option<String>>) -> Result<Vec<Entity>> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}").unwrap());
    let mut out: Vec<Entity> = ADDRESS.find_iter(question).filter(|m| m.as_str().parse::<std::net::IpAddr>().is_ok()).map(|m| Entity::new("ip", m.as_str())).collect();
    for (before, w) in pieces(question) {
        let kind = if EMPTY.contains(&format!(" {} ", w.to_lowercase())) || w.parse::<std::net::IpAddr>().is_ok() {
            continue;
        } else if is("host", &w)?.is_some() {
            "host"
        } else if is("user", &w)?.is_some() || ["user", "account"].contains(&before.as_str()) {
            "user"
        } else {
            continue;
        };
        out.push(Entity::new(kind, &w));
    }
    Ok(out)
}

const SYSTEM: &str = "You turn a question about security logs into one search. Reply with JSON only.
A search is terms with spaces between them that must all fit. Terms: word, \"exact phrase\", field:value, field:*part*, field:>5, -term excludes, (a OR b).
Fields: host user src_ip dst_ip ip process cmdline domain hash message source path activity outcome.
outcome is success or failure. activity is one of: logon logoff launch terminate connect accept listen dns http tls create write rename delete changed create_user delete_user change_password reset_password add_to_group lockout elevate became_root install_service create_task autorun_added clear_log package_added port_opened load_module threat_found share_file deny.
H1, U1, IP1 stand for names: use them as they are, for example host:H1. Do not invent names.
hours is how far back the question goes, 24 if it does not say.
If no search can answer it, give an empty query.";

/// Lets a model translate. It gets the question and nothing else, with the names that we
/// know replaced.
pub fn by_model(m: &dyn Analyst, question: &str, names: &[Entity], now: i64) -> Result<(Words, Answer)> {
    let mut aliases = BTreeMap::new();
    names.iter().for_each(|n| { alias(&mut aliases, n); });
    let question = hide_from(&question.chars().take(MOST).collect::<String>(), &aliases, 1);
    let schema = form::object(&[("query", form::text(300)), ("hours", r#"{"type":"integer"}"#.into())]);
    let a = m.ask(SYSTEM, &question, &schema, 150)?;
    #[derive(Deserialize)]
    struct Said {
        query: String,
        hours: i64,
    }
    let got = serde_json::from_str::<Said>(a.text.trim()).ok().filter(|_| a.useless.is_none());
    // Whatever it says, it is only a search in the logs of this tenant, and somebody sees it.
    let words = got.and_then(|s| {
        let q = reveal(s.query.trim(), &aliases);
        (!q.is_empty() && search::Query::parse(&q).is_ok()).then(|| Words { q, from: now - s.hours.clamp(1, 8760) * HOUR, to: now, left: vec![] })
    });
    Ok((words.unwrap_or(Words { from: now - 24 * HOUR, to: now, ..Default::default() }), a))
}

/// What questions cost today. It counts towards the daily limit like everything else.
pub fn spent(c: &Connection, tenant: &str, now: i64) -> Result<i64> {
    let (day, n): (i64, i64) = store::meta_get(c, &format!("questions:{tenant}"))?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    Ok(if day == now / (24 * HOUR) { n } else { 0 })
}
pub fn spend(c: &Connection, tenant: &str, tokens: i64, now: i64) -> Result<()> {
    ensure!(tokens >= 0, "tokens cannot be given back");
    store::meta_set(c, &format!("questions:{tenant}"), &json!([now / (24 * HOUR), spent(c, tenant, now)? + tokens]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(q: &str) -> (String, i64, i64, String) {
        // Friday, 25 December 2026, 15:00 UTC.
        let now = 1_798_210_800_000;
        let w = read(q, now, 0, &|kind, w| {
            Ok(match (kind, w) {
                ("host", "web01") => Some("web01.example.com"),
                ("host", "db01") => Some("db01"),
                ("user", "mia" | "root") | ("program", "curl" | "nginx") => Some(w),
                _ => None,
            }
            .map(String::from))
        })
        .unwrap();
        (w.q, (now - w.from) / HOUR, (now - w.to) / HOUR, w.left.join(" "))
    }

    #[test]
    fn plain_questions_become_searches_without_a_model() {
        for (question, q, from, to) in [
            ("Who failed to sign in on web01 yesterday?", "activity:logon outcome:failure host:web01.example.com", 39, 15),
            ("failed logins from 203.0.113.9 in the last 7 days", "activity:logon outcome:failure src_ip:203.0.113.9", 168, 0),
            ("Did mia log in today?", "activity:logon user:mia", 15, 0),
            ("who logged in to web01 and db01 since monday", "activity:logon outcome:success (host:web01.example.com OR host:db01)", 111, 0),
            ("Which machines connected to 198.51.100.7 on port 443 in the past 2 hours?", "activity:connect dst_ip:198.51.100.7 (DestinationPort:443 OR dest_port:443)", 2, 0),
            ("what programs did root run on db01?", "activity:launch user:root host:db01", 24, 0),
            ("who ran curl last week", "activity:launch process:curl", 168, 0),
            ("Were any users created or deleted files this month?", "(activity:create_user OR (activity:delete OR activity:removed))", 591, 0),
            ("show sign-ins not by root", "activity:logon -user:root", 24, 0),
            ("who changed /etc/passwd?", "(activity:write OR activity:create OR activity:changed OR activity:added OR activity:rename) \"/etc/passwd\"", 24, 0),
            ("failed sign-ins of mia on web01 last night", "activity:logon outcome:failure user:mia host:web01.example.com", 21, 9),
            ("sign-ins last friday", "activity:logon", 183, 159),
            ("dns queries for evil.example", "activity:dns \"evil.example\"", 24, 0),
            ("who wiped the bash history on web01 yesterday", "activity:history_* host:web01.example.com", 39, 15),
            ("were logs cleared 3 days ago", "(activity:clear_log OR activity:log_deleted OR activity:log_emptied)", 72, 48),
            ("Find \"Accepted password\" for user corp\\ann", "\"Accepted password\" user:\"corp\\ann\"", 24, 0),
        ] {
            assert_eq!(ask(question), (q.to_string(), from, to, String::new()), "{question}");
        }
        // Whatever is not understood is said and never guessed.
        assert_eq!(ask("strange nginx behaviour on web01").3, "strange behaviour");
        assert_eq!(ask("কে গতকাল সাইন ইন করেছে?").0, "");
    }

    #[test]
    fn every_name_in_a_question_is_found_before_a_model_sees_it() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE tenants(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO tenants VALUES(1,'acme'),(2,'other');
            CREATE TABLE agents(tenant TEXT, host TEXT); INSERT INTO agents VALUES('acme','db_01');
            CREATE TABLE sightings(tid INTEGER, kind TEXT, value TEXT, host TEXT);
            INSERT INTO sightings VALUES(1,'user','mia','web01.corp.example'),(1,'user','svc_backup','web01.corp.example'),(1,'user','corp\\bo','web01.corp.example'),(1,'program','/usr/bin/curl','web01.corp.example'),(2,'user','zoe','web01');").unwrap();
        let q = "Hat Mia oder SVC_BACKUP, corp\\bo (web01,db_01) root@web01 von 10.0.0.5:22, 10.1.0.0/16 oder 2001:db8::7 zoe curl gesehen?";
        let k = Known::find(&c, "acme", q).unwrap();
        let is = |kind: &str, w: &str| Ok(k.is(kind, w));
        let mut aliases = BTreeMap::new();
        for n in names(q, &is).unwrap() {
            alias(&mut aliases, &n);
        }
        let hidden = hide_from(q, &aliases, 1);
        for name in ["mia", "backup", "bo ", "web01", "db_01", "10.", "2001"] {
            assert!(!hidden.to_lowercase().contains(name), "{name} is still in: {hidden}");
        }
        assert!(hidden.contains("zoe curl gesehen"), "names of other tenants say nothing here: {hidden}");
        assert_eq!((k.is("host", "WEB01").as_deref(), k.is("user", "svc_backup").as_deref(), k.is("user", "svcbackup")), (Some("web01.corp.example"), Some("svc_backup"), None));
    }

    #[test]
    fn odd_questions_do_no_harm() {
        for q in ["", "???", "\"", "\"\"", "(((", "a:b:c OR", "port", "not", "-", "since", "last 99999999 days", "user", "\u{1}999 x", "\u{1}x", "* * *", "10.0.0.0/99", &"why ".repeat(1000)] {
            let _ = read(q, 0, 99999, &|_, _| Ok(None));
        }
        assert_eq!(ask("sign-ins of \"x\" OR host:*").0, "\"x\" activity:logon");
    }
}
