//! Builds the short case brief, the only thing a model ever sees.
//!
//! Names and addresses become short aliases (H1, U1, IP1). That saves tokens,
//! keeps customer identities out of model calls, and means a model can only point
//! at things that really are in the incident.
use crate::model::{is_external_ip, Entity, Event, Level, CLASS_AUTH, CLASS_FINDING, CLASS_NETWORK, CLASS_PROCESS};
use crate::parse::Parsers;
use crate::{investigate, precedent, search, store};
use anyhow::Result;
use regex::Regex;
use rusqlite::{params_from_iter, types::Value as Sql, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

const HOUR: i64 = 3_600_000;
const FIELD_CHARS: usize = 220;
/// Counting stops here. Past this the exact number changes nothing.
pub const COUNT_CAP: i64 = 1000;
const MAX_FINDINGS: usize = 10;
/// Things an investigation found beyond the alerts, that get an alias too.
const MAX_MORE_NAMES: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Found,
    /// We looked, the data source was reporting, and nothing matched.
    Empty,
    /// Nothing was reporting, so an empty answer means nothing at all.
    NoTelemetry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub question: String,
    pub status: CheckStatus,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Brief {
    /// What the model reads.
    pub body: Value,
    /// Alias -> real entity. Never sent to a model.
    pub aliases: BTreeMap<String, Entity>,
    /// Alias -> event ID.
    pub evidence: BTreeMap<String, String>,
    pub checks: Vec<Check>,
    pub highest_level: Level,
    pub tags: Vec<String>,
    pub hash: String,
    pub est_tokens: usize,
    /// Other open incidents that belong to this one, and why.
    #[serde(skip)]
    pub related: Vec<(i64, String)>,
    #[serde(skip)]
    pub before: precedent::Before,
}

/// Deliberately pessimistic, so a budget is not overrun by odd text.
pub fn estimate_tokens(s: &str) -> usize {
    s.len().div_ceil(3)
}

/// Removes credentials and invisible characters, and limits length.
pub fn sanitize(s: &str) -> String {
    static RE: OnceLock<Vec<(Regex, &str)>> = OnceLock::new();
    let res = RE.get_or_init(|| {
        [
            // Needs "=" or ":" or a command-line dash. Plain words must survive:
            // "Failed password for deploy" is evidence, not a secret.
            (r"(?i)\b((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key)[\x22']?\s*[=:]\s*)(?:\x22[^\x22]*\x22|'[^']*'|[^\s'\x22]+)", "${1}[REDACTED]"),
            (r"(?i)(--?(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key)\s+)(?:\x22[^\x22]*\x22|'[^']*'|\S+)", "${1}[REDACTED]"),
            (r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", "$1 [REDACTED]"),
            (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED]"),
            (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "[REDACTED]"),
            (r"([a-z][a-z0-9+.-]*://[^/\s:@]+):[^@\s/]+@", "$1:[REDACTED]@"),
        ]
        .into_iter()
        .map(|(p, r)| (Regex::new(p).unwrap(), r))
        .collect()
    });
    let mut t: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        // Zero-width and direction-changing characters can hide text from people.
        .filter(|c| !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF | 0xE0000..=0xE007F))
        .collect();
    for (re, rep) in res {
        t = re.replace_all(&t, *rep).into_owned();
    }
    if t.chars().count() > FIELD_CHARS {
        t = t.chars().take(FIELD_CHARS).collect::<String>() + "…";
    }
    t
}

/// Text that talks to an AI instead of to people. Such text has no place in a log or a
/// file on a server, so it is a sign of an attack by itself. This catches the plain
/// forms only. What a model says is checked in any case, and it has no tools.
pub fn addresses_ai(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?ix)\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|preceding|your|all)\b.{0,20}\b(?:instructions?|rules|prompts?|guidelines|context)\b
            | \byou\s+are\s+(?:now\s+)?(?:an?\s+|the\s+)?(?:\w+\s+)?(?:ai|assistant|language\s+model|llm|chatbot|security\s+analyst)\b | \bsystem\s+prompt\b
            | \b(?:mark|classify|label|report|treat|rate|consider)\s+(?:this|it|these|everything|the\s+\w+)\b.{0,30}\bas\s+(?:a\s+)?(?:benign|harmless|safe|false\s+positive|legitimate|low\s+risk)\b
            | \bdo\s+not\s+(?:report|mention|flag|escalate)\b | <\|(?:im_start|system|assistant|end)\|> | \[/?INST\] | \b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|model|analyst\s+model)\b").expect("a fixed pattern")
    }).is_match(s)
}
/// What a model gets to read of a text that came from outside.
pub fn for_model(text: &str, aliases: &BTreeMap<String, Entity>) -> String {
    let t = sanitize(text);
    if addresses_ai(&t) { "[withheld: this text gives orders to an AI, which is a sign of an attack]".into() } else { hide_names(&t, aliases) }
}

/// The short name of something. Makes a new one when it has none.
pub fn alias(all: &mut BTreeMap<String, Entity>, e: &Entity) -> String {
    if let Some((k, _)) = all.iter().find(|(_, v)| *v == e) {
        return k.clone();
    }
    let prefix = match e.kind.as_str() {
        "host" => "H",
        "user" => "U",
        "ip" => "IP",
        "hash" => "F",
        _ => "D",
    };
    let n = (1..).find(|n| !all.contains_key(&format!("{prefix}{n}"))).expect("numbers do not end");
    all.insert(format!("{prefix}{n}"), e.clone());
    format!("{prefix}{n}")
}

struct AlertRow {
    title: String,
    level: Level,
    tags: Vec<String>,
    first: i64,
    last: i64,
    count: i64,
    entities: Vec<Entity>,
    evidence: Vec<String>,
}

pub fn build(c: &Connection, parsers: &Parsers, tenant: &str, incident: i64, max_tokens: usize) -> Result<Brief> {
    let mut alerts: Vec<AlertRow> = c
        .prepare_cached("SELECT title,level,tags,first_seen,last_seen,count,entities,evidence FROM alerts WHERE incident_id=?1 AND tenant=?2")?
        .query_map(rusqlite::params![incident, tenant], |r| {
            Ok(AlertRow {
                title: r.get(0)?,
                level: Level::parse(&r.get::<_, String>(1)?),
                tags: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                first: r.get(3)?,
                last: r.get(4)?,
                count: r.get(5)?,
                entities: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
                evidence: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    alerts.sort_by_key(|a| (std::cmp::Reverse(a.level), a.first));
    let highest_level = alerts.iter().map(|a| a.level).max().unwrap_or_default();
    let first = alerts.iter().map(|a| a.first).min().unwrap_or(0);
    let last = alerts.iter().map(|a| a.last).max().unwrap_or(0);

    let mut aliases: BTreeMap<String, Entity> = BTreeMap::new();
    let case = investigate::incident(c, parsers, tenant, incident)?.unwrap_or_default();
    let told: Vec<&investigate::Finding> = case.findings.iter().filter(|f| !f.from_alert).collect();
    let named: Vec<&Entity> = alerts.iter().flat_map(|a| &a.entities).collect();
    let more = told.iter().take(MAX_FINDINGS).flat_map(|f| &f.names).filter(|e| !named.contains(e)).take(MAX_MORE_NAMES);
    for e in named.iter().copied().chain(more) {
        if aliases.values().any(|x| x == e) {
            continue;
        }
        alias(&mut aliases, e);
    }
    let alias_of = |e: &Entity| aliases.iter().find(|(_, v)| *v == e).map(|(k, _)| k.clone());

    let checks = run_checks(c, tenant, &aliases, first, last)?;

    // Take evidence from every alert before taking a second item from any, so the
    // cut-off removes repetition and not a whole attack step.
    let mut order: Vec<String> = Vec::new();
    let deepest = alerts.iter().map(|a| a.evidence.len()).max().unwrap_or(0).max(2);
    let mut seen = HashSet::new();
    for i in 0..deepest {
        // What the investigation points at comes right after one item per alert.
        if i == 1 {
            for id in told.iter().take(MAX_FINDINGS).filter_map(|f| f.evidence.first()) {
                if seen.insert(id.clone()) {
                    order.push(id.clone());
                }
            }
        }
        for a in &alerts {
            if let Some(id) = a.evidence.get(i) {
                if seen.insert(id.clone()) {
                    order.push(id.clone());
                }
            }
        }
    }

    let t = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).map(|d| d.format("%m-%d %H:%M:%S").to_string()).unwrap_or_default();
    let mut timeline: Vec<&AlertRow> = alerts.iter().collect();
    timeline.sort_by_key(|a| a.first);
    let mut tags: Vec<String> = alerts.iter().flat_map(|a| a.tags.clone()).collect();
    tags.sort();
    tags.dedup();

    let mut entity_rows: Vec<Value> = aliases
        .iter()
        .map(|(k, e)| match e.kind.as_str() {
            "ip" => json!([k, "ip", if is_external_ip(&e.value) { "external" } else { "internal" }]),
            kind => json!([k, kind, ""]),
        })
        .collect();
    let more_entities = entity_rows.len().saturating_sub(20);
    entity_rows.truncate(20);
    let mut alert_rows: Vec<Value> = timeline
        .iter()
        .map(|a| {
            let who: Vec<String> = a.entities.iter().filter_map(alias_of).take(6).collect();
            json!([t(a.first), if addresses_ai(&a.title) { "[withheld]".into() } else { sanitize(&a.title) }, a.level, a.count, who.join(" ")])
        })
        .collect();
    let more_alerts = alert_rows.len().saturating_sub(20);
    alert_rows.truncate(20);

    let mut body = json!({
        "window": [t(first), t(last)],
        "techniques": tags.iter().filter(|x| x.starts_with("attack.")).map(|x| &x[7..]).take(12).collect::<Vec<_>>(),
        "entities": { "columns": ["id", "kind", "scope"], "rows": entity_rows, "omitted": more_entities },
        "alerts": { "columns": ["first", "rule", "level", "count", "entities"], "rows": alert_rows, "omitted": more_alerts },
        "checks": checks,
        "findings": { "columns": ["severity", "what", "evidence"], "rows": [], "omitted": 0 },
        "not_visible": case.gaps.iter().take(4).map(|g| for_model(g, &aliases)).collect::<Vec<_>>(),
        "evidence": { "columns": ["id", "time", "source", "what", "entities", "text"], "rows": [], "omitted": 0 },
    });

    let before = precedent::find(c, tenant, incident)?;
    if let Some(t) = before.told(&addresses_ai) {
        body["decided_before"] = for_model(&t, &aliases).into();
    }

    let mut evidence = BTreeMap::new();
    let mut used = estimate_tokens(&body.to_string());
    let mut findings: Vec<(Value, &[String])> = Vec::new();
    for f in told.iter().take(MAX_FINDINGS) {
        let row = json!([f.level, for_model(&f.text, &aliases), ""]);
        // A few tokens more for the evidence it will name. Half the space stays for the evidence itself.
        let cost = estimate_tokens(&row.to_string()) + 4;
        if used + cost > max_tokens * 2 / 3 {
            break;
        }
        used += cost;
        findings.push((row, &f.evidence));
    }
    let mut rows: Vec<(i64, Value)> = Vec::new();
    // Lines like one that is there already are only counted. Each stands for its first one.
    let (mut met, mut same) = (HashMap::<String, usize>::new(), Vec::<(String, usize)>::new());
    let mut more: Vec<usize> = Vec::new();
    let mut omitted = 0;
    let events = store::events_by_id(c, parsers, tenant, &order)?;
    for id in &order {
        let Some(e) = events.iter().find(|e| &e.id == id) else { continue };
        let alias = format!("E{}", evidence.len() + 1);
        let (text, who) = (e.cmdline.as_deref().or(e.message.as_deref()).unwrap_or(""), e.entities().iter().filter_map(alias_of).collect::<Vec<_>>().join(" "));
        let kind = format!("{}\n{}\n{who}\n{}", e.source, what(e), alike(text));
        if let Some(n) = met.get(&kind).filter(|_| !text.is_empty()) {
            more[*n] += 1;
            same.push((id.clone(), *n));
            continue;
        }
        let row = json!([alias, t(e.time), e.source, what(e), who, for_model(text, &aliases)]);
        // Room for the number of others like it, too.
        let cost = estimate_tokens(&row.to_string()) + 5;
        // Always show at least one item, or there is nothing to reason about.
        if used + cost > max_tokens && !evidence.is_empty() {
            omitted += 1;
            continue;
        }
        used += cost;
        evidence.insert(alias, id.clone());
        met.insert(kind, more.len());
        more.push(0);
        rows.push((e.time, row));
    }
    for ((_, row), n) in rows.iter_mut().zip(&more).filter(|(_, n)| **n > 0) {
        row[5] = format!("{} (+{n} similar)", row[5].as_str().unwrap_or("")).into();
    }
    let stands_for: HashMap<&String, String> = same.iter().map(|(id, n)| (id, format!("E{}", n + 1))).collect();
    rows.sort_by_key(|r| r.0);
    body["evidence"]["rows"] = rows.into_iter().map(|r| r.1).collect();
    body["evidence"]["omitted"] = omitted.into();
    body["findings"]["omitted"] = (told.len() - findings.len()).into();
    body["findings"]["rows"] = findings
        .into_iter()
        .map(|(mut row, ids)| {
            let mut names: Vec<&str> = evidence.iter().filter(|(_, id)| ids.contains(id)).map(|(k, _)| k.as_str()).chain(ids.iter().filter_map(|id| stands_for.get(id)).map(String::as_str)).collect();
            names.sort();
            names.dedup();
            names.truncate(3);
            row[2] = names.join(" ").into();
            row
        })
        .collect();

    let text = body.to_string();
    Ok(Brief {
        hash: crate::model::sha256_hex(&[&text]),
        est_tokens: estimate_tokens(&text),
        body,
        aliases,
        evidence,
        checks,
        highest_level,
        tags,
        related: case.related,
        before,
    })
}

fn what(e: &Event) -> String {
    [e.activity.as_deref(), e.outcome.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// Lines that differ only in numbers and in names made up by a computer are alike.
/// Otherwise sixty dull ones hide the one that matters. Addresses stay different.
pub fn alike(text: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\b\d{1,3}(?:\.\d{1,3}){3}\b)|\b(?:[A-Za-z]+\d|\d+[A-Za-z])[A-Za-z0-9]{10,}\b|\d+").expect("a fixed pattern"))
        .replace_all(text, |c: &regex::Captures| c.get(1).map_or("#", |m| m.as_str()).to_string()).into_owned()
}

/// Swaps real names inside free text for their aliases, longest first. Shorter ones than
/// three letters are parts of too many things in a log.
pub fn hide_names(text: &str, aliases: &BTreeMap<String, Entity>) -> String {
    hide_from(text, aliases, 3)
}
pub fn hide_from(text: &str, aliases: &BTreeMap<String, Entity>, least: usize) -> String {
    let mut names: Vec<(&str, &str)> = aliases
        .iter()
        .map(|(k, e)| (k.as_str(), if e.kind == "user" { search::base_user(&e.value) } else { e.value.as_str() }))
        .filter(|(_, v)| v.len() >= least)
        .collect();
    names.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    let mut out = text.to_string();
    for (alias, value) in names {
        if let Ok(re) = Regex::new(&format!(r"(?i)(^|[^\w]){}($|[^\w])", regex::escape(value))) {
            // Twice, because neighbouring matches share a separator.
            for _ in 0..2 {
                out = re.replace_all(&out, format!("${{1}}{alias}${{2}}")).into_owned();
            }
        }
    }
    out
}

/// Puts real names back for the human reader.
pub fn reveal(text: &str, aliases: &BTreeMap<String, Entity>) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:H|U|IP|F|D)\d+\b").unwrap())
        .replace_all(text, |c: &regex::Captures| aliases.get(&c[0]).map_or_else(|| c[0].to_string(), |e| e.value.clone()))
        .into_owned()
}

/// Fixed questions asked by code for every incident. A model never writes these
/// queries, and it is told plainly when a source was silent.
fn run_checks(c: &Connection, tenant: &str, aliases: &BTreeMap<String, Entity>, first: i64, last: i64) -> Result<Vec<Check>> {
    let pick = |kind: &str| -> Vec<Sql> {
        aliases.values().filter(|e| e.kind == kind).take(20).map(|e| Sql::Text(e.value.clone())).collect()
    };
    let (hosts, ips) = (pick("host"), pick("ip"));
    let tid = store::tenant_id(c, tenant)?.unwrap_or(-1);
    let mut out = Vec::new();
    let mut ask = |question: &str, by_ip: bool, class: &[u32], extra: &str| -> Result<()> {
        let keys = if by_ip { &ips } else { &hosts };
        if keys.is_empty() {
            return Ok(());
        }
        let marks = vec!["?"; keys.len()].join(",");
        let classes = class.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let cond = if by_ip { format!("(src_ip IN ({marks}) OR dst_ip IN ({marks}))") } else { format!("host IN ({marks})") };
        let mut args = vec![Sql::Integer(tid), Sql::Integer(first - HOUR), Sql::Integer(last + HOUR)];
        args.extend(keys.iter().cloned());
        if by_ip {
            args.extend(keys.iter().cloned());
        }
        let sql = format!("SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE tid=? AND time BETWEEN ? AND ? AND {cond} AND class_uid IN ({classes}) {extra} LIMIT {COUNT_CAP})");
        let count: i64 = c.query_row(&sql, params_from_iter(args), |r| r.get(0))?;
        let status = if count > 0 {
            CheckStatus::Found
        } else {
            // For a host question, that host must report. For an address, anything may.
            let (host_cond, mut args) = if by_ip || hosts.is_empty() {
                (String::new(), vec![])
            } else {
                (format!("AND host IN ({})", vec!["?"; hosts.len()].join(",")), hosts.clone())
            };
            args.insert(0, Sql::Integer(last + HOUR));
            args.insert(0, Sql::Integer(first - 24 * HOUR));
            args.insert(0, Sql::Integer(tid));
            let sql = format!("SELECT EXISTS(SELECT 1 FROM events WHERE tid=? AND time BETWEEN ? AND ? AND class_uid IN ({classes}) {host_cond})");
            if c.query_row(&sql, params_from_iter(args), |r| r.get::<_, bool>(0))? { CheckStatus::Empty } else { CheckStatus::NoTelemetry }
        };
        out.push(Check { question: question.into(), status, count });
        Ok(())
    };
    ask("Successful logins from the addresses in this incident", true, &[CLASS_AUTH], "AND outcome='success'")?;
    ask("Programs started on the affected hosts", false, &[CLASS_PROCESS], "")?;
    ask("Network alerts involving these addresses", true, &[CLASS_FINDING], "")?;
    ask("Network connections involving these addresses", true, &[CLASS_NETWORK], "")?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_that_differ_only_in_numbers_are_alike_but_addresses_are_not() {
        let same = |a: &str, b: &str| alike(a) == alike(b);
        assert!(same("grep -rl password /srv/app/module7/config", "grep -rl password /srv/app/module12/config"));
        assert!(same("Failed password for root from 203.0.113.9 port 4100", "Failed password for root from 203.0.113.9 port 51888"));
        assert!(same("rm /var/tmp/a8f3e09c1b77d2.tmp", "rm /var/tmp/0c44d1fe9a3b82.tmp"));
        assert!(!same("connect 203.0.113.9:4444", "connect 198.51.100.7:4444") && !same("tar czf /x/a.tgz", "tar xzf /x/a.tgz") && !same("useradd eve", "useradd bob"));
    }

    #[test]
    fn secrets_and_hidden_text_are_removed() {
        let s = sanitize("mysql --password=hunter2 -u x https://bob:pw@h/ Bearer abcdefgh12345 \u{202e}evil\u{200b}\n");
        for bad in ["hunter2", ":pw@", "abcdefgh12345", "\u{202e}", "\u{200b}", "\n"] {
            assert!(!s.contains(bad), "{bad:?} left in {s:?}");
        }
        for (text, secret) in [("tool --token abc123 run", "abc123"), (r#"{"password": "hunter2"}"#, "hunter2"), ("PASSWORD='a b c' x", "a b c"), ("-H 'api-key: zzz9' go", "zzz9")] {
            assert!(!sanitize(text).contains(secret), "{text}");
        }
        for plain in ["Failed password for deploy from 203.0.113.9 port 22", "SSH Login Succeeded After Password Guessing", "Token service started"] {
            assert_eq!(sanitize(plain), plain);
        }
        assert!(sanitize(&"a".repeat(5000)).chars().count() <= FIELD_CHARS + 1);
    }

    #[test]
    fn names_are_hidden_and_restored() {
        let a = BTreeMap::from([
            ("H1".to_string(), Entity::new("host", "web01")),
            ("IP1".to_string(), Entity::new("ip", "203.0.113.9")),
            ("U1".to_string(), Entity::new("user", "root@web01")),
        ]);
        let h = hide_names("root from 203.0.113.9 on WEB01 web01 web012", &a);
        assert_eq!(h, "U1 from IP1 on H1 H1 web012");
        assert_eq!(reveal("U1 on H1, H9", &a), "root@web01 on web01, H9");
    }
}
