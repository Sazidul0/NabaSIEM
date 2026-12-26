//! Asks others what they know about the files and addresses of a serious incident:
//! VirusTotal, AbuseIPDB, a MISP server of one's own and the hashlookup of CIRCL. Off unless
//! somebody sets it up, because each question tells the other side that we saw this file.
//!
//! Only fingerprints and public addresses are sent to strangers, never a name or a file. Every
//! answer is kept, so nothing is asked twice, and a model reads one line instead of a report.
use crate::config::{Config, ReputationService};
use crate::investigate::Thing;
use crate::model::{now_ms, Level};
use crate::pipeline::Stats;
use crate::store;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DAY: i64 = 86_400_000;
/// Files and addresses of one incident that are asked about in one review.
const MOST: usize = 6;
/// Nobody else is reviewed in the meantime.
const TIME: Duration = Duration::from_secs(20);

#[derive(Debug, PartialEq, Clone)]
pub struct Answer {
    pub level: Level,
    /// A sentence in which {} stands for the file or address. Empty = nothing worth saying.
    pub text: String,
}
fn says(level: Level, text: impl Into<String>) -> Answer {
    Answer { level, text: text.into() }
}

struct Service {
    s: ReputationService,
    /// Questions of the last minute.
    recent: VecDeque<Instant>,
    /// Not asked again until then.
    rest: Option<Instant>,
}
impl Service {
    /// Name for people, questions per day and per minute if the settings do not say.
    fn about(kind: &str) -> (&'static str, i64, usize) {
        match kind {
            // What an account without a contract may ask.
            "virustotal" => ("VirusTotal", 500, 4),
            "abuseipdb" => ("AbuseIPDB", 1_000, 60),
            "misp" => ("MISP", 100_000, 600),
            _ => ("CIRCL hashlookup", 5_000, 60),
        }
    }
    fn takes(&self, kind: &str) -> bool {
        match self.s.kind.as_str() {
            "virustotal" => kind != "domain",
            "abuseipdb" => kind == "ip",
            "misp" => true,
            _ => kind == "hash",
        }
    }
    /// Whether one more question is allowed today. It counts from then on.
    fn may(&mut self, db: &Connection) -> Result<bool> {
        let (_, day, minute) = Self::about(&self.s.kind);
        self.recent.retain(|t| t.elapsed() < Duration::from_secs(60));
        if self.rest.is_some_and(|t| Instant::now() < t) || self.recent.len() >= self.s.per_minute.unwrap_or(minute) {
            return Ok(false);
        }
        let (key, today) = (format!("asked:{}", self.s.name), now_ms() / DAY);
        let (d, n): (i64, i64) = store::meta_get(db, &key)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
        let n = if d == today { n } else { 0 };
        if n >= self.s.per_day.unwrap_or(day) {
            return Ok(false);
        }
        store::meta_set(db, &key, &json!([today, n + 1]).to_string())?;
        self.recent.push_back(Instant::now());
        Ok(true)
    }
    fn ask(&self, http: &ureq::Agent, kind: &str, value: &str) -> Result<Answer> {
        let key = match &self.s.key_file {
            Some(f) => std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string(),
            None => String::new(),
        };
        let base = |usual: &str| if self.s.url.is_empty() { usual.to_string() } else { self.s.url.trim_end_matches('/').to_string() };
        let (header, url, body) = match (self.s.kind.as_str(), kind) {
            ("virustotal", "ip") => ("x-apikey", format!("{}/api/v3/ip_addresses/{value}", base("https://www.virustotal.com")), None),
            ("virustotal", _) => ("x-apikey", format!("{}/api/v3/files/{value}", base("https://www.virustotal.com")), None),
            ("abuseipdb", _) => ("key", format!("{}/api/v2/check?ipAddress={value}&maxAgeInDays=90", base("https://api.abuseipdb.com")), None),
            ("misp", _) => ("authorization", format!("{}/attributes/restSearch", base("")), Some(json!({"returnFormat": "json", "value": value, "to_ids": true, "enforceWarninglist": true, "limit": 5}))),
            _ => {
                let how = match value.len() { 32 => "md5", 40 => "sha1", _ => "sha256" };
                ("", format!("{}/lookup/{how}/{value}", base("https://hashlookup.circl.lu")), None)
            }
        };
        let mut r = ureq::http::Request::builder().uri(url).header("accept", "application/json").header("user-agent", "reputation-lookup");
        if !header.is_empty() {
            r = r.header(header, &key);
        }
        let bad = |_| anyhow!("the address or the key has characters that do not belong there");
        let sent = match body {
            Some(b) => http.run(http.configure_request(r.method("POST").header("content-type", "application/json").body(b.to_string()).map_err(bad)?).http_status_as_error(false).build()),
            None => http.run(http.configure_request(r.body(()).map_err(bad)?).http_status_as_error(false).build()),
        };
        let mut res = sent.map_err(|e| anyhow!("{e}"))?;
        match res.status().as_u16() {
            200 => {}
            // Only these two say so about what they do not know. From the others it means a wrong address.
            404 if matches!(self.s.kind.as_str(), "virustotal" | "hashlookup") => return Ok(match self.s.kind.as_str() {
                "virustotal" if kind == "hash" => says(Level::Informational, "VirusTotal has never seen {}"),
                _ => says(Level::Informational, ""),
            }),
            c => bail!("it answered with {c}"),
        }
        let v: Value = serde_json::from_str(&res.body_mut().with_config().limit(16 << 20).read_to_string()?).context("the answer is no JSON")?;
        self.read(kind, &v)
    }
    /// What an answer means. Only numbers are taken from it, and from MISP a cleaned title.
    fn read(&self, kind: &str, v: &Value) -> Result<Answer> {
        Ok(match self.s.kind.as_str() {
            "virustotal" => {
                let s = v["data"]["attributes"]["last_analysis_stats"].as_object().context("the answer has no last_analysis_stats")?;
                let n = |k: &str| s.get(k).and_then(Value::as_i64).unwrap_or(0);
                let (bad, all) = (n("malicious"), n("malicious") + n("suspicious") + n("harmless") + n("undetected"));
                let text = format!("{bad} of {all} scanners at VirusTotal call {{}} malicious");
                match (bad, kind) {
                    (0, "hash") if all > 0 => says(Level::Informational, text.replacen("0 of", "None of", 1)),
                    (0, _) => says(Level::Informational, ""),
                    (1..=4, _) => says(Level::Low, text + ", which can be a mistake"),
                    (_, "hash") => says(Level::High, text),
                    // Addresses are shared and change hands.
                    _ => says(Level::Medium, text),
                }
            }
            "abuseipdb" => {
                let d = &v["data"];
                let (sure, n) = (d["abuseConfidenceScore"].as_i64().context("the answer has no abuseConfidenceScore")?, d["totalReports"].as_i64().unwrap_or(0));
                let text = format!("{{}} was reported {n} times to AbuseIPDB in 90 days, certainty {sure} %");
                match sure {
                    _ if d["isWhitelisted"] == true => says(Level::Informational, "AbuseIPDB lists {} as a harmless service"),
                    75.. => says(Level::Medium, text),
                    25.. => says(Level::Low, text),
                    _ => says(Level::Informational, ""),
                }
            }
            "misp" => {
                let all = v["response"]["Attribute"].as_array().context("the answer has no list of attributes")?;
                match all.first() {
                    None => says(Level::Informational, ""),
                    Some(a) => {
                        // Somebody else wrote it.
                        let title = crate::notify::plain(a["Event"]["info"].as_str().unwrap_or(""), 80).replace(['{', '}'], "");
                        says(Level::High, if title.is_empty() { "The MISP server knows {} as a sign of an attack".into() } else { format!("The MISP server knows {{}} as a sign of an attack: \"{title}\"") })
                    }
                }
            }
            _ => match v["hashlookup:trust"].as_i64().unwrap_or(50) {
                ..=30 => says(Level::Low, "CIRCL hashlookup knows {} and trusts it little"),
                _ => says(Level::Informational, "{} is a published file that CIRCL hashlookup knows"),
            },
        })
    }
}

/// What was answered about this earlier.
pub fn known(db: &Connection, value: &str) -> Result<Vec<Answer>> {
    Ok(db.prepare_cached("SELECT level,text FROM reputation WHERE value=?1 AND text<>'' ORDER BY service")?.query_map([value], |r| Ok(Answer { level: Level::parse(&r.get::<_, String>(0)?), text: r.get(1)? }))?.collect::<rusqlite::Result<_>>()?)
}

pub struct Asker {
    services: Vec<Service>,
    http: ureq::Agent,
    keep: i64,
    pub min_score: i64,
    pub stats: Option<Arc<Stats>>,
}
impl Asker {
    /// None when nobody is to be asked.
    pub fn open(cfg: &Config) -> Result<Option<Self>> {
        let l = &cfg.reputation;
        if l.ask.is_empty() {
            return Ok(None);
        }
        let mut services: Vec<Service> = l.ask.iter().map(|s| Service { s: s.clone(), recent: VecDeque::new(), rest: None }).collect();
        // Whoever knows what is harmless comes first and saves the others a question.
        services.sort_by_key(|s| s.s.kind != "hashlookup");
        Ok(Some(Self { services, http: crate::notify::client(l.ca_file.as_deref(), Duration::from_secs(8), 0)?, keep: l.keep_days.max(1) * DAY, min_score: l.min_score, stats: None }))
    }

    /// Finds out about the first few. Gives back which are known to be bad: the position in
    /// the list and the service that says so. And whether something could not be asked now.
    pub fn ask(&mut self, db: &Connection, things: &[Thing]) -> Result<(Vec<(usize, &'static str)>, bool)> {
        let (began, mut bad, mut left) = (Instant::now(), vec![], false);
        // What was not asked is said, or it would look as if nothing were known.
        let open = |v: &str, s: &str, name: &str| -> Result<()> {
            db.prepare_cached("INSERT OR IGNORE INTO reputation VALUES(?1,?2,0,?3,?4)")?.execute(params![v, s, Level::Informational.as_str(), format!("{name} could not be asked about {{}} yet")])?;
            Ok(())
        };
        for (i, t) in things.iter().enumerate().take(MOST) {
            let mut harmless = false;
            for s in &mut self.services {
                let name = Service::about(&s.s.kind).0;
                if harmless && s.s.kind != "misp" || !s.takes(t.kind) {
                    continue;
                }
                let had: Option<(String, i64, bool)> = db.prepare_cached("SELECT level,time,text<>'' FROM reputation WHERE value=?1 AND service=?2")?.query_row([&t.value, &s.s.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
                let level = match had {
                    Some((l, time, said)) if now_ms() - time < self.keep => {
                        let l = Level::parse(&l);
                        harmless |= s.s.kind == "hashlookup" && l == Level::Informational && said;
                        l
                    }
                    _ if began.elapsed() > TIME || !s.may(db)? => {
                        left = true;
                        open(&t.value, &s.s.name, name)?;
                        continue;
                    }
                    _ => match s.ask(&self.http, t.kind, &t.value) {
                        Ok(a) => {
                            // "Nobody knows it" can be different tomorrow.
                            let time = if a.level == Level::Informational { now_ms() - self.keep + self.keep.min(DAY) } else { now_ms() };
                            db.prepare_cached("INSERT OR REPLACE INTO reputation VALUES(?1,?2,?3,?4,?5)")?.execute(params![t.value, s.s.name, time, a.level.as_str(), a.text])?;
                            harmless |= s.s.kind == "hashlookup" && a.level == Level::Informational && !a.text.is_empty();
                            a.level
                        }
                        Err(e) => {
                            // Reviews go on without it.
                            s.rest = Some(Instant::now() + Duration::from_secs(1_800));
                            let text = format!("{name} could not be asked about a file or address and is left alone for half an hour: {e:#}");
                            match &self.stats { Some(st) => st.trouble(text), None => eprintln!("{text}") }
                            left = true;
                            open(&t.value, &s.s.name, name)?;
                            continue;
                        }
                    },
                };
                if level >= Level::High {
                    bad.push((i, name));
                }
            }
        }
        Ok((bad, left))
    }
}

pub fn check(all: &[ReputationService]) -> Result<()> {
    for (i, s) in all.iter().enumerate() {
        let n = &s.name;
        ensure!(!n.is_empty() && !all[..i].iter().any(|o| &o.name == n), "every entry of 'reputation.ask' needs a name of its own");
        ensure!(["virustotal", "abuseipdb", "misp", "hashlookup"].contains(&s.kind.as_str()), "'{n}' in 'reputation.ask' has the unknown kind '{}'. Use virustotal, abuseipdb, misp or hashlookup", s.kind);
        ensure!(s.key_file.is_some() || s.kind == "hashlookup", "'{n}' in 'reputation.ask' needs a 'key_file'");
        ensure!(!s.url.is_empty() || s.kind != "misp", "'{n}' in 'reputation.ask' needs the 'url' of the MISP server");
        ensure!(s.url.is_empty() || crate::config::safe(&s.url), "the address of '{n}' in 'reputation.ask' must start with https://. Only one inside your own network may use http://");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read_as_what_they_mean() {
        let read = |kind: &str, what: &str, v: Value| Service { s: ReputationService { kind: kind.into(), ..Default::default() }, recent: VecDeque::new(), rest: None }.read(what, &v);
        let vt = |bad: i64| json!({"data": {"attributes": {"last_analysis_stats": {"malicious": bad, "suspicious": 0, "harmless": 0, "undetected": 70 - bad, "timeout": 3}}}});
        assert_eq!(read("virustotal", "hash", vt(52)).unwrap(), says(Level::High, "52 of 70 scanners at VirusTotal call {} malicious"));
        assert_eq!(read("virustotal", "ip", vt(9)).unwrap().level, Level::Medium);
        assert_eq!(read("virustotal", "hash", vt(2)).unwrap().level, Level::Low);
        assert_eq!(read("virustotal", "hash", vt(0)).unwrap(), says(Level::Informational, "None of 70 scanners at VirusTotal call {} malicious"));
        assert_eq!(read("virustotal", "ip", vt(0)).unwrap().text, "");
        let ab = |sure: i64, good: bool| json!({"data": {"abuseConfidenceScore": sure, "totalReports": 1234, "isWhitelisted": good}});
        assert_eq!(read("abuseipdb", "ip", ab(100, false)).unwrap(), says(Level::Medium, "{} was reported 1234 times to AbuseIPDB in 90 days, certainty 100 %"));
        assert_eq!(read("abuseipdb", "ip", ab(100, true)).unwrap().level, Level::Informational);
        assert_eq!(read("abuseipdb", "ip", ab(0, false)).unwrap().text, "");
        let misp = |info: &str| json!({"response": {"Attribute": [{"value": "x", "Event": {"info": info}}]}});
        assert_eq!(read("misp", "domain", misp("Loader {} <b>\nhttp://evil.example")).unwrap(), says(Level::High, "The MISP server knows {} as a sign of an attack: \"Loader  bhttp evil.example\""));
        assert_eq!(read("misp", "ip", json!({"response": {"Attribute": []}})).unwrap().text, "");
        assert_eq!(read("hashlookup", "hash", json!({"FileName": "x", "source": "NSRL"})).unwrap().level, Level::Informational);
        assert_eq!(read("hashlookup", "hash", json!({"hashlookup:trust": 10})).unwrap().level, Level::Low);
        // An error page is no all-clear.
        for k in ["virustotal", "abuseipdb", "misp"] {
            assert!(read(k, "ip", json!({"error": "x"})).is_err());
        }
    }
}
