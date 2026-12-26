//! Fetches the logs of cloud services, which nobody can put an agent on.
//!
//! Each source has a thread of its own, so that one that hangs keeps no other waiting.
//! Services hand out some events late, so every round looks back a little, and what came
//! before is known by its number. A line is on our disk before a round counts as done.
use crate::config::{Config, Source};
use crate::model::{leads, now_ms, sha256_hex};
use crate::pipeline::Stats;
use crate::wal::{AppendError, Batch, Wal};
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::{hmac, rand::SystemRandom, signature};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
/// The largest answer, and the largest file after unpacking.
const MOST: u64 = 128 << 20;
const LINES: usize = 5_000;
const BYTES: usize = 4 << 20;
/// One stretch of time in more pages than this is a service that runs in circles.
const PAGES: usize = 20_000;

pub const KINDS: [&str; 6] = ["okta", "github", "entra", "m365", "gcp", "aws"];

enum What {
    Line(String),
    /// Its lines have to be fetched from here.
    File(String),
}
#[derive(Default)]
struct Page {
    items: Vec<(String, What)>,
    next: Option<String>,
}
struct Answer {
    head: ureq::http::HeaderMap,
    body: Vec<u8>,
}
#[derive(Clone, Default)]
struct AwsKey {
    id: String,
    secret: String,
    token: String,
}

/// Refuses settings that could never work.
pub fn check(all: &[Source]) -> Result<()> {
    for (i, s) in all.iter().enumerate() {
        let n = &s.name;
        ensure!(!n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_ascii_alphanumeric() || " _.-".contains(c)), "each entry in 'sources' needs a name of letters and digits, not '{n}'");
        ensure!(!all[..i].iter().any(|o| o.name == *n), "two entries in 'sources' are called '{n}'");
        ensure!(KINDS.contains(&s.kind.as_str()), "the kind of the source '{n}' must be one of: {}", KINDS.join(", "));
        ensure!(!s.account.is_empty() || s.kind == "okta", "the source '{n}' needs an 'account'. The example settings say what that is");
        ensure!(!s.url.is_empty() || s.kind != "okta", "the source '{n}' needs a 'url', such as https://example.okta.com");
        ensure!(!s.region.is_empty() || s.kind != "aws", "the source '{n}' needs a 'region', such as eu-west-1");
        ensure!(s.key_file.is_some() || s.kind == "aws", "the source '{n}' needs a 'key_file'");
        ensure!(!s.client_id.is_empty() || !["entra", "m365"].contains(&s.kind.as_str()), "the source '{n}' needs a 'client_id'");
        for u in [&s.url, &s.login_url].into_iter().filter(|u| !u.is_empty()) {
            ensure!(safe(u), "the source '{n}' must be asked over https://. Whoever sits in between could read the key otherwise");
        }
    }
    Ok(())
}
fn safe(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://") && leads(url) == Some("inside")
}
/// Keys are only sent to the service they belong to, whatever an answer says about the next page.
fn same_place(a: &str, b: &str) -> bool {
    let place = |u: &str| u.split('/').take(3).collect::<Vec<_>>().join("/").to_ascii_lowercase();
    place(a) == place(b)
}
fn iso(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_default().to_rfc3339_opts(SecondsFormat::Secs, true)
}
/// For addresses. Amazon wants exactly these left as they are.
fn quote(s: &str, slash: bool) -> String {
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (slash && b == b'/') {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}
fn form(all: &[(&str, &str)]) -> String {
    all.iter().map(|(k, v)| format!("{k}={}", quote(v, false))).collect::<Vec<_>>().join("&")
}
fn one_line(raw: &RawValue) -> String {
    let t = raw.get();
    if t.contains('\n') { serde_json::from_str::<Value>(t).map_or_else(|_| t.replace('\n', " "), |v| v.to_string()) } else { t.into() }
}
/// The address of the next page, as web services write it into the header "link".
fn next_link(head: &ureq::http::HeaderMap) -> Option<String> {
    head.get_all("link").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(", <")).find_map(|l| {
        let (url, rest) = l.trim_start_matches('<').split_once('>')?;
        rest.contains("rel=\"next\"").then(|| url.to_string())
    })
}

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// The signature Amazon asks for (version 4). Gives the headers to send.
fn amazon(key: &AwsKey, region: &str, host: &str, path: &str, query: &str, now: DateTime<Utc>) -> Vec<(&'static str, String)> {
    let (day, time, empty) = (now.format("%Y%m%d").to_string(), now.format("%Y%m%dT%H%M%SZ").to_string(), sha(""));
    let mut head = vec![("host", host.to_string()), ("x-amz-content-sha256", empty.clone()), ("x-amz-date", time.clone())];
    if !key.token.is_empty() {
        head.push(("x-amz-security-token", key.token.clone()));
    }
    let names = head.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let list: String = head.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let scope = format!("{day}/{region}/s3/aws4_request");
    let text = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", sha(&format!("GET\n{path}\n{query}\n{list}\n{names}\n{empty}")));
    let mac = |k: &[u8], t: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), t.as_bytes()).as_ref().to_vec();
    let k = [region, "s3", "aws4_request"].iter().fold(mac(format!("AWS4{}", key.secret).as_bytes(), &day), |k, t| mac(&k, t));
    head.push(("authorization", format!("AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}", key.id, hex::encode(mac(&k, &text)))));
    head.remove(0);
    head
}

pub struct Keeper {
    s: Source,
    http: ureq::Agent,
    db: Connection,
    wal: Option<Wal>,
    stats: Arc<Stats>,
    token: Option<(String, i64)>,
    aws: Option<(AwsKey, i64)>,
    /// What there is to ask for, and when that was found out.
    parts: (Vec<String>, i64),
    /// Folders that had nothing new are looked at less often, because each look costs money.
    later: HashMap<String, (i64, i64)>,
    /// How long a time is asked for at once, where a service did not get through a longer one.
    width: HashMap<String, i64>,
    /// Files that could not be read, and how often that was tried.
    tries: HashMap<i64, u32>,
    started: Vec<String>,
}

const FILE: &str = "sources.db";
/// Takes what is known about the sources into the main database, which every node of a cluster has.
pub fn move_in(data: &std::path::Path, main: &Connection) -> Result<()> {
    if !data.join(FILE).exists() {
        return Ok(());
    }
    main.execute_batch(TABLES)?;
    between(data, main, "main", "own")
}
/// And back.
pub fn move_out(data: &std::path::Path, main: &Connection) -> Result<()> {
    let there: bool = main.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='marks')", [], |r| r.get(0))?;
    if !there {
        return Ok(());
    }
    drop(open_db(Connection::open(data.join(FILE))?)?);
    between(data, main, "own", "main")
}
fn between(data: &std::path::Path, main: &Connection, to: &str, from: &str) -> Result<()> {
    main.execute("ATTACH ?1 AS own", [data.join(FILE).to_str().context("the name of the data folder is not plain text")?])?;
    let all: String = ["marks", "seen", "health"].iter().map(|t| format!("DELETE FROM {to}.{t}; INSERT INTO {to}.{t} SELECT * FROM {from}.{t};")).collect();
    let done = main.execute_batch(&format!("BEGIN IMMEDIATE; {all} COMMIT"));
    if done.is_err() {
        let _ = main.execute_batch("ROLLBACK");
    }
    main.execute_batch("DETACH own")?;
    Ok(done?)
}

pub const TABLES: &str = "CREATE TABLE IF NOT EXISTS marks(source TEXT, part TEXT, mark INTEGER NOT NULL, PRIMARY KEY(source,part)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS seen(id INTEGER PRIMARY KEY, at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS health(source TEXT PRIMARY KEY, good INTEGER NOT NULL DEFAULT 0, bad INTEGER NOT NULL DEFAULT 0, told INTEGER NOT NULL DEFAULT 0, taken INTEGER NOT NULL DEFAULT 0, problem TEXT NOT NULL DEFAULT '') WITHOUT ROWID;";

fn open_db(c: Connection) -> Result<Connection> {
    c.busy_timeout(Duration::from_secs(30))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.execute_batch(TABLES)?;
    Ok(c)
}

/// An answer that is no success.
#[derive(Debug)]
struct Status(u16, String);
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the answer was {}: {}", self.0, self.1)
    }
}
impl std::error::Error for Status {}
/// How often a file is tried that cannot be read, while others can.
const TRIES: u32 = 5;
/// Whether the network and the service work, and only this file does not.
fn only_this_file(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<Status>() {
        Some(s) => matches!(s.0, 400 | 403 | 404 | 410),
        None => !e.chain().any(|c| c.is::<ureq::Error>()) && e.chain().any(|c| c.is::<Damaged>()),
    }
}
/// It arrived whole and is of no use.
#[derive(Debug)]
struct Damaged;
impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the file is damaged or too large")
    }
}
impl std::error::Error for Damaged {}

impl Keeper {
    /// Without a log nothing is stored, for trying the settings.
    pub fn open(cfg: &Config, s: Source, wal: Option<Wal>, stats: Arc<Stats>) -> Result<Self> {
        let db = match wal {
            // The next leader has to go on where this one stops.
            Some(_) if crate::cluster::clustered(&cfg.data_dir) => crate::store::open(&cfg.data_dir)?,
            Some(_) => Connection::open(cfg.data_dir.join(FILE))?,
            None => Connection::open_in_memory()?,
        };
        let db = open_db(db)?;
        let http = crate::notify::client(s.ca_file.as_deref(), Duration::from_secs(120), 0)?;
        let mut k = Self { s, http, db, wal, stats, token: None, aws: None, parts: (vec![], 0), later: HashMap::new(), width: HashMap::new(), tries: HashMap::new(), started: vec![] };
        k.publish()?;
        Ok(k)
    }

    fn base(&self) -> &str {
        let own = self.s.url.trim_end_matches('/');
        match self.s.kind.as_str() {
            _ if !own.is_empty() => own,
            "github" => "https://api.github.com",
            "entra" => "https://graph.microsoft.com",
            "m365" => "https://manage.office.com",
            "gcp" => "https://logging.googleapis.com",
            _ => "",
        }
    }

    fn send(&self, url: &str, head: &[(&str, String)], body: Option<(&str, String)>) -> Result<Answer> {
        ensure!(safe(url), "the address {} is not encrypted", crate::parse::clip(url, 200));
        for again in [true, false] {
            let r = match &body {
                Some((kind, b)) => head.iter().fold(self.http.post(url), |r, (k, v)| r.header(*k, v)).header("content-type", *kind).config().http_status_as_error(false).build().send(b.as_str()),
                None => head.iter().fold(self.http.get(url), |r, (k, v)| r.header(*k, v)).config().http_status_as_error(false).build().call(),
            };
            let mut r = r?;
            let status = r.status().as_u16();
            if again && matches!(status, 429 | 503) {
                // Too many questions. Services say how long to wait.
                let wait = r.headers().get("retry-after").and_then(|v| v.to_str().ok()?.parse().ok()).unwrap_or(20u64);
                std::thread::sleep(Duration::from_secs(wait.clamp(1, 120)));
                continue;
            }
            let mut b = Vec::new();
            r.body_mut().with_config().limit(MOST + 2).reader().take(MOST + 1).read_to_end(&mut b)?;
            ensure!(b.len() as u64 <= MOST, Damaged);
            if status >= 300 {
                return Err(Status(status, crate::respond::clean(crate::parse::clip(String::from_utf8_lossy(&b).trim(), 400), 400)).into());
            }
            return Ok(Answer { head: r.headers().clone(), body: b });
        }
        unreachable!()
    }

    fn secret(&self) -> Result<String> {
        let f = self.s.key_file.as_ref().context("'key_file' is missing")?;
        Ok(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string())
    }

    /// What goes into the header "authorization".
    fn login(&mut self) -> Result<Vec<(&'static str, String)>> {
        let kind = self.s.kind.clone();
        if kind == "okta" {
            return Ok(vec![("authorization", format!("SSWS {}", self.secret()?)), ("accept", "application/json".into())]);
        }
        if kind == "github" {
            return Ok(vec![("authorization", format!("Bearer {}", self.secret()?)), ("accept", "application/vnd.github+json".into()), ("x-github-api-version", "2022-11-28".into())]);
        }
        if self.token.as_ref().is_none_or(|t| t.1 < now_ms() + 5 * MINUTE) {
            let (url, ask) = if kind == "gcp" { self.google()? } else {
                let from = if self.s.login_url.is_empty() { "https://login.microsoftonline.com" } else { self.s.login_url.trim_end_matches('/') };
                let scope = format!("{}/.default", self.base());
                let ask = form(&[("grant_type", "client_credentials"), ("client_id", &self.s.client_id), ("client_secret", &self.secret()?), ("scope", &scope)]);
                (format!("{from}/{}/oauth2/v2.0/token", quote(&self.s.account, false)), ask)
            };
            #[derive(Deserialize)]
            struct Token {
                access_token: String,
                #[serde(default)]
                expires_in: i64,
            }
            let a = self.send(&url, &[], Some(("application/x-www-form-urlencoded", ask))).context("signing in")?;
            let t: Token = serde_json::from_slice(&a.body).context("signing in: no token in the answer")?;
            self.token = Some((t.access_token, now_ms() + t.expires_in.clamp(300, 86_400) * 1000));
        }
        Ok(vec![("authorization", format!("Bearer {}", self.token.as_ref().map_or("", |t| &t.0)))])
    }

    /// Google wants a note signed with the key of a service account.
    fn google(&self) -> Result<(String, String)> {
        #[derive(Deserialize)]
        struct Key {
            client_email: String,
            private_key: String,
            token_uri: String,
        }
        let k: Key = serde_json::from_str(&self.secret()?).context("'key_file' is not the JSON key of a service account")?;
        let der: String = k.private_key.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(der.trim())?;
        let pair = signature::RsaKeyPair::from_pkcs8(&der).map_err(|_| anyhow::anyhow!("the private key in 'key_file' cannot be used"))?;
        let now = now_ms() / 1000;
        let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let note = format!("{}.{}", part(json!({"alg": "RS256", "typ": "JWT"})), part(json!({"iss": k.client_email, "scope": "https://www.googleapis.com/auth/logging.read", "aud": k.token_uri, "iat": now, "exp": now + 3600})));
        let mut sig = vec![0; pair.public_modulus_len()];
        pair.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), note.as_bytes(), &mut sig).map_err(|_| anyhow::anyhow!("signing failed"))?;
        Ok((k.token_uri, form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", &format!("{note}.{}", URL_SAFE_NO_PAD.encode(sig)))])))
    }

    /// The key from the file, or the one that Amazon gives to the machine this runs on.
    fn aws_key(&mut self) -> Result<AwsKey> {
        if let Some((k, _)) = self.aws.as_ref().filter(|a| a.1 > now_ms() + 5 * MINUTE) {
            return Ok(k.clone());
        }
        let (k, until) = if self.s.key_file.is_some() {
            let text = self.secret()?;
            let get = |name: &str| text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string());
            let need = |name: &str| get(name).with_context(|| format!("'key_file' has no line {name}=…"));
            (AwsKey { id: need("aws_access_key_id")?, secret: need("aws_secret_access_key")?, token: get("aws_session_token").unwrap_or_default() }, now_ms() + 10 * MINUTE)
        } else {
            const AT: &str = "http://169.254.169.254/latest";
            let why = "without a 'key_file' this has to run on a machine at Amazon that has a role";
            let mut r = self.http.put(format!("{AT}/api/token")).header("x-aws-ec2-metadata-token-ttl-seconds", "300").send_empty().context(why)?;
            let t = r.body_mut().read_to_string()?;
            let get = |p: &str| -> Result<String> { Ok(self.http.get(format!("{AT}/meta-data/iam/security-credentials/{p}")).header("x-aws-ec2-metadata-token", &t).call().context(why)?.body_mut().read_to_string()?) };
            #[derive(Deserialize)]
            #[serde(rename_all = "PascalCase")]
            struct Role {
                access_key_id: String,
                secret_access_key: String,
                token: String,
                expiration: DateTime<Utc>,
            }
            let r: Role = serde_json::from_str(&get(get("")?.lines().next().context(why)?)?)?;
            (AwsKey { id: r.access_key_id, secret: r.secret_access_key, token: r.token }, r.expiration.timestamp_millis())
        };
        self.aws = Some((k.clone(), until));
        Ok(k)
    }

    fn bucket(&mut self, key: &str, query: &[(&str, &str)]) -> Result<Vec<u8>> {
        let k = self.aws_key()?;
        let own = self.s.url.trim_end_matches('/');
        let (base, path) = match own {
            "" => (format!("https://{}.s3.{}.amazonaws.com{}", self.s.account, self.s.region, if self.s.region.starts_with("cn-") { ".cn" } else { "" }), format!("/{}", quote(key, true))),
            own => (own.to_string(), format!("/{}/{}", self.s.account, quote(key, true))),
        };
        let mut query: Vec<_> = query.iter().map(|(k, v)| (*k, *v)).collect();
        query.sort_unstable();
        let query = form(&query);
        let head = amazon(&k, &self.s.region, base.split('/').nth(2).unwrap_or(""), &path, &query, Utc::now());
        Ok(self.send(&format!("{base}{path}{}{query}", if query.is_empty() { "" } else { "?" }), &head, None)?.body)
    }

    fn list(&mut self, prefix: &str, after: &str, cursor: Option<&str>, folders: bool) -> Result<(Vec<String>, Option<String>)> {
        let mut q = vec![("list-type", "2"), ("prefix", prefix)];
        if folders {
            q.push(("delimiter", "/"));
        }
        match cursor {
            Some(c) => q.push(("continuation-token", c)),
            None if !after.is_empty() => q.push(("start-after", after)),
            None => {}
        }
        let text = String::from_utf8(self.bucket("", &q)?)?;
        static TAG: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new("<(Key|NextContinuationToken|Prefix)>([^<]*)</").unwrap());
        let mut out = (vec![], None);
        for c in TAG.captures_iter(&text) {
            let v = c[2].replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
            match &c[1] {
                "NextContinuationToken" => out.1 = Some(v),
                "Key" if !folders => out.0.push(v),
                "Prefix" if folders && v.len() > prefix.len() => out.0.push(v),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The folders of all accounts and regions in a bucket of CloudTrail.
    fn regions(&mut self) -> Result<Vec<String>> {
        let start = if self.s.prefix.is_empty() { "AWSLogs/".to_string() } else { format!("{}/", self.s.prefix.trim_matches('/')) };
        let (mut open, mut out) = (vec![(start, 0)], vec![]);
        while let Some((f, deep)) = open.pop() {
            let mut cursor = None;
            loop {
                let (all, next) = self.list(&f, "", cursor.as_deref(), true)?;
                for d in all {
                    let name = d.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    if f.ends_with("/CloudTrail/") {
                        out.push(d);
                    } else if deep < 4 && (name == "CloudTrail" || name == "AWSLogs" || name.starts_with("o-") || name.len() == 12 && name.bytes().all(|b| b.is_ascii_digit())) {
                        open.push((d, deep + 1));
                    }
                }
                if next.is_none() || next == cursor {
                    break;
                }
                cursor = next;
            }
            ensure!(out.len() < 20_000 && open.len() < 20_000, "too many folders in the bucket");
        }
        ensure!(!out.is_empty(), "no folder of CloudTrail was found in the bucket. Say where it is with 'prefix'");
        Ok(out)
    }

    /// The parts of a service that have to be asked for one by one.
    fn parts(&mut self, now: i64) -> Result<Vec<String>> {
        if self.parts.0.is_empty() || now - self.parts.1 > HOUR {
            let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
            let all = match self.s.kind.as_str() {
                "entra" => names(&["auditLogs/signIns", "auditLogs/directoryAudits", "security/alerts_v2"]),
                "m365" => names(&["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"]),
                "aws" => self.regions()?,
                _ => names(&[""]),
            };
            self.parts = (all, now);
        }
        Ok(self.parts.0.clone())
    }

    /// How late a service may hand something out.
    fn overlap(&self) -> i64 {
        match self.s.kind.as_str() { "aws" | "m365" => 60 * MINUTE, "entra" => 30 * MINUTE, _ => 10 * MINUTE }
    }

    fn page(&mut self, part: &str, from: i64, to: i64, cursor: Option<&str>) -> Result<Page> {
        #[derive(Deserialize)]
        struct Listed<'a> {
            #[serde(borrow, default, alias = "value")]
            entries: Vec<&'a RawValue>,
            #[serde(rename = "@odata.nextLink")]
            link: Option<String>,
            #[serde(rename = "nextPageToken")]
            token: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Known {
            uuid: Option<String>,
            id: Option<Value>,
            #[serde(rename = "_document_id")]
            document: Option<String>,
            insert_id: Option<String>,
            log_name: Option<String>,
            content_id: Option<String>,
            content_uri: Option<String>,
        }
        let (kind, base) = (self.s.kind.clone(), self.base().to_string());
        if kind == "aws" {
            // …/AWSLogs/123456789012/CloudTrail/eu-west-1/2026/12/24/123456789012_CloudTrail_eu-west-1_20261224T1005Z_x.json.gz
            let mut p = part.trim_end_matches('/').rsplit('/');
            let (region, account) = (p.next().unwrap_or(""), p.nth(1).unwrap_or(""));
            let at = Utc.timestamp_millis_opt(from).single().context("time")?;
            let folder = format!("{part}{}/", at.format("%Y/%m/%d"));
            let after = format!("{folder}{account}_CloudTrail_{region}_{}", at.format("%Y%m%dT%H%MZ"));
            let (keys, next) = self.list(&folder, &after, cursor, false)?;
            return Ok(Page { items: keys.into_iter().filter(|k| k.ends_with(".json.gz")).map(|k| (k.clone(), What::File(k))).collect(), next });
        }
        let (from, to) = (iso(from), iso(to));
        let head = self.login()?;
        let account = quote(&self.s.account, true);
        let first = match kind.as_str() {
            "okta" => format!("{base}/api/v1/logs?{}", form(&[("since", &from), ("until", &to), ("sortOrder", "ASCENDING"), ("limit", "1000")])),
            "github" => format!("{base}/{account}/audit-log?{}", form(&[("include", "all"), ("order", "asc"), ("per_page", "100"), ("phrase", &format!("created:{from}..{to}").replace('Z', "+00:00"))])),
            "entra" => {
                let time = if part.ends_with("directoryAudits") { "activityDateTime" } else { "createdDateTime" };
                format!("{base}/v1.0/{part}?{}", form(&[("$filter", &format!("{time} ge {from} and {time} lt {to}")), ("$top", if part.starts_with("sec") { "100" } else { "500" })]))
            }
            "m365" => {
                let feed = format!("{base}/api/v1.0/{account}/activity/feed/subscriptions");
                if !self.started.iter().any(|p| p == part) {
                    // Says so when it runs already, which is fine.
                    match self.send(&format!("{feed}/start?contentType={part}&PublisherIdentifier={account}"), &head, Some(("application/json", String::new()))) {
                        Err(e) if !format!("{e:#}").contains("AF20024") => return Err(e.context(format!("ordering {part}"))),
                        _ => self.started.push(part.into()),
                    }
                }
                // Without the letter for the zone, or it is refused.
                format!("{feed}/content?{}", form(&[("contentType", part), ("PublisherIdentifier", &self.s.account), ("startTime", from.trim_end_matches('Z')), ("endTime", to.trim_end_matches('Z'))]))
            }
            _ => String::new(),
        };
        let a = if kind == "gcp" {
            let filter = format!("logName:\"cloudaudit.googleapis.com\" AND timestamp>=\"{from}\" AND timestamp<\"{to}\"");
            let ask = json!({"resourceNames": [self.s.account], "filter": filter, "orderBy": "timestamp asc", "pageSize": 1000, "pageToken": cursor.unwrap_or("")});
            self.send(&format!("{base}/v2/entries:list"), &head, Some(("application/json", ask.to_string())))?
        } else {
            let url = cursor.unwrap_or(&first);
            ensure!(same_place(url, &base), "the next page is said to be on another server, which is not asked");
            self.send(url, &head, None)?
        };
        let text = std::str::from_utf8(&a.body).context("the answer is not text")?;
        let list = if text.trim_start().starts_with('[') { Listed { entries: serde_json::from_str(text)?, link: None, token: None } } else { serde_json::from_str(text).context("the answer is not what was expected")? };
        let mut out = Page { next: list.link.or(list.token).or_else(|| next_link(&a.head)).or_else(|| a.head.get("nextpageuri").and_then(|v| v.to_str().ok()).map(String::from)).filter(|n| !n.is_empty()), ..Default::default() };
        if kind == "okta" && list.entries.is_empty() {
            // It names a next page for ever, for those who wait for new events there.
            out.next = None;
        }
        for r in list.entries {
            let k: Known = serde_json::from_str(r.get()).context("an entry is not what was expected")?;
            let id = k.uuid.or(k.document).or(k.content_id).or(k.insert_id.map(|i| i + &k.log_name.unwrap_or_default())).or(k.id.map(|v| v.to_string())).unwrap_or_else(|| sha256_hex(&[r.get()]));
            out.items.push((id, match k.content_uri.filter(|_| kind == "m365") { Some(u) => What::File(u), None => What::Line(one_line(r)) }));
        }
        Ok(out)
    }

    fn file(&mut self, at: &str) -> Result<Vec<String>> {
        let text = if self.s.kind == "aws" {
            let packed = self.bucket(at, &[])?;
            let mut t = String::new();
            flate2::read::MultiGzDecoder::new(&packed[..]).take(MOST + 1).read_to_string(&mut t).map_err(|e| anyhow::Error::new(Damaged).context(format!("unpacking {at}: {e}")))?;
            ensure!(t.len() as u64 <= MOST, Damaged);
            t
        } else {
            ensure!(same_place(at, self.base()), "a file is said to be on another server, which is not asked");
            let head = self.login()?;
            String::from_utf8(self.send(at, &head, None)?.body).map_err(|_| Damaged)?
        };
        if text.trim_start().starts_with('[') {
            return Ok(serde_json::from_str::<Vec<&RawValue>>(&text).map_err(|e| anyhow::Error::new(Damaged).context(format!("{at}: {e}")))?.into_iter().map(one_line).collect());
        }
        crate::parse::unfold(&text).with_context(|| Damaged).with_context(|| format!("{at} holds no list of events"))
    }

    fn mark(&self, part: &str, id: &str) -> i64 {
        i64::from_str_radix(&sha256_hex(&[&self.s.name, part, id])[..15], 16).unwrap_or(0)
    }

    /// Puts lines into the log. The same lines give the same number, so they count once.
    fn store(&self, part: &str, id: &str, lines: Vec<String>, stop: &AtomicBool) -> Result<()> {
        let Some(wal) = &self.wal else { return Ok(()) };
        let sender = format!("source {}", self.s.name);
        let mut it = lines.into_iter().peekable();
        for n in 0.. {
            let (mut some, mut size) = (vec![], 0);
            while let Some(l) = it.next_if(|l| some.is_empty() || some.len() < LINES && size + l.len() < BYTES) {
                size += l.len();
                // Nobody but an agent may say where a line came from.
                some.push(crate::parse::plain(&l).to_string());
            }
            if some.is_empty() {
                return Ok(());
            }
            ensure!(wal.quota.left(&self.s.tenant, &sender, now_ms()), "it has sent as much today as one sender may send (max_sender_gb_per_day)");
            let b = Batch { tenant: self.s.tenant.clone(), batch_id: sha256_hex(&[&self.s.name, part, id, &n.to_string()]), received: now_ms(), sender: sender.clone(), lines: some };
            loop {
                match wal.append_blocking(&b) {
                    Ok(()) => break,
                    Err(AppendError::Busy) if !stop.load(Relaxed) => std::thread::sleep(Duration::from_millis(500)),
                    Err(AppendError::Busy) => bail!("the server is stopping"),
                    Err(AppendError::NoSpace) => bail!("the disk is almost full, so nothing is fetched until there is room again"),
                    Err(AppendError::TooLarge) => bail!("a batch was too large for the log"),
                    Err(AppendError::Failed(e)) => bail!("{e}"),
                }
            }
            wal.quota.add(&self.s.tenant, &sender, size, now_ms());
        }
        Ok(())
    }

    /// Everything that one part has to say until now. Gives the number of new lines.
    fn catch_up(&mut self, part: &str, now: i64, stop: &AtomicBool) -> Result<usize> {
        let mark: Option<i64> = self.db.query_row("SELECT mark FROM marks WHERE source=?1 AND part=?2", [&self.s.name, part], |r| r.get(0)).optional()?;
        // Most services forget after a week, and Microsoft refuses to hear older dates.
        let oldest = now - 167 * HOUR;
        // One from a clock that was ahead says nothing. What was fetched already is known by its number.
        let mark = mark.map(|m| if m > now + HOUR { now - 47 * HOUR } else { m });
        let mut mark = mark.unwrap_or(now - self.s.first_hours.clamp(0, 167) * HOUR).clamp(oldest, now);
        let (days, back) = (self.s.kind == "aws", self.overlap());
        let (mut from, mut total) = ((mark - back).max(oldest), 0);
        loop {
            // The files of a bucket lie in one folder for each day.
            let width = self.width.get(part).copied().unwrap_or(6 * HOUR);
            let to = if days { (from.div_euclid(24 * HOUR) + 1) * 24 * HOUR } else { from + back + width }.min(now);
            let (mut cursor, mut pages) = (None::<String>, 0);
            // Files that could not be read, and whether others could.
            let (mut broken, mut fine) = (Vec::<(i64, String, anyhow::Error)>::new(), false);
            loop {
                if stop.load(Relaxed) {
                    return Ok(total);
                }
                let p = match self.page(part, from, to, cursor.as_deref()) {
                    // A busy service may never let us get to the end of a long time. So the
                    // next try asks for less.
                    Err(e) if pages > 0 && !days => {
                        self.width.insert(part.into(), (width / 3).max(10 * MINUTE));
                        return Err(e);
                    }
                    p => p?,
                };
                let (mut lines, mut ids) = (vec![], vec![]);
                for (id, what) in p.items {
                    let m = self.mark(part, &id);
                    if ids.contains(&m) || self.db.prepare_cached("SELECT 1 FROM seen WHERE id=?1")?.exists([m])? {
                        fine = true;
                        continue;
                    }
                    match what {
                        What::Line(l) => {
                            lines.push(l);
                            ids.push(m);
                        }
                        What::File(at) => {
                            let some = match self.file(&at) {
                                Ok(x) => x,
                                Err(e) if only_this_file(&e) && broken.len() < 20 => {
                                    broken.push((m, at, e));
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            fine = true;
                            total += some.len();
                            self.store(part, &id, some, stop)?;
                            self.db.execute("INSERT OR IGNORE INTO seen VALUES(?1,?2)", [m, now])?;
                        }
                    }
                }
                if !lines.is_empty() {
                    total += lines.len();
                    self.store(part, &ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(","), lines, stop)?;
                    let tx = self.db.transaction()?;
                    for i in ids {
                        tx.prepare_cached("INSERT OR IGNORE INTO seen VALUES(?1,?2)")?.execute([i, now])?;
                    }
                    tx.commit()?;
                }
                pages += 1;
                match p.next {
                    None => break,
                    Some(n) if Some(&n) == cursor.as_ref() || pages > PAGES => bail!("the service gives the same page again and again"),
                    n => cursor = n,
                }
                if self.wal.is_none() {
                    return Ok(total);
                }
            }
            if let Some(e) = self.give_up(part, broken, fine, now)? {
                return Err(e);
            }
            self.width.entry(part.into()).and_modify(|w| *w = (*w * 2).min(6 * HOUR));
            mark = mark.max(to);
            self.db.execute("INSERT OR REPLACE INTO marks VALUES(?1,?2,?3)", params![self.s.name, part, mark])?;
            if to >= now {
                return Ok(total);
            }
            from = if days { to } else { to - back };
        }
    }

    /// One damaged or forbidden file must not keep out all that come after it. After a few
    /// tries it is left out and named, but only if others can be read: else it is no matter
    /// of this file, and everything waits.
    fn give_up(&mut self, part: &str, broken: Vec<(i64, String, anyhow::Error)>, fine: bool, now: i64) -> Result<Option<anyhow::Error>> {
        let mut first = None;
        for (m, at, e) in broken {
            let tries = self.tries.entry(m).or_insert(0);
            *tries += u32::from(fine);
            if *tries < TRIES {
                first.get_or_insert(e);
                continue;
            }
            self.tries.remove(&m);
            self.db.execute("INSERT OR IGNORE INTO seen VALUES(?1,?2)", [m, now])?;
            self.stats.trouble_of(&self.s.tenant, format!("one file of the source '{}'{} could not be read {TRIES} times, so its logs are missing: {}. {e:#}", self.s.name, if part.is_empty() { String::new() } else { format!(" ({part})") }, crate::parse::clip(&at, 300)));
        }
        Ok(first)
    }

    /// One round over all parts. A part that fails does not keep the others away.
    pub fn step(&mut self, now: i64, stop: &AtomicBool) -> Result<usize> {
        let (mut total, mut bad) = (0, vec![]);
        let parts = self.parts(now)?;
        let many = parts.len() > 10;
        for p in &parts {
            if stop.load(Relaxed) || self.later.get(p).is_some_and(|l| l.0 > now) {
                continue;
            }
            match self.catch_up(p, now, stop) {
                Ok(n) => {
                    total += n;
                    if many {
                        let wait = if n > 0 { 0 } else { (self.later.get(p).map_or(0, |l| l.1) * 2).clamp(5 * MINUTE, 30 * MINUTE) };
                        self.later.insert(p.clone(), (now + wait, wait));
                    }
                }
                Err(e) => {
                    // A token that was taken back would fail until it runs out.
                    (self.token, self.aws) = (None, None);
                    bad.push(if p.is_empty() { format!("{e:#}") } else { format!("{p}: {e:#}") });
                }
            }
        }
        self.db.execute("DELETE FROM seen WHERE at<?1", [now - 48 * HOUR])?;
        self.db.execute("INSERT INTO health(source,taken) VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET taken=taken+?2", params![self.s.name, total as i64])?;
        let more = bad.len().saturating_sub(3);
        bad.truncate(3);
        ensure!(bad.is_empty(), "{}{}", bad.join("; "), if more > 0 { format!("; and {more} more") } else { String::new() });
        Ok(total)
    }

    fn note(&mut self, now: i64, r: &Result<usize>) -> Result<()> {
        self.db.execute("INSERT OR IGNORE INTO health(source) VALUES(?1)", [&self.s.name])?;
        match r {
            Ok(_) => self.db.execute("UPDATE health SET good=?2, bad=0, told=0, problem='' WHERE source=?1", params![self.s.name, now])?,
            Err(e) => {
                let text = crate::parse::clip(&format!("{e:#}"), 600).to_string();
                self.db.execute("UPDATE health SET bad=CASE bad WHEN 0 THEN ?2 ELSE bad END, problem=?3 WHERE source=?1", params![self.s.name, now, text])?;
                let (since, told): (i64, i64) = self.db.query_row("SELECT bad,told FROM health WHERE source=?1", [&self.s.name], |r| Ok((r.get(0)?, r.get(1)?)))?;
                if told == 0 {
                    eprintln!("the source '{}' cannot be read, which is tried again: {text}", self.s.name);
                }
                // An hour without these logs is a gap that somebody has to know of.
                let tell = now - since >= HOUR && now - told >= 24 * HOUR;
                if tell {
                    self.stats.trouble_of(&self.s.tenant, format!("no logs from the source '{}' since {}: {text}", self.s.name, iso(since)));
                }
                self.db.execute("UPDATE health SET told=?2 WHERE source=?1", params![self.s.name, if tell { now } else { told.max(1) }])?
            }
        };
        self.publish()
    }

    fn publish(&mut self) -> Result<()> {
        let v = self.db.query_row("SELECT good,bad,taken,problem FROM health WHERE source=?1", [&self.s.name], |r| {
            Ok(json!({"good": r.get::<_, i64>(0)?, "bad": r.get::<_, i64>(1)?, "taken": r.get::<_, i64>(2)?, "problem": r.get::<_, String>(3)?}))
        }).optional()?.unwrap_or_else(|| json!({"good": 0, "bad": 0, "taken": 0, "problem": ""}));
        let mut all: std::sync::MutexGuard<BTreeMap<(String, String), Value>> = self.stats.sources.lock().unwrap_or_else(|p| p.into_inner());
        let mut v = v;
        (v["name"], v["kind"]) = (self.s.name.clone().into(), self.s.kind.clone().into());
        all.insert((self.s.tenant.clone(), self.s.name.clone()), v);
        Ok(())
    }

    pub fn round(&mut self, now: i64, stop: &AtomicBool) -> Result<usize> {
        let r = self.step(now, stop);
        self.note(now, &r)?;
        r
    }

    pub fn run(mut self, stop: Arc<AtomicBool>) {
        let wait = Duration::from_secs(self.s.every_minutes.clamp(1, 1440) as u64 * 60);
        while !stop.load(Relaxed) {
            let began = Instant::now();
            let _ = self.round(now_ms(), &stop);
            while began.elapsed() < wait && !stop.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_is_the_one_from_amazons_own_example() {
        let k = AwsKey { id: "AKIAIOSFODNN7EXAMPLE".into(), secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(), token: String::new() };
        let h = amazon(&k, "us-east-1", "examplebucket.s3.amazonaws.com", "/", "max-keys=2&prefix=J", Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap());
        assert!(h.last().unwrap().1.ends_with("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"), "{h:?}");
    }

    #[test]
    fn keys_go_only_where_they_belong() {
        assert!(same_place("https://a.example/x?y", "https://A.example") && same_place("https://a.example", "https://a.example/"));
        for other in ["https://a.example.evil.example/x", "http://a.example/x", "https://a.example:8443/x", "https://a.example@evil.example/", "/x", ""] {
            assert!(!same_place(other, "https://a.example"), "{other}");
        }
        let s = Source { name: "x".into(), kind: "okta".into(), url: "http://example.okta.com".into(), key_file: Some("k".into()), ..Default::default() };
        assert!(check(std::slice::from_ref(&s)).is_err(), "not encrypted");
        let s = Source { url: "https://example.okta.com".into(), ..s };
        assert!(check(std::slice::from_ref(&s)).is_ok() && check(&[s.clone(), s.clone()]).is_err());
        assert!(check(&[Source { kind: "aws".into(), account: "b".into(), ..s.clone() }]).is_err(), "no region");
        assert!(check(&[Source { kind: "other".into(), ..s }]).is_err());
        assert_eq!(quote("a b/ü+~", true), "a%20b/%C3%BC%2B~");
    }
}
