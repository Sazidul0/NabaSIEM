//! Talks to the server. The one rule: a batch counts as delivered only when the
//! server names it in its reply. A proxy's login page is not a confirmation.
use crate::batch::Body;
use crate::config::Config;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

pub const BATCH_TYPE: &str = "application/vnd.nabasiem.batch+json";
const MAX_WAIT: u64 = 300;
/// After this many refused parts, the server and agent do not understand each
/// other at all, and cutting further would not help.
const MAX_REFUSED: usize = 32;

#[derive(Debug, PartialEq)]
pub enum Reply {
    Stored,
    /// Keep the batch and try later.
    Retry { why: String, after: Option<Duration> },
    TooLarge,
    /// The server understood the request and will never take it.
    Refused(String),
}

#[derive(Serialize, Default)]
pub struct Beat<'a> {
    pub host: &'a str,
    pub version: &'a str,
    pub os: &'a str,
    pub now: i64,
    pub files: u64,
    pub lines_sent: u64,
    pub waiting_batches: u64,
    pub waiting_bytes: u64,
    pub problems: Vec<String>,
    pub stopping: bool,
    pub probe: bool,
    pub central: bool,
    pub settings: &'a str,
}

/// Looks the server up as usual, and falls back to the last answer when nobody
/// gives one. A machine that is cut off on purpose has no name server left.
#[derive(Clone, Debug)]
struct Names {
    last: Arc<Mutex<Vec<SocketAddr>>>,
    /// What the name server said last. It counts once the server there proved who it is,
    /// because these addresses stay open when a machine is cut off.
    said: Arc<Mutex<Vec<SocketAddr>>>,
    /// Which of them is asked. Always one alone, because only then it is clear who answered.
    turn: Arc<AtomicUsize>,
    /// Nobody is asked, and only this one is tried.
    only: Option<SocketAddr>,
    file: PathBuf,
}
impl Names {
    fn new(dir: &Path) -> Self {
        let file = dir.join("server.addresses");
        let saved = std::fs::read_to_string(&file).unwrap_or_default();
        Self { last: Arc::new(Mutex::new(saved.lines().filter_map(|l| l.parse().ok()).collect())), said: Arc::default(), turn: Arc::default(), only: None, file }
    }
    /// The server answered, over a connection whose certificate was checked. Of its other
    /// addresses, those stay that proved themselves before and that it still has.
    fn proven(&self) {
        let said = self.said.lock().unwrap().clone();
        let Some(it) = said.get(self.turn.load(Ordering::Relaxed) % said.len().max(1)) else { return };
        let mut last = self.last.lock().unwrap();
        let mut now: Vec<SocketAddr> = last.iter().filter(|a| said.contains(a) && *a != it).take(15).copied().collect();
        now.push(*it);
        self.keep(&mut last, now);
    }
    fn keep(&self, last: &mut Vec<SocketAddr>, mut now: Vec<SocketAddr>) {
        now.sort();
        if *last == now {
            return;
        }
        let text: Vec<String> = now.iter().map(|a| a.to_string()).collect();
        *last = now;
        let _ = crate::watch::write(self.file.parent().unwrap_or(Path::new(".")), "server.addresses", text.join("\n").as_bytes());
    }
    /// Nobody answered. True when there is another address to try.
    fn failed(&self) -> bool {
        let n = self.said.lock().unwrap().len().min(4);
        !(self.turn.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(n.max(1))
    }
}
impl Resolver for Names {
    fn resolve(&self, uri: &ureq::http::Uri, cfg: &ureq::config::Config, t: NextTimeout) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        if let Some(a) = self.only {
            let mut one = self.empty();
            one.push(a);
            return Ok(one);
        }
        let found = DefaultResolver::default().resolve(uri, cfg, t);
        let last = self.last.lock().unwrap().clone();
        match found {
            Ok(r) => {
                // In the same order each time, so that every one of them gets its turn.
                let mut all = r.to_vec();
                all.sort_by_key(|a| (a.is_ipv6(), *a));
                let mut one = self.empty();
                if let Some(a) = all.get(self.turn.load(Ordering::Relaxed) % all.len().max(1)) {
                    one.push(*a);
                }
                *self.said.lock().unwrap() = all;
                Ok(one)
            }
            Err(e) if last.is_empty() => Err(e),
            Err(_) => {
                let mut r = self.empty();
                last.iter().take(16).for_each(|a| r.push(*a));
                Ok(r)
            }
        }
    }
}

pub struct Client {
    http: ureq::Agent,
    cfg: Config,
    names: Names,
}

/// Something found on this machine, on its way to the server.
pub struct Exhibit<'a> {
    pub order: i64,
    /// snapshot or file
    pub kind: &'a str,
    pub name: &'a str,
    /// Of the contents, before packing.
    pub sha256: &'a str,
    pub size: u64,
}

fn later(why: impl Into<String>, secs: Option<u64>) -> Reply {
    Reply::Retry { why: why.into(), after: secs.map(|s| Duration::from_secs(s.clamp(1, MAX_WAIT))) }
}

impl Client {
    pub fn new(cfg: &Config) -> Result<Self> {
        Self::with(cfg, &cfg.state_dir)
    }
    /// `dir` is where the last known addresses of the server are kept.
    pub fn with(cfg: &Config, dir: &Path) -> Result<Self> {
        Self::build(cfg, Names::new(dir), Duration::from_secs(90))
    }
    /// Talks to this address alone, to see whether the server is there.
    #[cfg(target_os = "linux")]
    pub fn only(cfg: &Config, at: SocketAddr) -> Result<Self> {
        Self::build(cfg, Names { last: Arc::default(), said: Arc::default(), turn: Arc::default(), only: Some(at), file: PathBuf::new() }, Duration::from_secs(12))
    }
    fn build(cfg: &Config, names: Names, longest: Duration) -> Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let roots = match &cfg.ca_file {
            None => RootCerts::WebPki,
            Some(f) => {
                let pem = std::fs::read(f).with_context(|| format!("reading {}", f.display()))?;
                let certs: Vec<Certificate> = ureq::tls::parse_pem(&pem)
                    .filter_map(|i| match i {
                        Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                        _ => None,
                    })
                    .collect();
                anyhow::ensure!(!certs.is_empty(), "{} holds no certificate in PEM format", f.display());
                RootCerts::new_with_certs(&certs)
            }
        };
        let http = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // Following a redirect could hand the token to another server.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_resolve(Some(Duration::from_secs(10)))
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(longest))
            .user_agent(concat!("nabasiem-agent/", env!("CARGO_PKG_VERSION")))
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .build();
        let http = ureq::Agent::with_parts(http, DefaultConnector::default(), names.clone());
        Ok(Self { http, cfg: cfg.clone(), names })
    }

    /// Where the server is. Empty until it was reached once.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.names.last.lock().unwrap().clone()
    }

    /// The server proved itself at a new address. Of the old ones those stay that its name still has.
    #[cfg(target_os = "linux")]
    pub fn moved(&self, to: SocketAddr, said: &[SocketAddr]) {
        let mut last = self.names.last.lock().unwrap();
        let mut now: Vec<SocketAddr> = last.iter().filter(|a| said.contains(a) && **a != to).copied().collect();
        now.push(to);
        self.names.keep(&mut last, now);
    }

    fn post(&self, path: &str, kind: &str, id: Option<&str>, body: &[u8]) -> std::result::Result<(u16, Option<u64>, Value), String> {
        let token = self.cfg.token().map_err(|e| format!("{e:#}"))?;
        let ask = || {
            let mut r = self.http.post(format!("{}{path}", self.cfg.server)).header("authorization", format!("Bearer {token}")).header("content-type", kind);
            if let Some(id) = id {
                r = r.header("x-batch-id", id).header("content-encoding", "zstd");
            }
            r.send(body)
        };
        let since = std::time::Instant::now();
        let mut r = loop {
            match ask() {
                Ok(r) => break r,
                // The next of its addresses may answer.
                Err(_) if self.names.failed() && since.elapsed() < Duration::from_secs(30) => {}
                Err(e) => return Err(format!("Cannot reach the server: {e}")),
            }
        };
        self.names.proven();
        let after = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let json = r.body_mut().with_config().limit(1 << 20).read_json().unwrap_or(Value::Null);
        Ok((r.status().as_u16(), after, json))
    }

    pub fn send(&self, id: &str, body: &[u8]) -> Reply {
        let (code, after, json) = match self.post("/v1/ingest", BATCH_TYPE, Some(id), body) {
            Ok(r) => r,
            Err(why) => return later(why, None),
        };
        // Only our server explains itself this way. A proxy in between does not.
        let said = json["error"].as_str();
        match (code, said) {
            (200..=299, _) if json["batch_id"] == id => Reply::Stored,
            (200..=299, _) => later("Something other than a NabaSIEM server answers at this address", None),
            (413, _) => Reply::TooLarge,
            (400 | 422, Some(e)) => Reply::Refused(e.into()),
            (401 | 403, _) => later(format!("The server refuses the token ({}). Nothing is lost while the buffer lasts", said.unwrap_or("no reason given")), None),
            (429, Some(e)) => later(format!("The server takes no more for now: {e}"), after.or(Some(2))),
            (429 | 503, _) => later("The server is busy", after.or(Some(2))),
            _ => later(format!("The server answered with code {code}{}", said.map(|e| format!(": {e}")).unwrap_or_default()), after),
        }
    }

    /// Sends a batch, in parts if the server or a proxy finds it too large. Part
    /// names never change, so repeating a half-finished attempt adds nothing twice.
    /// `aside` receives what the server will never take.
    pub fn deliver(&self, id: &str, body: &[u8], aside: &mut dyn FnMut(&str, &[u8], usize, &str)) -> Reply {
        self.part(id, body, aside, &mut 0)
    }

    fn part(&self, id: &str, body: &[u8], aside: &mut dyn FnMut(&str, &[u8], usize, &str), refused: &mut usize) -> Reply {
        crate::status::alive();
        let why = match self.send(id, body) {
            Reply::TooLarge => "larger than the server accepts".to_string(),
            Reply::Refused(e) => {
                *refused += 1;
                e
            }
            r => return r,
        };
        let b = match Body::unpack(body) {
            Ok(b) => b,
            Err(_) => {
                aside(id, body, 0, &why);
                return Reply::Stored;
            }
        };
        let lines = b.lines();
        let halves = if *refused > MAX_REFUSED { None } else { b.split() };
        let Some((a, b)) = halves else {
            aside(id, body, lines, &why);
            return Reply::Stored;
        };
        for (n, half) in [a, b].into_iter().enumerate() {
            let packed = match half.pack() {
                Ok(p) => p,
                Err(e) => return later(format!("{e:#}"), None),
            };
            match self.part(&format!("{id}-{n}"), &packed, aside, refused) {
                Reply::Stored => {}
                r => return r,
            }
        }
        Reply::Stored
    }

    /// Hands in results and asks what to do next. The server may take its time to answer.
    pub fn orders(&self, ask: &Value) -> std::result::Result<Value, String> {
        let (code, _, json) = self.post("/v1/orders", "application/json", None, ask.to_string().as_bytes())?;
        match (code, json["ok"].as_bool()) {
            (200, Some(true)) => Ok(json),
            (200, _) => Err("Something other than a NabaSIEM server answers at this address".into()),
            (404, _) => Err("This server is too old to give orders".into()),
            _ => Err(format!("The server answered with code {code}: {}", json["error"].as_str().unwrap_or("no reason given"))),
        }
    }

    /// Sends a packed file. The server compares the fingerprint before it says yes.
    pub fn exhibit(&self, x: &Exhibit, packed: &Path) -> Result<()> {
        let about = serde_json::json!({"order": x.order, "host": self.cfg.host, "kind": x.kind, "name": x.name, "sha256": x.sha256, "size": x.size});
        let f = std::fs::File::open(packed)?;
        let r = self.http.post(format!("{}/v1/evidence", self.cfg.server)).config().timeout_global(Some(Duration::from_secs(900))).build();
        let r = r.header("authorization", format!("Bearer {}", self.cfg.token()?)).header("content-type", "application/zstd")
            .header("content-length", f.metadata()?.len()).header("x-about", hex::encode(about.to_string()));
        let mut r = r.send(f).context("sending the evidence")?;
        self.names.proven();
        let json: Value = r.body_mut().with_config().limit(1 << 20).read_json().unwrap_or(Value::Null);
        anyhow::ensure!(r.status() == 200 && json["sha256"] == x.sha256, "the server did not take the evidence: {}", json["error"].as_str().unwrap_or("no reason given"));
        Ok(())
    }

    /// Asks for a token of its own with a join key.
    pub fn join(&self, key: &str) -> Result<String> {
        let ask = serde_json::json!({"key": key, "host": self.cfg.host});
        let mut r = self.http.post(format!("{}/v1/join", self.cfg.server)).header("content-type", "application/json").send(ask.to_string()).context("asking the server")?;
        let (code, json) = (r.status().as_u16(), r.body_mut().with_config().limit(1 << 20).read_json().unwrap_or(Value::Null));
        match (code, json["token"].as_str()) {
            (200, Some(t)) if t.starts_with("naba_") => Ok(t.into()),
            (401 | 429, _) => anyhow::bail!("the server does not take this join key. It is wrong, used up or too old"),
            _ => anyhow::bail!("the server answered with code {code}: {}", json["error"].as_str().unwrap_or("no reason given")),
        }
    }

    /// Gives a sign of life. The answer can bring new shared settings.
    pub fn beat(&self, b: &Beat) -> std::result::Result<Option<Value>, String> {
        let body = serde_json::to_vec(b).map_err(|e| e.to_string())?;
        let (code, _, json) = self.post("/v1/heartbeat", "application/json", None, &body)?;
        match (code, json["ok"].as_bool()) {
            (200, Some(true)) => Ok(json.get("settings").cloned()),
            (200, _) => Err("Something other than a NabaSIEM server answers at this address".into()),
            _ => Err(format!("The server answered with code {code}: {}", json["error"].as_str().unwrap_or("no reason given"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever controls the name server for a moment must not stay in the list of
    /// addresses that are left open when the machine is cut off.
    #[test]
    fn an_address_counts_only_after_the_server_proved_itself() {
        let d = tempfile::tempdir().unwrap();
        let fake = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = fake.local_addr().unwrap().port();
        std::thread::spawn(move || fake.incoming().flatten().for_each(drop));
        let own = d.path().join("own");
        crate::sys::private_dir(&own).unwrap();
        let token = own.join("token");
        std::io::Write::write_all(&mut crate::sys::private_file().create(true).open(&token).unwrap(), b"t").unwrap();
        let c = Client::with(&Config { server: format!("https://localhost:{port}"), token_file: token, ..Default::default() }, d.path()).unwrap();
        assert!(c.post("/v1/orders", "application/json", None, b"{}").is_err());
        assert!(!c.names.said.lock().unwrap().is_empty() && c.addresses().is_empty() && !d.path().join("server.addresses").exists());
        c.names.proven();
        assert!(c.addresses().iter().all(|a| a.port() == port) && !c.addresses().is_empty() && d.path().join("server.addresses").exists());
    }
}
