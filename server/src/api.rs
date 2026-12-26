use crate::agents::{self, Board, Heartbeat};
use crate::auth::{self, Auth};
use crate::config::{Config, Mode};
use crate::fleet::{self, Fleet, Joined};
use crate::model::{now_ms, Entity};
use crate::parse::{self, Parsers};
use crate::pipeline::Stats;
use crate::policy::{self, Outcome};
use crate::store::{self, Identity, Role};
use crate::wal::{AppendError, Batch, Wal};
use crate::respond::{self, Desk};
use crate::{audit, charts, checks, investigate, overview, plan, report, search, signin, study, triage, vulns, words, work};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine;
use http_body_util::BodyExt;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::Read;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_LINES: usize = 50_000;
/// How agents send. Anything else is read as one event per line.
pub const AGENT_BATCH: &str = "application/vnd.nabasiem.batch+json";

/// Requests that are unpacked and stored at once.
const INGEST_SLOTS: usize = 8;
/// Requests whose bodies are on their way at once, from all senders and from one.
/// Without the second limit, one stolen token could hold every place with uploads
/// that never end, and nobody's logs would arrive.
const ARRIVING: usize = 32;
const ARRIVING_EACH: usize = 4;
/// Searches and investigations at once. Each may use a core for some seconds.
const DIG_SLOTS: usize = 3;
const REQUEST_TIME: Duration = Duration::from_secs(60);
/// As long as an agent waits for its answer.
const EVIDENCE_TIME: Duration = Duration::from_secs(900);
/// Pieces of evidence that arrive at once.
#[cfg(feature = "dfir")]
const UPLOADS: usize = 4;

#[derive(Clone)]
pub struct App {
    pub(crate) cfg: Arc<Config>,
    /// The one connection that changes data. Only approvals and closures use it.
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Mutex<Vec<Connection>>>,
    pub(crate) parsers: Arc<Parsers>,
    pub(crate) wal: Wal,
    pub(crate) stats: Arc<Stats>,
    pub(crate) auth: Arc<Auth>,
    pub(crate) signin: Arc<crate::signin::Desk>,
    pub(crate) fleet: Arc<Fleet>,
    slots: Arc<Semaphore>,
    arriving: Arc<Semaphore>,
    pub(crate) lanes: Arc<Lanes>,
    digs: Arc<Semaphore>,
    /// Steps that somebody approves or takes back. They never wait for searches.
    decides: Arc<Semaphore>,
    /// Packages with evidence, which can take minutes.
    #[cfg(feature = "dfir")]
    pub(crate) packs: Arc<Semaphore>,
    /// Questions that a model translates, one at a time.
    thinks: Arc<Semaphore>,
    #[cfg(feature = "dfir")]
    pub(crate) uploads: Arc<Semaphore>,
    /// Evidence is unpacked and read one piece at a time.
    #[cfg(feature = "dfir")]
    pub(crate) shelf: Arc<Semaphore>,
    /// Rules for deep examinations, as text.
    yara: Arc<String>,
    pub board: Arc<Board>,
    charts: Arc<charts::Board>,
    pub desk: Arc<Desk>,
    /// How long an agent waits for an answer. Shorter than any usual proxy allows.
    pub ask_time: Duration,
    /// It reads from the copy of a node that does not lead, and can change nothing. Whatever it
    /// cannot answer goes to the leader, which also writes down what has to be written down.
    copy: bool,
}

impl App {
    pub fn new(cfg: Config, wal: Wal, stats: Arc<Stats>) -> anyhow::Result<Self> {
        let writer = store::open(&cfg.data_dir)?;
        Self::with(cfg, wal, stats, writer, false)
    }
    /// For `reads`. Its writer is an empty database that nobody else sees.
    pub fn of_copy(cfg: Config, wal: Wal) -> anyhow::Result<Self> {
        Self::with(cfg, wal, Default::default(), Connection::open_in_memory()?, true)
    }
    fn with(cfg: Config, wal: Wal, stats: Arc<Stats>, writer: Connection, copy: bool) -> anyhow::Result<Self> {
        #[cfg(feature = "dfir")]
        let yara = if cfg.dfir.on() && !cfg.dfir.yara_dir.as_os_str().is_empty() { crate::dfir::yara_rules(&cfg.dfir.yara_dir)? } else { String::new() };
        #[cfg(not(feature = "dfir"))]
        let yara = String::new();
        Ok(Self {
            yara: Arc::new(yara),
            fleet: Arc::new(Fleet::open(&cfg.agent_settings)?),
            #[cfg(feature = "dfir")]
            uploads: Arc::new(Semaphore::new(UPLOADS)),
            writer: Arc::new(Mutex::new(writer)),
            readers: Default::default(),
            parsers: Arc::new(Parsers::load(&cfg.parsers_dir)?),
            cfg: Arc::new(cfg),
            wal,
            stats,
            auth: Default::default(),
            signin: Default::default(),
            slots: Arc::new(Semaphore::new(INGEST_SLOTS)),
            arriving: Arc::new(Semaphore::new(ARRIVING)),
            lanes: Default::default(),
            digs: Arc::new(Semaphore::new(DIG_SLOTS)),
            decides: Arc::new(Semaphore::new(2)),
            #[cfg(feature = "dfir")]
            packs: Arc::new(Semaphore::new(1)),
            thinks: Arc::new(Semaphore::new(1)),
            #[cfg(feature = "dfir")]
            shelf: Arc::new(Semaphore::new(1)),
            board: Default::default(),
            charts: Default::default(),
            desk: Default::default(),
            ask_time: Duration::from_secs(25),
            copy,
        })
    }
}

/// How much each sender may do at once.
#[derive(Default)]
pub(crate) struct Lanes(Mutex<HashMap<String, Arc<Semaphore>>>);
impl Lanes {
    /// Waits for a place among the `most` that this sender has for this work.
    pub(crate) async fn enter(&self, who: &Identity, work: &str, most: usize, wait: Duration) -> Option<OwnedSemaphorePermit> {
        self.take(format!("{work}\0{}\0{}", who.tenant, who.name), most, wait).await
    }
    async fn take(&self, lane: String, most: usize, wait: Duration) -> Option<OwnedSemaphorePermit> {
        let lane = {
            let mut all = self.0.lock().unwrap_or_else(|p| p.into_inner());
            if all.len() >= 1000 {
                // Only this map knows them, so nobody is using or waiting for them.
                all.retain(|_, l| Arc::strong_count(l) > 1);
            }
            all.entry(lane).or_insert_with(|| Arc::new(Semaphore::new(most))).clone()
        };
        tokio::time::timeout(wait, lane.acquire_owned()).await.ok()?.ok()
    }
}

pub struct Error(pub(crate) StatusCode, pub(crate) String);
/// Why something was refused, for the audit log.
#[derive(Clone)]
struct Why(String);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(json!({"error": self.1}))).into_response();
        r.extensions_mut().insert(Why(self.1));
        r
    }
}
impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(e: E) -> Self {
        // Details go to the server log, not to the caller.
        let e = e.into();
        eprintln!("request failed: {e:#}");
        if store::is_busy(&e) {
            return Error(StatusCode::SERVICE_UNAVAILABLE, "the server is very busy, try again in a moment".into());
        }
        Error(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}
pub(crate) type Res = std::result::Result<Response, Error>;

pub(crate) fn fail(code: StatusCode, msg: &str) -> Error {
    Error(code, msg.into())
}

pub fn router(app: App) -> Router {
    let people = Router::new()
        .route("/api/stats", get(stats))
        .route("/api/incidents", get(incidents))
        .route("/api/incidents/{id}", get(incident))
        .route("/api/incidents/{id}/actions", post(request_action))
        .route("/api/incidents/{id}/close", post(close))
        .route("/api/incidents/{id}/reopen", post(reopen))
        .route("/api/actions/{id}/{decision}", post(decide))
        .route("/api/incidents/{id}/investigation", get(investigation))
        .route("/api/incidents/{id}/report", get(incident_report))
        .route("/api/incidents/{id}/response", get(response))
        .route("/api/incidents/{id}/steps", post(step))
        .route("/api/incidents/{id}/owner", post(give))
        .route("/api/incidents/{id}/notes", post(add_note))
        .route("/api/incidents/{id}/study", post(ask_study))
        .route("/api/events", get(events))
        .route("/api/events/{id}", get(event))
        .route("/api/events/{id}/investigation", get(event_investigation))
        .route("/api/search", get(run_search))
        .route("/api/search/words", post(in_words))
        .route("/api/hosts", get(host_list))
        .route("/api/hosts/{host}", get(host))
        .route("/api/weaknesses", get(weaknesses))
        .route("/api/checks", get(check_list))
        .route("/api/threats", get(threat_lists))
        .route("/api/sources", get(source_list))
        .route("/api/reach", get(reach_list))
        .route("/api/overview", get(see_overview))
        .route("/api/people", get(people_list))
        .route("/api/charts", get(chart_list).post(add_chart))
        .route("/api/charts/{id}", get(chart))
        .route("/api/charts/{id}/remove", post(remove_chart))
        .route("/api/exceptions", get(exception_list).post(except))
        .route("/api/exceptions/{id}/end", post(end_exception))
        .route("/api/checks/report", get(check_report))
        .route("/api/agents", get(agent_list))
        .route("/api/join", post(join_key).delete(end_join_keys))
        .route("/api/audit", get(audit_log));
    #[cfg(feature = "dfir")]
    let people = people.merge(crate::dfir::web::people());
    let people = people
        .merge(crate::signin::routes())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(from_fn_with_state(app.clone(), |s, r, n| gate(s, r, n, Role::person)));
    let senders = Router::new()
        .route("/v1/ingest", post(ingest))
        .route("/v1/heartbeat", post(heartbeat).layer(DefaultBodyLimit::max(64 * 1024)))
        .route("/v1/orders", post(orders).layer(DefaultBodyLimit::max(256 * 1024)));
    #[cfg(feature = "dfir")]
    let senders = senders.merge(crate::dfir::web::senders());
    let senders = senders
        .layer(from_fn_with_state(app.clone(), |s, r, n| gate(s, r, n, Role::sends)));
    let watchers = Router::new().route("/metrics", get(metrics)).layer(from_fn_with_state(app.clone(), |s, r, n| gate(s, r, n, |r| r == Role::Monitor || r.person())));
    let firewalls = Router::new().route("/lists/{what}", get(block_list)).layer(from_fn_with_state(app.clone(), |s, r, n| gate(s, r, n, crate::reach::reads))).layer(axum::middleware::from_fn(password));
    Router::new()
        .route("/", get(ui))
        .route("/healthz", get(healthz))
        .route("/v1/join", post(join).layer(DefaultBodyLimit::max(8 * 1024)))
        .merge(crate::signin::open_routes().layer(DefaultBodyLimit::max(8 * 1024)))
        .merge(people)
        .merge(senders)
        .merge(watchers)
        .merge(firewalls)
        .layer(from_fn_with_state(app.clone(), finish))
        .with_state(app)
}

/// The heavy questions about events. A node of a cluster that does not lead answers them from its
/// own copy, so that the leader has more time for what comes in.
pub fn reads(app: App) -> Router {
    Router::new()
        .route("/api/events", get(events))
        .route("/api/events/{id}", get(event))
        .route("/api/events/{id}/investigation", get(event_investigation))
        .route("/api/incidents/{id}/investigation", get(investigation))
        .route("/api/search", get(run_search))
        .layer(from_fn_with_state(app.clone(), |s, r, n| gate(s, r, n, Role::person)))
        .layer(from_fn_with_state(app.clone(), finish))
        .with_state(app)
}
/// Whether `reads` knows this path.
pub fn only_reads(path: &str) -> bool {
    path == "/api/search" || path == "/api/events" || path.starts_with("/api/events/") || path.starts_with("/api/incidents/") && path.ends_with("/investigation")
}

/// Whether only senders ask for this. They come by the thousand, and every answer is small.
pub fn for_senders(path: &str) -> bool {
    matches!(path, "/v1/ingest" | "/v1/heartbeat" | "/v1/orders")
}

/// Applies to every reply: a time limit, and headers browsers act on.
async fn finish(State(app): State<App>, req: Request, next: Next) -> Response {
    // A copy of a program's memory over a slow line takes its time. It has limits of its own.
    let time = if req.uri().path() == "/v1/evidence" { EVIDENCE_TIME } else { REQUEST_TIME };
    let mut r = match tokio::time::timeout(time, next.run(req)).await {
        Ok(r) => r,
        Err(_) => fail(StatusCode::REQUEST_TIMEOUT, "the request took too long").into_response(),
    };
    let h = r.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if app.cfg.tls.is_some() {
        h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    }
    r
}

/// Checks the caller before any of the body is read. Tokens for sending sit on
/// many machines, so they cannot read; tokens for people cannot send.
async fn gate(State(app): State<App>, mut req: Request, next: Next, may: fn(Role) -> bool) -> Response {
    let ip = req.extensions().get::<ConnectInfo<SocketAddr>>().map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0.ip().to_canonical());
    match authenticate(&app, req.headers(), ip).await {
        Err(e) => e.into_response(),
        Ok(who) => {
            app.board.used(&who);
            let what = format!("{} {}", req.method(), respond::clean(req.uri().path(), 200));
            let r = if !may(who.role) {
                fail(StatusCode::FORBIDDEN, if may(Role::Ingest) { "use an ingest token to send events" } else { "your role does not allow this" }).into_response()
            } else {
                req.extensions_mut().insert(who.clone());
                next.run(req).await
            };
            // Somebody tries what is not theirs to do, or the token of a machine reads.
            if r.status() == StatusCode::FORBIDDEN || r.status() == StatusCode::CONFLICT {
                let why = r.extensions().get::<Why>().map_or(String::new(), |w| w.0.clone());
                note(&app, &who, "request.refused", json!({"request": what, "why": why, "address": ip.to_string()})).await;
            }
            r
        }
    }
}

/// Writes down what somebody tried or looked at. Nobody can fill the log this way.
pub(crate) async fn note(app: &App, who: &Identity, what: &'static str, mut detail: Value) {
    if app.copy {
        return;
    }
    let Some(last) = app.auth.note(who) else { return };
    if last {
        detail["note"] = "more of these within this minute are not listed".into();
    }
    let who = who.clone();
    if let Err(e) = with_writer(app, move |c, _| Ok(audit::record(c, &who.tenant, &who.name, what, detail)?)).await {
        eprintln!("'{what}' could not be written to the audit log: {}", e.1);
    }
}

/// Only its own token speaks for a machine's agent. Otherwise one stolen token could make
/// up events of any machine, make a dead agent look alive, and take orders meant for others.
pub(crate) fn speaks_for(app: &App, who: &Identity, host: &str) -> std::result::Result<(), Error> {
    if who.role == Role::Agent && store::belongs(&who.name, host) {
        return Ok(());
    }
    let host = respond::clean(host, 255);
    let first = if who.role == Role::Agent {
        app.board.foreign(who, &host);
        format!("the token '{}' belongs to another machine than {host}", who.name)
    } else {
        format!("the token '{}' is for log senders, not for agents", who.name)
    };
    Err(fail(StatusCode::FORBIDDEN, &format!("{first}. Give this machine a token of its own: nabasiem token add {} {} agent", who.tenant, host.to_lowercase())))
}

pub(crate) fn bearer(headers: &HeaderMap) -> std::result::Result<&str, Error> {
    let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    token.map(str::trim).ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "missing bearer token"))
}

impl App {
    /// Counts a failed sign-in, writes it down and says what to answer.
    pub(crate) async fn refuse(&self, ip: IpAddr) -> Error {
        if self.copy {
            return fail(StatusCode::UNAUTHORIZED, "not known here");
        }
        let f = self.auth.failed(ip);
        if f.many {
            self.board.knock(ip);
        }
        if f.report {
            let noted = with_writer(self, move |c, _| Ok(audit::record(c, "-", "unknown", "signin.failed", json!({"address": ip.to_string()}))?)).await;
            if let Err(e) = noted {
                return e;
            }
        }
        if f.slow_down {
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many failed sign-ins from this address");
        }
        fail(StatusCode::UNAUTHORIZED, "unknown, expired or revoked token")
    }
}

async fn authenticate(app: &App, headers: &HeaderMap, ip: IpAddr) -> std::result::Result<Identity, Error> {
    let hash = auth::hash(bearer(headers)?);
    if let Some(who) = if app.copy { app.auth.cached_shortly(&hash) } else { app.auth.cached(&hash) } {
        return Ok(who);
    }
    let h = hash.clone();
    match with_reader(app, move |c, a| Ok(signin::identify(c, &a.cfg.sign_in, &h)?)).await? {
        signin::Who::Known(who) => {
            app.auth.remember(&hash, &who);
            Ok(who)
        }
        signin::Who::SignIn(_) => Err(fail(StatusCode::UNAUTHORIZED, "this token alone is not enough. Sign in with it first")),
        signin::Who::Nobody => Err(app.refuse(ip).await),
    }
}

/// Reads see a steady snapshot and never wait for, or delay, event storage.
pub(crate) async fn with_reader<T, F>(app: &App, f: F) -> std::result::Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce(&Connection, &App) -> std::result::Result<T, Error> + Send + 'static,
{
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let idle = a.readers.lock().unwrap().pop();
        let mut c = match idle {
            Some(c) => c,
            None => store::open_reader(&a.cfg.data_dir)?,
        };
        let out = {
            let tx = c.transaction()?;
            f(&tx, &a)
        };
        let mut pool = a.readers.lock().unwrap();
        if pool.len() < 4 {
            pool.push(c);
        }
        out
    })
    .await
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?
}

pub(crate) async fn with_writer<T, F>(app: &App, f: F) -> std::result::Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce(&Connection, &App) -> std::result::Result<T, Error> + Send + 'static,
{
    let a = app.clone();
    let out = tokio::task::spawn_blocking(move || {
        let mut c = a.writer.lock().unwrap_or_else(|p| p.into_inner());
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx, &a)?;
        tx.commit()?;
        Ok::<_, Error>(out)
    })
    .await
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    // Nobody hears of it before it can survive the loss of this server.
    crate::cluster::confirmed().await.map_err(|e| fail(StatusCode::SERVICE_UNAVAILABLE, &e))?;
    Ok(out)
}

/// The page may run only its own script and styles, matched by hash.
async fn ui() -> Response {
    const PAGE: &str = include_str!("../ui/index.html");
    static CSP: OnceLock<HeaderValue> = OnceLock::new();
    let csp = CSP.get_or_init(|| {
        let hash = |tag: &str| {
            let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
            let a = PAGE.find(&open).unwrap_or(0) + open.len();
            let b = PAGE.find(&close).unwrap_or(a);
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&PAGE.as_bytes()[a..b]))
        };
        let v = format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            hash("script"), hash("style"));
        HeaderValue::from_str(&v).expect("a valid header")
    });
    let mut r = PAGE.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp.clone());
    r
}

pub(crate) fn busy() -> Response {
    let mut r = fail(StatusCode::SERVICE_UNAVAILABLE, "busy, retry with the same X-Batch-Id").into_response();
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    r
}

/// Reads a body of limited size. If it is too large, the rest is read and thrown
/// away, up to a point. Hanging up at once would look like a network fault to the
/// sender, which would then send the same body again and again.
async fn read_body(mut body: axum::body::Body) -> std::result::Result<Vec<u8>, Error> {
    let (mut out, mut total) = (Vec::new(), 0);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| fail(StatusCode::BAD_REQUEST, "the body is incomplete"))?;
        let Some(data) = frame.data_ref() else { continue };
        total += data.len();
        if total <= MAX_BODY {
            out.extend_from_slice(data);
        } else if total <= 4 * MAX_BODY {
            out = Vec::new();
        } else {
            break;
        }
    }
    if total > MAX_BODY {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "the body is larger than 16 MB"));
    }
    Ok(out)
}

#[derive(Deserialize)]
struct AgentBatch {
    host: String,
    /// Seconds east of UTC, for timestamps that carry no zone.
    #[serde(default)]
    utc_offset: i32,
    groups: Few<Group>,
}
#[derive(Deserialize)]
struct Group {
    path: String,
    lines: Few<String>,
}

thread_local!(static ROOM: Cell<usize> = const { Cell::new(0) });
/// A list that stops growing when the batch has used up its room. An empty line takes
/// three bytes on the way and 24 in memory, so counting afterwards would be too late.
struct Few<T>(Vec<T>);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Few<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Each<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Each<T> {
            type Value = Few<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> std::result::Result<Few<T>, A::Error> {
                let mut out = vec![];
                while let Some(x) = s.next_element()? {
                    if ROOM.get() == 0 {
                        return Err(serde::de::Error::custom("too many"));
                    }
                    ROOM.set(ROOM.get() - 1);
                    out.push(x);
                }
                Ok(Few(out))
            }
        }
        d.deserialize_seq(Each(PhantomData))
    }
}

/// Unpacks a request body. A small body can unpack to an enormous one, so both the
/// result and the memory used on the way are limited.
fn unpack(body: &[u8], encoding: &str) -> std::result::Result<Option<Vec<u8>>, Error> {
    let mut out = Vec::new();
    let limit = MAX_BODY as u64 + 1;
    let read = match encoding {
        "" | "identity" => return Ok(None),
        "gzip" => flate2::read::MultiGzDecoder::new(body).take(limit).read_to_end(&mut out),
        "zstd" => zstd::stream::Decoder::with_buffer(body).and_then(|mut d| {
            d.window_log_max(24)?;
            d.take(limit).read_to_end(&mut out)
        }),
        _ => return Err(fail(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Content-Encoding must be zstd or gzip")),
    };
    read.map_err(|_| fail(StatusCode::BAD_REQUEST, "the compressed body is damaged"))?;
    if out.len() > MAX_BODY {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "the unpacked body is larger than 16 MB"));
    }
    Ok(Some(out))
}

/// `may` says whether the caller speaks for the machine that an agent's batch names.
fn read_lines(body: &[u8], encoding: &str, from_agent: bool, may: impl Fn(&str) -> std::result::Result<(), Error>) -> std::result::Result<Vec<String>, Error> {
    let unpacked = unpack(body, encoding)?;
    let body = unpacked.as_deref().unwrap_or(body);
    let blank = |l: &str| l.trim().is_empty();
    if !from_agent {
        // Logs are not always valid UTF-8. Keep the line and mark the bad bytes.
        return Ok(String::from_utf8_lossy(body).lines().map(parse::plain).filter(|l| !blank(l)).flat_map(|l| parse::unfold(l).unwrap_or_else(|| vec![l.into()])).take(MAX_LINES + 1).collect());
    }
    ROOM.set(2 * MAX_LINES);
    let b: AgentBatch = serde_json::from_slice(body).map_err(|_| match ROOM.get() {
        0 => fail(StatusCode::PAYLOAD_TOO_LARGE, "too many events in one batch"),
        _ => fail(StatusCode::BAD_REQUEST, "not a valid agent batch"),
    })?;
    let named = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
    if b.host.is_empty() || !named(&b.host, 255) || b.groups.0.iter().any(|g| !named(&g.path, 4096)) || b.utc_offset.unsigned_abs() > 18 * 3600 {
        return Err(fail(StatusCode::BAD_REQUEST, "the agent batch has an unusable host, path or time zone"));
    }
    if b.host == agents::SERVER || b.groups.0.iter().any(|g| g.path == agents::SERVER) {
        return Err(fail(StatusCode::BAD_REQUEST, "only the server itself speaks under its name"));
    }
    may(&b.host)?;
    Ok(b.groups.0.iter().flat_map(|g| g.lines.0.iter().filter(|l| !blank(l)).map(|l| parse::wrap(&b.host, &g.path, b.utc_offset, l))).collect())
}

/// One event per line, or a batch from an agent. Send the same X-Batch-Id when
/// retrying and the batch is counted once.
async fn ingest(State(app): State<App>, Extension(who): Extension<Identity>, req: Request) -> Res {
    let batch_id = match req.headers().get("x-batch-id").map(|v| v.to_str()) {
        Some(Ok(s)) if !s.is_empty() && s.len() <= 128 => s.to_string(),
        Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "X-Batch-Id must be 1 to 128 plain characters")),
        None => random_id(),
    };
    let text = |h: &HeaderMap, name| h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_ascii_lowercase();
    let encoding = text(req.headers(), header::CONTENT_ENCODING);
    let from_agent = text(req.headers(), header::CONTENT_TYPE) == AGENT_BATCH;
    if who.role == Role::Agent && !from_agent {
        return Err(fail(StatusCode::FORBIDDEN, "an agent's token sends only what its agent collects. Use an ingest token for log lines"));
    }
    if !app.wal.quota.left(&who.tenant, &who.name, now_ms()) {
        let why = "this token has sent as much today as one sender may send (max_sender_gb_per_day)";
        return Ok(([(header::RETRY_AFTER, "300")], fail(StatusCode::TOO_MANY_REQUESTS, why)).into_response());
    }
    let wait = Duration::from_secs(10);
    let Some(_lane) = app.lanes.enter(&who, "events", ARRIVING_EACH, wait).await else { return Ok(busy()) };
    let Ok(Ok(_place)) = tokio::time::timeout(wait, app.arriving.acquire()).await else { return Ok(busy()) };
    let body = read_body(req.into_body()).await?;
    // Only now, so that a slow line keeps nobody waiting.
    let Ok(Ok(_slot)) = tokio::time::timeout(wait, app.slots.acquire()).await else { return Ok(busy()) };
    let (a, w) = (app.clone(), who.clone());
    let lines = tokio::task::spawn_blocking(move || read_lines(&body, &encoding, from_agent, |host| speaks_for(&a, &w, host))).await??;
    if lines.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "no events in the request"));
    }
    if lines.len() > MAX_LINES {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "too many events in one batch"));
    }
    let (accepted, bytes) = (lines.len(), lines.iter().map(String::len).sum());
    let batch = Batch { tenant: who.tenant, batch_id: batch_id.clone(), received: now_ms(), sender: who.name, lines };
    match app.wal.append(&batch).await {
        Ok(()) => {
            app.wal.quota.add(&batch.tenant, &batch.sender, bytes, now_ms());
            Ok((StatusCode::ACCEPTED, Json(json!({"accepted": accepted, "batch_id": batch_id}))).into_response())
        }
        Err(AppendError::Busy) => Ok(busy()),
        Err(AppendError::NoSpace) => Ok(([(header::RETRY_AFTER, "60")], fail(StatusCode::SERVICE_UNAVAILABLE, "the disk of the server is almost full")).into_response()),
        Err(AppendError::TooLarge) => Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "too much text in one batch")),
        Err(AppendError::Failed(e)) => Err(anyhow::anyhow!(e).into()),
    }
}

pub fn random_id() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// For whatever watches over the server from outside. Anyone may ask, so it gives no reasons.
async fn healthz(State(app): State<App>) -> Response {
    if app.stats.stuck().is_empty() && app.wal.has_room() {
        "ok".into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not working properly, see the log of the server").into_response()
    }
}

async fn stats(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, a| {
        let day = now_ms() / 86_400_000 * 86_400_000;
        let one = |sql: &str, from: i64| c.query_row(sql, params![who.tenant, from], |r| r.get::<_, i64>(0));
        Ok(Json(json!({
            "dfir": a.cfg.dfir.on(),
            "you": {"name": who.name, "role": who.role.as_str(), "tenant": who.tenant},
            "events_today": one("SELECT COALESCE(SUM(events),0) FROM daily WHERE tid=(SELECT id FROM tenants WHERE name=?1) AND day*86400000>=?2", day)?,
            "alerts_today": one("SELECT COUNT(*) FROM alerts WHERE tenant=?1 AND created>=?2", day)?,
            "open_incidents": one("SELECT COUNT(*) FROM incidents WHERE tenant=?1 AND status='open' AND ?2=?2", 0)?,
            "pending_actions": one("SELECT COUNT(*) FROM actions WHERE tenant=?1 AND status='pending' AND expires_at>?2", now_ms())?,
            "tokens_today": one("SELECT (SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM verdicts WHERE tenant=?1 AND created>=?2)+(SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM studies WHERE tenant=?1 AND created>=?2)", day)?,
            "in_force": respond::in_force(c, &who.tenant, "", None)?.len(),
            "token_budget": a.cfg.triage.daily_token_budget,
            "disk_full": !a.wal.has_room(),
            "stuck": a.stats.stuck(),
            "backlog_mb": a.wal.backlog_mb(),
            "newest_event": a.stats.newest.load(Ordering::Relaxed),
            "skipped_rules": a.stats.skipped_rules.load(Ordering::Relaxed),
            "crashed_lines": a.stats.crashed_lines.load(Ordering::Relaxed),
            "duplicate_batches": a.stats.duplicate_batches.load(Ordering::Relaxed),
        }))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
#[serde(default)]
struct ListQ {
    status: String,
    /// Part of the title, or of something the incident is about.
    q: String,
    /// "new" = newest first. Otherwise the highest score comes first.
    sort: String,
    /// "me", "nobody", or empty for all.
    owner: String,
    offset: i64,
}
impl Default for ListQ {
    fn default() -> Self {
        Self { status: "open".into(), q: String::new(), sort: String::new(), owner: String::new(), offset: 0 }
    }
}
const PAGE: i64 = 200;

async fn incidents(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<ListQ>) -> Res {
    with_reader(&app, move |c, _| {
        let part = q.q.trim().to_lowercase();
        const WHICH: &str = "i.tenant=?1 AND i.status=?2 AND (?3='' OR INSTR(LOWER(i.title),?3)>0 OR EXISTS(SELECT 1 FROM incident_entities WHERE incident_id=i.id AND INSTR(LOWER(value),?3)>0))
            AND (?4='' OR ?4=COALESCE((SELECT name FROM owners WHERE incident_id=i.id),char(0)))";
        let owner = match q.owner.as_str() {
            "me" => who.name.clone(),
            "nobody" => "\0".into(),
            _ => String::new(),
        };
        let order = if q.sort == "new" { "i.last_seen DESC" } else { "i.score DESC, i.last_seen DESC" };
        let total: i64 = c.prepare_cached(&format!("SELECT COUNT(*) FROM incidents i WHERE {WHICH}"))?.query_row(params![who.tenant, q.status, part, owner], |r| r.get(0))?;
        let mut st = c.prepare_cached(&format!(
            "SELECT i.id,i.title,i.status,i.score,i.final_score,i.first_seen,i.last_seen,i.rescore_at,i.disposition,
               (SELECT COALESCE(SUM(count),0) FROM alerts WHERE incident_id=i.id),
               (SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE incident_id=i.id),
               (SELECT COUNT(*) FROM actions WHERE incident_id=i.id AND status='pending'),
               (SELECT value FROM incident_entities WHERE incident_id=i.id ORDER BY kind<>'host', kind<>'user', value LIMIT 1),
               (SELECT name FROM owners WHERE incident_id=i.id)
             FROM incidents i WHERE {WHICH} ORDER BY {order}, i.id LIMIT {PAGE} OFFSET ?5",
        ))?;
        let rows: Vec<Value> = st
            .query_map(params![who.tenant, q.status, part, owner, q.offset.max(0)], |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "status": r.get::<_, String>(2)?,
                    "score": r.get::<_, i64>(3)?, "final_score": r.get::<_, i64>(4)?, "first_seen": r.get::<_, i64>(5)?,
                    "last_seen": r.get::<_, i64>(6)?, "review_due": r.get::<_, Option<i64>>(7)?, "disposition": r.get::<_, Option<String>>(8)?,
                    "events": r.get::<_, i64>(9)?, "rules": r.get::<_, i64>(10)?, "pending": r.get::<_, i64>(11)?, "about": r.get::<_, Option<String>>(12)?, "owner": r.get::<_, Option<String>>(13)?}))
            })?
            .collect::<rusqlite::Result<_>>()?;
        // A list that ends somewhere must say so.
        Ok(([("x-total-count", total.to_string())], Json(rows)).into_response())
    })
    .await
}

pub fn js(r: &Row, i: usize) -> rusqlite::Result<Value> {
    Ok(serde_json::from_str(&r.get::<_, String>(i)?).unwrap_or(Value::Null))
}

async fn incident(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    with_reader(&app, move |c, a| match incident_json(c, a, &who, id)? {
        Some(v) => Ok(Json(v).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
    })
    .await
}

/// Heavy reads that people start. A few at a time, so they cannot slow each other
/// down without end, and never all of them for one tenant.
pub(crate) async fn dig<F>(app: &App, tenant: &str, f: F) -> Res
where
    F: FnOnce(&Connection, &App) -> Res + Send + 'static,
{
    dig_for(app, tenant, f).await
}
pub(crate) async fn dig_for<T, F>(app: &App, tenant: &str, f: F) -> std::result::Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce(&Connection, &App) -> std::result::Result<T, Error> + Send + 'static,
{
    let wait = Duration::from_secs(20);
    let Some(lane) = app.lanes.take(format!("dig\0{tenant}"), DIG_SLOTS - 1, wait).await else {
        return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "other searches are still running, try again shortly"));
    };
    apart(app, &app.digs, move |c, a| {
        let _lane = lane;
        f(c, a)
    })
    .await
}
/// With places of its own, so that searches cannot hold it up.
pub(crate) async fn apart<T, F>(app: &App, places: &Arc<Semaphore>, f: F) -> std::result::Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce(&Connection, &App) -> std::result::Result<T, Error> + Send + 'static,
{
    let Ok(Ok(slot)) = tokio::time::timeout(Duration::from_secs(20), places.clone().acquire_owned()).await else {
        return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "others are still at work, try again shortly"));
    };
    with_reader(app, move |c, a| {
        // Kept until the work is done, even if the caller hung up long ago.
        let _slot = slot;
        f(c, a)
    })
    .await
}

async fn investigation(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| match investigate::incident(c, &a.parsers, &who.tenant, id)? {
        Some(case) => Ok(Json(case).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
    })
    .await
}

async fn event(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<String>) -> Res {
    with_reader(&app, move |c, a| match store::events_by_id(c, &a.parsers, &who.tenant, &[id])?.pop() {
        Some(e) => Ok(Json(e).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such event")),
    })
    .await
}

async fn event_investigation(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<String>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| match investigate::event(c, &a.parsers, &who.tenant, &id)? {
        Some(case) => Ok(Json(case).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such event")),
    })
    .await
}

/// Leaving the system with evidence is recorded.
async fn incident_report(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    let (tenant, name) = (who.tenant.clone(), who.name.clone());
    let r = dig(&app, &who.tenant.clone(), move |c, a| {
        let (Some(head), Some(case)) = (incident_json(c, a, &who, id)?, investigate::incident(c, &a.parsers, &who.tenant, id)?) else {
            return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
        };
        let (steps, study) = (plan::build(c, &a.cfg.policy, &who.tenant, id, &case)?, study::latest(c, &who.tenant, id)?);
        let mut r = report::markdown(&head, &case, &steps, &study, now_ms()).into_response();
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/markdown; charset=utf-8"));
        r.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&format!("attachment; filename=\"incident-{id}.md\"")).expect("plain text"));
        Ok(r)
    })
    .await?;
    with_writer(&app, move |c, _| Ok(audit::record(c, &tenant, &name, "incident.exported", json!({"incident": id}))?)).await?;
    Ok(r)
}

#[derive(Deserialize)]
struct SearchQ {
    #[serde(default)]
    q: String,
    from: Option<i64>,
    to: Option<i64>,
    before: Option<i64>,
    limit: Option<usize>,
}
async fn run_search(State(app): State<App>, Extension(who): Extension<Identity>, Query(p): Query<SearchQ>) -> Res {
    let q = search::Query::parse(&p.q).map_err(|e| fail(StatusCode::BAD_REQUEST, &e.to_string()))?;
    dig(&app, &who.tenant.clone(), move |c, a| {
        let to = p.to.unwrap_or_else(now_ms);
        let l = search::Limits { from: p.from.unwrap_or(to - 86_400_000), to, before: p.before, rows: p.limit.unwrap_or(200).clamp(1, 1000), time: Duration::from_secs(5) };
        let found = search::run(c, &a.parsers, &who.tenant, &q, &l)?;
        // One plain sentence for each, so that nobody has to read JSON to find the right one.
        let texts: Vec<String> = found.events.iter().map(|e| investigate::describe(e).1).collect();
        let mut v = serde_json::to_value(found).map_err(anyhow::Error::from)?;
        for (e, t) in v["events"].as_array_mut().into_iter().flatten().zip(texts) {
            e["text"] = t.into();
        }
        Ok(Json(v).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct WordsQ {
    q: String,
    /// The clock of whoever asks, in minutes east of Greenwich.
    #[serde(default)]
    zone: i64,
    /// Let the model do it, which costs tokens.
    #[serde(default)]
    model: bool,
}
/// Turns a question into a search. It is not run here, so that the person sees it.
async fn in_words(State(app): State<App>, Extension(who): Extension<Identity>, Json(p): Json<WordsQ>) -> Res {
    if p.q.chars().count() > words::MOST {
        return Err(fail(StatusCode::BAD_REQUEST, "the question is too long"));
    }
    let (tenant, name, asks, question) = (who.tenant.clone(), who.name.clone(), p.model, p.q.clone());
    let worst = |a: &App| 1_000 + if a.cfg.triage.mode == Mode::Claude { 3_000 } else { 0 };
    let (w, names, left) = dig_for(&app, &who.tenant.clone(), move |c, _| {
        let known = words::Known::find(c, &who.tenant, &p.q)?;
        if p.model && known.partly {
            // A name that was not recognised would leave the house.
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "there was no time to find all names in the question, so the model was not asked"));
        }
        let is = |kind: &str, word: &str| Ok(known.is(kind, word));
        let names = if p.model { words::names(&p.q, &is)? } else { vec![] };
        Ok((words::read(&p.q, now_ms(), p.zone, &is)?, names, triage::spent(c, &who.tenant)?))
    }).await?;
    let can = app.cfg.triage.mode != Mode::Rules && left + worst(&app) <= app.cfg.triage.daily_token_budget;
    if !asks {
        // A question in another language says nothing to us, and everything to a model.
        let mut v = serde_json::to_value(&w).map_err(anyhow::Error::from)?;
        v["model"] = (can && (!w.left.is_empty() || w.q.is_empty())).into();
        return Ok(Json(v).into_response());
    }
    if !can {
        return Err(fail(StatusCode::CONFLICT, "there is no model, or its limit for today is reached"));
    }
    let Ok(one) = app.thinks.clone().try_acquire_owned() else {
        return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "the model is busy with another question, try again shortly"));
    };
    let cfg = app.cfg.clone();
    let got = tokio::task::spawn_blocking(move || {
        let _one = one;
        let m = crate::analyst::open(&cfg.triage).ok_or_else(|| anyhow::anyhow!("there is no model"))?;
        words::by_model(m.as_ref(), &question, &names, now_ms())
    }).await.map_err(|e| anyhow::anyhow!("{e}"))?;
    let (w, a) = got.map_err(|e| { eprintln!("a question could not be translated: {e:#}"); fail(StatusCode::BAD_GATEWAY, "the model gave no answer") })?;
    let tokens = a.in_tokens + a.out_tokens;
    let q = w.q.clone();
    with_writer(&app, move |c, _| {
        words::spend(c, &tenant, tokens, now_ms())?;
        Ok(audit::record(c, &tenant, &name, "question.translated", json!({"search": q, "model": a.model, "tokens": tokens}))?)
    }).await?;
    let mut v = serde_json::to_value(&w).map_err(anyhow::Error::from)?;
    v["tokens"] = tokens.into();
    Ok(Json(v).into_response())
}

async fn host_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, _| {
        let tid = store::tenant_id(c, &who.tenant)?.unwrap_or(-1);
        let rows: Vec<Value> = c
            .prepare_cached(
                "SELECT h.host, (SELECT data FROM inventory WHERE tid=?1 AND host=h.host AND part='system'),
                   (SELECT a.last_seen FROM agents a LEFT JOIN tokens t ON t.tenant=a.tenant AND t.name=a.name WHERE a.tenant=?2 AND a.host=h.host COLLATE NOCASE
                      ORDER BY COALESCE(t.role,'')='agent' AND t.revoked IS NULL DESC, a.last_seen DESC LIMIT 1),
                   (SELECT COUNT(DISTINCT i.id) FROM incident_entities e JOIN incidents i ON i.id=e.incident_id WHERE e.tenant=?2 AND e.kind='host' AND e.value=h.host AND i.status='open')
                 FROM (SELECT host FROM inventory WHERE tid=?1 UNION SELECT LOWER(host) FROM agents WHERE tenant=?2) h ORDER BY 4 DESC, 1 LIMIT 2000")?
            .query_map(params![tid, who.tenant], |r| {
                Ok(json!({"host": r.get::<_, String>(0)?, "system": r.get::<_, Option<String>>(1)?.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
                    "last_seen": r.get::<_, Option<i64>>(2)?, "open_incidents": r.get::<_, i64>(3)?}))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Json(rows).into_response())
    })
    .await
}

/// All that is known about one machine.
async fn host(State(app): State<App>, Extension(who): Extension<Identity>, Path(host): Path<String>) -> Res {
    with_reader(&app, move |c, a| {
        let host = host.to_lowercase();
        let tid = store::tenant_id(c, &who.tenant)?.unwrap_or(-1);
        let mut parts = serde_json::Map::new();
        let mut st = c.prepare_cached("SELECT part,time,data FROM inventory WHERE tid=?1 AND host=?2")?;
        for r in st.query_map(params![tid, host], |r| Ok((r.get::<_, String>(0)?, json!({"time": r.get::<_, i64>(1)?, "data": js(r, 2)?}))))? {
            let (k, v) = r?;
            parts.insert(k, v);
        }
        let incidents: Vec<Value> = c
            .prepare_cached("SELECT i.id,i.title,i.status,i.score,i.last_seen FROM incident_entities e JOIN incidents i ON i.id=e.incident_id
                 WHERE e.tenant=?1 AND e.kind='host' AND e.value=?2 AND i.status<>'merged' ORDER BY i.last_seen DESC LIMIT 50")?
            .query_map(params![who.tenant, host], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "status": r.get::<_, String>(2)?, "score": r.get::<_, i64>(3)?, "last_seen": r.get::<_, i64>(4)?})))?
            .collect::<rusqlite::Result<_>>()?;
        let agents: Vec<Value> = agents::list(c, &who.tenant, &a.fleet, a.cfg.agent_silent_secs, now_ms())?.into_iter().filter(|g| g["host"].as_str().is_some_and(|h| h.eq_ignore_ascii_case(&host))).collect();
        if parts.is_empty() && incidents.is_empty() && agents.is_empty() {
            return Err(fail(StatusCode::NOT_FOUND, "nothing is known about this machine"));
        }
        let (responders, force) = (respond::responders(c, &who.tenant, &host)?, respond::in_force(c, &who.tenant, &host, None)?);
        let weak = vulns::of_host(&a.cfg.data_dir, tid, &host)?;
        Ok(Json(json!({"host": host, "weaknesses": weak, "checks": checks::of_host(c, tid, &host)?, "inventory": parts, "incidents": incidents, "agents": agents, "responders": responders, "in_force": force})).into_response())
    })
    .await
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct WeakQ {
    q: String,
}
/// Software with known weaknesses, on all machines.
async fn weaknesses(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<WeakQ>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| {
        let tid = store::tenant_id(c, &who.tenant)?.unwrap_or(-1);
        let mut all = vulns::overview(&a.cfg.data_dir, tid, &q.q)?;
        all["enabled"] = a.cfg.vulnerabilities.enabled.into();
        Ok(Json(all).into_response())
    })
    .await
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct ThreatQ {
    q: String,
}
/// The threat lists, and whether something stands on one of them.
async fn threat_lists(State(app): State<App>, Query(q): Query<ThreatQ>) -> Res {
    let (lists, all) = (app.stats.threat_lists.lock().unwrap_or_else(|p| p.into_inner()).clone(), app.stats.threats());
    Ok(Json(json!({"lists": lists, "entries": all.len(), "on": all.look_up(q.q.trim())})).into_response())
}
/// The cloud services that are asked for logs.
async fn source_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    let all = app.stats.sources.lock().unwrap_or_else(|p| p.into_inner());
    let own: Vec<_> = all.iter().filter(|((t, _), _)| *t == who.tenant).map(|(_, v)| v.clone()).collect();
    Ok(Json(json!({"sources": own})).into_response())
}
/// How safe the settings of all machines are.
async fn check_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, _| Ok(Json(checks::overview(c, store::tenant_id(c, &who.tenant)?.unwrap_or(-1), now_ms())?).into_response())).await
}
#[derive(Deserialize)]
struct StandardQ {
    standard: String,
}
async fn check_report(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<StandardQ>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| {
        let (tid, now) = (store::tenant_id(c, &who.tenant)?.unwrap_or(-1), now_ms());
        let count = |sql: &str| c.query_row(sql, params![who.tenant, now - 90 * 86_400_000], |r| r.get::<_, i64>(0));
        let weak = vulns::overview(&a.cfg.data_dir, tid, "")?;
        let sum = |k: &str| weak["machines"].as_array().map_or(0, |m| m.iter().filter(|m| m[k].as_i64() > Some(0)).count());
        let facts = [
            format!("Events are kept for {} and what backs an alert for longer.", if a.cfg.retention_days == 0 { "ever".into() } else { format!("{} days", a.cfg.retention_days) }),
            "Every decision and every look at evidence is in a log that shows any later change.".to_string(),
            format!("Agents that reported today: {}.", c.query_row("SELECT COUNT(*) FROM agents WHERE tenant=?1 AND last_seen>?2", params![who.tenant, now - 86_400_000], |r| r.get::<_, i64>(0))?),
            format!("Incidents of the last 90 days that a person reviewed and closed: {}. Open: {}.", count("SELECT COUNT(*) FROM incidents WHERE tenant=?1 AND status='closed' AND created>?2")?, count("SELECT COUNT(*) FROM incidents WHERE tenant=?1 AND status='open' AND ?2=?2")?),
            format!("Machines with software whose weaknesses attackers already use: {}. With critical ones: {}.", sum("used"), sum("critical")),
        ];
        let Some(text) = checks::report(c, tid, &who.tenant, &q.standard, &facts, now)? else { return Err(fail(StatusCode::NOT_FOUND, "there is no such standard here")) };
        Ok(([(header::CONTENT_TYPE, "text/markdown; charset=utf-8")], text).into_response())
    })
    .await
}

/// Alerts, and links to other incidents, that one page shows. The gravest come first.
const MOST_SHOWN: i64 = 200;

pub(crate) fn incident_json(c: &Connection, a: &App, who: &Identity, id: i64) -> std::result::Result<Option<Value>, Error> {
    let head: Option<Value> = c
        .query_row(
            "SELECT title,status,score,score_parts,first_seen,last_seen,rescore_at,disposition,closed_by,note,merged_into FROM incidents WHERE id=?1 AND tenant=?2",
            params![id, who.tenant],
            |r| {
                Ok(json!({"id": id, "title": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "score": r.get::<_, i64>(2)?,
                    "score_parts": js(r, 3)?, "first_seen": r.get::<_, i64>(4)?, "last_seen": r.get::<_, i64>(5)?,
                    "review_due": r.get::<_, Option<i64>>(6)?, "disposition": r.get::<_, Option<String>>(7)?,
                    "closed_by": r.get::<_, Option<String>>(8)?, "note": r.get::<_, Option<String>>(9)?, "merged_into": r.get::<_, Option<i64>>(10)?}))
            },
        )
        .optional()?;
    let Some(mut out) = head else { return Ok(None) };
    let alerts: Vec<Value> = c
        .prepare_cached("SELECT * FROM (SELECT id,rule_id,title,author,level,tags,first_seen,last_seen,count,entities,evidence FROM alerts WHERE incident_id=?1 AND tenant=?2
               ORDER BY CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC LIMIT ?3) ORDER BY first_seen")?
        .query_map(params![id, who.tenant, MOST_SHOWN], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "rule_id": r.get::<_, String>(1)?, "title": r.get::<_, String>(2)?, "author": r.get::<_, String>(3)?,
                "level": r.get::<_, String>(4)?, "tags": js(r, 5)?, "first_seen": r.get::<_, i64>(6)?, "last_seen": r.get::<_, i64>(7)?,
                "count": r.get::<_, i64>(8)?, "entities": js(r, 9)?, "evidence": js(r, 10)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut ids: Vec<String> = alerts.iter().flat_map(|a| a["evidence"].as_array().cloned().unwrap_or_default())
        .filter_map(|v| v.as_str().map(String::from)).collect();
    ids.sort();
    ids.dedup();
    ids.truncate(200);
    out["events"] = json!(store::events_by_id(c, &a.parsers, &who.tenant, &ids)?);
    out["alerts_in_all"] = c.query_row("SELECT COUNT(*) FROM alerts WHERE incident_id=?1", [id], |r| r.get::<_, i64>(0))?.into();
    out["alerts"] = json!(alerts);
    out["seen"] = policy::seen_mark(c, id)?.into();
    out["before"] = json!(crate::precedent::find(c, &who.tenant, id)?);
    out["owner"] = json!(work::owner(c, id)?);
    out["notes"] = work::comments(c, id)?.into();
    out["merged"] = json!(c.prepare_cached("SELECT id FROM incidents WHERE merged_into=?1 AND tenant=?2 ORDER BY id LIMIT 100")?.query_map(params![id, who.tenant], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?);
    out["entities"] = json!(c
        .prepare_cached("SELECT kind,value,linking FROM incident_entities WHERE incident_id=?1 AND tenant=?2 ORDER BY kind,value")?
        .query_map(params![id, who.tenant], |r| Ok(json!({"kind": r.get::<_, String>(0)?, "value": r.get::<_, String>(1)?, "linking": r.get::<_, bool>(2)?})))?
        .collect::<rusqlite::Result<Vec<_>>>()?);
    out["related"] = json!(c
        .prepare_cached("SELECT CASE WHEN a=?1 THEN b ELSE a END, reason FROM related WHERE a=?1 OR b=?1 ORDER BY 1 DESC LIMIT ?2")?
        .query_map([id, MOST_SHOWN], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "reason": r.get::<_, String>(1)?})))?
        .collect::<rusqlite::Result<Vec<_>>>()?);
    out["review"] = c
        .query_row(
            "SELECT mode,model,verdict,problems,brief,in_tokens,out_tokens,ms,created FROM verdicts WHERE incident_id=?1 AND tenant=?2 AND mode<>'rejected' ORDER BY id DESC LIMIT 1",
            params![id, who.tenant],
            |r| {
                let brief = js(r, 4)?;
                Ok(json!({"mode": r.get::<_, String>(0)?, "model": r.get::<_, String>(1)?, "verdict": js(r, 2)?, "problems": js(r, 3)?,
                    "checks": brief["checks"], "evidence": brief["evidence"], "brief_tokens": brief["est_tokens"],
                    "in_tokens": r.get::<_, i64>(5)?, "out_tokens": r.get::<_, i64>(6)?, "ms": r.get::<_, i64>(7)?, "created": r.get::<_, i64>(8)?}))
            },
        )
        .optional()?
        .unwrap_or(Value::Null);
    out["actions"] = json!(c
        .prepare_cached("SELECT id,action,kind,target,impact,CASE WHEN status='pending' AND expires_at<=?3 THEN 'expired' ELSE status END,reason,requested_by,expires_at,approvals,step,by_hand,result,done_at,requested_at,hosts,args,minutes FROM actions WHERE incident_id=?1 AND tenant=?2 ORDER BY id")?
        .query_map(params![id, who.tenant, now_ms()], |r| {
            // What an approval of this very request would order, whatever the plan says by now.
            let ask = policy::Ask { hosts: serde_json::from_value(js(r, 15)?).unwrap_or_default(), args: js(r, 16)?, minutes: r.get(17)?, ..Default::default() };
            Ok(json!({"details": ask.details(), "id": r.get::<_, i64>(0)?, "action": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?, "target": r.get::<_, String>(3)?,
                "impact": r.get::<_, String>(4)?, "status": r.get::<_, String>(5)?, "reason": r.get::<_, String>(6)?,
                "requested_by": r.get::<_, String>(7)?, "expires_at": r.get::<_, i64>(8)?, "approvals": js(r, 9)?, "step": r.get::<_, String>(10)?,
                "by_hand": r.get::<_, bool>(11)?, "result": r.get::<_, Option<String>>(12)?, "done_at": r.get::<_, Option<i64>>(13)?, "requested_at": r.get::<_, i64>(14)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?);
    for a in out["actions"].as_array_mut().into_iter().flatten() {
        a["orders"] = respond::orders_of(c, a["id"].as_i64().unwrap_or(0))?.into();
    }
    out["exhibits"] = json!(c
        .prepare_cached("SELECT id,host,kind,name,sha256,size,received,agent,clues,summary FROM evidence_of WHERE incident_id=?1 AND tenant=?2 ORDER BY id")?
        .query_map(params![id, who.tenant], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "host": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?, "name": r.get::<_, String>(3)?, "sha256": r.get::<_, String>(4)?,
                "size": r.get::<_, i64>(5)?, "received": r.get::<_, i64>(6)?, "agent": r.get::<_, String>(7)?, "clues": js(r, 8)?, "summary": js(r, 9)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?);
    Ok(Some(out))
}

pub(crate) fn answer(o: Outcome) -> Res {
    match o {
        Outcome::Done(m) => Ok(Json(json!({"result": m})).into_response()),
        // Returned as Ok so the audit entry for a refusal is still committed.
        Outcome::Refused(m) => Ok(fail(StatusCode::CONFLICT, &m).into_response()),
        Outcome::NotFound => Err(fail(StatusCode::NOT_FOUND, "not found")),
    }
}

#[derive(Deserialize)]
struct ActionReq {
    action: String,
    kind: String,
    target: String,
    #[serde(default)]
    reason: String,
}
async fn request_action(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<ActionReq>) -> Res {
    with_writer(&app, move |c, a| {
        let target = Entity::new(&q.kind, &q.target);
        let reason: String = q.reason.chars().take(500).collect();
        // The rest of the measures need facts that only the plan has.
        if !policy::MEASURES.iter().any(|m| m.model && m.name == q.action) {
            return answer(Outcome::Refused("ask for this through a step of the response plan".into()));
        }
        answer(policy::request(c, &a.cfg.policy, &who.tenant, id, &q.action, &target, &reason, &who.name)?)
    })
    .await
}

#[derive(Deserialize)]
struct NoteReq {
    #[serde(default)]
    note: String,
}
async fn decide(State(app): State<App>, Extension(who): Extension<Identity>, Path((id, decision)): Path<(i64, String)>, Json(q): Json<NoteReq>) -> Res {
    let r = with_writer(&app, move |c, a| {
        let note: String = q.note.chars().take(500).collect();
        answer(match decision.as_str() {
            "approve" | "deny" => policy::decide(c, &a.cfg.policy, &who, id, decision == "approve", &note)?,
            "undo" => respond::undo(c, &a.cfg.policy, &who, id)?,
            "withdraw" => respond::withdraw(c, &who, id, &note)?,
            "done" | "failed" => respond::by_hand(c, &who, id, decision == "done", &note)?,
            _ => Outcome::NotFound,
        })
    })
    .await;
    ring(&app).await?;
    r
}

/// Lets waiting agents know at once, instead of at the next look.
async fn ring(app: &App) -> std::result::Result<(), Error> {
    with_reader(app, |c, a| Ok(a.desk.refresh(c)?)).await
}

/// The response plan, what is in force, and the explanation of the incident.
async fn response(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| {
        let Some(case) = investigate::incident(c, &a.parsers, &who.tenant, id)? else { return Err(fail(StatusCode::NOT_FOUND, "no such incident")) };
        Ok(Json(json!({"steps": plan::build(c, &a.cfg.policy, &who.tenant, id, &case)?, "in_force": respond::in_force(c, &who.tenant, "", Some(id))?, "study": study::latest(c, &who.tenant, id)?,
            "responders": respond::responders(c, &who.tenant, "")?.into_iter().filter(|r| case_names(c, &who.tenant, id, r["host"].as_str().unwrap_or(""))).collect::<Vec<_>>()})).into_response())
    })
    .await
}
fn case_names(c: &Connection, tenant: &str, incident: i64, host: &str) -> bool {
    c.prepare_cached("SELECT 1 FROM incident_entities WHERE incident_id=?1 AND tenant=?2 AND kind='host' AND value=?3").and_then(|mut s| s.exists(params![incident, tenant, host])).unwrap_or(false)
}

#[derive(Deserialize)]
struct StepReq {
    key: String,
    /// request, approve, done, skip or open
    #[serde(rename = "do")]
    what: String,
    #[serde(default)]
    note: String,
    /// The mark of the step as it was shown. Needed for everything that changes a machine.
    #[serde(default)]
    mark: String,
}
async fn step(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<StepReq>) -> Res {
    // Investigated first, so that the one connection that writes is held only briefly.
    let tenant = who.tenant.clone();
    let case = apart(&app, &app.decides, move |c, a| investigate::incident(c, &a.parsers, &tenant, id)?.ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such incident"))).await?;
    let r = with_writer(&app, move |c, a| {
        let note: String = q.note.chars().take(500).collect();
        answer(plan::act(c, &a.cfg.policy, &who, id, &case, &q.key, &q.what, &note, &q.mark)?)
    })
    .await;
    ring(&app).await?;
    r
}

async fn ask_study(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    with_writer(&app, move |c, _| {
        let known: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2)", params![id, who.tenant], |r| r.get(0))?;
        if !known {
            return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
        }
        let new = study::want(c, &who.tenant, id, &who.name)?;
        answer(Outcome::Done(if new { "asked for".into() } else { "one is on its way already".into() }))
    })
    .await
}

/// An agent asks for orders and reports what came of earlier ones. The answer comes
/// as soon as there is one, or empty after a while.
async fn orders(State(app): State<App>, Extension(who): Extension<Identity>, Json(b): Json<respond::Asking>) -> Res {
    let host = respond::clean(&b.host, 255);
    if host.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "the request names no host"));
    }
    speaks_for(&app, &who, &host)?;
    let key = respond::key(&who, &host);
    app.desk.note(&key, &b, now_ms());
    if !b.results.is_empty() {
        let k = key.clone();
        with_writer(&app, move |c, _| Ok(respond::record(c, &k, &b.results)?)).await?;
        ring(&app).await?;
    }
    let mut bell = app.desk.listen();
    let until = tokio::time::Instant::now() + app.ask_time;
    loop {
        // Marked as heard first, so that a ring during the look is not missed.
        bell.borrow_and_update();
        if app.desk.has(&key) {
            let k = key.clone();
            let list = with_reader(&app, move |c, a| Ok(respond::waiting(c, &k, &a.yara)?)).await?;
            if !list.is_empty() {
                // An order that the next server might not know of must not be carried out.
                crate::cluster::confirmed().await.map_err(|e| fail(StatusCode::SERVICE_UNAVAILABLE, &e))?;
                return Ok(Json(json!({"ok": true, "orders": list})).into_response());
            }
        }
        if !matches!(tokio::time::timeout_at(until, bell.changed()).await, Ok(Ok(()))) {
            return Ok(Json(json!({"ok": true, "orders": []})).into_response());
        }
    }
}

#[derive(Deserialize)]
struct CloseReq {
    disposition: String,
    #[serde(default)]
    note: String,
    /// Which alerts the incident had when it was read.
    #[serde(default)]
    seen: String,
}
async fn close(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<CloseReq>) -> Res {
    let r = with_writer(&app, move |c, a| {
        let note: String = q.note.chars().take(2000).collect();
        answer(policy::close(c, &a.cfg.policy, &who, id, &q.disposition, &note, &q.seen)?)
    })
    .await;
    ring(&app).await?;
    r
}
async fn reopen(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<NoteReq>) -> Res {
    with_writer(&app, move |c, _| answer(policy::reopen(c, &who, id, &q.note.chars().take(2000).collect::<String>())?)).await
}

#[derive(Deserialize)]
struct EventQ {
    host: Option<String>,
    ip: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<i64>,
}
async fn events(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<EventQ>) -> Res {
    with_reader(&app, move |c, a| {
        let Some(tid) = store::tenant_id(c, &who.tenant)? else { return Ok(Json(json!([])).into_response()) };
        let to = q.to.unwrap_or_else(now_ms);
        let from = q.from.unwrap_or(to - 86_400_000);
        let limit = q.limit.unwrap_or(100).clamp(1, 1000);
        let host = q.host.map(|h| h.to_lowercase());
        // Each branch reads one index in time order and stops at the limit.
        let part = |cond: &str| format!("SELECT * FROM (SELECT block,idx,time FROM events WHERE tid=?1 AND time BETWEEN ?2 AND ?3 AND {cond} ORDER BY time DESC LIMIT ?6)");
        let sql = match (&host, &q.ip) {
            (None, None) => part("?4 IS NULL AND ?5 IS NULL"),
            (Some(_), None) => part("host=?4 AND ?5 IS NULL"),
            (Some(_), Some(_)) => part("host=?4 AND (src_ip=?5 OR dst_ip=?5)"),
            (None, Some(_)) => format!("{} UNION {}", part("?4 IS NULL AND src_ip=?5"), part("?4 IS NULL AND dst_ip=?5")),
        };
        let ids: Vec<String> = c
            .prepare_cached(&format!("SELECT block,idx FROM ({sql}) ORDER BY time DESC LIMIT ?6"))?
            .query_map(params![tid, from, to, host, q.ip, limit], |r| Ok(format!("{}-{}", r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut rows = store::events_by_id(c, &a.parsers, &who.tenant, &ids)?;
        rows.reverse();
        Ok(Json(rows).into_response())
    })
    .await
}

/// Tells the server an agent is alive and how it is doing.
async fn heartbeat(State(app): State<App>, Extension(who): Extension<Identity>, Json(b): Json<Heartbeat>) -> Res {
    if respond::clean(&b.host, 255).is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "the heartbeat names no host"));
    }
    speaks_for(&app, &who, &b.host)?;
    let news = (b.central && !b.probe && !b.stopping).then(|| app.fleet.news(&who.tenant, &b.host, &b.settings, |t| app.stats.trouble(t))).flatten();
    app.board.note(&who, b, now_ms()).map_err(|e| fail(StatusCode::TOO_MANY_REQUESTS, &e.to_string()))?;
    let mut out = json!({"ok": true});
    if let Some(n) = news {
        out["settings"] = n;
    }
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
struct Join {
    key: String,
    host: String,
}
/// A machine that has no token yet brings a join key. Anybody can ask, so a wrong key counts
/// like a wrong token.
async fn join(State(app): State<App>, ConnectInfo(from): ConnectInfo<SocketAddr>, Json(j): Json<Join>) -> Res {
    let ip = from.ip().to_canonical();
    match with_writer(&app, move |c, _| Ok(fleet::join(c, &j.key, &j.host, &ip.to_string())?)).await? {
        Joined::Token(t) => Ok(Json(json!({"ok": true, "token": t})).into_response()),
        Joined::BadKey => Err(app.refuse(ip).await),
        Joined::No(why) => Err(fail(StatusCode::CONFLICT, &why)),
    }
}
#[derive(Deserialize)]
struct JoinKey {
    hours: i64,
    machines: i64,
}
async fn join_key(State(app): State<App>, Extension(who): Extension<Identity>, Json(k): Json<JoinKey>) -> Res {
    approver(&who)?;
    let key = with_writer(&app, move |c, _| fleet::join_key(c, &who.tenant, &who.name, k.hours, k.machines).map_err(|e| fail(StatusCode::BAD_REQUEST, &e.to_string()))).await?;
    Ok(Json(json!({"key": key})).into_response())
}
async fn end_join_keys(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    approver(&who)?;
    let n = with_writer(&app, move |c, _| Ok(fleet::end_join_keys(c, &who.tenant, &who.name)?)).await?;
    Ok(Json(json!({"ended": n})).into_response())
}
fn approver(who: &Identity) -> std::result::Result<(), Error> {
    if who.role == Role::Approver { Ok(()) } else { Err(fail(StatusCode::FORBIDDEN, "only an approver can do this")) }
}

async fn give(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<GiveReq>) -> Res {
    with_writer(&app, move |c, _| answer(work::give(c, &who, id, q.name.trim())?)).await
}
#[derive(Deserialize)]
struct GiveReq {
    /// Empty = nobody.
    name: String,
}
async fn add_note(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Json(q): Json<NoteReq>) -> Res {
    with_writer(&app, move |c, _| answer(work::comment(c, &who, id, &q.note)?)).await
}
async fn people_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, _| Ok(Json(work::people(c, &who.tenant, now_ms())?).into_response())).await
}
async fn chart_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, _| Ok(Json(charts::list(c, &who.tenant)?).into_response())).await
}
async fn add_chart(State(app): State<App>, Extension(who): Extension<Identity>, Json(q): Json<charts::Ask>) -> Res {
    with_writer(&app, move |c, _| answer(charts::add(c, &who, &q)?)).await
}
async fn remove_chart(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    with_writer(&app, move |c, _| answer(charts::remove(c, &who, id)?)).await
}
async fn chart(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| {
        let n = charts::numbers(c, &a.parsers, &a.charts, &who.tenant, id, Duration::from_secs(3), now_ms())?;
        Ok(Json(n.ok_or_else(|| fail(StatusCode::NOT_FOUND, "not found"))?).into_response())
    })
    .await
}
async fn exception_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, _| Ok(Json(work::exceptions(c, &who.tenant, now_ms())?).into_response())).await
}
async fn except(State(app): State<App>, Extension(who): Extension<Identity>, Json(q): Json<work::Ask>) -> Res {
    if !q.only_try {
        approver(&who)?;
    }
    let (by, only_try) = (who.clone(), q.only_try);
    let plan = with_reader(&app, move |c, a| {
        let known = a.stats.known.read().unwrap_or_else(|p| p.into_inner()).clone();
        Ok(work::plan(c, &a.parsers, &known.groups, &by, &q)?)
    })
    .await?;
    match plan {
        Err(why) => Err(fail(StatusCode::BAD_REQUEST, &why)),
        Ok(p) if only_try => answer(Outcome::Done(p.says)),
        Ok(p) => with_writer(&app, move |c, _| answer(work::except(c, &who, &p)?)).await,
    }
}
async fn end_exception(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    approver(&who)?;
    with_writer(&app, move |c, _| answer(work::end_exception(c, &who, id)?)).await
}
#[derive(Deserialize)]
struct DaysQ {
    days: Option<i64>,
}
async fn see_overview(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<DaysQ>) -> Res {
    dig(&app, &who.tenant.clone(), move |c, a| {
        let known = a.stats.known.read().unwrap_or_else(|p| p.into_inner()).clone();
        Ok(Json(overview::page(c, &known.tags, &who.tenant, q.days.unwrap_or(30).clamp(7, 90))?).into_response())
    })
    .await
}
/// Firewalls send a name and a password (RFC 7617). The password is the token.
async fn password(mut req: Request, next: Next) -> Response {
    let token = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v.trim()).ok()).and_then(|v| String::from_utf8(v).ok())
        .and_then(|v| HeaderValue::from_str(&format!("Bearer {}", v.split_once(':')?.1)).ok());
    if let Some(t) = token {
        req.headers_mut().insert(header::AUTHORIZATION, t);
    }
    let mut r = next.run(req).await;
    if r.status() == StatusCode::UNAUTHORIZED {
        // Many send the password only when they are asked for it.
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"lists\""));
    }
    r
}
async fn block_list(State(app): State<App>, Extension(who): Extension<Identity>, Path(what): Path<String>) -> Res {
    let (tenant, kind) = (who.tenant.clone(), what.clone());
    let found = with_reader(&app, move |c, a| Ok(crate::reach::list(c, &a.cfg.policy, &tenant, kind.trim_end_matches(".txt"), now_ms())?)).await?;
    let Some((text, taken)) = found else { return Err(fail(StatusCode::NOT_FOUND, "no such list. There are addresses, addresses4, addresses6 and domains, if 'reach.block_list' is on")) };
    // Only a firewall that has it can stop anything. A person who looks at it cannot.
    if who.role == Role::Firewall && !taken.is_empty() {
        with_writer(&app, move |c, _| Ok(crate::reach::taken(c, &who, &taken)?)).await?;
    }
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response())
}
async fn reach_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, a| Ok(Json(crate::reach::overview(c, &a.cfg, &a.stats, &who.tenant, now_ms())?).into_response())).await
}

async fn metrics(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, a| Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], overview::metrics(c, a, &who.tenant)?).into_response())).await
}

async fn agent_list(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, a| Ok(Json(agents::list(c, &who.tenant, &a.fleet, a.cfg.agent_silent_secs, now_ms())?).into_response())).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AuditQ {
    /// Only entries older than this number.
    before: Option<i64>,
    /// Part of the actor, of what was done, or of the details.
    q: String,
}
async fn audit_log(State(app): State<App>, Extension(who): Extension<Identity>, Query(q): Query<AuditQ>) -> Res {
    with_reader(&app, move |c, _| {
        let rows: Vec<Value> = c
            .prepare_cached("SELECT seq,time,actor,what,detail,hash FROM audit WHERE tenant=?1 AND seq<?2 AND (?3='' OR INSTR(LOWER(actor||' '||what||' '||detail),?3)>0) ORDER BY seq DESC LIMIT 200")?
            .query_map(params![who.tenant, q.before.unwrap_or(i64::MAX), q.q.trim().to_lowercase()], |r| {
                Ok(json!({"seq": r.get::<_, i64>(0)?, "time": r.get::<_, i64>(1)?, "actor": r.get::<_, String>(2)?,
                    "what": r.get::<_, String>(3)?, "detail": js(r, 4)?, "hash": r.get::<_, String>(5)?}))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Json(rows).into_response())
    })
    .await
}
