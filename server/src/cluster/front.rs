//! What people and agents see. Every node takes every request. One that does not lead passes it
//! on, so nobody has to know who leads, and a load balancer may choose any node.
use super::core::Key;
use super::db::{give, COPY};
use super::{evidence, Here};
use crate::api;
use crate::wal::{Batch, MAX_RECORD};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use http_body_util::{BodyExt, Limited};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};

/// What only nodes may ask each other begins with this.
const INSIDE: &str = "/-/";
pub const APPEND: &str = "/-/append";
/// Whom another node asks for. Only believed on the lines between the nodes.
const ASKS_FOR: HeaderName = HeaderName::from_static("x-nabasiem-for");
/// The leader says so when an answer only shows that it does not lead any more. `untouched`: it
/// did nothing with the request. `unsure`: it began.
const LOST: HeaderName = HeaderName::from_static("x-nabasiem-lost");
/// Bodies up to this size are kept until the answer is there, to send them once more if the
/// leader falls. In KB, and so much for all together. Others are only passed through.
const KEEP: usize = 4096;
const KEEP_ALL: usize = 64 << 10;
/// Requests wait this long for a leader, so that a change of the leader is only a pause.
const PATIENCE: Duration = Duration::from_secs(8);
/// No more than this many do. Whoever only waits for the answer of a leader does not count.
const WAITING: usize = if cfg!(debug_assertions) { 50 } else { 2000 };
/// Nobody may take longer than this to send a small body.
const SLOW: Duration = Duration::from_secs(60);
/// Largest body of names of pieces, enough for a database of 1 TB.
const MAX_NAMES: usize = 256 << 20;

pub struct Front {
    pub here: Arc<Here>,
    /// The whole program, once this node leads.
    pub app: RwLock<Option<Router>>,
    /// What this node can answer from its copy of the database, once that makes sense.
    pub reads: RwLock<Option<Router>>,
    waits: Semaphore,
    room: Arc<Semaphore>,
}

/// What it takes to send a request once more.
struct Kept {
    parts: Parts,
    body: Bytes,
    /// Nothing happens twice if it is done twice.
    harmless: bool,
    _room: OwnedSemaphorePermit,
}
impl Kept {
    fn again(&self) -> Request {
        Request::from_parts(self.parts.clone(), Body::from(self.body.clone()))
    }
}

/// Belongs to one connection and not to the request.
const HOP: [HeaderName; 6] = [header::CONNECTION, header::TE, header::TRAILER, header::TRANSFER_ENCODING, header::UPGRADE, HeaderName::from_static("keep-alive")];

fn later(why: &str) -> Response {
    let mut r = (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error": why}))).into_response();
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    r
}
fn lost(mut r: Response, how: &'static str) -> Response {
    r.headers_mut().insert(LOST, HeaderValue::from_static(how));
    r
}
fn without_hops(h: &mut HeaderMap) {
    HOP.iter().for_each(|k| drop(h.remove(k)));
}

impl Front {
    pub fn new(here: Arc<Here>) -> Arc<Self> {
        Arc::new(Self { here, app: Default::default(), reads: Default::default(), waits: Semaphore::new(WAITING), room: Arc::new(Semaphore::new(KEEP_ALL)) })
    }
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new().fallback(from_outside).with_state(self.clone())
    }
    fn app(&self) -> Option<Router> {
        // Without its majority, a leader may show things that are not true any more.
        self.here.node.in_office().then(|| self.app.read().unwrap_or_else(|p| p.into_inner()).clone()).flatten()
    }

    async fn serve(&self, from: SocketAddr, mut req: Request) -> Response {
        let until = Instant::now() + PATIENCE;
        let mut view = self.here.node.view.clone();
        let mut kept: Option<Kept> = None;
        if self.app().is_none() {
            match self.read_here(req).await {
                Ok(r) => return r,
                Err(back) => req = back,
            }
        }
        loop {
            if let Some(app) = self.app() {
                return run(app, req).await;
            }
            let leader = view.borrow_and_update().leader.filter(|l| l.key != self.here.node.me.id.key);
            if let Some(l) = leader {
                if kept.is_none() {
                    (req, kept) = match self.keep(req).await {
                        Ok(k) => k,
                        Err(r) => return r,
                    };
                }
                match self.pass_on(l.key, from, kept.is_some() && api::for_senders(req.uri().path()), req).await {
                    Ok(mut r) => {
                        let lost = r.headers_mut().remove(LOST);
                        match kept.as_ref().filter(|k| lost.is_some_and(|l| l == "untouched" || k.harmless) && Instant::now() < until) {
                            Some(k) => req = k.again(),
                            None => return r,
                        }
                    }
                    Err((e, None)) => match kept.as_ref().filter(|k| k.harmless && Instant::now() < until) {
                        Some(k) => req = k.again(),
                        None => {
                            eprintln!("A request was lost on its way to the leader: {e:#}");
                            return later("the leading server was lost, and nobody knows whether this was done");
                        }
                    },
                    Err((_, Some(back))) => req = back,
                }
            }
            if Instant::now() >= until {
                return later("no server leads the cluster at present");
            }
            let Ok(_wait) = self.waits.try_acquire() else { return later("too many requests wait for the cluster") };
            // Something changes, or the leader has everything it needs to begin.
            let _ = timeout_at(until.min(Instant::now() + Duration::from_millis(50)), view.changed()).await;
        }
    }
    /// Answers a question about events from the copy of this node. Only a good answer counts, and
    /// everything else is asked again where the leader is.
    async fn read_here(&self, req: Request) -> Result<Response, Request> {
        let reads = self.reads.read().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(reads) = reads.filter(|_| req.method() == Method::GET && api::only_reads(req.uri().path()) && self.here.is_fresh()) else { return Err(req) };
        let (parts, body) = req.into_parts();
        let r = run(reads, Request::from_parts(parts.clone(), Body::empty())).await;
        if r.status() == StatusCode::OK { Ok(r) } else { Err(Request::from_parts(parts, body)) }
    }
    /// Keeps a request, if it is small enough and there is room.
    async fn keep(&self, req: Request) -> Result<(Request, Option<Kept>), Response> {
        let long = hyper::body::Body::size_hint(req.body()).exact().filter(|n| *n <= (KEEP as u64) << 10);
        let Some(room) = long.and_then(|n| self.room.clone().try_acquire_many_owned(n.div_ceil(1024) as u32).ok()) else { return Ok((req, None)) };
        let (parts, body) = req.into_parts();
        let body = tokio::time::timeout(SLOW, body.collect()).await.map_err(|_| StatusCode::REQUEST_TIMEOUT.into_response())?.map_err(|_| StatusCode::BAD_REQUEST.into_response())?.to_bytes();
        // A batch with a name is only taken in once.
        let harmless = matches!(parts.method, Method::GET | Method::HEAD) || parts.uri.path() == "/v1/ingest" && parts.headers.contains_key("x-batch-id");
        let k = Kept { parts, body, harmless, _room: room };
        Ok((k.again(), Some(k)))
    }
    async fn pass_on(&self, to: Key, from: SocketAddr, small: bool, req: Request) -> Result<Response, (anyhow::Error, Option<Request>)> {
        let (mut parts, body) = req.into_parts();
        without_hops(&mut parts.headers);
        parts.headers.insert(ASKS_FOR, HeaderValue::from_str(&from.to_string()).expect("an address is plain text"));
        if let Some(a) = parts.uri.authority() {
            // HTTP/2 has no such header.
            if let Ok(v) = HeaderValue::from_str(a.as_str()) {
                parts.headers.entry(header::HOST).or_insert(v);
            }
        }
        parts.uri = parts.uri.path_and_query().map_or(Uri::from_static("/"), |p| Uri::from(p.clone()));
        (parts.version, parts.extensions) = (axum::http::Version::HTTP_11, Default::default());
        let mut r = self.here.ask_leader(to, small, Request::from_parts(parts, body)).await?;
        without_hops(r.headers_mut());
        Ok(r.map(Body::new))
    }

    /// Answers another node. Its key was checked before.
    pub async fn from_node(self: Arc<Self>, req: hyper::Request<hyper::body::Incoming>) -> Response {
        let mut req = req.map(Body::new);
        // Passed on for somebody outside: this may reach what everybody can reach, and never what
        // is meant for nodes, whatever path it asks for.
        if let Some(from) = req.headers_mut().remove(ASKS_FOR) {
            let Some(from) = from.to_str().ok().and_then(|v| v.parse::<SocketAddr>().ok()) else { return StatusCode::BAD_REQUEST.into_response() };
            let Some(app) = self.app() else { return lost(later("this server does not lead any more"), "untouched") };
            req.extensions_mut().insert(ConnectInfo(from));
            let r = run(app, req).await;
            return if r.status() == StatusCode::SERVICE_UNAVAILABLE && !self.here.node.in_office() { lost(r, "unsure") } else { r };
        }
        match req.uri().path() {
            APPEND => match collect(req, MAX_RECORD + (1 << 20)).await {
                Some(b) if whole(&b) => match self.here.append(b.to_vec()).await {
                    Ok(()) => StatusCode::OK.into_response(),
                    Err(e) => later(&e),
                },
                _ => StatusCode::BAD_REQUEST.into_response(),
            },
            COPY if !self.here.node.in_office() => later("this node does not lead"),
            COPY => match collect(req, MAX_NAMES).await {
                Some(b) => give(self.here.data.clone(), self.here.node.clone(), self.here.label.clone(), self.here.needs.clone(), b).into_response(),
                None => StatusCode::BAD_REQUEST.into_response(),
            },
            p if p.starts_with(evidence::FILE) => evidence::answer(&self.here, req).await,
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

async fn from_outside(State(f): State<Arc<Front>>, ConnectInfo(from): ConnectInfo<SocketAddr>, mut req: Request) -> Response {
    if req.uri().path().starts_with(INSIDE) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Anybody can write anything into a header.
    req.headers_mut().remove(ASKS_FOR);
    f.serve(from, req).await
}
async fn run(app: Router, req: Request) -> Response {
    use tower_service::Service;
    app.clone().call(req).await.into_response()
}
async fn collect(req: Request, most: usize) -> Option<Bytes> {
    Some(Limited::new(req.into_body(), most).collect().await.ok()?.to_bytes())
}
/// Whether these are whole records with events and nothing else.
fn whole(mut b: &[u8]) -> bool {
    while let Some((head, rest)) = b.split_first_chunk::<8>() {
        let long = u32::from_le_bytes(head[..4].try_into().expect("4")) as usize;
        let Some((one, rest)) = rest.split_at_checked(long) else { return false };
        if crc32fast::hash(one).to_le_bytes() != head[4..] || serde_json::from_slice::<Batch>(one).is_err() {
            return false;
        }
        b = rest;
    }
    b.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::record;

    #[test]
    fn only_whole_batches_come_in_from_another_node() {
        let good = record(br#"{"tenant":"t","batch_id":"1","received":0,"sender":"s","lines":["x"]}"#);
        assert!(whole(&[&good[..], &good].concat()));
        assert!(!whole(&good[..good.len() - 1]) && !whole(&good[1..]));
        // Pages of the database, or the head of a part, would be very different things.
        assert!(!whole(&record(b"Pages\x01....")) && !whole(&record(b"H{}")) && !whole(&record(b"{}")));
    }
}
