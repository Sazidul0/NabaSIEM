//! What the forensic module answers over the network: agents hand in evidence, people
//! look at it, follow it in one line of time, and take it along as a signed package.
use super::{bundle, deep, timeline, MAX_READ};
use crate::api::{answer, apart, busy, dig, dig_for, fail, incident_json, speaks_for, with_reader, with_writer, App, Error, Res};
use crate::forensics::Clue;
use crate::model::{now_ms, Level};
use crate::policy::Outcome;
use crate::store::Identity;
use crate::{audit, investigate, plan, report, respond, study};
use anyhow::Context;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use http_body_util::BodyExt;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

/// Packed size of anything an agent hands in.
const MAX_EVIDENCE: usize = 1 << 30;
/// An agent that sends nothing for this long has gone.
/// Checking the fingerprint of one piece.
const SLOW: Duration = Duration::from_secs(240);
const SILENCE: Duration = Duration::from_secs(60);
/// Lines of an examination or a timeline in one answer.
const PAGE: usize = 1000;

pub fn people() -> Router<App> {
    Router::new()
        .route("/api/exhibits/{id}", get(exhibit))
        .route("/api/exhibits/{id}/file", get(exhibit_file))
        .route("/api/incidents/{id}/timeline", get(line_of_time))
        .route("/api/incidents/{id}/package", get(package))
}
pub fn senders() -> Router<App> {
    Router::new().route("/v1/evidence", post(evidence).layer(DefaultBodyLimit::disable()))
}

fn shelf(a: &App) -> PathBuf {
    shelf_of(&a.cfg.data_dir)
}
fn shelf_of(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("evidence")
}

struct Exhibit {
    kind: String,
    name: String,
    sha: String,
    clues: Value,
    summary: Value,
}
fn one(c: &Connection, tenant: &str, id: i64) -> std::result::Result<Exhibit, Error> {
    c.query_row("SELECT kind,name,sha256,clues,summary FROM exhibits WHERE id=?1 AND tenant=?2", params![id, tenant], |r| {
        Ok(Exhibit { kind: r.get(0)?, name: r.get(1)?, sha: r.get(2)?, clues: crate::api::js(r, 3)?, summary: crate::api::js(r, 4)? })
    })
    .optional()?
    .ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such evidence"))
}
fn still_there(x: &Exhibit) -> std::result::Result<(), Error> {
    if x.summary["removed"].is_i64() { Err(fail(StatusCode::GONE, "this evidence was deleted when its time was up")) } else { Ok(()) }
}

/// Reads something from the shelf and proves that it is still what the agent sent.
fn read_all(a: &App, sha: &str) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    super::unpack(&shelf(a).join(format!("{sha}.zst")))?.take(MAX_READ).read_to_end(&mut out)?;
    anyhow::ensure!(hex::encode(Sha256::digest(&out)) == sha, "the evidence {sha} is no longer what the agent sent");
    Ok(out)
}

#[derive(Deserialize)]
struct Look {
    /// For an examination: only this part, only lines with these words, from this line on.
    #[serde(default)]
    part: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    offset: usize,
}
/// What an agent handed in: where it came from and what it says.
async fn exhibit(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Query(l): Query<Look>) -> Res {
    let (me, first) = (who.clone(), l.part.is_empty() && l.q.is_empty() && l.offset == 0);
    let r = dig(&app, &who.tenant.clone(), move |c, a| {
        let x = one(c, &who.tenant, id)?;
        let mut out = json!({"id": id, "kind": x.kind, "name": x.name, "sha256": x.sha, "clues": x.clues, "summary": x.summary, "contents": null});
        if x.kind == "snapshot" || x.kind == "examination" {
            still_there(&x)?;
            let data = read_all(a, &x.sha)?;
            if x.kind == "snapshot" {
                out["contents"] = super::json(&data)?;
            } else {
                let words: Vec<String> = l.q.to_lowercase().split_whitespace().map(String::from).collect();
                let (mut rows, mut n) = (Vec::new(), 0);
                deep::rows(&data[..], &mut |v, raw| {
                    let Some(part) = v["in"].as_str().filter(|p| l.part.is_empty() || *p == l.part) else { return };
                    if !words.is_empty() {
                        let t = raw.to_lowercase();
                        if !words.iter().all(|w| t.contains(w)) {
                            return;
                        }
                    }
                    if n >= l.offset && rows.len() < PAGE {
                        let mut v = v.clone();
                        if !l.part.is_empty() {
                            v.as_object_mut().map(|o| o.remove("in"));
                        } else {
                            v["in"] = part.into();
                        }
                        rows.push(v);
                    }
                    n += 1;
                })?;
                out["contents"] = json!({"rows": rows, "total": n, "offset": l.offset});
            }
        }
        Ok(Json(out).into_response())
    })
    .await?;
    if first {
        crate::api::note(&app, &me, "evidence.opened", json!({"exhibit": id})).await;
    }
    Ok(r)
}

fn attachment(body: Body, kind: &'static str, name: &str) -> Response {
    let mut r = body.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    r.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")).expect("plain text"));
    r
}
/// Sends a file in pieces, so that its size costs no memory.
fn stream(f: File) -> Body {
    Body::from_stream(tokio_util::io::ReaderStream::with_capacity(tokio::fs::File::from_std(f), 64 * 1024))
}
async fn note(app: &App, who: Identity, what: &'static str, detail: Value) -> std::result::Result<(), Error> {
    with_writer(app, move |c, _| Ok(audit::record(c, &who.tenant, &who.name, what, detail)?)).await
}

/// Hands out a piece of evidence as it is kept, packed, so that no virus scanner or
/// curious double click acts on it. That it left is recorded.
async fn exhibit_file(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    let tenant = who.tenant.clone();
    let (sha, f) = dig_for(&app, &who.tenant.clone(), move |c, a| {
        let x = one(c, &tenant, id)?;
        still_there(&x)?;
        let f = File::open(shelf(a).join(format!("{}.zst", x.sha)))?;
        Ok((x.sha, f))
    })
    .await?;
    note(&app, who, "evidence.exported", json!({"exhibit": id, "sha256": sha})).await?;
    Ok(attachment(stream(f), "application/zstd", &format!("{sha}.zst")))
}

#[derive(Deserialize)]
struct Span {
    #[serde(flatten)]
    filter: Words,
    #[serde(default)]
    offset: usize,
    /// Empty for the console, or jsonl or csv to take along.
    #[serde(default)]
    format: String,
}
/// Everything arrives as text in an address, so numbers are read here.
#[derive(Deserialize)]
struct Words {
    from: Option<String>,
    to: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    q: String,
}
async fn line_of_time(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>, Query(s): Query<Span>) -> Res {
    let when = |t: &Option<String>| t.as_ref().filter(|t| !t.is_empty()).map(|t| t.parse::<i64>().map_err(|_| fail(StatusCode::BAD_REQUEST, "times are given in milliseconds since 1970"))).transpose();
    let f = timeline::Filter { from: when(&s.filter.from)?, to: when(&s.filter.to)?, host: s.filter.host, source: s.filter.source, q: s.filter.q };
    let (me, format) = (who.clone(), s.format.clone());
    let r = dig(&app, &who.tenant.clone(), move |c, a| {
        let case = investigate::incident(c, &a.parsers, &me.tenant, id)?.ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such incident"))?;
        let all = timeline::build(c, &a.parsers, &shelf(a), &me.tenant, id, &case, &f)?;
        Ok(match format.as_str() {
            "jsonl" => attachment(timeline::jsonl(&all).into(), "application/x-ndjson", &format!("incident-{id}-timeline.jsonl")),
            "csv" => attachment(timeline::csv(&all).into(), "text/csv; charset=utf-8", &format!("incident-{id}-timeline.csv")),
            _ => Json(json!({"total": all.len(), "sources": timeline::counts(&all), "entries": all.iter().skip(s.offset).take(PAGE).collect::<Vec<_>>()})).into_response(),
        })
    })
    .await?;
    if !s.format.is_empty() {
        note(&app, who, "timeline.exported", json!({"incident": id})).await?;
    }
    Ok(r)
}

/// All that is known about an incident as one signed file.
async fn package(State(app): State<App>, Extension(who): Extension<Identity>, Path(id): Path<i64>) -> Res {
    // It leaves with everything in it, so this is written down first and stands in the package itself.
    let known = {
        let tenant = who.tenant.clone();
        with_reader(&app, move |c, _| Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2)", params![id, tenant], |r| r.get::<_, bool>(0))?)).await?
    };
    if !known {
        return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
    }
    let me = who.clone();
    let key = with_writer(&app, move |c, a| {
        let k = bundle::key(c, &a.cfg.data_dir)?;
        audit::record(c, &me.tenant, &me.name, "incident.packaged", json!({"incident": id}))?;
        Ok(k)
    })
    .await?;
    let f = apart(&app, &app.packs, move |c, a| {
        let (Some(head), Some(case)) = (incident_json(c, a, &who, id)?, investigate::incident(c, &a.parsers, &who.tenant, id)?) else { return Err(fail(StatusCode::NOT_FOUND, "no such incident")) };
        let (steps, study) = (plan::build(c, &a.cfg.policy, &who.tenant, id, &case)?, study::latest(c, &who.tenant, id)?);
        std::fs::create_dir_all(shelf(a))?;
        let tmp = shelf(a).join(format!("{:016x}.part", rand::random::<u64>()));
        let mut o = File::options();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let out = o.read(true).write(true).create_new(true).open(&tmp)?;
        let about = bundle::About { tenant: &who.tenant, incident: id, by: &who.name, report: report::markdown(&head, &case, &steps, &study, now_ms()), head: &head, case: &case };
        let made = bundle::make(c, &a.parsers, &key, &shelf(a), &about, out);
        let f = File::open(&tmp);
        // It lives on until the last byte is sent, but without a name.
        let _ = std::fs::remove_file(&tmp);
        made?;
        Ok(f?)
    })
    .await?;
    Ok(attachment(stream(f), "application/zip", &format!("incident-{id}-evidence.zip")))
}

#[derive(Clone, Deserialize)]
struct About {
    order: i64,
    host: String,
    kind: String,
    name: String,
    sha256: String,
    size: i64,
}

/// Takes what an agent was told to collect. Nothing else gets in, and the contents
/// must match the fingerprint that the agent gave.
async fn evidence(State(app): State<App>, Extension(who): Extension<Identity>, req: Request) -> Res {
    let bad = |m: &str| fail(StatusCode::BAD_REQUEST, m);
    let about = req.headers().get("x-about").and_then(|h| hex::decode(h.as_bytes()).ok()).and_then(|b| serde_json::from_slice::<About>(&b).ok()).ok_or_else(|| bad("the X-About header is missing or damaged"))?;
    if about.sha256.len() != 64 || !about.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) || respond::verb_for(&about.kind).is_none() || about.size < 0 {
        return Err(bad("the X-About header makes no sense"));
    }
    if !app.cfg.dfir.on() {
        return Err(fail(StatusCode::CONFLICT, "the forensic module of the server is switched off"));
    }
    speaks_for(&app, &who, &about.host)?;
    let key = respond::key(&who, &respond::clean(&about.host, 255));
    let (k, order, kind) = (key.clone(), about.order, about.kind.clone());
    let (wanted, kept, (own, share)) = with_reader(&app, move |c, a| {
        let kept: u64 = std::fs::read_dir(shelf(a)).into_iter().flatten().flatten().filter_map(|e| Some(e.metadata().ok()?.len())).sum();
        Ok((respond::expects(c, &k, order, &kind)?, kept, own_share(c, a, &k.0)?))
    })
    .await?;
    if wanted.is_none() {
        return Err(fail(StatusCode::CONFLICT, "nobody asked this agent for that"));
    }
    let most = app.cfg.dfir.max_total_gb << 30;
    // Said before it is too late, because without room no evidence of any tenant is kept.
    let level = if kept >= most { 2 } else if kept >= most / 5 * 4 { 1 } else { 0 };
    if level > app.stats.shelf.swap(level, std::sync::atomic::Ordering::Relaxed) {
        app.stats.trouble(format!("The evidence takes {} of the {} GB that dfir.max_total_gb allows. {}", kept >> 30, app.cfg.dfir.max_total_gb, if level == 2 { "No more is taken in" } else { "At the limit no more is taken in" }));
    }
    if level == 2 {
        return Err(fail(StatusCode::INSUFFICIENT_STORAGE, "the server keeps as much evidence as dfir.max_total_gb allows"));
    }
    if own >= share {
        return Err(fail(StatusCode::INSUFFICIENT_STORAGE, "the server keeps as much evidence of this tenant as dfir.max_tenant_gb allows"));
    }
    // Half of all places at most, so that one agent cannot keep the others from handing in.
    let Some(_lane) = app.lanes.enter(&who, "evidence", 2, Duration::from_secs(20)).await else { return Ok(busy()) };
    if !app.wal.has_room() {
        return Err(fail(StatusCode::INSUFFICIENT_STORAGE, "the disk of the server is almost full"));
    }
    let Ok(Ok(_upload)) = tokio::time::timeout(Duration::from_secs(20), app.uploads.acquire()).await else { return Ok(busy()) };
    let dir = shelf(&app);
    let tmp = dir.join(format!("{:016x}.part", rand::random::<u64>()));
    // Removed even if the agent hangs up in the middle, which ends this function right there.
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let tmp = Remove(tmp);
    take_in(&app, req.into_body(), &tmp.0, &about, key).await
}

/// How much is kept for a tenant, and how much may be. One alone may use everything.
fn own_share(c: &Connection, a: &App, tenant: &str) -> anyhow::Result<(u64, u64)> {
    let d = &a.cfg.dfir;
    let several: bool = c.query_row("SELECT COUNT(DISTINCT tenant)>1 FROM tokens WHERE revoked IS NULL", [], |r| r.get(0))?;
    let most = match d.max_tenant_gb { 0 if several => (d.max_total_gb << 30) / 2, 0 => u64::MAX, n => n << 30 };
    let mut st = c.prepare_cached("SELECT DISTINCT sha256 FROM exhibits WHERE tenant=?1 AND json_extract(summary,'$.removed') IS NULL")?;
    let mut own = 0;
    for sha in st.query_map([tenant], |r| r.get::<_, String>(0))? {
        own += std::fs::metadata(shelf(a).join(format!("{}.zst", sha?))).map_or(0, |m| m.len());
    }
    Ok((own, most))
}

/// Removes what was half received or half written when the server ended.
pub fn clean_up(data_dir: &std::path::Path) {
    for e in std::fs::read_dir(shelf_of(data_dir)).into_iter().flatten().flatten() {
        if e.path().extension().is_some_and(|x| x == "part") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

async fn take_in(app: &App, mut body: Body, tmp: &std::path::Path, about: &About, key: (String, String, String)) -> Res {
    use tokio::io::AsyncWriteExt;
    tokio::fs::create_dir_all(shelf(app)).await?;
    let mut f = tokio::fs::File::create_new(tmp).await?;
    let mut total = 0;
    while let Some(frame) = tokio::time::timeout(SILENCE, body.frame()).await.map_err(|_| fail(StatusCode::REQUEST_TIMEOUT, "nothing arrived for a minute"))? {
        let frame = frame.map_err(|_| fail(StatusCode::BAD_REQUEST, "the body is incomplete"))?;
        let Some(data) = frame.data_ref() else { continue };
        total += data.len();
        if total > MAX_EVIDENCE {
            return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "too large"));
        }
        f.write_all(data).await?;
    }
    f.sync_all().await?;
    drop(f);
    // Reading costs memory, so only one piece at a time is read.
    let Ok(Ok(slot)) = tokio::time::timeout(Duration::from_secs(300), app.shelf.clone().acquire_owned()).await else { return Ok(busy()) };
    let (a, x, from) = (app.clone(), about.clone(), tmp.to_path_buf());
    let read = tokio::task::spawn_blocking(move || -> std::result::Result<super::Reading, Error> {
        // Kept until the work is done, even if the agent hung up long ago.
        let (_slot, since) = (slot, std::time::Instant::now());
        let bad = |m: &str| fail(StatusCode::BAD_REQUEST, m);
        if x.kind != "file" && x.kind != "memory" && x.size as u64 > MAX_READ {
            return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "the picture of the machine is too large"));
        }
        // One byte more than announced is enough to know that it does not match.
        let mut z = super::unpack(&from)?.take(x.size as u64 + 1);
        let (mut h, mut n, mut b) = (Sha256::new(), 0u64, vec![0; 128 * 1024]);
        loop {
            let got = z.read(&mut b).map_err(|_| bad("the evidence is damaged"))?;
            if got == 0 {
                break;
            }
            h.update(&b[..got]);
            n += got as u64;
            // A small file can unpack to one that never ends.
            if since.elapsed() > SLOW {
                return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "reading it takes too long"));
            }
        }
        if n != x.size as u64 || hex::encode(h.finalize()) != x.sha256 {
            return Err(bad("the evidence does not match its fingerprint"));
        }
        let read = match std::panic::catch_unwind(|| super::read(&x.kind, &from, &x.name, &a.parsers, &a.cfg.rules_dir)) {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(bad(&format!("the evidence is not readable: {e:#}"))),
            // An error in this server is no reason to lose evidence. Someone else may read it.
            Err(_) => {
                let text = "This server came across an error of its own while reading this. It is kept as it is".to_string();
                super::Reading { summary: json!({"unreadable": text}), clues: vec![Clue { level: Level::Low, part: x.kind.clone(), text, id: "unreadable".into(), ask: None, more: vec![] }], ..Default::default() }
            }
        };
        std::fs::rename(&from, shelf(&a).join(format!("{}.zst", x.sha256)))?;
        // Without this, a power cut could leave the note about it, but not the file.
        File::open(shelf(&a))?.sync_all()?;
        Ok(read)
    })
    .await
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    let x = about.clone();
    let stored = with_writer(app, move |c, a| {
        let ok = respond::exhibit(c, &key, &respond::Exhibit { order: x.order, kind: &x.kind, name: &x.name, sha256: &x.sha256, size: x.size, clues: serde_json::to_value(&read.clues)?, alive: serde_json::to_value(&read.alive)?, summary: read.summary })?;
        if !ok && !c.query_row("SELECT EXISTS(SELECT 1 FROM exhibits WHERE sha256=?1)", [&x.sha256], |r| r.get::<_, bool>(0))? {
            std::fs::remove_file(shelf(a).join(format!("{}.zst", x.sha256))).context("removing what nobody asked for")?;
        }
        if ok && x.kind != "memory" && a.cfg.triage.mode != crate::config::Mode::Rules && a.cfg.triage.study_score > 0 {
            // New facts. The model looks again if it was asked before.
            let incident: i64 = c.query_row("SELECT incident_id FROM exhibits WHERE order_id=?1", [x.order], |r| r.get(0))?;
            if c.query_row("SELECT EXISTS(SELECT 1 FROM studies WHERE incident_id=?1)", [incident], |r| r.get(0))? {
                study::want(c, &key.0, incident, "policy")?;
            }
        }
        Ok(ok)
    })
    .await?;
    if !stored {
        return answer(Outcome::Refused("something else was handed in for this already".into()));
    }
    crate::cluster::evidence::spread(&about.sha256).await;
    Ok(Json(json!({"sha256": about.sha256})).into_response())
}
