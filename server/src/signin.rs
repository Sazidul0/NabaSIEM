//! How people sign in: with a token, better with a second factor on top, or through the
//! sign-in of their company (OpenID Connect). All of it ends in a session of a few hours, so
//! that no lasting secret stays in a browser.
use crate::api::{fail, with_reader, with_writer, App, Error, Res};
use crate::config::{Oidc, SignIn};
use crate::model::now_ms;
use crate::store::{Identity, Role};
use crate::{audit, auth, respond};
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::{hmac, signature};
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SCHEMA: &str = "
-- Sessions of people. `parent` is the token behind one: when that ends, so does the session.
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, created INTEGER NOT NULL,
  expires INTEGER NOT NULL, parent TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS se_name ON sessions(tenant, name, created);
-- The second factor of a person. `step` is the last code that was used, which never works again.
CREATE TABLE IF NOT EXISTS factors(tenant TEXT NOT NULL, name TEXT NOT NULL, secret BLOB NOT NULL, step INTEGER NOT NULL, confirmed INTEGER NOT NULL,
  created INTEGER NOT NULL, PRIMARY KEY(tenant, name)) WITHOUT ROWID;
";

/// A person may be signed in on this many screens. The oldest ends first.
const SCREENS: i64 = 10;
/// Wrong codes until nobody can try again for a while.
const WRONG: u32 = 5;
const LOCK: Duration = Duration::from_secs(15 * 60);
/// How long the way to the company's sign-in and back may take, and how many are under way.
const ERRAND: Duration = Duration::from_secs(600);
const ERRANDS: usize = 1000;
const ERRANDS_PER_ADDRESS: usize = 20;
const TICKET: Duration = Duration::from_secs(60);

/// Someone who left for the company's sign-in and is expected back.
struct Errand {
    ip: IpAddr,
    since: Instant,
    nonce: String,
    verifier: String,
    /// What only the same browser has.
    cookie: String,
}
#[derive(Default)]
pub struct Desk {
    wrong: Mutex<HashMap<(String, String), (u32, Instant)>>,
    errands: Mutex<HashMap<String, Errand>>,
    tickets: Mutex<HashMap<String, (Identity, Instant)>>,
    /// What the company's sign-in says about itself, and its keys.
    known: Mutex<Option<(Arc<Provider>, Instant)>>,
}

/// Whoever a secret belongs to, or why it is not enough.
pub enum Who {
    Known(Identity),
    /// The token is right, but a person has to sign in with it first.
    SignIn(Identity),
    Nobody,
}

pub fn identify(c: &Connection, cfg: &SignIn, hash: &str) -> Result<Who> {
    let now = now_ms();
    if let Some(who) = crate::store::identify(c, hash)? {
        let more = who.role.person() && (!cfg.tokens || cfg.second_factor == "required" || factor(c, &who)?.is_some_and(|f| f.confirmed));
        return Ok(if more { Who::SignIn(who) } else { Who::Known(who) });
    }
    let row: Option<(String, String, String, i64)> = c
        .prepare_cached("SELECT s.tenant,s.name,s.role,s.expires FROM sessions s LEFT JOIN tokens t ON t.hash=s.parent WHERE s.hash=?1 AND s.expires>?2
             AND (s.parent='' OR t.hash IS NOT NULL AND t.revoked IS NULL AND t.expires>?2)")?
        .query_row(params![hash, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?;
    let known = row.and_then(|(tenant, name, role, expires)| Some(Identity { tenant, name, role: Role::parse(&role)?, expires }));
    Ok(known.map_or(Who::Nobody, Who::Known))
}

fn secret(kind: &str) -> String {
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
    format!("{kind}{}", hex::encode(b))
}

/// Begins a session and returns its secret once.
fn begin(c: &Connection, cfg: &SignIn, who: &Identity, parent: &str, how: &str, ip: IpAddr) -> Result<Value> {
    let (token, now) = (secret("qs_"), now_ms());
    let expires = now + cfg.session_hours.clamp(1, 24 * 7) * 3_600_000;
    c.execute("DELETE FROM sessions WHERE expires<?1", [now])?;
    c.execute("DELETE FROM sessions WHERE hash IN (SELECT hash FROM sessions WHERE tenant=?1 AND name=?2 ORDER BY created DESC LIMIT -1 OFFSET ?3)", params![who.tenant, who.name, SCREENS - 1])?;
    c.execute("INSERT INTO sessions VALUES(?1,?2,?3,?4,?5,?6,?7)", params![auth::hash(&token), who.tenant, who.name, who.role.as_str(), now, expires, parent])?;
    audit::record(c, &who.tenant, &who.name, "signin", json!({"how": how, "role": who.role.as_str(), "address": ip.to_string()}))?;
    Ok(json!({"token": token, "expires": expires}))
}
/// Ends all sessions of one name. Returns how many there were.
pub fn end_all(c: &Connection, tenant: &str, name: &str) -> Result<usize> {
    Ok(c.execute("DELETE FROM sessions WHERE tenant=?1 AND name=?2", [tenant, name])?)
}
/// For somebody who lost the phone.
pub fn forget_factor(c: &Connection, tenant: &str, name: &str) -> Result<bool> {
    let gone = c.execute("DELETE FROM factors WHERE tenant=?1 AND name=?2", [tenant, name])? > 0;
    if gone {
        end_all(c, tenant, name)?;
        audit::record(c, tenant, "console", "factor.removed", json!({"name": name}))?;
    }
    Ok(gone)
}

struct Factor {
    secret: Vec<u8>,
    step: i64,
    confirmed: bool,
}
fn factor(c: &Connection, who: &Identity) -> Result<Option<Factor>> {
    Ok(c.prepare_cached("SELECT secret,step,confirmed FROM factors WHERE tenant=?1 AND name=?2")?
        .query_row([&who.tenant, &who.name], |r| Ok(Factor { secret: r.get(0)?, step: r.get(1)?, confirmed: r.get(2)? })).optional()?)
}

/// The code of six digits that every such app shows for half a minute (RFC 6238).
fn code_at(secret: &[u8], step: i64) -> u32 {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret), &step.to_be_bytes());
    let t = tag.as_ref();
    let at = usize::from(t[19] & 15);
    (u32::from_be_bytes([t[at], t[at + 1], t[at + 2], t[at + 3]]) & 0x7fff_ffff) % 1_000_000
}
/// Which half minute a code is from. One before and one after count, because clocks differ.
fn right(f: &Factor, code: &str, now: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (n, step) = (code.parse::<u32>().ok()?, now / 30_000);
    // All three are always compared, so the time it takes tells nothing.
    [step - 1, step, step + 1].into_iter().fold(None, |hit, s| if code_at(&f.secret, s) == n && s > f.step { Some(s) } else { hit })
}

fn base32(b: &[u8]) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    b.chunks(5).flat_map(|c| {
        let n = c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) << (8 * (5 - c.len()));
        (0..(c.len() * 8).div_ceil(5)).map(move |i| LETTERS[(n >> (35 - 5 * i) & 31) as usize] as char)
    }).collect()
}
/// A new secret, not yet in force, in the forms that apps take.
fn propose(c: &Connection, who: &Identity) -> Result<Value> {
    // Asked twice, the same one is shown, or the first picture would lead nowhere.
    let had = factor(c, who)?.filter(|f| !f.confirmed);
    let secret = match had {
        Some(f) => f.secret,
        None => {
            let mut b = vec![0u8; 20];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
            c.execute("INSERT INTO factors VALUES(?1,?2,?3,0,0,?4)", params![who.tenant, who.name, b, now_ms()])?;
            b
        }
    };
    let text = base32(&secret);
    let uri = format!("otpauth://totp/NabaSIEM:{}?secret={text}&issuer=NabaSIEM", percent(&format!("{}@{}", who.name, who.tenant)));
    let qr = qrcodegen::QrCode::encode_text(&uri, qrcodegen::QrCodeEcc::Medium).map_err(|_| anyhow::anyhow!("the picture for the app could not be made"))?;
    let rows: Vec<String> = (0..qr.size()).map(|y| (0..qr.size()).map(|x| if qr.get_module(x, y) { '1' } else { '0' }).collect()).collect();
    Ok(json!({"need": "enrol", "secret": text, "uri": uri, "qr": rows, "error": "set up a second factor first"}))
}

impl Desk {
    fn locked(&self, who: &Identity) -> bool {
        let m = self.wrong.lock().unwrap_or_else(|p| p.into_inner());
        m.get(&(who.tenant.clone(), who.name.clone())).is_some_and(|(n, at)| *n >= WRONG && at.elapsed() < LOCK)
    }
    /// Only somebody with a valid token gets here, so this map stays small.
    fn missed(&self, who: &Identity) {
        let mut m = self.wrong.lock().unwrap_or_else(|p| p.into_inner());
        let e = m.entry((who.tenant.clone(), who.name.clone())).or_insert((0, Instant::now()));
        if e.1.elapsed() >= LOCK {
            *e = (0, Instant::now());
        }
        *e = (e.0 + 1, Instant::now());
    }
    fn passed(&self, who: &Identity) {
        self.wrong.lock().unwrap_or_else(|p| p.into_inner()).remove(&(who.tenant.clone(), who.name.clone()));
    }
}

/// Without a session: signing in, and the way to the company's sign-in and back.
pub fn open_routes() -> Router<App> {
    Router::new().route("/api/signin", get(ways).post(sign_in)).route("/auth/start", get(leave)).route("/auth/back", get(back))
}
/// With one.
pub fn routes() -> Router<App> {
    Router::new().route("/api/session", get(about)).route("/api/session/end", post(end)).route("/api/session/factor", post(set_up))
}

async fn ways(State(app): State<App>) -> Res {
    let s = &app.cfg.sign_in;
    Ok(Json(json!({"tokens": s.tokens, "company": s.oidc.is_some()})).into_response())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Ask {
    code: String,
    ticket: String,
}
fn need(v: Value) -> Response {
    (StatusCode::FORBIDDEN, Json(v)).into_response()
}

async fn sign_in(State(app): State<App>, ConnectInfo(from): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(ask): Json<Ask>) -> Res {
    let ip = from.ip().to_canonical();
    if !ask.ticket.is_empty() {
        let found = app.signin.tickets.lock().unwrap_or_else(|p| p.into_inner()).remove(&auth::hash(&ask.ticket));
        let Some((who, _)) = found.filter(|t| t.1.elapsed() < TICKET) else { return Err(app.refuse(ip).await) };
        let s = with_writer(&app, move |c, a| Ok(begin(c, &a.cfg.sign_in, &who, "", "company", ip)?)).await?;
        return Ok(Json(s).into_response());
    }
    let hash = auth::hash(crate::api::bearer(&headers)?);
    let h = hash.clone();
    let Some(who) = with_reader(&app, move |c, _| Ok(crate::store::identify(c, &h)?)).await?.filter(|w| w.role.person()) else { return Err(app.refuse(ip).await) };
    if !app.cfg.sign_in.tokens {
        return Err(fail(StatusCode::FORBIDDEN, "sign in through your company. Tokens of people are switched off here"));
    }
    if app.signin.locked(&who) {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "too many wrong codes. Try again in 15 minutes"));
    }
    let (w, code) = (who.clone(), ask.code.clone());
    let done = with_writer(&app, move |c, a| {
        let must = a.cfg.sign_in.second_factor == "required";
        let f = factor(c, &w)?;
        let how = match &f {
            Some(f) if f.confirmed || must && !code.is_empty() => {
                if code.is_empty() {
                    return Ok(Err(json!({"need": "code", "error": "type in the code that your app shows"})));
                }
                let Some(step) = right(f, &code, now_ms()) else {
                    audit::record(c, &w.tenant, &w.name, "signin.wrong_code", json!({"address": ip.to_string()}))?;
                    return Ok(Err(json!({"need": "code", "wrong": true, "error": "this code is wrong or was used already. The next one appears within half a minute"})));
                };
                c.execute("UPDATE factors SET step=?3,confirmed=1 WHERE tenant=?1 AND name=?2", params![w.tenant, w.name, step])?;
                if !f.confirmed {
                    audit::record(c, &w.tenant, &w.name, "factor.added", json!({"address": ip.to_string()}))?;
                }
                "token and code"
            }
            _ if must => return Ok(Err(propose(c, &w)?)),
            _ => "token",
        };
        Ok(Ok(begin(c, &a.cfg.sign_in, &w, &hash, how, ip)?))
    }).await?;
    match done {
        Ok(s) => {
            app.signin.passed(&who);
            Ok(Json(s).into_response())
        }
        Err(v) => {
            if v["wrong"] == true {
                app.signin.missed(&who);
            }
            Ok(need(v))
        }
    }
}

async fn about(State(app): State<App>, Extension(who): Extension<Identity>) -> Res {
    with_reader(&app, move |c, _| {
        let own: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 AND revoked IS NULL)", [&who.tenant, &who.name], |r| r.get(0))?;
        let factor = factor(c, &who)?.is_some_and(|f| f.confirmed);
        Ok(Json(json!({"name": who.name, "tenant": who.tenant, "role": who.role.as_str(), "expires": who.expires, "own_token": own, "factor": factor})).into_response())
    }).await
}

async fn end(State(app): State<App>, headers: HeaderMap) -> Res {
    let hash = auth::hash(crate::api::bearer(&headers)?);
    app.auth.forget(&hash);
    with_writer(&app, move |c, _| Ok(c.execute("DELETE FROM sessions WHERE hash=?1", [hash])?)).await?;
    Ok(Json(json!({"result": "Signed out."})).into_response())
}

/// Sets up a second factor by choice. One that is there can only be removed on the server,
/// or whoever finds an open screen could put their own phone in its place.
async fn set_up(State(app): State<App>, Extension(who): Extension<Identity>, Json(ask): Json<Ask>) -> Res {
    if app.signin.locked(&who) {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "too many wrong codes. Try again in 15 minutes"));
    }
    let w = who.clone();
    let done = with_writer(&app, move |c, _| {
        let own: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1 AND name=?2 AND revoked IS NULL)", [&w.tenant, &w.name], |r| r.get(0))?;
        if !own {
            return Err(fail(StatusCode::CONFLICT, "you signed in through your company, which decides about a second factor"));
        }
        let f = factor(c, &w)?;
        if f.as_ref().is_some_and(|f| f.confirmed) {
            return Err(fail(StatusCode::CONFLICT, &format!("you have one already. If you lost it, somebody on the server removes it: nabasiem token no-factor {} {}", w.tenant, w.name)));
        }
        if ask.code.is_empty() {
            return Ok(propose(c, &w)?);
        }
        let Some(step) = f.and_then(|f| right(&f, &ask.code, now_ms())) else { return Ok(json!({"wrong": true})) };
        c.execute("UPDATE factors SET step=?3,confirmed=1 WHERE tenant=?1 AND name=?2", params![w.tenant, w.name, step])?;
        audit::record(c, &w.tenant, &w.name, "factor.added", json!({}))?;
        Ok(json!({"result": "From now on, signing in needs a code from your app, too."}))
    }).await?;
    if done["wrong"] == true {
        app.signin.missed(&who);
        return Err(fail(StatusCode::BAD_REQUEST, "this code is wrong. The next one appears within half a minute"));
    }
    Ok(Json(done).into_response())
}

fn percent(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The company's sign-in.
struct Provider {
    authorize: String,
    token: String,
    /// Whether the secret goes into the body instead of a header.
    in_body: bool,
    jwks: String,
    keys: Vec<Value>,
}

fn ask(http: &ureq::Agent, url: &str) -> Result<Value> {
    ensure!(safe(url), "'{url}' must start with https://");
    let mut r = http.get(url).header("accept", "application/json").call().with_context(|| format!("asking {url}"))?;
    Ok(serde_json::from_str(&r.body_mut().with_config().limit(1 << 20).read_to_string()?)?)
}
/// Only a machine inside, such as one for tests, may be asked without encryption.
fn safe(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://") && crate::model::leads(url) == Some("inside")
}

fn discover(o: &Oidc) -> Result<Provider> {
    let http = crate::notify::client(o.ca_file.as_deref(), Duration::from_secs(15), 0)?;
    let issuer = o.issuer.trim_end_matches('/');
    let d = ask(&http, &format!("{issuer}/.well-known/openid-configuration"))?;
    let get = |k: &str| d[k].as_str().map(String::from).with_context(|| format!("the sign-in at {issuer} does not say its '{k}'"));
    ensure!(get("issuer")?.trim_end_matches('/') == issuer, "{issuer} calls itself {}. Put exactly that into 'issuer'", d["issuer"]);
    let methods = d["token_endpoint_auth_methods_supported"].as_array();
    let p = Provider {
        authorize: get("authorization_endpoint")?, token: get("token_endpoint")?, jwks: get("jwks_uri")?, keys: vec![],
        in_body: methods.is_some_and(|m| !m.iter().any(|x| x == "client_secret_basic")),
    };
    ensure!(safe(&p.authorize) && safe(&p.token), "the sign-in at {issuer} is not encrypted");
    Ok(Provider { keys: ask(&http, &p.jwks)?["keys"].as_array().cloned().unwrap_or_default(), ..p })
}

/// Asks again after an hour, or when somebody signs with a key that is new.
fn provider(desk: &Desk, o: &Oidc, fresh: bool) -> Result<Arc<Provider>> {
    let known = desk.known.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some((p, at)) = known {
        if at.elapsed() < Duration::from_secs(if fresh { 60 } else { 3600 }) {
            return Ok(p);
        }
    }
    let p = Arc::new(discover(o)?);
    *desk.known.lock().unwrap_or_else(|p| p.into_inner()) = Some((p.clone(), Instant::now()));
    Ok(p)
}

fn company(app: &App) -> std::result::Result<Oidc, Error> {
    app.cfg.sign_in.oidc.clone().ok_or_else(|| fail(StatusCode::NOT_FOUND, "no company sign-in is set up"))
}
fn redirect(to: &str, cookie: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    for (k, v) in [(header::LOCATION, to), (header::SET_COOKIE, cookie)] {
        if let Ok(v) = HeaderValue::from_str(v) {
            r.headers_mut().insert(k, v);
        }
    }
    r
}
/// For the browser window that a person looks at.
fn sorry(why: &str) -> Response {
    (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("The sign-in did not work: {why}.\n\nGo back to the console and try again.\n")).into_response()
}

async fn leave(State(app): State<App>, ConnectInfo(from): ConnectInfo<SocketAddr>) -> Res {
    let (o, ip) = (company(&app)?, from.ip().to_canonical());
    let desk = app.signin.clone();
    let asked = o.clone();
    let p = match tokio::task::spawn_blocking(move || provider(&desk, &asked, false)).await? {
        Ok(p) => p,
        Err(e) => {
            eprintln!("the sign-in of the company cannot be used: {e:#}");
            return Ok(sorry("the sign-in of your company does not answer as it should. The log of the server says more"));
        }
    };
    let (state, e) = (secret(""), Errand { ip, since: Instant::now(), nonce: secret(""), verifier: secret(""), cookie: secret("") });
    let challenge = B64.encode(Sha256::digest(&e.verifier));
    let to = format!("{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={state}&nonce={}&code_challenge={challenge}&code_challenge_method=S256",
        p.authorize, if p.authorize.contains('?') { '&' } else { '?' }, percent(&o.client_id), percent(&o.back()), percent(&o.scopes), e.nonce);
    let cookie = format!("naba_errand={}; Path=/auth; Max-Age={}; HttpOnly; SameSite=Lax{}", e.cookie, ERRAND.as_secs(), if o.url.starts_with("https://") { "; Secure" } else { "" });
    let mut all = app.signin.errands.lock().unwrap_or_else(|p| p.into_inner());
    all.retain(|_, e| e.since.elapsed() < ERRAND);
    if all.len() >= ERRANDS || all.values().filter(|e| e.ip == ip).count() >= ERRANDS_PER_ADDRESS {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "too many sign-ins were begun. Try again in a few minutes"));
    }
    all.insert(auth::hash(&state), e);
    Ok(redirect(&to, &cookie))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Answer {
    code: String,
    state: String,
    error: String,
}
async fn back(State(app): State<App>, headers: HeaderMap, Query(a): Query<Answer>) -> Res {
    let o = company(&app)?;
    let mine = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| c.trim().strip_prefix("naba_errand="));
    let errand = app.signin.errands.lock().unwrap_or_else(|p| p.into_inner()).remove(&auth::hash(&a.state));
    let Some(e) = errand.filter(|e| e.since.elapsed() < ERRAND && mine == Some(e.cookie.as_str())) else {
        return Ok(sorry("it was begun in another window, or too long ago"));
    };
    if !a.error.is_empty() || a.code.is_empty() {
        return Ok(sorry(&format!("your company said '{}'", respond::clean(&a.error, 100))));
    }
    let desk = app.signin.clone();
    let who = tokio::task::spawn_blocking(move || {
        let claims = redeem(&desk, &o, &a.code, &e)?;
        person(&o, &claims)
    }).await?;
    let who = match who {
        Ok(w) => w,
        Err(e) => {
            let text = respond::clean(&format!("{e:#}"), 400);
            eprintln!("a sign-in through the company was refused: {text}");
            with_writer(&app, move |c, _| Ok(audit::record(c, "-", "unknown", "signin.failed", json!({"how": "company", "why": text}))?)).await?;
            return Ok(sorry("your company did not say that you may work here. The log of the server says more"));
        }
    };
    // The secret of the session itself never stands in an address. The part after # stays in the browser.
    let ticket = secret("");
    let mut all = app.signin.tickets.lock().unwrap_or_else(|p| p.into_inner());
    all.retain(|_, t| t.1.elapsed() < TICKET);
    all.insert(auth::hash(&ticket), (who, Instant::now()));
    Ok(redirect(&format!("/#/ticket/{ticket}"), "naba_errand=; Path=/auth; Max-Age=0; HttpOnly; SameSite=Lax"))
}

/// Trades the code for what the company says about this person, and checks every word of it.
fn redeem(desk: &Desk, o: &Oidc, code: &str, e: &Errand) -> Result<Value> {
    let p = provider(desk, o, false)?;
    let key = std::fs::read_to_string(&o.client_secret_file).with_context(|| format!("reading {}", o.client_secret_file.display()))?;
    let (id, key) = (percent(&o.client_id), percent(key.trim()));
    let mut form = format!("grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}", percent(code), percent(&o.back()), e.verifier);
    let http = crate::notify::client(o.ca_file.as_deref(), Duration::from_secs(15), 0)?;
    let mut ask = http.post(&p.token).header("content-type", "application/x-www-form-urlencoded").header("accept", "application/json");
    if p.in_body {
        form += &format!("&client_id={id}&client_secret={key}");
    } else {
        ask = ask.header("authorization", format!("Basic {}", STANDARD.encode(format!("{id}:{key}"))));
    }
    let mut r = ask.send(form).context("trading the code")?;
    let v: Value = serde_json::from_str(&r.body_mut().with_config().limit(1 << 20).read_to_string()?)?;
    let token = v["id_token"].as_str().context("the answer holds no id_token. Is 'openid' among the scopes?")?;
    let claims = match signed(&p.keys, token) {
        Err(_) => signed(&provider(desk, o, true)?.keys, token)?,
        ok => ok?,
    };
    check(&claims, o, &e.nonce, now_ms() / 1000)?;
    Ok(claims)
}

/// The contents of a token, if one of the keys signed it.
fn signed(keys: &[Value], token: &str) -> Result<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, sig] = parts[..] else { bail!("not a signed token") };
    let h: Value = serde_json::from_slice(&B64.decode(head)?)?;
    let (alg, kid) = (h["alg"].as_str().unwrap_or(""), h["kid"].as_str());
    let (sig, text) = (B64.decode(sig)?, &token[..head.len() + 1 + body.len()]);
    let num = |k: &Value, n: &str| k[n].as_str().and_then(|v| B64.decode(v.trim_end_matches('=')).ok()).unwrap_or_default();
    // Never what the token asks for alone: the kind of the key decides, too. So a public key can
    // never be taken for a shared secret, and "none" is no signature.
    let good = keys.iter().filter(|k| (kid.is_none() || k["kid"].as_str() == kid) && k["use"].as_str().unwrap_or("sig") == "sig").any(|k| match (alg, k["kty"].as_str()) {
        ("RS256" | "PS256", Some("RSA")) => {
            let how = if alg == "RS256" { &signature::RSA_PKCS1_2048_8192_SHA256 } else { &signature::RSA_PSS_2048_8192_SHA256 };
            signature::RsaPublicKeyComponents { n: num(k, "n"), e: num(k, "e") }.verify(how, text.as_bytes(), &sig).is_ok()
        }
        ("ES256", Some("EC")) if k["crv"] == "P-256" => {
            let point = [vec![4], num(k, "x"), num(k, "y")].concat();
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(text.as_bytes(), &sig).is_ok()
        }
        _ => false,
    });
    ensure!(good, "no known key signed the answer (its kind is '{}')", respond::clean(alg, 20));
    Ok(serde_json::from_slice(&B64.decode(body)?)?)
}

fn check(c: &Value, o: &Oidc, nonce: &str, now: i64) -> Result<()> {
    ensure!(c["iss"].as_str().map(|i| i.trim_end_matches('/')) == Some(o.issuer.trim_end_matches('/')), "it comes from somebody else");
    let to: Vec<&str> = c["aud"].as_array().map_or(c["aud"].as_str().into_iter().collect(), |a| a.iter().filter_map(Value::as_str).collect());
    ensure!(to.contains(&o.client_id.as_str()) && (to.len() == 1 || c["azp"] == o.client_id.as_str()), "it was made for another program");
    ensure!(c["exp"].as_i64().is_some_and(|t| t > now - 60), "it is too old");
    ensure!(c["iat"].as_i64().is_none_or(|t| t < now + 300), "it comes from the future. Compare the clocks");
    ensure!(c["nonce"] == nonce, "it answers another question");
    ensure!(!o.require_mfa || c["amr"].as_array().is_some_and(|a| a.iter().any(|m| ["mfa", "otp", "hwk", "fido", "swk"].iter().any(|k| m == k))), "it does not say that a second factor was used");
    Ok(())
}

/// Who this is here. The groups decide, and nobody gets in without one that is named in the settings.
fn person(o: &Oidc, c: &Value) -> Result<Identity> {
    let name = c[&o.name_claim].as_str().or(c.pointer(&format!("/{}", o.name_claim.replace('.', "/"))).and_then(Value::as_str)).with_context(|| format!("the answer has no '{}'. Set 'name_claim'", o.name_claim))?;
    ensure!(o.name_claim != "email" || c["email_verified"] != false, "the mail address was never confirmed");
    ensure!((1..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c)), "the name '{}' cannot be used. Set 'name_claim' to something of letters, digits and - _ . @", respond::clean(name, 80));
    let found = if c[&o.groups_claim].is_null() { c.pointer(&format!("/{}", o.groups_claim.replace('.', "/"))).unwrap_or(&Value::Null) } else { &c[&o.groups_claim] };
    let groups: Vec<&str> = found.as_array().map_or(found.as_str().into_iter().collect(), |a| a.iter().filter_map(Value::as_str).collect());
    ensure!(!groups.is_empty(), "{name} came without groups. The company's sign-in has to put them into '{}'", o.groups_claim);
    // Of several, the one that allows the most. Among equals the first in the settings.
    let best = o.roles.iter().filter(|r| groups.contains(&r.group.as_str())).filter_map(|r| Some((Role::parse(&r.role)?, r))).rev().max_by_key(|r| r.0);
    let (role, r) = best.with_context(|| format!("{name} is in none of the groups that the settings name"))?;
    Ok(Identity { tenant: r.tenant.clone(), name: name.to_string(), role, expires: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OidcRole;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::KeyPair;

    #[test]
    fn codes_are_those_of_every_app() {
        // From RFC 6238 and RFC 4648.
        let key = b"12345678901234567890";
        for (t, want) in [(59, 287_082), (1_111_111_109, 81_804), (1_234_567_890, 5_924), (20_000_000_000, 353_130)] {
            assert_eq!(code_at(key, t / 30), want, "{t}");
        }
        assert_eq!((base32(b"foobar"), base32(b"f"), base32(b"")), ("MZXW6YTBOI".into(), "MY".into(), String::new()));
        let now = 1_111_111_109_000;
        let f = |step| Factor { secret: key.to_vec(), step, confirmed: true };
        assert_eq!(right(&f(0), "081 804", now), Some(37_037_036));
        assert_eq!(right(&f(0), "081804", now + 30_000), Some(37_037_036), "a clock that is a little late");
        assert_eq!(right(&f(0), "081804", now + 90_000), None);
        assert_eq!(right(&f(37_037_036), "081804", now), None, "no code works twice");
        assert!(["", "81804", "0818045", "-81804", "+81804", "٠٨١٨٠٤"].iter().all(|c| right(&f(0), c, now).is_none()));
    }

    fn settings() -> Oidc {
        let r = |g: &str, role: &str, t: &str| OidcRole { group: g.into(), role: role.into(), tenant: t.into() };
        Oidc { issuer: "https://login.example.com/".into(), client_id: "naba".into(), url: "https://siem.example.com".into(), roles: vec![r("soc", "analyst", "a"), r("chiefs", "approver", "a"), r("chiefs-b", "approver", "b")], ..Default::default() }
    }

    #[test]
    fn only_what_the_company_signed_for_us_counts() {
        let (o, now) = (settings(), 1_800_000_000);
        let good = json!({"iss": "https://login.example.com", "aud": "naba", "exp": now + 60, "iat": now, "nonce": "n", "email": "mia@example.com", "groups": ["x", "soc", "chiefs"]});
        assert!(check(&good, &o, "n", now).is_ok() && check(&good, &o, "m", now).is_err());
        let with = |k: &str, v: Value| { let mut c = good.clone(); c[k] = v; c };
        for (k, v) in [("iss", json!("https://evil.example.com")), ("aud", json!("other")), ("aud", json!(["naba", "other"])), ("exp", json!(now - 61)), ("exp", Value::Null), ("iat", json!(now + 3600)), ("nonce", Value::Null)] {
            assert!(check(&with(k, v.clone()), &o, "n", now).is_err(), "{k} {v}");
        }
        let mfa = Oidc { require_mfa: true, ..o.clone() };
        assert!(check(&good, &mfa, "n", now).is_err() && check(&with("amr", json!(["pwd", "mfa"])), &mfa, "n", now).is_ok());

        let who = |c: &Value| person(&o, c).map(|i| (i.tenant, i.name, i.role));
        assert_eq!(who(&good).unwrap(), ("a".into(), "mia@example.com".into(), Role::Approver));
        assert_eq!(who(&with("groups", json!(["chiefs-b", "soc"]))).unwrap().0, "b");
        assert_eq!(who(&with("groups", json!("soc"))).unwrap().2, Role::Analyst);
        for (k, v) in [("groups", json!(["other"])), ("groups", Value::Null), ("email", Value::Null), ("email", json!("mia <x>")), ("email_verified", json!(false))] {
            assert!(who(&with(k, v.clone())).is_err(), "{k} {v}");
        }
        let nested = Oidc { groups_claim: "realm_access.roles".into(), ..o.clone() };
        assert_eq!(person(&nested, &with("realm_access", json!({"roles": ["soc"]}))).unwrap().role, Role::Analyst);
    }

    #[test]
    fn a_signature_is_checked_with_the_right_kind_of_key() {
        let rng = SystemRandom::new();
        let doc = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
        let p = key.public_key().as_ref();
        let keys = [json!({"kty": "EC", "crv": "P-256", "kid": "1", "use": "sig", "x": B64.encode(&p[1..33]), "y": B64.encode(&p[33..65])})];
        let make = |head: Value, body: Value| { let t = format!("{}.{}", B64.encode(head.to_string()), B64.encode(body.to_string())); let s = key.sign(&rng, t.as_bytes()).unwrap(); format!("{t}.{}", B64.encode(s)) };
        let t = make(json!({"alg": "ES256", "kid": "1"}), json!({"sub": "mia"}));
        assert_eq!(signed(&keys, &t).unwrap()["sub"], "mia");
        let (rest, sig) = t.rsplit_once('.').unwrap();
        let (head, _) = rest.split_once('.').unwrap();
        assert!(signed(&keys, &format!("{head}.{}.{sig}", B64.encode("{\"sub\":\"eve\"}"))).is_err(), "other contents");
        assert!(signed(&keys, &make(json!({"alg": "ES256", "kid": "2"}), json!({}))).is_err(), "an unknown key");
        for alg in ["none", "HS256", "RS256", ""] {
            assert!(signed(&keys, &make(json!({"alg": alg, "kid": "1"}), json!({}))).is_err(), "{alg}");
        }
        assert!(signed(&keys, &format!("{rest}.")).is_err() && signed(&keys, "x").is_err() && signed(&[], &t).is_err());
        let enc = [json!({"kty": "EC", "crv": "P-256", "kid": "1", "use": "enc", "x": keys[0]["x"], "y": keys[0]["y"]})];
        assert!(signed(&enc, &t).is_err(), "a key for something else");
    }
}
