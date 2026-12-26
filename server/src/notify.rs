//! Tells people that something needs them. Without this, a serious incident at night waits
//! until someone happens to open the console. Messages go to chats, mail, on-call services
//! and ticket systems, and say little: names only if the settings allow it.
use crate::config::{Config, Receiver};
use crate::model::{now_ms, sha256_hex};
use crate::pipeline::Stats;
use crate::store;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Problems of agents, senders, tokens and the server itself count whatever their score.
pub(crate) const OWN_RULES: &str = "5b0f8f0e-6e0b-4a53-9a2b-8a3c0b8f1b%";
/// Of each kind in one message.
const MOST: usize = 10;
/// An incident is told again when it got worse by this much.
const WORSE: i64 = 20;
/// No two messages closer together than this.
const PAUSE: Duration = Duration::from_secs(10);
/// The console says so once this many attempts in a row failed.
const FAILS: u32 = 5;
const PLACE: &str = "told_until";

/// Text for a chat. Names in it may come from an attacker, who must not be able to call
/// people or place a link.
pub fn plain(s: &str, max: usize) -> String {
    s.replace("://", " ").chars().filter(|c| !c.is_control() && !"<>@&|`[]*\u{200b}\u{202e}".contains(*c)).take(max).collect()
}

/// One thing to tell.
struct Item {
    about: About,
    /// One line for a chat.
    line: String,
    link: String,
}
enum About {
    Incident { id: i64, score: i64 },
    /// A measure waits for a yes or no.
    Waiting(i64),
    /// Nobody needs to look any more.
    Closed(i64),
    /// The server and its agents themselves.
    Own,
}

#[derive(Default)]
struct News {
    items: Vec<Item>,
    /// Incidents that did not fit into the message, with the score that is told.
    more: Vec<(i64, i64)>,
    /// Newest alert and request that were looked at.
    until: (i64, i64),
}

impl Item {
    /// The same for as long as it is the same thing to tell.
    fn key(&self) -> String {
        match self.about {
            About::Incident { id, .. } => format!("incident {id}"),
            About::Closed(id) => format!("closed {id}"),
            About::Waiting(_) => self.line.clone(),
            About::Own => self.line.split(" (").next().unwrap_or("").into(),
        }
    }
}

/// The other side answered, and the answer was no.
#[derive(Debug)]
struct Refused(u16, String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the answer was {} {}", self.0, self.1)
    }
}
impl std::error::Error for Refused {}
/// Whether this one thing is refused, and not everything.
fn only_this(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Refused>().is_some_and(|r| (400..500).contains(&r.0) && !matches!(r.0, 401 | 408 | 429))
}
/// The place of a ticket that was asked for, while nobody knows whether it was made. The time follows.
const ASKED: &str = "?";
/// Jira's search does not know a new ticket at once.
const FOUND_AFTER: i64 = 120_000;

/// Tells one place. Each has its own memory, so a broken one holds up nobody else.
pub struct Notify {
    db: Connection,
    cfg: Config,
    to: Receiver,
    http: ureq::Agent,
    stats: Arc<Stats>,
    stuck: bool,
    fails: u32,
    next: Instant,
    /// What was refused, how often, and when it is tried again.
    refused: HashMap<String, (u32, Instant)>,
    /// What was told since `until`, because something behind it could not be.
    said: HashSet<String>,
}

/// Everybody who is told.
fn receivers(cfg: &Config) -> Vec<Receiver> {
    let first = (!cfg.notify.url.is_empty()).then(|| Receiver { kind: "webhook".into(), url: cfg.notify.url.clone(), ..Default::default() });
    first.into_iter().chain(cfg.notify.also.iter().cloned()).collect()
}
impl Receiver {
    fn called(&self) -> String {
        if self.name.is_empty() { "notify.url".into() } else { format!("'{}'", self.name) }
    }
    fn key(&self) -> Result<String> {
        // Read each time, so that a new key needs no restart.
        let Some(f) = &self.key_file else { return Ok(String::new()) };
        let k = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string();
        ensure!(!k.is_empty() && !k.contains(char::is_control), "{} must hold one line", f.display());
        Ok(k)
    }
    /// Whether each incident is a thing of its own there, and not a line in a message.
    fn tickets(&self) -> bool {
        matches!(self.kind.as_str(), "pagerduty" | "jira" | "thehive")
    }
}

fn http(cfg: &Config) -> Result<ureq::Agent> {
    client(cfg.notify.ca_file.as_deref(), Duration::from_secs(15), 0)
}

/// Asks other servers. `ca_file` names the certificates to trust instead of the public ones.
pub fn client(ca_file: Option<&std::path::Path>, time: Duration, redirects: u32) -> Result<ureq::Agent> {
    use ureq::tls::{parse_pem, PemItem, RootCerts, TlsConfig};
    let roots = match ca_file {
        None => RootCerts::WebPki,
        Some(f) => {
            let pem = std::fs::read(f).with_context(|| format!("reading {}", f.display()))?;
            let certs: Vec<_> = parse_pem(&pem).filter_map(|i| if let Ok(PemItem::Certificate(c)) = i { Some(c) } else { None }).collect();
            ensure!(!certs.is_empty(), "{} holds no certificate in PEM format", f.display());
            RootCerts::new_with_certs(&certs)
        }
    };
    Ok(ureq::Agent::config_builder().timeout_global(Some(time)).timeout_connect(Some(Duration::from_secs(15))).max_redirects(redirects).tls_config(TlsConfig::builder().root_certs(roots).build()).build().into())
}

/// Sends JSON and gives back what was answered. `secret` never shows up in an error.
fn ask(http: &ureq::Agent, method: &str, url: &str, login: Option<String>, body: &Value, secret: &str) -> Result<(u16, Value)> {
    let hide = |s: String| if secret.is_empty() { s } else { s.replace(secret, "(secret)") };
    let mut r = ureq::http::Request::builder().method(method).uri(url).header("content-type", "application/json").header("accept", "application/json");
    if let Some(l) = login {
        r = r.header("authorization", l);
    }
    let r = r.body(body.to_string()).map_err(|_| anyhow!("the address or the key has characters that do not belong there"))?;
    let r = http.configure_request(r).http_status_as_error(false).build();
    let mut res = http.run(r).map_err(|e| anyhow!("{}", hide(e.to_string())))?;
    let said = res.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
    let code = res.status().as_u16();
    // TheHive refuses what it has already. Then somebody was told.
    if !(200..300).contains(&code) && !(code == 400 && said.contains("already exist")) {
        return Err(Refused(code, hide(plain(&said, 300))).into());
    }
    Ok((code, serde_json::from_str(&said).unwrap_or_default()))
}

/// Sends a message to try the settings.
pub fn test(cfg: &Config) -> Result<()> {
    let all = receivers(cfg);
    ensure!(!all.is_empty(), "notify.url and notify.also are empty, so nobody is told about serious incidents");
    let mut bad = vec![];
    for to in all {
        let item = Item { about: About::Own, line: "This is a test. Messages about serious incidents arrive here.".into(), link: String::new() };
        match send(&http(cfg)?, cfg, &to, &[&item], &[], None, None) {
            Ok(None) => println!("{}: the message was taken.", to.called()),
            Ok(Some(more)) => println!("{}: the message was taken ({more}).", to.called()),
            Err(e) => bad.push(format!("{}: {e:#}", to.called())),
        }
    }
    ensure!(bad.is_empty(), "the message was not taken\n{}", bad.join("\n"));
    Ok(())
}

/// Hands over the items: all in one message for a chat or by mail, one alone for a ticket.
/// `known` is the ticket of the incident, if there is one. Gives back the ticket, and for
/// mail who did not get it.
fn send(http: &ureq::Agent, cfg: &Config, to: &Receiver, items: &[&Item], more: &[(i64, i64)], known: Option<&str>, label: Option<&str>) -> Result<Option<String>> {
    let key = to.key()?;
    let bearer = || Some(format!("Bearer {key}"));
    let base = to.url.trim_end_matches('/');
    let lines: Vec<String> = items.iter().map(|i| format!("{}{}", i.line, i.link)).chain((!more.is_empty()).then(|| format!("{} more incidents of this kind", more.len()))).collect();
    let incidents = items.iter().filter_map(|i| if let About::Incident { id, score } = i.about { Some((id, score)) } else { None }).chain(more.iter().copied());
    match to.kind.as_str() {
        "webhook" => {
            // Slack, Mattermost and Teams read "text", Discord "content". Nobody is called
            // by name. Other programs read the numbers.
            let text = format!("NabaSIEM\n{}", lines.join("\n"));
            let incidents: Vec<_> = incidents.map(|(id, score)| json!({"id": id, "score": score})).collect();
            let body = json!({"incidents": incidents, "text": text, "content": text.chars().take(1_900).collect::<String>(), "allowed_mentions": {"parse": []}, "source": "nabasiem"});
            // The address itself is often the secret.
            let url = if to.url.is_empty() { &key } else { &to.url };
            ask(http, "POST", url, None, &body, url)?;
            return Ok(None);
        }
        "email" => {
            let worst = incidents.max_by_key(|i| i.1);
            let subject = match worst {
                Some((id, score)) => format!("[NabaSIEM] Incident {id}, score {score}"),
                None => "[NabaSIEM] Something needs a person".into(),
            };
            let login = (!to.user.is_empty()).then_some((to.user.as_str(), key.as_str()));
            let not = crate::mail::send(&crate::mail::Mail { server: &to.server, login, from: &to.from, to: &to.to, subject: &subject, text: &(lines.join("\n") + "\n"), ca_file: cfg.notify.ca_file.as_deref() })?;
            return Ok((!not.is_empty()).then(|| format!("not for {}", not.join(", "))));
        }
        _ => {}
    }
    let [item] = items else { bail!("one at a time") };
    let title: String = item.line.chars().take(240).collect();
    let text = lines.join("\n");
    let page = item.link.trim();
    match to.kind.as_str() {
        "pagerduty" => {
            let url = if to.url.is_empty() { "https://events.pagerduty.com/v2/enqueue" } else { &to.url };
            let (about, severity) = match item.about {
                About::Incident { id, score } => (id.to_string(), if score >= 85 { "critical" } else { "error" }),
                About::Waiting(id) => (id.to_string(), "error"),
                About::Closed(id) => (id.to_string(), ""),
                // Nothing says when it is over. So a call that somebody left open must not take in the next one.
                About::Own => (format!("server-{}", &sha256_hex(&[&item.key(), &(now_ms() / 86_400_000).to_string()])[..12]), "warning"),
            };
            let mut body = json!({"routing_key": key, "dedup_key": format!("nabasiem-{about}"), "event_action": "resolve"});
            if !matches!(item.about, About::Closed(_)) {
                body["event_action"] = json!("trigger");
                body["payload"] = json!({"summary": item.line.chars().take(1000).collect::<String>(), "source": "nabasiem", "severity": severity});
                if !page.is_empty() {
                    body["links"] = json!([{"href": page, "text": "Open the incident"}]);
                }
            }
            ask(http, "POST", url, None, &body, &key)?;
            Ok(Some("sent".into()))
        }
        "jira" => {
            let login = || if to.user.is_empty() { bearer() } else { Some(format!("Basic {}", B64.encode(format!("{}:{key}", to.user)))) };
            if let Some(k) = known {
                ask(http, "POST", &format!("{base}/rest/api/2/issue/{k}/comment"), login(), &json!({"body": text}), &key)?;
                return Ok(Some(k.into()));
            }
            let kind = if to.issue_type.is_empty() { "Task" } else { &to.issue_type };
            let mut fields = json!({"project": {"key": to.project}, "issuetype": {"name": kind}, "summary": title, "description": text, "labels": ["nabasiem"]});
            if let Some(label) = label {
                fields["labels"] = json!(["nabasiem", label]);
            }
            let said = ask(http, "POST", &format!("{base}/rest/api/2/issue"), login(), &json!({"fields": fields}), &key)?.1;
            Ok(Some(jira_key(&said["key"]).context("the answer names no ticket")?))
        }
        "thehive" => {
            let (what, severity) = match item.about {
                About::Incident { id, score } => (format!("incident-{id}"), if score >= 85 { 4 } else { 3 }),
                About::Waiting(id) | About::Closed(id) => (format!("incident-{id}"), 3),
                // Each is an alert of its own, because nothing here says when it is over.
                About::Own => (format!("server-{}", now_ms()), 2),
            };
            let mut body = json!({"title": title, "description": text, "severity": severity});
            if let Some(k) = known {
                if !matches!(item.about, About::Incident { .. }) {
                    // The title goes on saying what it is about.
                    body = json!({"summary": text});
                }
                ask(http, "PATCH", &format!("{base}/api/v1/alert/{k}"), bearer(), &body, &key)?;
                return Ok(Some(k.into()));
            }
            (body["type"], body["source"], body["sourceRef"], body["tags"]) = (json!("siem"), json!("NabaSIEM"), json!(what), json!(["nabasiem"]));
            if !page.is_empty() {
                body["externalLink"] = json!(page);
            }
            let said = ask(http, "POST", &format!("{base}/api/v1/alert"), bearer(), &body, &key)?.1;
            Ok(said["_id"].as_str().filter(|k| k.len() < 100 && k.chars().all(|c| c.is_ascii_alphanumeric() || "-_~".contains(c))).map(String::from))
        }
        k => bail!("unknown kind {k}"),
    }
}

fn jira_key(v: &Value) -> Option<String> {
    v.as_str().filter(|k| k.len() < 100 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')).map(String::from)
}
/// The ticket that an earlier try made, although its answer never got here.
fn jira_find(http: &ureq::Agent, to: &Receiver, label: &str) -> Result<Option<String>> {
    let key = to.key()?;
    let base = to.url.trim_end_matches('/');
    let login = if to.user.is_empty() { format!("Bearer {key}") } else { format!("Basic {}", B64.encode(format!("{}:{key}", to.user))) };
    // The cloud and the server that one runs oneself have parted ways here.
    let cloud = base.split("://").nth(1).and_then(|h| h.split(['/', ':']).next()).is_some_and(|h| h.ends_with(".atlassian.net"));
    let way = if cloud { "3/search/jql" } else { "2/search" };
    let body = json!({"jql": format!("project = \"{}\" AND labels = \"{label}\" ORDER BY created ASC", to.project.replace(['"', '\\'], "")), "maxResults": 1, "fields": ["summary"]});
    Ok(jira_key(&ask(http, "POST", &format!("{base}/rest/api/{way}"), Some(login), &body, &key)?.1["issues"][0]["key"]))
}

impl Notify {
    /// One for every place that is told.
    pub fn all(cfg: &Config, stats: &Arc<Stats>) -> Result<Vec<Self>> {
        receivers(cfg).into_iter().map(|to| Self::open(cfg.clone(), to, stats.clone())).collect()
    }
    fn open(cfg: Config, to: Receiver, stats: Arc<Stats>) -> Result<Self> {
        let db = store::open(&cfg.data_dir)?;
        let n = Self { http: http(&cfg)?, db, cfg, to, stats, stuck: false, fails: 0, next: Instant::now(), refused: HashMap::new(), said: HashSet::new() };
        // What happened before anyone wanted to hear of it is not news.
        if store::meta_get(&n.db, &n.place())?.is_none() {
            let until = n.newest()?;
            n.db.execute("INSERT OR REPLACE INTO told_to(receiver,incident,score) SELECT ?1,id,score FROM incidents WHERE status='open'", [&n.to.name])?;
            store::meta_set(&n.db, &n.place(), &serde_json::to_string(&until)?)?;
        }
        Ok(n)
    }
    fn place(&self) -> String {
        if self.to.name.is_empty() { PLACE.into() } else { format!("{PLACE}:{}", self.to.name) }
    }
    fn newest(&self) -> Result<(i64, i64)> {
        let max = |table: &str| self.db.query_row(&format!("SELECT COALESCE(MAX(id),0) FROM {table}"), [], |r| r.get(0));
        Ok((max("alerts")?, max("actions")?))
    }

    /// Everything that nobody was told yet.
    fn news(&self) -> Result<News> {
        let n = &self.cfg.notify;
        let (alert, action): (i64, i64) = store::meta_get(&self.db, &self.place())?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let mut out = News { until: self.newest()?, ..Default::default() };
        let many: bool = self.db.query_row("SELECT COUNT(DISTINCT tenant)>1 FROM tokens", [], |r| r.get(0))?;
        let of = |tenant: &str| if many { format!("[{}] ", plain(tenant, 60)).replace(['[', ']'], "") } else { String::new() };
        let link = |id: i64| if n.console.is_empty() { String::new() } else { format!(" {}/#/incident/{id}", n.console.trim_end_matches('/')) };

        let all: Vec<(i64, String, i64)> = self.db
            .prepare_cached("SELECT i.id,i.tenant,i.score FROM incidents i LEFT JOIN told_to t ON t.receiver=?3 AND t.incident=i.id WHERE i.status='open' AND i.score>=?1 AND (t.incident IS NULL OR t.score<?1 OR i.score>=t.score+?2) ORDER BY i.score DESC,i.id")?
            .query_map(params![self.to.min_score.unwrap_or(n.min_score), WORSE, self.to.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, tenant, score) in &all {
            if out.items.len() == MOST {
                out.more.push((*id, *score));
            } else {
                let titles: Vec<String> = self.db
                    .prepare_cached("SELECT title FROM alerts WHERE incident_id=?1 GROUP BY title ORDER BY MIN(CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END),MIN(id) LIMIT 3")?
                    .query_map([id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<_>>()?;
                let mut line = format!("{}Incident {id}, score {score}: {}", of(tenant), titles.iter().map(|t| plain(t, 120)).collect::<Vec<_>>().join(", "));
                if n.names {
                    let hosts: Vec<String> = self.db
                        .prepare_cached("SELECT value FROM incident_entities WHERE incident_id=?1 AND kind IN ('host','user') ORDER BY kind,value LIMIT 5")?
                        .query_map([id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<_>>()?;
                    if !hosts.is_empty() {
                        line += &format!(". It involves {}", hosts.iter().map(|h| plain(h, 80)).collect::<Vec<_>>().join(", "));
                    }
                }
                out.items.push(Item { about: About::Incident { id: *id, score: *score }, line, link: link(*id) });
            }
        }
        if self.to.tickets() {
            // Those become tickets in the next round.
            out.more.clear();
            let over: Vec<(i64, Option<i64>, Option<String>)> = self.db
                .prepare_cached("SELECT i.id,i.merged_into,i.disposition FROM told_to t JOIN incidents i ON i.id=t.incident WHERE t.receiver=?1 AND t.score>=0 AND t.ticket IS NOT NULL AND i.status<>'open' ORDER BY i.id LIMIT ?2")?
                .query_map(params![self.to.name, MOST as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            out.items.extend(over.into_iter().map(|(id, into, how)| {
                let how = match (into, how) {
                    (Some(into), _) => format!("is now part of incident {into}"),
                    (_, how) => format!("was closed as {}", plain(&how.unwrap_or_default().replace('_', " "), 40)),
                };
                Item { about: About::Closed(id), line: format!("Incident {id} {how}"), link: link(id) }
            }));
        }

        let own: Vec<(String, String, i64)> = self.db
            .prepare_cached("SELECT tenant,title,COUNT(*) FROM alerts WHERE id>?1 AND id<=?2 AND rule_id LIKE ?3 GROUP BY tenant,title ORDER BY tenant,title LIMIT 20")?
            .query_map(params![alert, out.until.0, OWN_RULES], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        out.items.extend(own.iter().map(|(t, title, n)| Item { about: About::Own, line: format!("{}{}{}", of(t), plain(title, 120), if *n > 1 { format!(" ({n} times)") } else { String::new() }), link: String::new() }));

        if n.approvals {
            let mut waiting: BTreeMap<(String, i64), (Vec<String>, i64)> = BTreeMap::new();
            let mut st = self.db.prepare_cached("SELECT tenant,incident_id,action,expires_at FROM actions WHERE id>?1 AND id<=?2 AND status='pending' AND expires_at>?3 ORDER BY id LIMIT 200")?;
            for r in st.query_map([action, out.until.1, now_ms()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))? {
                let (tenant, id, what, ends) = r?;
                let w = waiting.entry((tenant, id)).or_insert((vec![], ends));
                w.0.push(what.replace('_', " "));
                w.1 = w.1.min(ends);
            }
            for ((tenant, id), (what, ends)) in waiting.into_iter().take(MOST) {
                let until = chrono::DateTime::from_timestamp_millis(ends).unwrap_or_default().format("%H:%M UTC");
                let line = format!("{}Incident {id} waits for a decision until {until}: {}", of(&tenant), what.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
                out.items.push(Item { about: About::Waiting(id), line, link: link(id) });
            }
        }
        Ok(out)
    }

    /// Whether something was sent.
    pub fn step(&mut self) -> Result<bool> {
        if Instant::now() < self.next {
            return Ok(false);
        }
        // Said directly, because a part that hangs raises no alert.
        let stuck = self.stats.stuck();
        if stuck.is_empty() {
            self.stuck = false;
        }
        let hangs = !stuck.is_empty() && !self.stuck;
        let mut news = self.news()?;
        if hangs {
            news.items.insert(0, Item { about: About::Own, line: format!("The server itself hangs, and attacks may not be seen: {}", stuck.join(", ")), link: String::new() });
        }
        if !news.items.is_empty() {
            crate::cluster::confirmed_here()?;
        }
        let told = if self.to.tickets() { self.tickets(&news.items) } else if news.items.is_empty() { Ok((false, true)) } else { self.message(&news).map(|()| (true, true)) };
        let (sent, all) = match told {
            Ok(x) => x,
            Err(e) => {
                if only_this(&e) {
                    // Each of them waits for itself. The next may be taken.
                    self.next = Instant::now() + PAUSE;
                    return Err(e.context(format!("{} refuses a message, which is tried again", self.to.called())));
                }
                self.fails += 1;
                self.next = Instant::now() + Duration::from_secs(30 << self.fails.min(5));
                if self.fails == FAILS {
                    self.stats.trouble(format!("{} is not told about serious incidents, because messages cannot be delivered: {e:#}", self.to.called()));
                }
                return Err(e.context(format!("a message to {} was not taken and is sent again later", self.to.called())));
            }
        };
        if sent {
            (self.fails, self.next) = (0, Instant::now() + PAUSE);
        }
        if !all {
            return Ok(sent);
        }
        self.stuck |= hangs;
        self.said.clear();
        let until = serde_json::to_string(&news.until)?;
        if store::meta_get(&self.db, &self.place())?.as_deref() != Some(&until) {
            store::meta_set(&self.db, &self.place(), &until)?;
        }
        Ok(sent)
    }

    /// Takes away all pauses, for tests.
    pub fn now(&mut self) {
        self.next = Instant::now();
        self.refused.values_mut().for_each(|r| r.1 = Instant::now());
    }

    fn message(&mut self, news: &News) -> Result<()> {
        let not = send(&self.http, &self.cfg, &self.to, &news.items.iter().collect::<Vec<_>>(), &news.more, None, None)?;
        if let Some(who) = not.filter(|w| self.refused.insert(w.clone(), (1, Instant::now())).is_none()) {
            self.stats.trouble(format!("Messages of {} do not reach everybody. The mail server took them, but {who}", self.to.called()));
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let told = news.items.iter().filter_map(|i| if let About::Incident { id, score } = i.about { Some((id, score)) } else { None });
        for (id, score) in told.chain(news.more.iter().copied()) {
            remember(&tx, &self.to.name, id, score, None)?;
        }
        Ok(tx.commit()?)
    }

    /// Each on its own. One that is refused, such as a comment on a ticket that somebody
    /// locked, holds up nobody else. Says whether something was sent and whether all was.
    fn tickets(&mut self, items: &[Item]) -> Result<(bool, bool)> {
        let (mut sent, mut all, mut no) = (false, true, None);
        for i in items {
            let (key, once) = (i.key(), matches!(i.about, About::Own | About::Waiting(_)));
            if once && self.said.contains(&key) {
                continue;
            }
            let tried = self.refused.get(&key).copied();
            if tried.is_some_and(|t| Instant::now() < t.1) {
                all &= !once;
                continue;
            }
            match self.ticket(i) {
                Ok(()) => {
                    sent = true;
                    self.refused.remove(&key);
                }
                Err(e) if only_this(&e) => {
                    let n = tried.map_or(1, |t| t.0 + 1);
                    if n == 3 {
                        self.stats.trouble(format!("{} refuses a message again and again, so nobody there knows of it: {}. {e:#}", self.to.called(), i.line));
                    }
                    if self.refused.len() > 1000 {
                        self.refused.clear();
                    }
                    self.refused.insert(key.clone(), (n, Instant::now() + Duration::from_secs(60 << n.min(5))));
                    no.get_or_insert(e);
                    if once && n < 3 {
                        all = false;
                        continue;
                    }
                }
                Err(e) => return Err(e),
            }
            if once {
                self.said.insert(key);
            }
        }
        match no {
            Some(e) if !sent => Err(e),
            Some(e) => {
                eprintln!("{} refuses a message, which is tried again: {e:#}", self.to.called());
                Ok((sent, all))
            }
            None => Ok((sent, all)),
        }
    }

    /// Belongs to this installation and this incident.
    fn label(&self, id: i64) -> Result<String> {
        let own = match store::meta_get(&self.db, "installation")? {
            Some(x) => x,
            None => {
                let x = format!("{:08x}", rand::random::<u32>());
                store::meta_set(&self.db, "installation", &x)?;
                x
            }
        };
        Ok(format!("nabasiem-{own}-{id}"))
    }

    /// Kept at once, so that a failure at the next one makes no second ticket of this one.
    fn ticket(&self, i: &Item) -> Result<()> {
        let id = match i.about { About::Incident { id, .. } | About::Waiting(id) | About::Closed(id) => id, About::Own => 0 };
        let known: Option<(i64, Option<String>)> = self.db.prepare_cached("SELECT score,ticket FROM told_to WHERE receiver=?1 AND incident=?2")?.query_row(params![self.to.name, id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let asked: Option<i64> = known.as_ref().and_then(|k| k.1.as_deref()?.strip_prefix(ASKED)).map(|t| t.parse().unwrap_or(0));
        let mut ticket = known.as_ref().and_then(|k| k.1.clone()).filter(|t| !t.starts_with(ASKED));
        if matches!(i.about, About::Waiting(_)) && ticket.is_none() && self.to.kind != "pagerduty" {
            // Below the score from which this place wants to hear of it.
            return Ok(());
        }
        let mut label = None;
        if self.to.kind == "jira" && id > 0 && ticket.is_none() {
            // The answer to this can get lost, and a second try would make a second ticket.
            let l = self.label(id)?;
            if let Some(at) = asked {
                ticket = jira_find(&self.http, &self.to, &l)?;
                if ticket.is_none() && (0..FOUND_AFTER).contains(&(now_ms() - at)) {
                    return Err(Refused(409, "the answer about a new ticket got lost, and the search may not know the ticket yet".into()).into());
                }
            }
            if ticket.is_none() {
                remember(&self.db, &self.to.name, id, -1, Some(&format!("{ASKED}{}", now_ms())))?;
            }
            label = Some(l);
        }
        let go = |t: Option<&str>| send(&self.http, &self.cfg, &self.to, &[i], &[], t, label.as_deref());
        let ticket = match go(ticket.as_deref()) {
            // Somebody deleted it there.
            Err(e) if ticket.is_some() && e.downcast_ref::<Refused>().is_some_and(|r| matches!(r.0, 404 | 410)) => if matches!(i.about, About::Closed(_)) { None } else { go(None)? },
            Err(e) => {
                if e.downcast_ref::<Refused>().is_some_and(|r| r.0 < 500) {
                    // This says that none was made.
                    self.db.execute("DELETE FROM told_to WHERE receiver=?1 AND incident=?2 AND ticket LIKE '?%'", params![self.to.name, id])?;
                }
                return Err(e);
            }
            Ok(t) => t.or(ticket),
        };
        match i.about {
            About::Incident { id, score } => remember(&self.db, &self.to.name, id, score, ticket.as_deref()),
            // Open again, it is told again.
            About::Closed(id) => remember(&self.db, &self.to.name, id, -1, ticket.as_deref()),
            About::Waiting(id) => remember(&self.db, &self.to.name, id, known.map_or(0, |k| k.0), ticket.as_deref()),
            About::Own => Ok(()),
        }
    }

    /// Trouble here never ends the server.
    pub fn run(mut self, stop: Arc<AtomicBool>) -> Result<()> {
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = self.step() {
                eprintln!("{e:#}");
            }
            for _ in 0..20 {
                if !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Ok(())
    }
}

fn remember(c: &Connection, receiver: &str, id: i64, score: i64, ticket: Option<&str>) -> Result<()> {
    c.prepare_cached("INSERT INTO told_to VALUES(?1,?2,?3,?4) ON CONFLICT DO UPDATE SET score=?3,ticket=?4")?.execute(params![receiver, id, score, ticket])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_can_neither_call_people_nor_place_a_link() {
        assert_eq!(plain("<!channel> @here [x](http://evil.example)\n*b*", 100), "!channel here x(http evil.example)b");
    }
}
