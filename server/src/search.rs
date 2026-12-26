//! Searches every field of every stored line.
//!
//! A query is words that must all appear: `failed password`, `user:mia`,
//! `cmdline:*curl*`, `DestinationPort:>1024`, `ip:10.0.0.0/8`, `-process:cron`,
//! `(a OR b)`, `"an exact phrase"`. Any field of the original log can be named.
use crate::auth::Net;
use crate::filter::{self, hash, in_word, may_contain};
use crate::model::Event;
use crate::parse::{get, Parsers};
use crate::store;
use anyhow::{bail, Context, Result};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MAX_QUERY: usize = 2_000;
const MAX_DEPTH: usize = 20;
const MAX_TERMS: usize = 100;

#[derive(Debug)]
enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Term(Term),
}

#[derive(Debug)]
struct Term {
    field: Option<String>,
    test: Test,
    /// Words a matching line must hold, hashed, for the block filter.
    words: Vec<u64>,
    /// Pieces of text, also parts of words, that a matching line itself must hold.
    in_raw: Vec<String>,
}

#[derive(Debug)]
enum Test {
    /// The field exists.
    Any,
    Is(String),
    Like(Regex),
    Address(IpAddr),
    Network(Net),
    Above(f64),
    Below(f64),
    Pid(i64),
}

#[derive(Debug)]
pub struct Query(Node);

fn is_word_or_join(c: char) -> bool {
    in_word(c) || c == '.' || c == '-'
}

/// Turns text with * into a regular expression body.
fn glob(text: &str) -> String {
    text.split('*').map(regex::escape).collect::<Vec<_>>().join("(?s:.*)")
}

/// The words of a pattern that are complete, so not cut off by a *.
fn whole_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let pieces: Vec<&str> = text.split('*').collect();
    for (i, p) in pieces.iter().enumerate() {
        let p = if i > 0 { p.trim_start_matches(is_word_or_join) } else { p };
        let p = if i + 1 < pieces.len() { p.trim_end_matches(is_word_or_join) } else { p };
        filter::words(p, &mut |w| out.push(w.to_string()));
    }
    out
}

/// Everything of a pattern that must be in the line, also the parts of words next to a *.
fn pieces(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    text.split('*').for_each(|p| filter::words(p, &mut |w| out.push(w.to_string())));
    out
}

/// The part of an IPv4 network that all its addresses start with, such as "10.3.".
fn common_start(network: &str) -> Vec<String> {
    let Some((Ok(a), Ok(bits))) = network.split_once('/').map(|(a, b)| (a.parse::<std::net::Ipv4Addr>(), b.parse::<usize>())) else { return vec![] };
    let same = a.octets().iter().take(bits.min(32) / 8).map(u8::to_string).collect::<Vec<_>>();
    match same.len() {
        0 => vec![],
        4 => vec![same.join(".")],
        _ => vec![same.join(".") + "."],
    }
}

impl Term {
    fn text(text: &str) -> Result<Self> {
        let t = text.to_lowercase();
        // A match must not start or end inside a word, nor inside an address or
        // name joined by dots, because that is how the filter cuts text.
        let edge = |run: String| -> &'static str {
            let run = run.trim_matches(|c| c == '.' || c == '-');
            if run.contains(['.', '-']) { "strict" } else if run.is_empty() { "" } else { "word" }
        };
        let first = edge(t.chars().take_while(|c| is_word_or_join(*c)).collect());
        let last = edge(t.chars().rev().take_while(|c| is_word_or_join(*c)).collect());
        let before = match first {
            "strict" => r"(?:^|[^\w.\-])",
            "word" => r"(?:^|\W)",
            _ => "",
        };
        let after = match last {
            "strict" => r"(?:$|[^\w.\-]|[.\-]+(?:$|[^\w.\-]))",
            "word" => r"(?:$|\W)",
            _ => "",
        };
        let words = whole_words(&t);
        Ok(Self { field: None, test: Test::Like(Regex::new(&format!("{before}{}{after}", glob(&t)))?), words: words.iter().map(|w| hash(w)).collect(), in_raw: pieces(&t) })
    }

    fn field(name: &str, value: &str) -> Result<Self> {
        let name = match name.to_lowercase().as_str() {
            n if BUILT_IN.contains(&n) || n == "ip" => n.to_string(),
            _ => name.to_string(),
        };
        let v = value.to_lowercase();
        let of = |test, words: Vec<String>, in_raw: Vec<String>| Self {
            words: words.iter().map(|w| hash(w)).collect(),
            in_raw: if DERIVED.contains(&name.as_str()) { vec![] } else { in_raw },
            field: Some(name.clone()),
            test,
        };
        let no = Vec::new;
        if v == "*" {
            return Ok(of(Test::Any, no(), no()));
        }
        if matches!(name.as_str(), "ip" | "src_ip" | "dst_ip") {
            if let Ok(a) = v.parse::<IpAddr>() {
                let a = a.to_canonical();
                // One IPv6 address can be written in many ways, so it is not looked up by text.
                let text = if a.is_ipv4() { vec![a.to_string()] } else { no() };
                return Ok(of(Test::Address(a), text.clone(), text));
            }
            if v.contains('/') {
                return Ok(of(Test::Network(Net::parse(&v).with_context(|| format!("'{value}' is not a network"))?), no(), common_start(&v)));
            }
        }
        if name == "pid" {
            return Ok(of(Test::Pid(v.parse().ok().with_context(|| format!("'{value}' is not a process number"))?), no(), no()));
        }
        if let Some(n) = v.strip_prefix('>').and_then(|n| n.parse().ok()) {
            return Ok(of(Test::Above(n), no(), no()));
        }
        if let Some(n) = v.strip_prefix('<').and_then(|n| n.parse().ok()) {
            return Ok(of(Test::Below(n), no(), no()));
        }
        let (words, in_raw) = (whole_words(&v), pieces(&v));
        Ok(of(if v.contains('*') { Test::Like(Regex::new(&format!("^{}$", glob(&v)))?) } else { Test::Is(v) }, words, in_raw))
    }

    fn matches(&self, e: &Event) -> bool {
        let Some(name) = &self.field else { return leaves(e, &mut |s| self.compare(s)) };
        match name.as_str() {
            "ip" => [&e.src_ip, &e.dst_ip].into_iter().flatten().any(|v| self.compare(v)),
            "pid" => matches!(self.test, Test::Any) && e.pid.is_some() || matches!(self.test, Test::Pid(n) if e.pid == Some(n)),
            // People leave out the folder and the domain.
            "process" => e.process.as_deref().is_some_and(|v| self.compare(v) || self.compare(base_name(v))),
            "user" => e.user.as_deref().is_some_and(|v| self.compare(v) || self.compare(base_user(v))),
            n => match built_in(e, n) {
                Some(v) => v.is_some_and(|v| self.compare(v)),
                None => get(&e.fields, name).is_some_and(|v| value_any(v, &mut |s| self.compare(s))),
            },
        }
    }

    fn compare(&self, s: &str) -> bool {
        let address = || s.trim().parse::<IpAddr>().ok().map(|a| a.to_canonical());
        match &self.test {
            Test::Any => !s.is_empty(),
            Test::Is(t) => s.len() == t.len() && s.eq_ignore_ascii_case(t) || !s.is_ascii() && s.to_lowercase() == *t,
            Test::Like(re) => re.is_match(&s.to_lowercase()),
            Test::Address(a) => address() == Some(*a),
            Test::Network(n) => address().is_some_and(|a| n.contains(a)),
            Test::Above(n) => s.parse::<f64>().is_ok_and(|v| v > *n),
            Test::Below(n) => s.parse::<f64>().is_ok_and(|v| v < *n),
            Test::Pid(_) => false,
        }
    }
}

const BUILT_IN: &[&str] = &[
    "host", "user", "src_ip", "dst_ip", "process", "cmdline", "domain", "hash", "message", "activity", "outcome", "source", "product", "service",
    "category", "pid", "path", "sender",
];

/// Values we work out, so the line itself may not hold them.
const DERIVED: &[&str] =
    &["activity", "outcome", "source", "product", "service", "category", "pid", "ppid", "severity", "facility", "syslog_time", "audit_time", "sender"];

/// None when the name is not one of ours.
fn built_in<'a>(e: &'a Event, name: &str) -> Option<Option<&'a str>> {
    Some(match name {
        "host" => e.host.as_deref(),
        "user" => e.user.as_deref(),
        "src_ip" => e.src_ip.as_deref(),
        "dst_ip" => e.dst_ip.as_deref(),
        "process" => e.process.as_deref(),
        "cmdline" => e.cmdline.as_deref(),
        "domain" => e.domain.as_deref(),
        "hash" => e.hash.as_deref(),
        "message" => e.message.as_deref(),
        "activity" => e.activity.as_deref(),
        "outcome" => e.outcome.as_deref(),
        "source" => Some(&e.source),
        "product" => e.product.as_deref(),
        "service" => e.service.as_deref(),
        "category" => e.category.as_deref(),
        "path" => e.origin.as_ref().map(|o| o.path.as_str()),
        "sender" => e.sender.as_deref(),
        _ => return None,
    })
}

pub fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}
/// CORP\mia and mia@corp.example are both mia.
pub fn base_user(user: &str) -> &str {
    let u = user.rsplit('\\').next().unwrap_or(user);
    u.split('@').next().unwrap_or(u)
}

fn value_any(v: &Value, f: &mut dyn FnMut(&str) -> bool) -> bool {
    match v {
        Value::String(s) => f(s),
        Value::Number(n) => f(&n.to_string()),
        Value::Bool(b) => f(if *b { "true" } else { "false" }),
        Value::Array(a) => a.iter().any(|v| value_any(v, f)),
        Value::Object(m) => m.values().any(|v| value_any(v, f)),
        Value::Null => false,
    }
}
fn leaves(e: &Event, f: &mut dyn FnMut(&str) -> bool) -> bool {
    e.fields.values().any(|v| value_any(v, f))
        // Who handed a line in is not part of what it says, so it has to be asked for by name.
        || BUILT_IN.iter().filter(|n| **n != "sender").filter_map(|n| built_in(e, n).flatten()).any(&mut *f)
        || e.finding.as_ref().is_some_and(|x| f(&x.title))
        || e.origin.as_ref().is_some_and(|o| f(&o.host))
}

#[derive(Debug, PartialEq)]
enum Token {
    Open,
    Close,
    Not,
    Or,
    Text(String),
    Field(String, String),
}

fn tokens(q: &str) -> Result<Vec<Token>> {
    let mut out = Vec::new();
    let mut it = q.chars().peekable();
    while let Some(&c) = it.peek() {
        match c {
            c if c.is_whitespace() => {
                it.next();
            }
            '(' | ')' => {
                it.next();
                out.push(if c == '(' { Token::Open } else { Token::Close });
            }
            '-' | '!' => {
                it.next();
                out.push(Token::Not);
            }
            _ => {
                let (mut word, mut field, mut quoted) = (String::new(), None, false);
                while let Some(&c) = it.peek() {
                    if c == '"' {
                        it.next();
                        quoted = true;
                        loop {
                            match it.next() {
                                None => bail!("a quotation mark is not closed"),
                                Some('"') => break,
                                Some('\\') if it.peek() == Some(&'"') => word.extend(it.next()),
                                Some(c) => word.push(c),
                            }
                        }
                        break;
                    }
                    if c.is_whitespace() || c == ')' || c == '(' {
                        break;
                    }
                    it.next();
                    let name = !word.is_empty() && word.starts_with(|c: char| c.is_alphabetic() || c == '@') && word.chars().all(|c| in_word(c) || ".@#-".contains(c));
                    // C:\x, http://x and fe80::1 are values, not fields.
                    let next = it.clone().take(2).collect::<String>();
                    if c == ':' && field.is_none() && name && !next.starts_with(['\\', ':']) && next != "//" && next.starts_with(|c: char| !c.is_whitespace()) {
                        field = Some(std::mem::take(&mut word));
                    } else {
                        word.push(c);
                    }
                }
                out.push(match field {
                    Some(f) => Token::Field(f, word),
                    None if !quoted && word == "OR" => Token::Or,
                    None if !quoted && word == "NOT" => Token::Not,
                    None if !quoted && word == "AND" => continue,
                    None => Token::Text(word),
                });
            }
        }
    }
    Ok(out)
}

struct Reader {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
}
impl Reader {
    fn or(&mut self, depth: usize) -> Result<Node> {
        if depth > MAX_DEPTH {
            bail!("the search is nested too deeply");
        }
        let mut any = vec![self.and(depth)?];
        while self.tokens.next_if_eq(&Token::Or).is_some() {
            any.push(self.and(depth)?);
        }
        Ok(if any.len() == 1 { any.remove(0) } else { Node::Or(any) })
    }
    fn and(&mut self, depth: usize) -> Result<Node> {
        let mut all = Vec::new();
        while let Some(t) = self.tokens.peek() {
            if matches!(t, Token::Or | Token::Close) {
                break;
            }
            all.push(self.one(depth)?);
        }
        match all.len() {
            0 => bail!("something is missing next to OR or inside the brackets"),
            1 => Ok(all.remove(0)),
            _ => Ok(Node::And(all)),
        }
    }
    fn one(&mut self, depth: usize) -> Result<Node> {
        if depth > MAX_DEPTH {
            bail!("the search is nested too deeply");
        }
        match self.tokens.next().context("something is missing after the minus sign")? {
            Token::Not => Ok(Node::Not(Box::new(self.one(depth + 1)?))),
            Token::Open => {
                let n = self.or(depth + 1)?;
                if self.tokens.next() != Some(Token::Close) {
                    bail!("a bracket is not closed");
                }
                Ok(n)
            }
            Token::Text(t) => Ok(Node::Term(Term::text(&t)?)),
            Token::Field(f, v) => Ok(Node::Term(Term::field(&f, &v)?)),
            Token::Close | Token::Or => bail!("a bracket or OR is in the wrong place"),
        }
    }
}

impl Query {
    /// An empty query matches everything.
    pub fn parse(q: &str) -> Result<Self> {
        if q.len() > MAX_QUERY {
            bail!("the search is too long");
        }
        let t = tokens(q)?;
        if t.is_empty() {
            return Ok(Self(Node::And(vec![])));
        }
        if t.len() > MAX_TERMS {
            bail!("the search has too many parts");
        }
        let mut r = Reader { tokens: t.into_iter().peekable() };
        let n = r.or(0)?;
        if r.tokens.next().is_some() {
            bail!("a bracket is closed that was never opened");
        }
        Ok(Self(n))
    }

    pub fn matches(&self, e: &Event) -> bool {
        fn go(n: &Node, e: &Event) -> bool {
            match n {
                Node::And(v) => v.iter().all(|n| go(n, e)),
                Node::Or(v) => v.iter().any(|n| go(n, e)),
                Node::Not(n) => !go(n, e),
                Node::Term(t) => t.matches(e),
            }
        }
        go(&self.0, e)
    }

    /// Whether a block with this filter is worth opening.
    fn may_match(&self, bits: &[u8]) -> bool {
        self.possible(&|t| t.words.iter().all(|w| may_contain(bits, *w)))
    }
    /// Whether a line is worth parsing. `line` must be in lower case. `fixed` are the
    /// fields that some parser fills with a value of its own.
    fn may_match_line(&self, line: &str, fixed: &[&str]) -> bool {
        self.possible(&|t| t.in_raw.iter().all(|w| line.contains(w.as_str())) || t.field.as_deref().is_some_and(|f| fixed.contains(&f)))
            || rewritten(line)
    }
    fn possible(&self, f: &dyn Fn(&Term) -> bool) -> bool {
        fn go(n: &Node, f: &dyn Fn(&Term) -> bool) -> bool {
            match n {
                Node::And(v) => v.iter().all(|n| go(n, f)),
                Node::Or(v) => v.iter().any(|n| go(n, f)),
                Node::Not(_) => true,
                Node::Term(t) => f(t),
            }
        }
        go(&self.0, f)
    }
}

#[derive(Serialize)]
pub struct Found {
    pub events: Vec<Event>,
    /// Pass this back as `before` to see older results. None when everything was searched.
    pub next: Option<i64>,
    pub blocks_opened: usize,
    pub blocks_skipped: usize,
    /// Parts of the database that can no longer be read.
    pub damaged: usize,
    /// The most common values among these results.
    pub top: BTreeMap<&'static str, Vec<(String, usize)>>,
}

pub struct Limits {
    pub from: i64,
    pub to: i64,
    /// Only blocks older than this one.
    pub before: Option<i64>,
    pub rows: usize,
    pub time: Duration,
}

/// Whether parsing can bring out words that the text of this line does not show.
/// `line` must be in lower case.
fn rewritten(line: &str) -> bool {
    // An IPv4 address written as IPv6, and hexadecimal text in Linux audit records.
    if line.contains(":ffff:") || line.contains("audit(") {
        return true;
    }
    if !line.contains('\\') {
        return false;
    }
    // \u0041 is a letter. All other escapes in JSON stand for characters between words.
    let mut bytes = line.bytes();
    while let Some(b) = bytes.next() {
        if b == b'\\' && bytes.next() == Some(b'u') {
            return true;
        }
    }
    line.contains("cef:")
}

/// Which blocks to go through.
pub struct Part {
    pub from: i64,
    pub to: i64,
    /// Only blocks between these two, without them.
    pub after: i64,
    pub before: i64,
    pub time: Duration,
}
#[derive(Default)]
pub struct Scanned {
    /// Go on before this one. None when nothing is left.
    pub next: Option<i64>,
    pub opened: usize,
    pub skipped: usize,
    pub damaged: usize,
}
/// Hands over every event that matches, block by block, the newest block first, until time
/// is up or `each` says that it has enough. At least one block is always done.
pub fn scan(c: &Connection, parsers: &Parsers, tenant: &str, q: &Query, l: &Part, each: &mut dyn FnMut(Event) -> bool) -> Result<Scanned> {
    let mut out = Scanned::default();
    let Some(tid) = store::tenant_id(c, tenant)? else { return Ok(out) };
    let mut more = true;
    let started = Instant::now();
    let fixed = parsers.fixed();
    let mut lower = String::new();
    // An event never carries a later time than its arrival, so blocks that arrived
    // before the period cannot hold anything from it.
    let mut blocks = c.prepare_cached(
        "SELECT b.id,f.data FROM blocks b LEFT JOIN filters f ON f.block=b.id
         WHERE b.tid=?1 AND b.received>=?2 AND b.id<?4 AND b.id>?5 AND (f.block IS NULL OR (f.last>=?2 AND f.first<=?3)) ORDER BY b.id DESC")?;
    let mut rows = blocks.query(params![tid, l.from, l.to, l.before, l.after])?;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        if out.opened > 0 && (!more || started.elapsed() > l.time) {
            out.next = Some(id + 1);
            break;
        }
        if r.get_ref(1)?.as_blob_or_null()?.is_some_and(|bits| !q.may_match(bits)) {
            out.skipped += 1;
            continue;
        }
        out.opened += 1;
        let data: Option<(Vec<u8>, String)> = c.prepare_cached("SELECT data,senders FROM blocks WHERE id=?1")?.query_row([id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let (data, senders) = data.context("a block vanished during the search")?;
        let (block, senders): (_, store::Senders) = (store::open_block(&data).unwrap_or_default(), serde_json::from_str(&senders).unwrap_or_default());
        if block.is_empty() {
            out.damaged += 1;
        }
        for (i, line) in store::lines(&block).enumerate() {
            let Ok((received, line)) = line else {
                out.damaged += 1;
                break;
            };
            if line.is_ascii() {
                lower.clear();
                lower.push_str(&line);
                lower.make_ascii_lowercase();
            } else {
                lower = line.to_lowercase();
            }
            if !q.may_match_line(&lower, &fixed) {
                continue;
            }
            let mut e = parsers.parse(tenant, format!("{id}-{i}"), received, &line);
            e.sender = senders.of(i).map(String::from);
            if (l.from..=l.to).contains(&e.time) && q.matches(&e) {
                more = each(e);
            }
        }
    }
    Ok(out)
}

/// What an event says in a field, by our name for it or by the name in the log.
pub fn value(e: &Event, name: &str) -> Option<String> {
    built_in(e, name).map_or_else(|| crate::parse::get_str(&e.fields, name), |v| v.map(String::from)).filter(|v| !v.is_empty()).map(|v| crate::respond::clean(&v, 200))
}

pub fn run(c: &Connection, parsers: &Parsers, tenant: &str, q: &Query, l: &Limits) -> Result<Found> {
    let mut events = vec![];
    let part = Part { from: l.from, to: l.to, after: 0, before: l.before.unwrap_or(i64::MAX), time: l.time };
    let s = scan(c, parsers, tenant, q, &part, &mut |e| {
        events.push(e);
        events.len() < l.rows
    })?;
    let mut out = Found { events, next: s.next, blocks_opened: s.opened, blocks_skipped: s.skipped, damaged: s.damaged, top: BTreeMap::new() };
    out.events.sort_by_key(|e| std::cmp::Reverse(e.time));
    for name in ["host", "user", "process", "src_ip", "dst_ip", "source", "activity"] {
        let mut n: BTreeMap<&str, usize> = BTreeMap::new();
        for v in out.events.iter().filter_map(|e| built_in(e, name).flatten()) {
            *n.entry(v).or_default() += 1;
        }
        let mut n: Vec<(String, usize)> = n.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        n.sort_by_key(|x| std::cmp::Reverse(x.1));
        n.truncate(8);
        if !n.is_empty() {
            out.top.insert(name, n);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Builder;
    use std::path::Path;

    fn event(line: &str) -> Event {
        let p = Parsers::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../parsers")).unwrap();
        p.parse("t", "1-0".into(), 1_798_000_000_000, line)
    }

    #[test]
    fn queries_mean_what_they_say_and_filters_never_hide_a_match() {
        let win = event(&crate::parse::wrap("PC7", "Security", 0, r#"{"Channel":"Security","EventID":4688,"Computer":"PC7.corp.local","NewProcessName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c \"whoami\"\u0020/all","TargetUserName":"CORP\\Mia","NewProcessId":"0x1a4","Port":8443}"#));
        let ssh = event("<38>1 2026-12-22T10:00:00Z web01 sshd 7 - - Failed password for root from 203.0.113.9 port 4000 ssh2");
        let audit = event("type=PROCTITLE msg=audit(1797963431.772:105): proctitle=77686F616D69002D61");
        let mapped = event("<38>1 2026-12-22T10:00:00Z web01 sshd 7 - - Failed password for root from ::ffff:a03:9 port 4000 ssh2");
        let cef = event(r"CEF:0|V|P|1|7|Lo\gin|5|src=10.0.0.1 suser=CORP\mia");
        let coded = event(r#"{"Channel":"Security","EventID":4688,"Computer":"pc7","TargetUserName":"\u006dia"}"#);
        let cases = [
            (&win, "EventID:4688 host:pc7.corp.local", true), (&win, "eventid:4688", false), (&win, "process:cmd.exe", true),
            (&win, r"process:C:\Windows\System32\cmd.exe", true), (&win, "process:*\\cmd.exe", true), (&win, "process:cmd", false),
            (&win, "user:mia", true), (&win, "user:corp\\mia", true), (&win, "whoami", true), (&win, "whoam", false), (&win, "whoam*", true),
            (&win, "whoami -mia", false), (&win, "whoami -bob", true), (&win, "bob OR whoami", true), (&win, "(bob OR eve) whoami", false),
            (&win, "Port:>8000", true), (&win, "Port:<8000", false), (&win, "pid:420", true), (&win, "\"cmd /c\"", true), (&win, "activity:launch", true),
            (&win, "CommandLine:*", true), (&win, "Nothing:*", false), (&win, "pc7", true), (&win, "corp.local", false), (&win, "pc7.corp.local", true),
            (&win, "\"whoami\\\" /all\"", true), (&win, "path:Security", true), (&win, "cmdline:cmd*all", true),
            (&ssh, "failed password", true), (&ssh, "\"password failed\"", false), (&ssh, "ip:203.0.113.9", true), (&ssh, "ip:203.0.113.0/24", true),
            (&ssh, "ip:10.0.0.0/8", false), (&ssh, "203.0.113.9", true), (&ssh, "0.113.9", false), (&ssh, "203.0.*", true), (&ssh, "outcome:failure user:root", true),
            (&audit, "whoami", true), (&audit, "proctitle:*whoami*", true), (&audit, "cmdline:*whoami*", true), (&audit, "nmap", false),
            (&ssh, "severity:6", true), (&ssh, "facility:4", true), (&ssh, "severity:3", false), (&ssh, "host:web01 user:root", true), (&ssh, "user:*oot", true),
            (&mapped, "ip:10.3.0.9", true), (&mapped, "ip:10.3.0.0/16", true), (&mapped, "src_ip:10.4.0.0/16", false),
            (&cef, "login", true), (&cef, "user:mia", true), (&coded, "user:mia", true), (&coded, "mia", true),
            (&ssh, "FAILED", true), (&ssh, "", true), (&ssh, "NOT failed", false), (&ssh, "source:linux-sshd", true), (&ssh, "10:00:00", false),
        ];
        for (e, q, want) in cases {
            let parsed = Query::parse(q).unwrap();
            assert_eq!(parsed.matches(e), want, "{q}");
            let mut b = Builder::default();
            b.event(e);
            let bits = b.finish();
            assert!(!want || parsed.may_match(&bits), "the filter hides {q}");
            assert!(!want || parsed.may_match_line(&e.raw.to_lowercase(), &[]), "the quick check hides {q}");
        }
    }

    /// Asks for every value of real-looking lines by its own name.
    #[test]
    fn every_value_can_be_found_by_its_field() {
        let parsers = Parsers::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../parsers")).unwrap();
        let fixed = parsers.fixed();
        for line in [
            "<38>1 2026-12-22T10:00:00Z web01 sshd 7 - - Failed password for root from ::ffff:a03:9 port 4000 ssh2",
            "Dec 22 10:00:00 db-2 sudo[9]:   mia : TTY=pts/0 ; PWD=/home/mia ; USER=root ; COMMAND=/usr/bin/id",
            "node=db7 type=EXECVE msg=audit(1797963431.772:105): argc=3 a0=\"sh\" a1=\"-c\" a2=6375726C20687474703A2F2F78207C207368",
            r"<134>Dec 22 10:00:00 fw1 CEF:0|V|P|1.2|100|Lo\gin \| ok|5|src=10.0.0.1 dst=192.0.2.4 suser=CORP\\mia act=deny msg=a\=b",
            r#"{"Channel":"Security","EventID":4688,"Computer":"PC7.corp.local","NewProcessName":"C:\\Windows\\System32\\net.exe","CommandLine":"net \"user\"\tEv\u00e9 \u0061b\n/add","SubjectUserName":"MIA","NewProcessId":"0x1a4","Port":8443,"Ok":true}"#,
            "&\u{1}no known format at all, 10.1.2.3 STRASSE Straße",
        ] {
            for line in [line.to_string(), crate::parse::wrap("Host-9", "/var/log/x.log", 0, line)] {
                let e = parsers.parse("t", "1-0".into(), 1_798_000_000_000, &line);
                let mut b = Builder::default();
                b.event(&e);
                let bits = b.finish();
                let ours = BUILT_IN.iter().filter_map(|n| built_in(&e, n).flatten().map(|v| (n.to_string(), v.to_string())));
                let theirs = e.fields.iter().filter(|(k, _)| !BUILT_IN.contains(&k.as_str())).filter_map(|(k, _)| crate::parse::get_str(&e.fields, k).map(|v| (k.clone(), v)));
                for (name, value) in ours.chain(theirs).filter(|(_, v)| !v.is_empty() && !v.contains(['"', '*', '\\']) && !v.starts_with(['<', '>'])) {
                    let q = format!("{name}:\"{value}\"");
                    let parsed = Query::parse(&q).unwrap();
                    assert!(parsed.matches(&e), "{q} does not match {line}");
                    assert!(parsed.may_match(&bits) && parsed.may_match_line(&line.to_lowercase(), &fixed), "{q} is hidden in {line}");
                }
            }
        }
    }

    #[test]
    fn mistakes_are_explained_and_hostile_queries_are_harmless() {
        for bad in ["(a", "a)", "a OR", "OR a", "\"open", "-", "pid:x", "ip:1.2.3.4/99", "()"] {
            assert!(Query::parse(bad).is_err(), "{bad}");
        }
        assert!(Query::parse(&"(".repeat(1500)).is_err());
        assert!(Query::parse(&"-".repeat(90)).is_err());
        assert!(Query::parse(&"a ".repeat(900)).is_err());
        for odd in ["a:b:c", "http://x/y", r"C:\Windows", "fe80::1", "*", "a**b", ".*+?[", "é:ü", "user:"] {
            Query::parse(odd).unwrap().matches(&event("x"));
        }
    }
}
