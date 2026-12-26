//! Turns rules written for Wazuh 4 (XML) into Sigma rules, on the machine of whoever owns
//! them. Wazuh 5 does not read the old rules any more, and years of work are in them.
//!
//! A Wazuh rule is a branch of a tree: it holds when its parent holds and none of its own
//! children says something more exact. So each rule becomes "all that leads here, and not
//! what a child says". What cannot be said in Sigma is left out and named, never guessed.
use anyhow::{bail, ensure, Context, Result};
use regex::Regex;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Way up from a rule, and how many conditions one may need.
const MAX_DEPTH: usize = 16;
const MAX_PARTS: usize = 120;
const MAX_PARENTS: usize = 25;
const MAX_FILE: u64 = 32 << 20;

struct Node {
    name: String,
    attrs: HashMap<String, String>,
    text: String,
    children: Vec<Node>,
}

/// Reads XML the way Wazuh writes it: several roots, and signs that a strict reader refuses.
fn xml(text: &str) -> Result<Vec<Node>> {
    fn plain(s: &str) -> String {
        s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
    }
    let new = |name: &str| Node { name: name.into(), attrs: HashMap::new(), text: String::new(), children: vec![] };
    let attr = Regex::new(r#"([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#)?;
    let (mut open, mut rest) = (vec![new("")], text);
    while let Some(at) = rest.find('<') {
        // "\<" is a character and no tag. Yet "Temp\</field>" ends the field.
        let (before, tag) = (&rest[..at], &rest[at..]);
        let top = open.last_mut().context("a tag is closed that was never opened")?;
        let ends = tag.strip_prefix("</").is_some_and(|t| t.starts_with(&top.name) && t[top.name.len()..].starts_with('>'));
        if (before.ends_with('\\') && !ends) || !tag[1..].starts_with(|c: char| c.is_ascii_alphabetic() || "/!?".contains(c)) {
            top.text += &plain(&rest[..=at]);
            rest = &tag[1..];
            continue;
        }
        top.text += &plain(before);
        if let Some(t) = tag.strip_prefix("<!--") {
            rest = t.split_once("-->").context("a remark does not end")?.1;
            continue;
        }
        let (inside, after) = tag[1..].split_once('>').context("a tag does not end")?;
        rest = after;
        if inside.starts_with(['!', '?']) {
            continue;
        }
        if let Some(name) = inside.strip_prefix('/') {
            let done = open.pop().context("a tag is closed that was never opened")?;
            ensure!(done.name == name.trim(), "<{}> is closed by </{}>", done.name, name.trim());
            open.last_mut().context("a tag is closed that was never opened")?.children.push(done);
            continue;
        }
        let (inside, single) = inside.strip_suffix('/').map_or((inside, false), |i| (i, true));
        let mut n = new(inside.split_whitespace().next().unwrap_or(""));
        n.attrs = attr.captures_iter(inside).map(|c| (c[1].to_string(), plain(c.get(2).or(c.get(3)).map_or("", |m| m.as_str())))).collect();
        if single {
            open.last_mut().context("a tag is closed that was never opened")?.children.push(n);
        } else {
            ensure!(open.len() < 20, "too many tags inside each other");
            open.push(n);
        }
    }
    ensure!(open.len() == 1, "<{}> is never closed", open.last().map_or("", |n| &n.name));
    Ok(open.remove(0).children)
}

/// How a value is compared. Text is always compared without regard to capital letters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Test {
    Is(Vec<String>),
    Starts(Vec<String>),
    Ends(Vec<String>),
    Has(Vec<String>),
    Pattern(String),
    Net(Vec<String>),
    Present,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Expr {
    /// "" as the field stands for any field.
    Test(String, Test),
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
}
fn all(mut v: Vec<Expr>) -> Expr {
    if v.len() == 1 { v.remove(0) } else { Expr::All(v) }
}
fn any(mut v: Vec<Expr>) -> Expr {
    if v.len() == 1 { v.remove(0) } else { Expr::Any(v) }
}

/// What kind of line a rule is about. Decides what the general names mean.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Text,
    Json,
    Windows,
    Web,
    Audit,
    /// name=value, as many firewalls write.
    Pairs,
}

#[derive(Clone, Default)]
struct Rule {
    id: String,
    level: u8,
    frequency: u64,
    timeframe: u64,
    title: String,
    groups: Vec<String>,
    mitre: Vec<String>,
    parents: Vec<String>,
    parent_groups: Vec<String>,
    counted: Vec<String>,
    counted_groups: Vec<String>,
    decoder: Option<String>,
    category: Option<String>,
    /// Tag, name of the field, kind of pattern, negated, and the text.
    tests: Vec<(String, String, String, bool, String)>,
    same: Vec<String>,
    different: Vec<String>,
    problem: Option<String>,
    file: String,
}

/// Kind of pattern and its text.
type Pattern = (String, String);
#[derive(Default)]
struct Decoder {
    parent: Option<String>,
    program: Option<Pattern>,
    prematch: Option<Pattern>,
    /// Cuts values out of a line, and what they are called.
    regex: Option<Pattern>,
    order: Vec<String>,
    kind: Option<String>,
}
/// What is known about the lines that reach a rule.
#[derive(Clone, Default)]
struct Lines {
    kind: Kind,
    decoder: Option<String>,
}

#[derive(Default)]
pub struct Book {
    rules: BTreeMap<String, Rule>,
    /// Several may have the same name. The first one says which lines are meant.
    decoders: HashMap<String, Vec<Decoder>>,
    children: HashMap<String, Vec<String>>,
    vars: HashMap<String, String>,
    /// Rules that somebody changed with overwrite="yes".
    changed: std::collections::HashSet<String>,
    /// Files that could not be read, and why.
    pub broken: Vec<String>,
}

#[derive(Default)]
pub struct Converted {
    /// Name of a file and its Sigma rules.
    pub files: BTreeMap<String, String>,
    pub rules: usize,
    /// Rules below the level that was asked for.
    pub below: usize,
    /// Reason, and the rules it kept out.
    pub left_out: BTreeMap<String, Vec<String>>,
}

fn list(s: &str) -> Vec<String> {
    s.split([',', ' ', '|', '\n', '\t']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

impl Book {
    /// Reads all XML files below a folder, or one file.
    pub fn read(from: &[PathBuf]) -> Result<Self> {
        fn walk(p: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
            if p.is_dir() && depth < 12 {
                let mut inside: Vec<PathBuf> = std::fs::read_dir(p).with_context(|| format!("reading {}", p.display()))?.filter_map(|e| Some(e.ok()?.path())).collect();
                inside.sort();
                inside.iter().filter(|p| !p.is_symlink()).try_for_each(|p| walk(p, out, depth + 1))?;
            } else if p.is_file() && (depth == 0 || p.extension().is_some_and(|e| e == "xml")) {
                out.push(p.into());
            }
            Ok(())
        }
        let (mut files, mut b) = (Vec::new(), Self::default());
        from.iter().try_for_each(|p| { ensure!(p.exists(), "{} does not exist", p.display()); walk(p, &mut files, 0) })?;
        for f in files {
            let done = (|| {
                ensure!(std::fs::metadata(&f)?.len() <= MAX_FILE, "it is too large");
                b.add(&f.file_stem().unwrap_or_default().to_string_lossy(), &String::from_utf8_lossy(&std::fs::read(&f)?))
            })();
            if let Err(e) = done {
                b.broken.push(format!("{}: {e:#}", f.display()));
            }
        }
        Ok(b)
    }

    pub fn add(&mut self, file: &str, text: &str) -> Result<()> {
        let nodes = xml(text)?;
        for n in &nodes {
            if let ("var", Some(name)) = (n.name.as_str(), n.attrs.get("name")) {
                self.vars.insert(name.clone(), n.text.trim().into());
            }
        }
        self.walk(file, &nodes, &[]);
        Ok(())
    }
    fn walk(&mut self, file: &str, nodes: &[Node], groups: &[String]) {
        for n in nodes {
            match n.name.as_str() {
                "group" | "root" => {
                    let mut g = groups.to_vec();
                    g.extend(n.attrs.get("name").map(|s| list(s)).unwrap_or_default());
                    self.walk(file, &n.children, &g);
                }
                "rule" => {
                    let r = self.rule(file, n, groups);
                    // Wazuh reads its own first. Here the changed one may come first.
                    let change = n.attrs.get("overwrite").is_some_and(|o| o == "yes");
                    if change || !self.changed.contains(&r.id) {
                        if change {
                            self.changed.insert(r.id.clone());
                        }
                        self.rules.insert(r.id.clone(), r);
                    }
                }
                "decoder" => {
                    let of = |tag: &str| n.children.iter().find(|c| c.name == tag);
                    let pattern = |tag: &str, usual: &str| of(tag).filter(|c| !c.attrs.contains_key("offset")).map(|c| (c.attrs.get("type").map_or(usual, |t| t).to_string(), self.value(c)));
                    let whole = |tag: &str| n.children.iter().filter(|c| c.name == tag).map(|c| self.value(c)).collect::<String>();
                    let d = Decoder {
                        parent: of("parent").map(|c| c.text.trim().into()), program: pattern("program_name", "osmatch"), prematch: pattern("prematch", "osregex"),
                        regex: of("regex").map(|c| (c.attrs.get("type").map_or("osregex", |t| t).to_string(), whole("regex"))),
                        order: whole("order").split(',').map(|o| o.trim().to_string()).collect(), kind: of("type").map(|c| c.text.trim().into()),
                    };
                    self.decoders.entry(n.attrs.get("name").cloned().unwrap_or_default()).or_default().push(d);
                }
                _ => {}
            }
        }
    }
    /// Text with the variables of the files put in.
    fn fill(&self, s: &str) -> String {
        let mut names: Vec<&String> = self.vars.keys().filter(|k| s.contains(k.as_str())).collect();
        names.sort_by_key(|k| std::cmp::Reverse(k.len()));
        names.iter().fold(s.to_string(), |s, k| s.replace(&format!("${k}"), &self.vars[*k]))
    }
    fn value(&self, n: &Node) -> String {
        self.fill(n.text.trim())
    }

    fn rule(&self, file: &str, n: &Node, groups: &[String]) -> Rule {
        let get = |k: &str| n.attrs.get(k).map(|v| self.fill(v)).unwrap_or_default();
        let mut r = Rule {
            id: get("id"), level: get("level").parse().unwrap_or(0), frequency: get("frequency").parse().unwrap_or(0), timeframe: get("timeframe").parse().unwrap_or(0),
            groups: groups.to_vec(), file: file.into(), ..Default::default()
        };
        let mut joined: BTreeMap<(String, String, bool), String> = BTreeMap::new();
        for c in &n.children {
            let text = self.value(c);
            let no = c.attrs.get("negate").is_some_and(|v| v == "yes");
            let how = |usual: &str| c.attrs.get("type").map_or(usual, |t| t).to_string();
            match c.name.as_str() {
                "description" => r.title += &text,
                "group" => r.groups.extend(list(&text)),
                "mitre" => r.mitre.extend(c.children.iter().filter(|i| i.name == "id").map(|i| i.text.trim().to_uppercase())),
                "if_sid" => r.parents.extend(list(&text)),
                "if_group" => r.parent_groups.extend(list(&text)),
                "if_matched_sid" => r.counted.extend(list(&text)),
                "if_matched_group" => r.counted_groups.extend(list(&text)),
                "decoded_as" => r.decoder = Some(text),
                "category" => r.category = Some(text),
                // Several of these are one long pattern.
                tag @ ("match" | "regex") => *joined.entry((tag.into(), how(if tag == "match" { "osmatch" } else { "osregex" }), no)).or_default() += &text,
                "field" => r.tests.push(("field".into(), c.attrs.get("name").cloned().unwrap_or_default(), how("osregex"), no, text)),
                tag @ ("srcip" | "dstip") => r.tests.push((tag.into(), String::new(), "address".into(), no, text)),
                tag @ ("srcport" | "dstport" | "user" | "program_name" | "hostname" | "url" | "id" | "status" | "action" | "protocol" | "data" | "extra_data" | "system_name" | "location") =>
                    r.tests.push((tag.into(), String::new(), how("osmatch"), no, text)),
                "same_source_ip" => r.same.push("srcip".into()),
                "not_same_source_ip" => r.different.push("srcip".into()),
                "same_field" => r.same.push(format!("={text}")),
                "different_field" | "not_same_field" => r.different.push(format!("={text}")),
                "options" | "info" | "global_frequency" | "var" => {}
                t => match t.strip_prefix("same_").map(|f| (true, f)).or_else(|| t.strip_prefix("different_").or(t.strip_prefix("not_same_")).map(|f| (false, f))) {
                    Some((true, f)) => r.same.push(f.into()),
                    Some((false, f)) => r.different.push(f.into()),
                    None => {
                        r.problem = Some(match t {
                            "list" => "looks into a list (use 'threats.lists' for these)".into(),
                            "time" | "weekday" => "depends on the time of day".into(),
                            _ => format!("uses <{t}>, which has no counterpart"),
                        })
                    }
                },
            }
        }
        if r.frequency > 0 && r.timeframe == 0 {
            r.timeframe = 360;
        }
        r.tests.extend(joined.into_iter().map(|((tag, how, no), text)| (tag, String::new(), how, no, text)));
        r
    }

    /// What Wazuh's own names for a kind of Sysmon event mean, also without the files that say so.
    fn sysmon(group: &str) -> Option<Expr> {
        let n: u32 = group.strip_prefix("sysmon_event").or(group.strip_prefix("sysmon_eid"))?.trim_start_matches('_').parse().ok()?;
        Some(Expr::All(vec![Expr::Test("Channel".into(), Test::Is(vec!["Microsoft-Windows-Sysmon/Operational".into()])), Expr::Test("EventID".into(), Test::Is(vec![n.to_string()]))]))
    }

    /// A decoder says which lines are meant, by the program that wrote them or by how they begin.
    fn decoder(&self, name: &str) -> Result<(Vec<Expr>, Kind)> {
        Ok(match name {
            "json" | "json-msgraph" => (vec![], Kind::Json),
            "windows_eventchannel" => (vec![], Kind::Windows),
            "web-accesslog" => (vec![], Kind::Web),
            // Lines of "name=value", which are taken apart here, too.
            n if n.starts_with("fortigate") => (vec![Expr::Test("logid".into(), Test::Present)], Kind::Pairs),
            n if n.starts_with("auditd") => {
                let kinds: &[&str] = match n { "auditd-execve" => &["EXECVE"], "auditd-path" => &["PATH"], "auditd-syscall" => &["SYSCALL"], "auditd-config_change" => &["CONFIG_CHANGE"], _ => &[] };
                (if kinds.is_empty() { vec![] } else { vec![Expr::Test("type".into(), Test::Is(kinds.iter().map(|s| s.to_string()).collect()))] }, Kind::Audit)
            }
            _ => {
                let (mut out, mut at, mut steps) = (Vec::new(), Some(name.to_string()), 0);
                while let Some(d) = at.as_ref().and_then(|n| self.decoders.get(n)?.first()).filter(|_| steps < MAX_DEPTH) {
                    if let Some((how, p)) = &d.program {
                        out.push(compare("app", how, p, false)?);
                    }
                    if let Some((how, p)) = &d.prematch {
                        out.push(compare("message", how, p, false)?);
                    }
                    (at, steps) = (d.parent.clone().filter(|p| Some(p) != at.as_ref()), steps + 1);
                }
                ensure!(steps > 0, "its decoder '{name}' is unknown (hand over the decoders, too)");
                // JSON with a first word of its own still counts as JSON here.
                ensure!(!out.is_empty(), "its decoder '{name}' is a program of Wazuh");
                (out, if self.decoders.get(name).and_then(|d| d.first()?.kind.as_deref()) == Some("web-log") { Kind::Web } else { Kind::Text })
            }
        })
    }

    /// Wazuh's decoders cut a line of text into fields. Ours keep the line, so the wanted
    /// value goes into the pattern of the decoder, at the place where it cuts that field out.
    fn cut(&self, lines: &Lines, field: &str, how: &str, text: &str) -> Option<Expr> {
        let name = lines.decoder.as_ref().filter(|_| lines.kind == Kind::Text)?;
        let value: Vec<String> = pieces(how, text)?.into_iter().map(|(start, lit, end)| format!("{}{}{}", if start { "" } else { ".*" }, regex::escape(&lit), if end { "" } else { ".*" })).collect();
        let mut out = Vec::new();
        let below = self.decoders.iter().flat_map(|(n, all)| all.iter().map(move |d| (n, d))).filter(|(n, d)| *n == name || d.parent.as_ref() == Some(name));
        for (_, d) in below {
            let (Some(at), Some((how, p))) = (d.order.iter().position(|o| o == field), &d.regex) else { continue };
            // Every way to write it is a pattern of its own when it cuts out all values itself.
            let ways: Vec<&str> = p.split('|').collect();
            let ways = if ways.iter().all(|w| groups(w).len() == d.order.len()) { ways } else { vec![p.as_str()] };
            for w in ways {
                let Some((from, to)) = groups(w).get(at).copied() else { continue };
                let side = |s: &str| pattern(how, s).ok().map(|p| p.trim_start_matches("(?i)").to_string());
                // The rest of a line begins somewhere in the line that we have.
                let (Some(a), Some(b)) = (side(w[..from].trim_start_matches('^')), side(&w[to + 1..])) else { continue };
                let p = format!("(?i){a}(?:{}){b}", value.join("|"));
                if Regex::new(&p).is_ok() {
                    out.push(Expr::Test("message".into(), Test::Pattern(p)));
                }
            }
        }
        out.sort_by_key(|e| format!("{e:?}"));
        out.dedup();
        (!out.is_empty()).then(|| any(out))
    }

    /// The conditions that a rule itself names, without those above it.
    fn own(&self, r: &Rule, lines: &Lines) -> Result<Vec<Expr>> {
        let kind = lines.kind;
        if let Some(p) = &r.problem {
            bail!("{p}");
        }
        r.tests.iter().map(|(tag, name, how, no, text)| {
            let (no, text) = match text.strip_prefix('!') { Some(t) if how != "pcre2" => (!no, t), _ => (*no, text.as_str()) };
            if tag == "field" && name.ends_with("severityValue") {
                return severity(how, text, no);
            }
            if let Some(e) = product(name, text) {
                return Ok(if no { Expr::Not(Box::new(e)) } else { e });
            }
            if let (Kind::Pairs, "match", Some(all_of)) = (kind, tag.as_str(), pieces(how, text)) {
                let e = all_of.iter().map(|p| {
                    let (k, v) = p.1.split_once('=').filter(|(k, v)| !v.is_empty() && !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))?;
                    Some(Expr::Test(k.into(), Test::Is(vec![v.trim_matches('"').into()])))
                }).collect::<Option<BTreeSet<_>>>().context("looks for text in a line that is taken apart here")?;
                return Ok(if no { Expr::Not(Box::new(any(e.into_iter().collect()))) } else { any(e.into_iter().collect()) });
            }
            let field = if tag == "field" { place(name, kind) } else { general(tag, kind) };
            let field = match field {
                Ok(f) => f,
                // No decoder is named, and none makes such a field from text. Then the line is JSON.
                Err(_) if tag == "field" && lines.decoder.is_none() && !self.decoders.values().flatten().any(|d| d.order.contains(name)) => place(name, Kind::Json)?,
                Err(e) => {
                    let cut = self.cut(lines, if tag == "field" { name } else { tag }, how, text).ok_or(e)?;
                    return Ok(if no { Expr::Not(Box::new(cut)) } else { cut });
                }
            };
            if how == "address" {
                // 10.0.0.0/255.0.0.0 is 10.0.0.0/8.
                let nets: Vec<String> = list(text).into_iter().map(|n| match n.split_once('/').and_then(|(a, m)| Some((a, m.parse::<std::net::Ipv4Addr>().ok()?.to_bits()))) {
                    Some((a, m)) => format!("{a}/{}", m.leading_ones()),
                    None => n,
                }).collect();
                ensure!(nets.iter().all(|n| n.split('/').next().is_some_and(|a| a.parse::<IpAddr>().is_ok())), "names an address in an unknown way");
                let e = Expr::Test(field, Test::Net(nets));
                return Ok(if no { Expr::Not(Box::new(e)) } else { e });
            }
            // Wazuh doubles each backslash in what Windows says.
            let halved = matches!(kind, Kind::Windows | Kind::Json) && text.contains(r"\\\\");
            compare(&field, how, &if halved { text.replace(r"\\\\", r"\\") } else { text.into() }, no)
        }).collect()
    }

    /// All that must hold for this rule, with everything above it.
    fn whole(&self, r: &Rule, depth: usize, on_way: &mut Vec<String>) -> Result<(Vec<Expr>, Lines)> {
        ensure!(depth < MAX_DEPTH && !on_way.contains(&r.id), "its parents go round in a circle");
        on_way.push(r.id.clone());
        let (mut out, mut lines) = (Vec::new(), Lines { kind: Kind::Text, decoder: r.decoder.clone() });
        if let Some(d) = &r.decoder {
            (out, lines.kind) = self.decoder(d)?;
        }
        match r.category.as_deref() {
            Some("web-log") => lines.kind = Kind::Web,
            Some("ossec") if r.decoder.is_some() => {}
            Some("windows") | None => {}
            Some(c) => bail!("needs the category '{c}' of Wazuh"),
        }
        let mut above = Vec::new();
        for p in &r.parents {
            let Some(p) = self.rules.get(p) else {
                bail!("builds on rules that were not handed over (add the folder /var/ossec/ruleset)");
            };
            above.push(self.whole(p, depth + 1, on_way).map(|(e, k)| (all(e), k)));
        }
        for g in &r.parent_groups {
            if let Some(e) = Self::sysmon(g) {
                above.push(Ok((e, Lines { kind: Kind::Windows, decoder: None })));
                continue;
            }
            // The first rules of that group. Those below them hold only when these do.
            let members: Vec<&Rule> = self.rules.values().filter(|x| x.id != r.id && x.frequency == 0 && x.groups.contains(g)).collect();
            let first: Vec<&&Rule> = members.iter().filter(|x| !x.parent_groups.contains(g) && !x.parents.iter().any(|p| members.iter().any(|m| &m.id == p))).collect();
            ensure!(!first.is_empty() && first.len() <= MAX_PARENTS, "builds on the group '{g}', which holds {} rules here", first.len());
            for p in first {
                above.push(self.whole(p, depth + 1, on_way).map(|(e, k)| (all(e), k)));
            }
        }
        on_way.pop();
        if !above.is_empty() {
            // One way in is enough. Those that cannot be said are only a loss when all are.
            let (good, bad): (Vec<_>, Vec<_>) = above.into_iter().partition(|a| a.is_ok());
            let good: Vec<(Expr, Lines)> = good.into_iter().filter_map(|a| a.ok()).collect();
            if good.is_empty() {
                return Err(bad.into_iter().find_map(|b| b.err()).context("has no usable parent")?);
            }
            if lines.decoder.is_none() {
                lines = good.iter().map(|g| &g.1).find(|l| l.kind != Kind::Text).or(good.first().map(|g| &g.1)).cloned().unwrap_or_default();
            }
            let mut ways: Vec<Expr> = Vec::new();
            for (e, _) in good {
                if !ways.contains(&e) {
                    ways.push(e);
                }
            }
            if !ways.iter().any(|w| *w == Expr::All(vec![])) {
                out.push(any(ways));
            }
        }
        out.extend(self.own(r, &lines)?);
        Ok((out, lines))
    }

    /// The same, but not where a child is more exact. Children that only count do not take
    /// anything away, and a child that cannot be converted leaves its events to this rule.
    fn exact(&self, r: &Rule) -> Result<(Vec<Expr>, Lines)> {
        let (mut e, lines) = self.whole(r, 0, &mut vec![])?;
        for c in self.children.get(&r.id).into_iter().flatten().filter_map(|c| self.rules.get(c)).filter(|c| c.frequency == 0 && c.counted.is_empty() && c.counted_groups.is_empty()) {
            if let Ok(own) = self.own(c, &lines).and_then(|mut own| { if let Some(d) = &c.decoder { own.extend(self.decoder(d)?.0) }; Ok(own) }) {
                if !own.is_empty() {
                    e.push(Expr::Not(Box::new(all(own))));
                }
            }
        }
        Ok((e, lines))
    }

    pub fn convert(&mut self, from_level: u8) -> Converted {
        self.children.clear();
        for r in self.rules.values() {
            for p in &r.parents {
                self.children.entry(p.clone()).or_default().push(r.id.clone());
            }
        }
        let mut out = Converted::default();
        // Counting rules need the ones they count, whatever their level is.
        let mut wanted: BTreeMap<String, bool> = BTreeMap::new();
        for r in self.rules.values() {
            if r.level < from_level.max(1) {
                out.below += 1;
            } else {
                wanted.insert(r.id.clone(), true);
            }
        }
        for r in self.rules.values().filter(|r| wanted.contains_key(&r.id)) {
            match self.sigma(r) {
                Ok(text) => {
                    let f = out.files.entry(r.file.clone()).or_default();
                    if !f.is_empty() {
                        f.push_str("---\n");
                    }
                    f.push_str(&text);
                    out.rules += 1;
                }
                Err(e) => out.left_out.entry(e.to_string()).or_default().push(r.id.clone()),
            }
        }
        out
    }

    fn sigma(&self, r: &Rule) -> Result<String> {
        let counts = r.frequency > 0 || !r.counted.is_empty() || !r.counted_groups.is_empty();
        if !counts {
            let (e, l) = self.exact(r)?;
            return detection(r, &name(&r.id), &title(r), &all(e), l.kind, true);
        }
        ensure!(r.timeframe > 0, "counts without a time");
        let mut counted: BTreeSet<String> = r.counted.iter().cloned().collect();
        for g in &r.counted_groups {
            counted.extend(self.rules.values().filter(|x| x.frequency == 0 && x.level > 0 && x.id != r.id && x.groups.contains(g)).map(|x| x.id.clone()));
        }
        // What it compares shows which lines can be meant at all.
        let windows = r.same.iter().chain(&r.different).any(|f| f.starts_with("=win."));
        let (mut ways, mut kind, mut why) = (Vec::new(), Kind::Text, None);
        if counted.is_empty() {
            let (e, l) = self.whole(r, 0, &mut vec![])?;
            (ways, kind) = (vec![all(e)], l.kind);
        }
        for c in &counted {
            let done = self.rules.get(c).context("counts rules that were not handed over (add the folder /var/ossec/ruleset)").and_then(|x| {
                let (mut e, l) = self.exact(x)?;
                e.extend(self.own(r, &l)?);
                Ok((all(e), l.kind))
            });
            match done {
                Ok((_, k)) if windows && k != Kind::Windows => {}
                Ok((e, k)) => {
                    if !ways.contains(&e) {
                        ways.push(e);
                    }
                    kind = if ways.len() == 1 || k == kind { k } else { Kind::Text };
                }
                Err(e) => why = Some(e),
            }
        }
        if ways.is_empty() {
            return Err(why.context("counts nothing")?);
        }
        let part = format!("{}-part", name(&r.id));
        let blocks = detection(r, &part, &title(r), &any(ways), kind, false)? + "---\n";
        let by = |f: &String| f.strip_prefix('=').map_or_else(|| general(f, kind), |f| place(f, kind));
        let mut same = r.same.iter().map(by).collect::<Result<Vec<_>>>()?;
        // Wazuh counts for each machine unless told otherwise, and so do people.
        if same.is_empty() {
            same.push("naba.host".into());
        }
        let different = r.different.iter().map(by).collect::<Result<Vec<_>>>()?;
        let least = r.frequency.max(1);
        let (what, condition) = match different.first() {
            Some(f) => ("value_count", format!("    field: {}\n    gte: {least}\n", json!(f))),
            None => ("event_count", format!("    gte: {least}\n")),
        };
        let mut t = String::new();
        head(&mut t, r, &name(&r.id), &title(r));
        write!(t, "correlation:\n  type: {what}\n  rules: {}\n  group-by: {}\n  timespan: {}s\n  condition:\n{condition}", json!([part]), json!(same), r.timeframe)?;
        writeln!(t, "level: {}", level(r.level))?;
        Ok(blocks + &t)
    }
}

fn name(id: &str) -> String {
    format!("wazuh-{id}")
}
/// The names of fields in a title are of no use without their values.
fn title(r: &Rule) -> String {
    let t = Regex::new(r"\s*[\[(<'\x22]*\$\([^)]*\)[\])>'\x22]*").map_or_else(|_| r.title.clone(), |re| re.replace_all(&r.title, "").into_owned());
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() { format!("Wazuh rule {}", r.id) } else { crate::parse::clip(&t, 240).into() }
}
/// As Wazuh explains its numbers: up to 6 of little meaning, 12 and more important, 15 severe.
fn level(n: u8) -> &'static str {
    match n { 0..=3 => "informational", 4..=6 => "low", 7..=11 => "medium", 12..=14 => "high", _ => "critical" }
}
fn head(t: &mut String, r: &Rule, id: &str, title: &str) {
    let mut tags: Vec<String> = r.mitre.iter().filter(|m| m.starts_with('T') && m.len() >= 5).map(|m| format!("attack.{}", m.to_lowercase())).collect();
    tags.dedup();
    let _ = writeln!(t, "title: {}\nid: {}\nauthor: {}\ntags: {}", json!(title), json!(id), json!(format!("Wazuh rule {} in {}, converted", r.id, r.file)), json!(tags));
}

fn detection(r: &Rule, id: &str, title: &str, e: &Expr, kind: Kind, alert: bool) -> Result<String> {
    let mut parts: Vec<Vec<(String, Test)>> = Vec::new();
    let condition = say(e, &mut parts)?;
    ensure!(!parts.is_empty(), "holds for every line");
    ensure!(!says_no_only(e), "says only what must not be there");
    let mut t = String::new();
    head(&mut t, r, id, title);
    t += match kind { Kind::Windows => "logsource: { product: windows }\n", Kind::Web => "logsource: { category: webserver }\n", Kind::Audit => "logsource: { product: linux, service: auditd }\n", _ => "logsource: {}\n" };
    t += "detection:\n";
    for (i, p) in parts.iter().enumerate() {
        writeln!(t, "  s{i}:")?;
        for (field, test) in p {
            let (how, values) = match test {
                Test::Is(v) => ("", v), Test::Starts(v) => ("|startswith", v), Test::Ends(v) => ("|endswith", v), Test::Has(v) => ("|contains", v), Test::Net(v) => ("|cidr", v),
                Test::Pattern(p) => {
                    ensure!(!field.is_empty(), "looks for a pattern anywhere in a line with fields");
                    writeln!(t, "    {}: {}", json!(format!("{field}|re")), json!(p))?;
                    continue;
                }
                Test::Present => {
                    writeln!(t, "    {}: true", json!(format!("{field}|exists")))?;
                    continue;
                }
            };
            let quoted: Vec<String> = values.iter().map(|v| if how == "|cidr" { v.clone() } else { v.replace('\\', "\\\\").replace('*', "\\*").replace('?', "\\?") }).collect();
            if field.is_empty() {
                quoted.iter().try_for_each(|q| writeln!(t, "    - {}", json!(format!("*{q}*"))))?;
            } else {
                writeln!(t, "    {}: {}", json!(format!("{field}{how}")), json!(quoted))?;
            }
        }
    }
    writeln!(t, "  condition: {condition}\nlevel: {}", if alert { level(r.level) } else { "informational" })?;
    Ok(t)
}
/// Whether nothing in it must be there. Such a rule would fire on everything else.
fn says_no_only(e: &Expr) -> bool {
    match e { Expr::Test(..) => false, Expr::Not(_) => true, Expr::All(v) => v.iter().all(says_no_only), Expr::Any(v) => v.iter().any(says_no_only) }
}

/// Writes the condition and collects its parts, each only once.
fn say(e: &Expr, parts: &mut Vec<Vec<(String, Test)>>) -> Result<String> {
    let mut part = |p: Vec<(String, Test)>| -> Result<String> {
        let i = parts.iter().position(|x| *x == p).unwrap_or_else(|| { parts.push(p); parts.len() - 1 });
        ensure!(parts.len() <= MAX_PARTS, "needs too many conditions");
        Ok(format!("s{i}"))
    };
    Ok(match e {
        Expr::Test(f, t) => part(vec![(f.clone(), t.clone())])?,
        Expr::Not(x) => format!("not ({})", say(x, parts)?),
        Expr::All(v) => {
            // Those about different fields fit into one part, which reads better and is faster.
            let (mut one, mut rest) = (Vec::<(String, Test)>::new(), Vec::new());
            for x in flat(v) {
                match x {
                    Expr::Test(f, t) if !f.is_empty() && !one.iter().any(|(o, _)| o == f) => one.push((f.clone(), t.clone())),
                    x => rest.push(x),
                }
            }
            let mut said = if one.is_empty() { vec![] } else { vec![part(one)?] };
            for x in rest {
                let s = say(x, parts)?;
                said.push(if matches!(x, Expr::Any(_)) { format!("({s})") } else { s });
            }
            ensure!(!said.is_empty(), "holds for every line");
            said.join(" and ")
        }
        Expr::Any(v) => v.iter().map(|x| say(x, parts).map(|s| if matches!(x, Expr::All(_)) { format!("({s})") } else { s })).collect::<Result<Vec<_>>>()?.join(" or "),
    })
}
fn flat(v: &[Expr]) -> Vec<&Expr> {
    v.iter().flat_map(|x| if let Expr::All(i) = x { flat(i) } else { vec![x] }).collect()
}

/// Where the value of one of Wazuh's fields stands in our events. Those keep the names that
/// the source uses, while Wazuh puts the name of the product before them.
fn place(name: &str, kind: Kind) -> Result<String> {
    let upper = |s: &str| s[..1].to_uppercase() + &s[1..];
    if let Some(f) = name.strip_prefix("win.eventdata.").or(name.strip_prefix("eventdata.")).filter(|f| !f.is_empty() && f.is_ascii()) {
        return Ok(upper(f));
    }
    if let Some(f) = name.strip_prefix("win.system.") {
        return Ok(match f { "eventID" => "EventID", "channel" => "Channel", "providerName" => "Provider_Name", "computer" => "Computer", "level" => "Level", _ => bail!("asks for '{name}', which is not kept") }.into());
    }
    if let Some(f) = name.strip_prefix("audit.") {
        return Ok(match f { "command" => "comm", "file.name" | "directory.name" => "name", f => f.strip_prefix("execve.").unwrap_or(f) }.into());
    }
    if name.is_empty() || !name.is_ascii() || name.contains(char::is_control) || name.contains('|') {
        bail!("names a field in an unknown way");
    }
    // Only a decoder of Wazuh cuts a line of text into fields of its own.
    ensure!(matches!(kind, Kind::Json | Kind::Windows | Kind::Pairs), "asks for '{name}', which only a decoder of Wazuh makes");
    Ok(["office365.", "office_365.", "github.", "gcp.", "aws.", "ms-graph."].iter().find_map(|p| name.strip_prefix(p)).unwrap_or(name).into())
}
/// Wazuh packs what a cloud service says into an object with the name of the service.
fn product(field: &str, text: &str) -> Option<Expr> {
    let p = match text.trim_matches(['^', '$']) { "office365" => "m365", p @ ("github" | "aws" | "gcp") => p, _ => return None };
    (field == "integration").then(|| Expr::Test("naba.product".into(), Test::Is(vec![p.into()])))
}
fn general(tag: &str, kind: Kind) -> Result<String> {
    Ok(match (tag, kind) {
        ("srcip", _) => "naba.src_ip",
        ("dstip", _) => "naba.dst_ip",
        ("user" | "dstuser" | "srcuser", _) => "naba.user",
        ("hostname" | "system_name" | "location", _) => "naba.host",
        ("program_name", _) => "app",
        ("match" | "regex", Kind::Text | Kind::Web) => "message",
        ("match", _) => "",
        ("url", Kind::Web) => "cs-uri",
        ("id", Kind::Web) => "sc-status",
        ("protocol" | "action", Kind::Web) => "cs-method",
        ("status" | "action" | "id" | "url" | "protocol" | "data" | "extra_data", Kind::Json | Kind::Pairs) => return Ok(tag.into()),
        _ => bail!("asks for <{tag}>, which only a decoder of Wazuh makes"),
    }.into())
}
/// Wazuh has words for how serious Windows takes an event, Windows has numbers.
fn severity(how: &str, text: &str, no: bool) -> Result<Expr> {
    let re = Regex::new(&pattern(how, text)?).map_err(|_| anyhow::anyhow!("uses a pattern that is not supported here"))?;
    let has = |f: &str, v: &[&str]| Expr::Test(f.into(), Test::Has(v.iter().map(|s| s.to_string()).collect()));
    let is = |v: &[&str]| Expr::Test("Level".into(), Test::Is(v.iter().map(|s| s.to_string()).collect()));
    let known = [("AUDIT_FAILURE", has("Keywords", &["0x8010", "Audit Failure"])), ("AUDIT_SUCCESS", has("Keywords", &["0x8020", "Audit Success"])),
        ("CRITICAL", is(&["1"])), ("ERROR", is(&["2"])), ("WARNING", is(&["3"])), ("INFORMATION", is(&["0", "4"]))];
    let hit: Vec<Expr> = known.into_iter().filter(|(n, _)| re.is_match(n)).map(|x| x.1).collect();
    ensure!(!hit.is_empty(), "asks for an unknown severity");
    Ok(if no { Expr::Not(Box::new(any(hit))) } else { any(hit) })
}

/// Where the brackets that cut something out begin and end.
fn groups(p: &str) -> Vec<(usize, usize)> {
    let (mut out, mut open, mut skip) = (Vec::new(), None, false);
    for (i, c) in p.char_indices() {
        match c {
            _ if std::mem::take(&mut skip) => {}
            '\\' => skip = true,
            '(' if !p[i..].starts_with("(?:") => open = open.or(Some(i)),
            ')' => out.extend(open.take().map(|o| (o, i))),
            _ => {}
        }
    }
    out
}

/// One alternative of a pattern: tied to the beginning, its text, tied to the end.
type Piece = (bool, String, bool);

/// The alternatives of a pattern when it is plain text only.
fn pieces(how: &str, text: &str) -> Option<Vec<Piece>> {
    let text = if how == "pcre2" { text.strip_prefix("(?i)").unwrap_or(text) } else { text };
    if how == "pcre2" && text.starts_with("^(") && text.ends_with(")$") && !text[2..text.len() - 2].contains(['(', ')', '^', '$']) {
        return pieces("pcre2", &text[2..text.len() - 2].split('|').map(|p| format!("^{p}$")).collect::<Vec<_>>().join("|"));
    }
    let mut out = Vec::new();
    let (mut start, mut lit, mut end) = (false, String::new(), false);
    let mut it = text.chars().peekable();
    let mut fresh = true;
    while let Some(c) = it.next() {
        if end && c != '|' {
            return None;
        }
        match c {
            '|' => {
                out.push((std::mem::take(&mut start), std::mem::take(&mut lit), std::mem::take(&mut end)));
                fresh = true;
                continue;
            }
            '^' if fresh => start = true,
            '$' if it.peek().is_none_or(|n| *n == '|') => end = true,
            '\\' if how != "osmatch" => match it.next()? {
                n if !n.is_ascii_alphanumeric() && (n != '.' || how == "pcre2") => lit.push(n),
                _ => return None,
            },
            '(' | ')' if how != "osmatch" => return None,
            '.' | '*' | '+' | '?' | '[' | ']' | '{' | '}' | '^' | '$' if how == "pcre2" => return None,
            c => lit.push(c),
        }
        fresh = false;
    }
    out.push((start, lit, end));
    out.iter().all(|p| !p.1.is_empty()).then_some(out)
}

/// The same pattern for our engine.
fn pattern(how: &str, text: &str) -> Result<String> {
    let mut out = String::from("(?i)");
    match how {
        "pcre2" => return Ok(text.into()),
        "osmatch" | "osregex" => {}
        h => bail!("uses patterns of the unknown kind '{h}'"),
    }
    let mut it = text.chars().peekable();
    let mut fresh = true;
    while let Some(c) = it.next() {
        match c {
            '|' => out.push('|'),
            '^' if fresh => out.push('^'),
            '$' if it.peek().is_none_or(|n| *n == '|') => out.push('$'),
            '(' | ')' if how == "osregex" => out.push(c),
            '\\' if how == "osregex" => {
                let n = it.next().context("a pattern ends in the middle")?;
                let class = match n {
                    'w' => r"[A-Za-z0-9@_-]", 'W' => r"[^A-Za-z0-9@_-]", 'd' => "[0-9]", 'D' => "[^0-9]", 's' => " ", 'S' => "[^ ]", 't' => r"\t",
                    'p' => r#"[()*+,\-.:;<=>?\[\]!"'#$%&|{}]"#, '.' => ".",
                    n => {
                        out.push_str(&regex::escape(&n.to_string()));
                        fresh = false;
                        continue;
                    }
                };
                out.push_str(class);
                if let Some(m @ ('+' | '*')) = it.peek().copied() {
                    out.push(m);
                    it.next();
                }
            }
            c => out.push_str(&regex::escape(&c.to_string())),
        }
        fresh = c == '|' || c == '(';
    }
    Ok(out)
}

fn compare(field: &str, how: &str, text: &str, no: bool) -> Result<Expr> {
    ensure!(!text.is_empty(), "compares with nothing");
    let e = match pieces(how, text) {
        // Patterns that care about capital letters are rare. Without that they find a little more.
        Some(all_of) => {
            let mut by: [Vec<String>; 4] = Default::default();
            for (start, lit, end) in all_of {
                by[usize::from(start) * 2 + usize::from(end)].push(lit);
            }
            let [has, ends, starts, is] = by;
            let mut v = Vec::new();
            for (list, make) in [(has, Test::Has as fn(Vec<String>) -> Test), (ends, Test::Ends), (starts, Test::Starts), (is, Test::Is)] {
                if !list.is_empty() {
                    v.push(Expr::Test(field.into(), make(list)));
                }
            }
            any(v)
        }
        None => {
            let p = pattern(how, text)?;
            if [".+", "(?i).+", "(?i)..+"].contains(&p.as_str()) {
                Expr::Test(field.into(), Test::Present)
            } else {
                Regex::new(&p).map_err(|_| anyhow::anyhow!("uses a pattern that is not supported here"))?;
                Expr::Test(field.into(), Test::Pattern(p))
            }
        }
    };
    Ok(if no { Expr::Not(Box::new(e)) } else { e })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r##"
<!-- Written for this test. <rule id="1"> in a remark is none. -->
<var name="BAD">refused|denied</var>
<group name="shop,">
  <rule id="100001" level="0"><decoded_as>shopd</decoded_as><description>Shop</description></rule>
  <rule id="100002" level="8">
    <if_sid>100001</if_sid><match>$BAD</match>
    <description>Shop refused $(srcip) an order</description><mitre><id>T1190</id></mitre>
  </rule>
  <rule id="100003" level="0"><if_sid>100002</if_sid><regex>from 10.0.0.\d+ </regex><description>Our own scanner</description></rule>
  <rule id="100004" level="12"><if_sid>100001</if_sid><extra_data>^gold$</extra_data><description>Gold order</description></rule>
  <rule id="100005" level="10" frequency="3" timeframe="60"><if_matched_sid>100002</if_matched_sid><same_location /><description>Shop refused many orders</description></rule>
  <rule id="100006" level="9"><if_sid>100001</if_sid><list field="srcip" lookup="address_match_key">etc/lists/bad</list><description>List</description></rule>
  <rule id="100007" level="9"><if_sid>4711</if_sid><match>x</match><description>Orphan</description></rule>
</group>
<group name="windows,">
  <rule id="100010" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\\\(mimi|kiwi)\.exe$</field>
    <field name="win.eventdata.commandLine" negate="yes">harmless</field>
    <description>Odd program</description>
  </rule>
  <rule id="100012" level="7"><if_group>sysmon_event1</if_group><field name="win.eventdata.commandLine">\\Odd\\</field><srcip>!10.0.0.0/255.0.0.0</srcip><description>Folder</description></rule>
  <rule id="100013" level="7"><field name="integration">^shopstat$</field><description>Own integration</description></rule>
  <rule id="100011" level="7"><decoded_as>json</decoded_as><field name="app.level">^error$|^fatal$</field><description>App error</description></rule>
</group>
<decoder name="shopd"><program_name>^shopd</program_name></decoder>
<decoder name="shopd-kind"><parent>shopd</parent><regex offset="after_parent">^order (\d+) of kind (\w+) from (\S+)</regex><order>id,extra_data,srcip</order></decoder>
"##;

    fn fired(text: &str, lines: &[&str]) -> Vec<Vec<String>> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("r.yml"), text).unwrap();
        let mut d = crate::detect::Detector::load(dir.path()).unwrap();
        assert!(d.skipped.is_empty(), "{:?}", d.skipped);
        let p = crate::parse::Parsers::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../parsers")).unwrap();
        lines.iter().enumerate().map(|(i, l)| {
            let mut v: Vec<String> = d.process(&mut p.parse("t", format!("0-{i}"), 1_780_000_000_000, l)).into_iter().map(|h| h.rule_id).filter(|r| r.starts_with("wazuh-")).collect();
            v.sort();
            v
        }).collect()
    }

    #[test]
    fn a_rule_that_somebody_changed_stays_whatever_is_read_first() {
        let rule = |level: u8, more: &str| format!("<group name=\"x,\"><rule id=\"5\" level=\"{level}\"{more}><match>word</match><description>Level {level}</description></rule></group>");
        let (own, stock) = (rule(3, " overwrite=\"yes\""), rule(12, ""));
        for order in [[&own, &stock], [&stock, &own]] {
            let mut b = Book::default();
            order.iter().for_each(|t| b.add("a.xml", t).unwrap());
            assert_eq!(b.convert(1).files.values().next().unwrap().matches("Level 3").count(), 1);
        }
    }

    #[test]
    fn a_rule_holds_where_wazuh_would_say_it_and_what_cannot_be_said_is_named() {
        let mut b = Book::default();
        b.add("shop", RULES).unwrap();
        let c = b.convert(7);
        let why: Vec<(&str, &str)> = c.left_out.iter().map(|(w, r)| (w.as_str(), r[0].as_str())).collect();
        assert_eq!((c.rules, c.below, why.len()), (7, 2, 2), "{:?}\n{:?}", why, c.files);
        assert!(why.iter().any(|(w, r)| w.contains("list") && *r == "100006") && why.iter().any(|(w, r)| w.contains("not handed over") && *r == "100007"));
        let windows = |image: &str, cmd: &str| json!({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": "pc", "Image": image, "CommandLine": cmd}).to_string();
        let got = fired(&c.files["shop"], &[
            "<14>Dec 24 10:00:00 s1 shopd[7]: order 7 of kind blue from 203.0.113.9 REFUSED by hand",
            // A child of level 0 is Wazuh's way to say "except".
            "<14>Dec 24 10:00:01 s1 shopd[7]: order 7 of kind blue from 10.0.0.7 refused by hand",
            "<14>Dec 24 10:00:02 s1 other[7]: refused",
            "<14>Dec 24 10:00:03 s1 shopd[7]: order 8 of kind gold from 203.0.113.9 sent",
            "<14>Dec 24 10:00:03 s1 shopd[7]: order 8 of kind golden from 203.0.113.9 sent",
            "<14>Dec 24 10:00:04 s1 shopd[7]: denied",
            "<14>Dec 24 10:00:05 s1 shopd[7]: denied",
            &windows(r"C:\Temp\Kiwi.exe", "kiwi now"),
            &windows(r"C:\Temp\Kiwi.exe", "kiwi harmless"),
            &windows(r"C:\Temp\notkiwi.exe", "x"),
            r#"{"app": {"level": "ERROR"}}"#,
            r#"{"app": {"level": "errors"}}"#,
            &windows("a.exe", r"C:\Odd\x"),
            r#"{"integration": "shopstat"}"#,
        ]);
        let want: [&[&str]; 14] = [&["wazuh-100002"], &[], &[], &["wazuh-100004"], &[], &["wazuh-100002"], &["wazuh-100002", "wazuh-100005"], &["wazuh-100010"], &[], &[], &["wazuh-100011"], &[], &["wazuh-100012"], &["wazuh-100013"]];
        assert_eq!(got, want);
        assert!(c.files["shop"].contains("title: \"Shop refused an order\"") && c.files["shop"].contains("attack.t1190"));
    }

    #[test]
    fn patterns_mean_the_same_as_in_wazuh() {
        let is = |how: &str, p: &str, text: &str| {
            let hit = Regex::new(&pattern(how, p).unwrap()).unwrap().is_match(text);
            // Where it is plain text, the short way must say the same.
            if let Some(all) = pieces(how, p) {
                let t = text.to_lowercase();
                let short = all.iter().any(|(s, l, e)| { let l = l.to_lowercase(); match (s, e) { (true, true) => t == l, (true, false) => t.starts_with(&l), (false, true) => t.ends_with(&l), _ => t.contains(&l) } });
                assert_eq!(short, hit, "{how} {p} {text}");
            }
            hit
        };
        for (how, p, yes, no) in [
            ("osmatch", "^a.b|c$", "A.B and more", "a-b"), ("osmatch", "1+1|x", "is 1+1", "is 11"), ("osregex", r"^\d+ of \w+$", "12 of blue_one", "x12 of blue"),
            ("osregex", r"\.exe$", "a.exe", "exe1"), ("osregex", r"\(root\)", "user (root) in", "user root"), ("osregex", r"a\.+b", "a--b", "ab"),
            ("osregex", r"^\S+ \p+$", "word !!", "word aa"), ("pcre2", r"(?i)^(one|two)$", "TWO", "twos"), ("osregex", r"50%|a*b", "a*b", "aab"),
        ] {
            assert!(is(how, p, yes) && !is(how, p, no), "{how} {p}");
        }
    }

    #[test]
    fn broken_and_endless_files_do_no_harm() {
        for bad in ["<group", "<a></b>", "</a>", "<!-- no end", "<rule id=\"1\">", "<a><b></a></b>"] {
            assert!(Book::default().add("x", bad).is_err(), "{bad}");
        }
        assert!(Book::default().add("x", &"<a>".repeat(100_000)).is_err());
        let mut b = Book::default();
        b.add("x", r#"<rule id="1" level="9"><if_sid>2</if_sid><match>a</match></rule><rule id="2" level="9"><if_sid>1</if_sid><match>b</match></rule>
            <rule id="3" level="9"><description>holds for all</description></rule><rule id="4" level="9"><match negate="yes">a</match></rule>
            <rule id="5" level="9"><match>odd: "quotes" \ and * ? : # {x} 'y'</match><description>a "b": - c</description></rule>"#).unwrap();
        let c = b.convert(1);
        assert_eq!((c.rules, c.left_out.values().flatten().count()), (1, 4), "{:?}", c.left_out);
        assert_eq!(fired(&c.files["x"], &[r#"<14>Dec 24 10:00:00 h p: so odd: "quotes" \ and * ? : # {x} 'y' it is"#, "<14>Dec 24 10:00:00 h p: odd"]), [vec!["wazuh-5".to_string()], vec![]]);
    }
}
