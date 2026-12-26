//! Compares the software that agents report with public lists of known weaknesses: those of
//! the Linux distributions (through osv.dev), of Microsoft, and the one of the American
//! authority CISA that names what attackers already use.
//!
//! The lists are kept in a database of their own. It can be deleted at any time, and filling
//! it never keeps the storing of events waiting. Only the lists that a machine here needs are
//! fetched, and only when they have changed.
use crate::agents;
use crate::config::Config;
use crate::model::now_ms;
use crate::pipeline::Stats;
use crate::store;
use crate::versions::{compare, Kind};
use crate::wal::Wal;
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FILE: &str = "vulns.db";
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS lists(name TEXT PRIMARY KEY, systems TEXT NOT NULL DEFAULT '', tag TEXT NOT NULL DEFAULT '', tried INTEGER NOT NULL DEFAULT 0,
  good INTEGER NOT NULL DEFAULT 0, changed INTEGER NOT NULL DEFAULT 0, entries INTEGER NOT NULL DEFAULT 0, problem TEXT NOT NULL DEFAULT '') WITHOUT ROWID;
-- One weakness, or one notice of a distribution about several. level: 1 low to 4 critical, 0 unknown.
CREATE TABLE IF NOT EXISTS weak(id INTEGER PRIMARY KEY, list TEXT NOT NULL, level INTEGER NOT NULL, used INTEGER NOT NULL, cves TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS we_list ON weak(list);
-- From which version on a package has it, and which one no longer does. Empty = there is no update yet.
CREATE TABLE IF NOT EXISTS fixes(system TEXT NOT NULL, package TEXT NOT NULL, weak INTEGER NOT NULL, since TEXT NOT NULL, fixed TEXT NOT NULL,
  PRIMARY KEY(system, package, weak, since, fixed)) WITHOUT ROWID;
-- What attackers are known to use.
CREATE TABLE IF NOT EXISTS attacked(cve TEXT PRIMARY KEY, since TEXT NOT NULL, ransom INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS machines(tid INTEGER NOT NULL, host TEXT NOT NULL, stamp TEXT NOT NULL, time INTEGER NOT NULL, system TEXT NOT NULL,
  problem TEXT NOT NULL, used INTEGER NOT NULL, critical INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL, low INTEGER NOT NULL,
  PRIMARY KEY(tid, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS found(tid INTEGER NOT NULL, host TEXT NOT NULL, package TEXT NOT NULL, installed TEXT NOT NULL, fixed TEXT NOT NULL,
  level INTEGER NOT NULL, used INTEGER NOT NULL, count INTEGER NOT NULL, cves TEXT NOT NULL, restart INTEGER NOT NULL, PRIMARY KEY(tid, host, package, installed)) WITHOUT ROWID;
-- Weaknesses that attackers use, and whether people were told that a machine has them.
CREATE TABLE IF NOT EXISTS told(tid INTEGER NOT NULL, host TEXT NOT NULL, cve TEXT NOT NULL, package TEXT NOT NULL, time INTEGER NOT NULL, said INTEGER NOT NULL,
  PRIMARY KEY(tid, host, cve)) WITHOUT ROWID;
";
const OSV: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MSRC: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf";
const ATTACKED: &str = "known_exploited_vulnerabilities";
/// The largest list, that of an older Ubuntu, had 150 MB in December 2026.
const MOST_BYTES: u64 = 1 << 30;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// Updates of Windows contain all earlier ones, so one year says enough.
const MONTHS: u32 = 12;
/// Machines that said nothing for this long are not counted any more.
const GONE: i64 = 30 * DAY;
/// After the first find, others get this long to turn up too. Then one message covers them.
const GATHER: i64 = 15 * 60_000;
/// Names of weaknesses that are kept for one package.
const NAMED: usize = 60;
/// Packages of modules in Red Hat's world of which several lines get updates at once, told apart by two numbers.
const LINES: [&str; 5] = ["php", "ruby", "perl", "nginx", "mariadb"];

pub const LEVELS: [&str; 5] = ["unknown", "low", "medium", "high", "critical"];

/// What a machine runs, in the words of the lists.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct System {
    pub name: String,
    /// The file that describes it.
    archive: String,
}

impl System {
    fn new(name: String, archive: &str) -> Self {
        Self { archive: if archive.is_empty() { name.clone() } else { archive.into() }, name }
    }
    /// `dist` is what a machine calls itself, such as "ubuntu 24.04" or "windows 10.0.20348.2700".
    pub fn of(dist: &str, based_on: &str, server: bool) -> std::result::Result<Self, String> {
        let (id, version) = dist.split_once(' ').unwrap_or((dist, ""));
        let major = version.split('.').next().unwrap_or("");
        let ubuntu = |v: &str| {
            let long = v.ends_with(".04") && v.get(..2).and_then(|y| y.parse::<u32>().ok()).is_some_and(|y| y % 2 == 0);
            Self::new(format!("Ubuntu:{v}{}", if long { ":LTS" } else { "" }), "")
        };
        Ok(match (id, based_on) {
            _ if version.is_empty() && based_on.is_empty() => return Err(format!("there is no public list for {} without a version number", crate::respond::clean(dist, 60))),
            ("windows", _) => {
                let build: Vec<&str> = version.split('.').collect();
                ensure_build(&build)?;
                Self::new(format!("Windows {} {}", build[..3].join("."), if server { "server" } else { "client" }), "Windows")
            }
            ("ubuntu", _) => ubuntu(version),
            ("debian" | "raspbian", _) => Self::new(format!("Debian:{major}"), ""),
            ("almalinux", _) => Self::new(format!("AlmaLinux:{major}"), "AlmaLinux"),
            ("rocky", _) => Self::new(format!("Rocky Linux:{major}"), "Rocky Linux"),
            ("rhel", _) | ("centos", _) if id == "rhel" || major.parse::<u32>().is_ok_and(|m| m <= 7) => Self::new(format!("Red Hat:enterprise_linux:{major}"), "Red Hat"),
            ("alpine", _) => Self::new(format!("Alpine:v{}", version.splitn(3, '.').take(2).collect::<Vec<_>>().join(".")), "Alpine"),
            ("opensuse-leap", _) => Self::new(format!("openSUSE:Leap {version}"), "openSUSE"),
            ("opensuse-tumbleweed", _) => Self::new("openSUSE:Tumbleweed".into(), "openSUSE"),
            ("sles" | "sled" | "sles_sap", _) => Self::new(
                match version.split_once('.') {
                    Some(("12" | "15", sp)) => format!("SUSE: {major} SP{sp}"),
                    _ => format!("SUSE: {version}"),
                },
                "SUSE",
            ),
            (_, "ubuntu bionic") => ubuntu("18.04"),
            (_, "ubuntu focal") => ubuntu("20.04"),
            (_, "ubuntu jammy") => ubuntu("22.04"),
            (_, "ubuntu noble") => ubuntu("24.04"),
            (_, "ubuntu resolute") => ubuntu("26.04"),
            (_, "debian bullseye") => Self::new("Debian:11".into(), ""),
            (_, "debian bookworm") => Self::new("Debian:12".into(), ""),
            (_, "debian trixie") => Self::new("Debian:13".into(), ""),
            _ => return Err(format!("there is no public list for {}", crate::respond::clean(dist, 60))),
        })
    }
    fn windows(&self) -> bool {
        self.archive == "Windows"
    }
    fn kind(&self) -> Kind {
        match self.archive.split(':').next().unwrap_or("") {
            "Windows" => Kind::Dotted,
            "Ubuntu" | "Debian" => Kind::Deb,
            "Alpine" => Kind::Apk,
            _ => Kind::Rpm,
        }
    }
    /// Whether an entry of the list speaks of this system.
    fn meant(&self, label: &str) -> bool {
        match self.archive.as_str() {
            "Red Hat" => label.strip_prefix(self.name.as_str()).is_some_and(|r| r.is_empty() || r.starts_with([':', '.'])),
            // Each part of the system has a name of its own there: "SUSE:Linux Enterprise Module for Basesystem 15 SP6".
            "SUSE" => label.starts_with("SUSE:Linux Enterprise ") && label.ends_with(self.name.trim_start_matches("SUSE:")),
            _ => label == self.name,
        }
    }
}
fn ensure_build(b: &[&str]) -> std::result::Result<(), String> {
    if b.len() == 4 && b.iter().all(|n| n.parse::<u32>().is_ok()) { Ok(()) } else { Err("the agent does not say which build of Windows this is".into()) }
}

/// One file with weaknesses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct List {
    name: String,
    /// Those that are read from it.
    systems: Vec<System>,
    month: bool,
}
impl List {
    fn file(&self) -> String {
        let plain: String = self.name.chars().map(|c| if c.is_ascii_alphanumeric() || ".-".contains(c) { c } else { '_' }).collect();
        format!("{plain}.{}", if self.month || self.name == ATTACKED { "json" } else { "zip" })
    }
    fn url(&self) -> String {
        if self.name == ATTACKED {
            KEV.into()
        } else if self.month {
            format!("{MSRC}/{}", self.name.trim_start_matches("Windows "))
        } else {
            format!("{OSV}/{}/all.zip", self.name.replace(' ', "%20"))
        }
    }
    fn covers(&self) -> String {
        self.systems.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join("\n")
    }
}

/// The lists that these systems need, the one that others depend on first.
fn lists_for<'a>(systems: impl IntoIterator<Item = &'a System>, now: i64) -> Vec<List> {
    let mut by: BTreeMap<&str, BTreeSet<&System>> = BTreeMap::new();
    for s in systems {
        by.entry(&s.archive).or_default().insert(s);
    }
    let mut all = Vec::new();
    if !by.is_empty() {
        all.push(List { name: ATTACKED.into(), systems: vec![], month: false });
    }
    for (archive, systems) in by {
        let systems: Vec<System> = systems.into_iter().cloned().collect();
        if archive != "Windows" {
            all.push(List { name: archive.into(), systems, month: false });
            continue;
        }
        let today = chrono::DateTime::from_timestamp_millis(now).unwrap_or_default();
        for m in 0..MONTHS {
            if let Some(d) = today.checked_sub_months(chrono::Months::new(m)) {
                all.push(List { name: format!("Windows {}", d.format("%Y-%b")), systems: systems.clone(), month: true });
            }
        }
    }
    all
}

// What the lists look like. Everything else in them is skipped while reading.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Osv {
    id: String,
    withdrawn: Option<String>,
    summary: String,
    aliases: Vec<String>,
    upstream: Vec<String>,
    related: Vec<String>,
    severity: Vec<Severity>,
    affected: Vec<Affected>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Severity {
    r#type: String,
    score: String,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Affected {
    package: Option<Package>,
    ranges: Vec<Range>,
    severity: Vec<Severity>,
    ecosystem_specific: Option<Specific>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Specific {
    urgency: String,
    /// What was built from a source. SUSE goes by sources, but its machines only know these.
    binaries: Vec<BTreeMap<String, String>>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Package {
    name: String,
    ecosystem: String,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Range {
    r#type: String,
    events: Vec<BTreeMap<String, String>>,
}

fn is_cve(s: &str) -> bool {
    s.strip_prefix("CVE-").is_some_and(|r| r.len() <= 24 && r.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
}
fn by_score(s: f64) -> u8 {
    match s {
        s if s >= 9.0 => 4,
        s if s >= 7.0 => 3,
        s if s >= 4.0 => 2,
        s if s > 0.0 => 1,
        _ => 0,
    }
}
fn by_word(w: &str) -> u8 {
    match w.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" | "important" => 3,
        "medium" | "moderate" => 2,
        "low" | "negligible" => 1,
        _ => 0,
    }
}
/// The base score of a weakness by the public formula of CVSS 3.
fn cvss3(vector: &str) -> Option<f64> {
    let get = |k: &str| vector.strip_prefix("CVSS:3.")?.split('/').skip(1).find_map(|p| p.strip_prefix(k)?.strip_prefix(':'));
    let pick = |k: &str, all: &[(&str, f64)]| get(k).and_then(|v| all.iter().find(|a| a.0 == v)).map(|a| a.1);
    let wide = get("S")? == "C";
    let harm = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let iss = 1.0 - (1.0 - pick("C", &harm)?) * (1.0 - pick("I", &harm)?) * (1.0 - pick("A", &harm)?);
    let impact = if wide { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let ease = 8.22 * pick("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])? * pick("AC", &[("L", 0.77), ("H", 0.44)])?
        * pick("PR", &[("N", 0.85), ("L", if wide { 0.68 } else { 0.62 }), ("H", if wide { 0.5 } else { 0.27 })])? * pick("UI", &[("N", 0.85), ("R", 0.62)])?;
    let sum = if impact <= 0.0 { 0.0 } else { (if wide { 1.08 } else { 1.0 } * (impact + ease)).min(10.0) };
    // Rounds up to one digit, the way the standard does it, without being misled by 4.000000002.
    let whole = (sum * 100_000.0).round() as i64;
    Some(if whole % 10_000 == 0 { whole as f64 / 100_000.0 } else { ((whole / 10_000) + 1) as f64 / 10.0 })
}
fn level(o: &Osv) -> u8 {
    let all = || o.severity.iter().chain(o.affected.iter().flat_map(|a| &a.severity));
    // The distribution knows best what a weakness means in its own packages.
    let own = all().filter(|s| s.r#type == "Ubuntu").map(|s| by_word(&s.score)).max().unwrap_or(0);
    let word = by_word(o.summary.split(':').next().unwrap_or(""));
    let score = || all().filter(|s| s.r#type == "CVSS_V3").filter_map(|s| cvss3(&s.score)).fold(0.0, f64::max);
    [own, word].into_iter().find(|l| *l > 0).unwrap_or_else(|| by_score(score()))
}

#[derive(Deserialize)]
struct Kev {
    vulnerabilities: Vec<KevEntry>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve: String,
    #[serde(default)]
    date_added: String,
    #[serde(default)]
    known_ransomware_campaign_use: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Month {
    product_tree: Products,
    vulnerability: Vec<Flaw>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Products {
    full_product_name: Vec<Product>,
}
#[derive(Deserialize)]
struct Product {
    #[serde(rename = "ProductID")]
    id: String,
    #[serde(rename = "Value", default)]
    name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Flaw {
    #[serde(rename = "CVE", default)]
    cve: String,
    #[serde(default)]
    remediations: Vec<Remedy>,
    #[serde(default)]
    threats: Vec<Threat>,
    #[serde(rename = "CVSSScoreSets", default)]
    scores: Vec<Score>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Remedy {
    #[serde(default)]
    fixed_build: Option<String>,
    #[serde(rename = "ProductID", default)]
    products: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Threat {
    #[serde(default)]
    r#type: i64,
    #[serde(default)]
    description: Text,
}
#[derive(Deserialize, Default)]
struct Text {
    #[serde(rename = "Value", default)]
    value: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Score {
    #[serde(default)]
    base_score: f64,
}

/// One reading of a list into the database.
struct Import<'a> {
    c: &'a Connection,
    list: &'a List,
    attacked: HashSet<String>,
    entries: usize,
}
impl Import<'_> {
    fn weak(&mut self, cves: &[&str], level: u8, used: bool, fixes: &[(&str, &str, &str, &str)]) -> Result<()> {
        let used = used || cves.iter().any(|c| self.attacked.contains(*c));
        // Without an update there is nothing to do but to know it, and that only matters when it is used.
        let fixes: Vec<_> = fixes.iter().filter(|f| used || !f.3.is_empty()).collect();
        if cves.is_empty() || fixes.is_empty() {
            return Ok(());
        }
        self.c.prepare_cached("INSERT INTO weak(list,level,used,cves) VALUES(?1,?2,?3,?4)")?.execute(params![self.list.name, level, used, cves.join(" ")])?;
        let id = self.c.last_insert_rowid();
        for (system, package, since, fixed) in fixes {
            self.c.prepare_cached("INSERT OR IGNORE INTO fixes VALUES(?1,?2,?3,?4,?5)")?.execute(params![system, package, id, since, fixed])?;
        }
        self.entries += 1;
        Ok(())
    }
    fn osv(&mut self, data: &[u8]) -> Result<()> {
        // One entry that cannot be read is left out, not the whole list.
        let Ok(o) = serde_json::from_slice::<Osv>(data) else { return Ok(()) };
        // These repeat what the entries about single weaknesses already say.
        if o.withdrawn.is_some() || ["USN-", "DSA-", "DLA-", "LSN-"].iter().any(|p| o.id.starts_with(p)) {
            return Ok(());
        }
        let mut cves: Vec<&str> = [&o.upstream, &o.aliases, &o.related].into_iter().flatten().map(String::as_str).chain([o.id.as_str()]).filter(|c| is_cve(c)).collect();
        cves.sort();
        cves.dedup();
        let mut fixes = Vec::new();
        for a in &o.affected {
            let Some(p) = &a.package else { continue };
            // Debian marks with this what does no harm in its packages.
            if a.ecosystem_specific.as_ref().is_some_and(|s| s.urgency == "unimportant") {
                continue;
            }
            for s in self.list.systems.iter().filter(|s| s.meant(&p.ecosystem)) {
                if s.archive.to_uppercase().ends_with("SUSE") {
                    let built = a.ecosystem_specific.iter().flat_map(|x| x.binaries.iter().flatten());
                    fixes.extend(built.map(|(name, v)| (s.name.as_str(), name.as_str(), "0", v.as_str())));
                    continue;
                }
                for r in a.ranges.iter().filter(|r| r.r#type == "ECOSYSTEM") {
                    let mut since: Option<&str> = None;
                    for (what, v) in r.events.iter().flatten() {
                        match what.as_str() {
                            "introduced" => since = Some(v),
                            "fixed" => fixes.push((s.name.as_str(), p.name.as_str(), since.take().unwrap_or("0"), v.as_str())),
                            _ => {}
                        }
                    }
                    if let Some(since) = since {
                        fixes.push((s.name.as_str(), p.name.as_str(), since, ""));
                    }
                }
            }
        }
        self.weak(&cves, level(&o), false, &fixes)
    }
    fn month(&mut self, data: &[u8]) -> Result<()> {
        let m: Month = serde_json::from_slice(data).context("this is not a list of Microsoft")?;
        let names: BTreeMap<&str, &str> = m.product_tree.full_product_name.iter().map(|p| (p.id.as_str(), p.name.as_str())).collect();
        for v in &m.vulnerability {
            // Servers that are updated without a restart get a build of their own. The lowest one is enough.
            let mut lowest: BTreeMap<&str, &str> = BTreeMap::new();
            for r in &v.remediations {
                let Some(build) = r.fixed_build.as_deref().filter(|b| ensure_build(&b.split('.').collect::<Vec<_>>()).is_ok()) else { continue };
                for name in r.products.iter().filter_map(|p| names.get(p.as_str())).filter(|n| n.starts_with("Windows")) {
                    let side = if name.contains("Server") { "server" } else { "client" };
                    for s in self.list.systems.iter().filter(|s| s.name.strip_prefix("Windows ").and_then(|n| n.split_once(' ')).is_some_and(|(b, k)| k == side && build.starts_with(&format!("{b}.")))) {
                        let l = lowest.entry(&s.name).or_insert(build);
                        if compare(Kind::Dotted, build, l) == Ordering::Less {
                            *l = build;
                        }
                    }
                }
            }
            let said = |t: i64| v.threats.iter().filter(move |x| x.r#type == t).filter_map(|x| x.description.value.as_deref());
            let level = said(3).map(by_word).max().unwrap_or(0).max(by_score(v.scores.iter().map(|s| s.base_score).fold(0.0, f64::max)));
            let used = said(1).any(|t| t.contains("Exploited:Yes"));
            let fixes: Vec<_> = lowest.iter().map(|(s, b)| (*s, "Windows", "0", *b)).collect();
            self.weak(&[v.cve.as_str()].into_iter().filter(|c| is_cve(c)).collect::<Vec<_>>(), level, used, &fixes)?;
        }
        Ok(())
    }
}

/// Reads a list and replaces what was known from it, all or nothing.
fn import(c: &mut Connection, list: &List, file: &Path) -> Result<usize> {
    let tx = c.transaction()?;
    let entries = if list.name == ATTACKED {
        let k: Kev = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(file)?)).context("this is not the list of CISA")?;
        ensure!(k.vulnerabilities.len() > 100, "the list of CISA is almost empty, which cannot be right");
        tx.execute("DELETE FROM attacked", [])?;
        for v in k.vulnerabilities.iter().filter(|v| is_cve(&v.cve)) {
            tx.prepare_cached("INSERT OR IGNORE INTO attacked VALUES(?1,?2,?3)")?.execute(params![v.cve, crate::respond::clean(&v.date_added, 10), v.known_ransomware_campaign_use == "Known"])?;
        }
        // A weakness that joined the list since the others were read.
        let mut now_used = Vec::new();
        {
            let all: HashSet<&str> = k.vulnerabilities.iter().map(|v| v.cve.as_str()).collect();
            let mut st = tx.prepare("SELECT id,cves FROM weak WHERE used=0")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                if r.get_ref(1)?.as_str()?.split(' ').any(|c| all.contains(c)) {
                    now_used.push(r.get::<_, i64>(0)?);
                }
            }
        }
        for id in now_used {
            tx.prepare_cached("UPDATE weak SET used=1 WHERE id=?1")?.execute([id])?;
        }
        k.vulnerabilities.len()
    } else {
        // The systems of one list all begin with its name.
        let first = if list.month { "Windows" } else { &list.name };
        tx.execute("DELETE FROM fixes WHERE system>=?1 AND system<?1||x'7f' AND weak IN (SELECT id FROM weak WHERE list=?2)", params![first, list.name])?;
        tx.execute("DELETE FROM weak WHERE list=?1", [&list.name])?;
        let attacked = tx.prepare("SELECT cve FROM attacked")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut i = Import { c: &tx, list, attacked, entries: 0 };
        if list.month {
            let mut data = Vec::new();
            std::fs::File::open(file)?.take(256 << 20).read_to_end(&mut data)?;
            i.month(&data)?;
        } else {
            crate::unzip::each(file, |n| n.ends_with(".json"), |_, data| i.osv(data))?;
        }
        i.entries
    };
    tx.commit()?;
    Ok(entries)
}

/// Fetches a file, unless it still is the one we have.
pub(crate) fn fetch(http: &ureq::Agent, url: &str, tag: &str, to: &Path, most: u64, extra: Option<(&str, &str)>) -> Result<Option<String>> {
    let mut ask = http.get(url).header("accept", "application/json, application/zip, */*;q=0.5");
    if let Some((k, v)) = extra {
        ask = ask.header(k, v);
    }
    if !tag.is_empty() {
        ask = ask.header("if-none-match", tag);
    }
    let mut r = ask.call()?;
    match r.status().as_u16() {
        200 => {}
        304 => return Ok(None),
        s => bail!("the answer was {s}"),
    }
    let new = r.headers().get("etag").and_then(|v| v.to_str().ok()).filter(|t| t.len() < 200).unwrap_or("").to_string();
    let length = r.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let mut f = std::fs::File::create(to)?;
    let n = std::io::copy(&mut r.body_mut().with_config().limit(most).reader(), &mut f)?;
    ensure!(length.is_none_or(|l| l == n), "the file broke off after {n} bytes");
    f.flush()?;
    Ok(Some(new))
}

struct Machine {
    tid: i64,
    host: String,
    /// When any part of its description last changed.
    time: i64,
    system: std::result::Result<System, String>,
}

pub struct Keeper {
    db: Connection,
    main: Connection,
    cfg: Config,
    http: ureq::Agent,
    wal: Wal,
    stats: Arc<Stats>,
    /// When an old list was last complained about.
    warned: i64,
}

fn open_db(dir: &Path) -> Result<Connection> {
    let c = Connection::open(dir.join(FILE))?;
    c.busy_timeout(Duration::from_secs(10))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    c.pragma_update(None, "cache_size", -16_000)?;
    c.execute_batch(SCHEMA)?;
    Ok(c)
}

impl Keeper {
    pub fn open(cfg: Config, wal: Wal, stats: Arc<Stats>) -> Result<Self> {
        let http = crate::notify::client(cfg.vulnerabilities.ca_file.as_deref(), Duration::from_secs(45 * 60), 3)?;
        let db = open_db(&cfg.data_dir).or_else(|e| {
            // All of it can be fetched again.
            eprintln!("the lists of known weaknesses are damaged ({e:#}) and are fetched anew");
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(cfg.data_dir.join(format!("{FILE}{end}")));
            }
            open_db(&cfg.data_dir)
        })?;
        Ok(Self { db, main: store::open_reader(&cfg.data_dir)?, cfg, http, wal, stats, warned: 0 })
    }

    fn machines(&self, now: i64) -> Result<Vec<Machine>> {
        let mut st = self.main.prepare_cached(
            "SELECT i.tid,i.host,i.data,(SELECT MAX(time) FROM inventory WHERE tid=i.tid AND host=i.host) FROM inventory i WHERE i.part='system'")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get(3)?)))?;
        let mut all = Vec::new();
        for r in rows {
            let (tid, host, data, time): (_, _, _, i64) = r?;
            if time < now - GONE {
                continue;
            }
            let v: Value = serde_json::from_str(&data).unwrap_or_default();
            let s = |k: &str| v[k].as_str().unwrap_or("");
            let system = if s("distribution").is_empty() { Err("the agent there is too old to say which system this is. Update it".into()) } else { System::of(s("distribution"), s("based_on"), s("os").contains("Server")) };
            all.push(Machine { tid, host, time, system });
        }
        Ok(all)
    }

    /// Brings the lists up to date. A list that cannot be had stays as it was.
    fn refresh(&mut self, lists: &[List], now: i64, stop: &AtomicBool) -> Result<()> {
        let every = self.cfg.vulnerabilities.every_hours.clamp(1, 24 * 30) * HOUR;
        for (i, l) in lists.iter().enumerate() {
            if stop.load(Relaxed) {
                return Ok(());
            }
            let known: Option<(String, String, i64, i64)> =
                self.db.query_row("SELECT systems,tag,tried,good FROM lists WHERE name=?1", [&l.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
            let (systems, tag, tried, good) = known.unwrap_or_default();
            let same = systems == l.covers();
            // Months that are over hardly change.
            let every = if l.month && i > 0 && lists[i - 1].month && lists[..i].iter().filter(|x| x.month).count() >= 2 { 30 * DAY } else { every };
            // After a failure, once an hour. A clock that was set back does not count.
            if same && (0..every).contains(&(now - good)) || (0..HOUR).contains(&(now - tried)) && tried > good && same {
                continue;
            }
            let problem = match self.get(l, if same { &tag } else { "" }) {
                Ok(new) => {
                    let (tag, entries) = new.map_or((None, None), |(t, n)| (Some(t), Some(n as i64)));
                    self.db.execute(
                        "INSERT INTO lists(name,systems,tag,tried,good,changed,entries) VALUES(?1,?2,COALESCE(?3,''),?4,?4,?4,COALESCE(?5,0))
                         ON CONFLICT DO UPDATE SET systems=?2,tag=COALESCE(?3,tag),tried=?4,good=?4,changed=IIF(?5 IS NULL,changed,?4),entries=COALESCE(?5,entries),problem=''",
                        params![l.name, l.covers(), tag, now, entries])?;
                    continue;
                }
                Err(e) => crate::respond::clean(&format!("{e:#}"), 300),
            };
            // The newest month appears on its second Tuesday.
            let early = l.month && problem.contains("404") && self.cfg.vulnerabilities.dir.as_os_str().is_empty();
            self.db.execute(
                "INSERT INTO lists(name,tried,problem) VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET tried=?2,problem=?3",
                params![l.name, now, if early { "not published yet" } else { problem.as_str() }])?;
            if !early {
                eprintln!("the list of weaknesses '{}' could not be had: {problem}", l.name);
            }
            if now - good > 7 * DAY && good > 0 && now - self.warned > 7 * DAY && !early {
                self.warned = now;
                self.stats.trouble(format!("The list of known weaknesses '{}' is more than a week old, because it could not be fetched: {problem}", l.name));
            }
        }
        // What no machine needs any more goes, so that the file does not grow for ever.
        let needed: HashSet<&str> = lists.iter().map(|l| l.name.as_str()).collect();
        let had: Vec<String> = self.db.prepare("SELECT name FROM lists")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for name in had.iter().filter(|n| !needed.contains(n.as_str()) && n.as_str() != ATTACKED) {
            let tx = self.db.transaction()?;
            tx.execute("DELETE FROM fixes WHERE weak IN (SELECT id FROM weak WHERE list=?1)", [name])?;
            tx.execute("DELETE FROM weak WHERE list=?1", [name])?;
            tx.execute("DELETE FROM lists WHERE name=?1", [name])?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Takes in one list if it changed. Returns its mark and the number of entries.
    fn get(&mut self, l: &List, tag: &str) -> Result<Option<(String, usize)>> {
        let v = &self.cfg.vulnerabilities;
        if !v.dir.as_os_str().is_empty() {
            let file = v.dir.join(l.file());
            let m = std::fs::metadata(&file).ok().with_context(|| format!("{} is missing in the folder", l.file()))?;
            let new = format!("{}-{:?}", m.len(), m.modified().ok());
            return if new == tag { Ok(None) } else { Ok(Some((new, import(&mut self.db, l, &file)?))) };
        }
        let file = self.cfg.data_dir.join("vulns.part");
        let r = fetch(&self.http, &l.url(), tag, &file, MOST_BYTES, None).and_then(|t| t.map(|t| Ok((t, import(&mut self.db, l, &file)?))).transpose());
        let _ = std::fs::remove_file(&file);
        r
    }

    /// Looks at machines whose software or list changed. False when there are more.
    fn look(&mut self, machines: &[Machine], now: i64, stop: &AtomicBool) -> Result<bool> {
        let start = Instant::now();
        let lists: BTreeMap<String, i64> = self.db.prepare("SELECT name,changed FROM lists WHERE good>0")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        let mut had: BTreeMap<(i64, String), String> = self.db.prepare("SELECT tid,host,stamp FROM machines")?.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        for m in machines {
            let ready = |s: &System| lists.iter().filter(|(n, _)| if s.windows() { n.starts_with("Windows ") } else { **n == s.archive }).map(|l| *l.1).max();
            let newest = m.system.as_ref().ok().and_then(ready);
            let stamp = format!("{} {} {}", m.time, newest.unwrap_or(0), lists.get(ATTACKED).unwrap_or(&0));
            if had.remove(&(m.tid, m.host.clone())).is_some_and(|s| s == stamp) {
                continue;
            }
            if start.elapsed() > Duration::from_secs(20) || stop.load(Relaxed) {
                return Ok(false);
            }
            let (found, problem) = match (&m.system, newest) {
                (Err(e), _) => (vec![], e.clone()),
                (Ok(_), None) => (vec![], "its list was not fetched yet".into()),
                (Ok(s), _) => {
                    let parts = parts(&self.main, m.tid, &m.host)?;
                    match installed(s, &parts) {
                        Ok(all) => (self.weaknesses(s, &all)?, String::new()),
                        Err(e) => (vec![], e),
                    }
                }
            };
            self.keep(m, &stamp, &found, &problem, now)?;
        }
        for (tid, host) in had.into_keys() {
            for t in ["machines", "found", "told"] {
                self.db.execute(&format!("DELETE FROM {t} WHERE tid=?1 AND host=?2"), params![tid, host])?;
            }
        }
        Ok(true)
    }

    fn weaknesses(&self, s: &System, all: &[Installed]) -> Result<Vec<Found>> {
        let mut by: BTreeMap<(String, String, String), Found> = BTreeMap::new();
        let mut st = self.db.prepare_cached("SELECT f.since,f.fixed,w.level,w.used,w.cves FROM fixes f JOIN weak w ON w.id=f.weak WHERE f.system=?1 AND f.package=?2")?;
        for i in all {
            let mut f = Found { package: i.name.clone(), installed: i.version.clone(), ..Default::default() };
            let mut rows = st.query([&s.name, &i.name])?;
            while let Some(r) = rows.next()? {
                let (since, fixed) = (r.get_ref(0)?.as_str()?, r.get_ref(1)?.as_str()?);
                let late = since != "0" && compare(s.kind(), &i.version, since) == Ordering::Less;
                if late || !fixed.is_empty() && (compare(s.kind(), &i.version, fixed) != Ordering::Less || !same_line(&i.name, &i.version, fixed)) {
                    continue;
                }
                if !fixed.is_empty() && (f.fixed.is_empty() || compare(s.kind(), fixed, &f.fixed) == Ordering::Greater) {
                    f.fixed = fixed.into();
                }
                let (level, used): (u8, bool) = (r.get(2)?, r.get(3)?);
                for c in r.get_ref(4)?.as_str()?.split(' ') {
                    let old = f.cves.entry(c.into()).or_default();
                    *old = (used.max(old.0), level.max(old.1));
                }
            }
            if f.cves.is_empty() {
                continue;
            }
            f.restart = !f.fixed.is_empty() && i.others.iter().any(|o| compare(s.kind(), o, &f.fixed) != Ordering::Less);
            // Red Hat and its relatives list each piece of one piece of software by itself.
            let key = (f.installed.clone(), f.fixed.clone(), f.cves.keys().cloned().collect::<Vec<_>>().join(" "));
            by.entry(key).and_modify(|o| {
                let (a, b) = if f.package.len() < o.package.len() { (&f.package, &o.package) } else { (&o.package, &f.package) };
                o.package = format!("{a}, {b}");
            }).or_insert(f);
        }
        Ok(by.into_values().collect())
    }

    fn keep(&mut self, m: &Machine, stamp: &str, found: &[Found], problem: &str, now: i64) -> Result<()> {
        let mut levels: BTreeMap<&str, (bool, u8)> = BTreeMap::new();
        for (c, l) in found.iter().flat_map(|f| &f.cves) {
            let old = levels.entry(c).or_default();
            *old = (l.0.max(old.0), l.1.max(old.1));
        }
        let count = |n: u8| levels.values().filter(|l| l.1 == n).count() as i64;
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM found WHERE tid=?1 AND host=?2", params![m.tid, m.host])?;
        tx.execute("INSERT OR REPLACE INTO machines VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)", params![m.tid, m.host, stamp, now, m.system.as_ref().map_or("", |s| &s.name), problem,
            levels.values().filter(|l| l.0).count() as i64, count(4), count(3), count(2), count(1) + count(0)])?;
        let mut open = HashSet::new();
        for f in found {
            let mut names: Vec<(&String, &(bool, u8))> = f.cves.iter().collect();
            names.sort_by(|a, b| b.1.cmp(a.1).then(b.0.cmp(a.0)));
            tx.prepare_cached("INSERT OR REPLACE INTO found VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?.execute(params![m.tid, m.host, store::cut(&f.package, 300), f.installed, f.fixed,
                names.iter().map(|n| n.1 .1).max(), names[0].1 .0, names.len() as i64, names.iter().take(NAMED).map(|n| n.0.as_str()).collect::<Vec<_>>().join(" "), f.restart])?;
            for (c, _) in names.iter().filter(|n| n.1 .0) {
                open.insert(c.as_str());
                tx.prepare_cached("INSERT OR IGNORE INTO told VALUES(?1,?2,?3,?4,?5,0)")?.execute(params![m.tid, m.host, c, store::cut(&f.package, 80), now])?;
            }
        }
        // What was repaired and comes back is told again.
        if problem.is_empty() {
            let was: Vec<String> = tx.prepare("SELECT cve FROM told WHERE tid=?1 AND host=?2")?.query_map(params![m.tid, m.host], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            for c in was.iter().filter(|c| !open.contains(c.as_str())) {
                tx.execute("DELETE FROM told WHERE tid=?1 AND host=?2 AND cve=?3", params![m.tid, m.host, c])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// One message a day at most, however many machines are concerned.
    fn tell(&mut self, now: i64) -> Result<()> {
        let due: Vec<i64> = self.db
            .prepare_cached("SELECT tid FROM told GROUP BY tid HAVING MIN(IIF(said=0,time,?1))<=?1-?2 AND MAX(said)<=?1-?3")?
            .query_map([now, GATHER, DAY], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for tid in due {
            let Some(tenant) = self.main.query_row("SELECT name FROM tenants WHERE id=?1", [tid], |r| r.get::<_, String>(0)).optional()? else { continue };
            let new: Vec<(String, String, String)> = self.db
                .prepare_cached("SELECT host,package,GROUP_CONCAT(cve,', ') FROM told WHERE tid=?1 AND said=0 GROUP BY host,package ORDER BY host")?
                .query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
            let hosts: BTreeSet<&str> = new.iter().map(|n| n.0.as_str()).collect();
            let some: Vec<String> = new.iter().take(20).map(|(h, p, c)| format!("{h}: {p} ({})", store::cut(c, 120))).collect();
            let rest = if new.len() > some.len() { format!(", and {} more", new.len() - some.len()) } else { String::new() };
            let text = format!("Software with weaknesses that attackers already use runs on {} machine(s). {}{rest}. The page 'Weaknesses' says which update closes them", hosts.len(), some.join("; "));
            let one = if hosts.len() == 1 { hosts.first().copied() } else { None };
            if agents::say(&self.wal, &tenant, &[agents::event("weakness", "", one, text)], now / DAY).is_ok() {
                self.db.execute("UPDATE told SET said=?2 WHERE tid=?1 AND said=0", [tid, now])?;
            }
        }
        Ok(())
    }

    /// Returns whether everything was looked at.
    pub fn step(&mut self, now: i64, stop: &AtomicBool) -> Result<bool> {
        let machines = self.machines(now)?;
        let lists = lists_for(machines.iter().filter_map(|m| m.system.as_ref().ok()), now);
        self.refresh(&lists, now, stop)?;
        let all = self.look(&machines, now, stop)?;
        self.tell(now)?;
        Ok(all)
    }

    pub fn run(mut self, stop: Arc<AtomicBool>) {
        while !stop.load(Relaxed) {
            let done = self.step(now_ms(), &stop).unwrap_or_else(|e| {
                eprintln!("the comparison with known weaknesses failed and is tried again: {e:#}");
                true
            });
            for _ in 0..if done { 120 } else { 2 } {
                if stop.load(Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

#[derive(Default)]
struct Found {
    package: String,
    installed: String,
    /// The version that closes all of them. Empty when none does yet.
    fixed: String,
    /// Whether attackers use it, and how grave it is.
    cves: BTreeMap<String, (bool, u8)>,
    restart: bool,
}

#[derive(Debug, PartialEq)]
struct Installed {
    name: String,
    version: String,
    /// Other versions of the same thing. A kernel only counts once the machine was restarted.
    others: Vec<String>,
}

/// The parts of a description, with long ones put together again.
fn parts(c: &Connection, tid: i64, host: &str) -> Result<BTreeMap<String, Map<String, Value>>> {
    let mut out: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut st = c.prepare_cached("SELECT part,data FROM inventory WHERE tid=?1 AND host=?2 AND (part='system' OR part GLOB 'packages*' OR part GLOB 'sources*')")?;
    let mut rows = st.query(params![tid, host])?;
    while let Some(r) = rows.next()? {
        let name = r.get_ref(0)?.as_str()?.split(' ').next().unwrap_or("").to_string();
        if let Ok(Value::Object(m)) = serde_json::from_str(r.get_ref(1)?.as_str()?) {
            out.entry(name).or_default().extend(m);
        }
    }
    Ok(out)
}

/// The software of a machine under the names that its list uses.
fn installed(s: &System, parts: &BTreeMap<String, Map<String, Value>>) -> std::result::Result<Vec<Installed>, String> {
    let none = Map::new();
    let (system, packages) = (parts.get("system").unwrap_or(&none), parts.get("packages").unwrap_or(&none));
    let text = |k: &str| system.get(k).and_then(Value::as_str).unwrap_or("");
    let one = |name: &str, version: &str| Installed { name: name.into(), version: version.into(), others: vec![] };
    if s.windows() {
        return Ok(vec![one("Windows", text("distribution").trim_start_matches("windows "))]);
    }
    let versions = |v: &Value| v.as_str().unwrap_or("").split(", ").filter(|v| !v.is_empty()).map(String::from).collect::<Vec<_>>();
    let kernel = text("kernel");
    let mut all = Vec::new();
    if s.kind() == Kind::Rpm {
        // The name of a running kernel ends with the kind of processor or with "-default".
        let bare = kernel.strip_suffix(&format!(".{}", text("architecture"))).or(kernel.strip_suffix("-default")).unwrap_or(kernel);
        let mut seen = BTreeSet::new();
        let mut whole = None;
        for (name, v) in packages {
            let Some((name, _)) = name.rsplit_once('.') else { continue };
            let v = versions(v);
            if name == "kernel" || name.starts_with("kernel-") {
                let running = v.iter().find(|v| !bare.is_empty() && v.split_once(':').map_or(v.as_str(), |x| x.1).starts_with(bare));
                if let (Some(r), "kernel" | "kernel-core" | "kernel-default") = (running, name) {
                    whole = Some(Installed { name: name.into(), version: r.clone(), others: v.iter().filter(|o| *o != r).cloned().collect() });
                }
                continue;
            }
            all.extend(v.iter().filter(|v| seen.insert((name.to_string(), v.to_string()))).map(|v| one(name, v)));
        }
        all.extend(whole);
        return if packages.is_empty() { Err("the agent sent no list of software".into()) } else { Ok(all) };
    }
    let Some(sources) = parts.get("sources") else { return Err("the agent there is too old to name its software the way the list does. Update it".into()) };
    let running = packages.iter().find(|(n, _)| n.split(':').next().is_some_and(|n| n.strip_prefix("linux-image-").map(|n| n.trim_start_matches("unsigned-")) == Some(kernel))).and_then(|(_, v)| v.as_str());
    for (name, v) in sources {
        let v = versions(v);
        if s.kind() == Kind::Deb && (name == "linux" || name.starts_with("linux-") && !["linux-firmware", "linux-base", "linux-atm"].contains(&name.as_str())) {
            // What lies on the disk does no harm. What runs does.
            if let Some(r) = running.filter(|r| v.iter().any(|v| v == r)) {
                all.push(Installed { name: name.clone(), version: r.into(), others: v.iter().filter(|o| *o != r).cloned().collect() });
            }
            continue;
        }
        all.extend(v.iter().map(|v| one(name, v)));
    }
    Ok(all)
}

/// Whether an update belongs to the line of a module that is installed. Node 18 is not
/// repaired by an update of Node 20.
fn same_line(name: &str, installed: &str, fixed: &str) -> bool {
    let module = |v: &str| v.contains(".module");
    if !module(installed) && !module(fixed) {
        return true;
    }
    let two = |v: &str| {
        let v = v.split_once(':').map_or(v, |x| x.1);
        let mut n = v.split(['.', '-']).map(String::from);
        (n.next(), n.next())
    };
    let ((a, x), (b, y)) = (two(installed), two(fixed));
    module(installed) == module(fixed) && a == b && (x == y || !LINES.iter().any(|l| name.starts_with(l)))
}

fn reader(data_dir: &Path) -> Result<Option<Connection>> {
    let path = data_dir.join(FILE);
    if !path.exists() {
        return Ok(None);
    }
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.pragma_update(None, "query_only", "ON")?;
    Ok(Some(c))
}

fn machine_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"host": r.get::<_, String>(0)?, "time": r.get::<_, i64>(1)?, "system": r.get::<_, String>(2)?, "problem": r.get::<_, String>(3)?, "used": r.get::<_, i64>(4)?,
        "critical": r.get::<_, i64>(5)?, "high": r.get::<_, i64>(6)?, "medium": r.get::<_, i64>(7)?, "low": r.get::<_, i64>(8)?}))
}
fn found_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"host": r.get::<_, String>(0)?, "package": r.get::<_, String>(1)?, "installed": r.get::<_, String>(2)?, "fixed": r.get::<_, String>(3)?, "level": LEVELS[usize::from(r.get::<_, u8>(4)?.min(4))],
        "used": r.get::<_, bool>(5)?, "count": r.get::<_, i64>(6)?, "cves": r.get::<_, String>(7)?.split(' ').collect::<Vec<_>>(), "restart": r.get::<_, bool>(8)?}))
}
const MACHINE: &str = "SELECT host,time,system,problem,used,critical,high,medium,low FROM machines WHERE tid=?1";
const FOUND: &str = "SELECT host,package,installed,fixed,level,used,count,cves,restart FROM found WHERE tid=?1";

/// One machine and what should be updated there, the most urgent first.
pub fn of_host(data_dir: &Path, tid: i64, host: &str) -> Result<Value> {
    let Some(c) = reader(data_dir)? else { return Ok(Value::Null) };
    let Some(mut m) = c.query_row(&format!("{MACHINE} AND host=?2"), params![tid, host], machine_row).optional()? else { return Ok(Value::Null) };
    m["found"] = c.prepare(&format!("{FOUND} AND host=?2 ORDER BY used DESC,level DESC,count DESC,package LIMIT 1000"))?.query_map(params![tid, host], found_row)?.collect::<rusqlite::Result<Vec<_>>>()?.into();
    Ok(m)
}

/// All machines, or with `q` only the software that a word or a CVE number names.
pub fn overview(data_dir: &Path, tid: i64, q: &str) -> Result<Value> {
    let Some(c) = reader(data_dir)? else { return Ok(json!({"lists": [], "machines": [], "found": []})) };
    let lists: Vec<Value> = c.prepare("SELECT name,good,changed,entries,problem FROM lists ORDER BY name")?
        .query_map([], |r| Ok(json!({"name": r.get::<_, String>(0)?, "good": r.get::<_, i64>(1)?, "changed": r.get::<_, i64>(2)?, "entries": r.get::<_, i64>(3)?, "problem": r.get::<_, String>(4)?})))?.collect::<rusqlite::Result<_>>()?;
    let q = q.trim();
    if q.is_empty() {
        let machines: Vec<Value> = c.prepare(&format!("{MACHINE} ORDER BY used DESC,critical DESC,high DESC,medium DESC,host LIMIT 5000"))?.query_map([tid], machine_row)?.collect::<rusqlite::Result<_>>()?;
        return Ok(json!({"lists": lists, "machines": machines, "found": []}));
    }
    // Only the gravest names are kept with each machine, so a number is looked up in the lists too.
    let up = q.to_ascii_uppercase();
    let packages: Vec<(String, String)> = if is_cve(&up) {
        c.prepare("SELECT DISTINCT f.system,f.package FROM weak w JOIN fixes f ON f.weak=w.id WHERE INSTR(' '||w.cves||' ',' '||?1||' ')>0 LIMIT 500")?.query_map([&up], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
    } else {
        vec![]
    };
    let mut found: Vec<Value> = c.prepare(&format!("{FOUND} AND (INSTR(LOWER(package),LOWER(?2))>0 OR INSTR(' '||cves||' ',' '||?3||' ')>0) ORDER BY used DESC,level DESC,host LIMIT 2000"))?
        .query_map(params![tid, q, up], found_row)?.collect::<rusqlite::Result<_>>()?;
    if !packages.is_empty() {
        let mut st = c.prepare(&format!("{FOUND} AND count>?2 ORDER BY host LIMIT 20000"))?;
        let system: BTreeMap<String, String> = c.prepare("SELECT host,system FROM machines WHERE tid=?1")?.query_map([tid], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        for f in st.query_map(params![tid, NAMED as i64], found_row)?.collect::<rusqlite::Result<Vec<_>>>()? {
            let own = system.get(f["host"].as_str().unwrap_or(""));
            let hit = packages.iter().any(|(s, p)| Some(s) == own && f["package"].as_str().is_some_and(|x| x.split(", ").any(|x| x == p)) && still(&c, s, p, &up, f["installed"].as_str().unwrap_or("")).unwrap_or(false));
            if hit && !found.contains(&f) {
                found.push(f);
            }
        }
    }
    Ok(json!({"lists": lists, "machines": [], "found": found}))
}

/// Whether this version of a package has one certain weakness.
fn still(c: &Connection, system: &str, package: &str, cve: &str, version: &str) -> Result<bool> {
    let kind = System::new(system.into(), system.split([':', ' ']).next().unwrap_or("")).kind();
    let all: Vec<(String, String)> = c.prepare_cached("SELECT f.since,f.fixed FROM fixes f JOIN weak w ON w.id=f.weak WHERE f.system=?1 AND f.package=?2 AND INSTR(' '||w.cves||' ',' '||?3||' ')>0")?
        .query_map([system, package, cve], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
    Ok(all.iter().any(|(s, f)| (s == "0" || compare(kind, version, s) != Ordering::Less) && (f.is_empty() || compare(kind, version, f) == Ordering::Less && same_line(package, version, f))))
}

/// For a server without a way out: fetches the files that `vulnerabilities.dir` should hold.
pub fn download(cfg: &Config, to: &Path, systems: &[&str]) -> Result<Vec<PathBuf>> {
    let mut all = Vec::new();
    for s in systems {
        // "windows server 10.0.20348" is spelled "windows:10.0.20348"; the month lists serve both kinds.
        let dist = s.replace(':', " ");
        let dist = if dist.starts_with("windows") { "windows 10.0.0.0".into() } else { dist };
        all.push(System::of(&dist, "", false).map_err(|e| anyhow::anyhow!("{e}. Write it like ubuntu:24.04, rhel:9 or windows"))?);
    }
    let http = crate::notify::client(cfg.vulnerabilities.ca_file.as_deref(), Duration::from_secs(45 * 60), 3)?;
    std::fs::create_dir_all(to)?;
    let mut files = Vec::new();
    for l in lists_for(&all, now_ms()) {
        let (file, part) = (to.join(l.file()), to.join("unfinished"));
        match fetch(&http, &l.url(), "", &part, MOST_BYTES, None) {
            Ok(_) => std::fs::rename(&part, &file)?,
            Err(e) if l.month && e.to_string().contains("404") => continue,
            Err(e) => return Err(e.context(format!("fetching {}", l.url()))),
        }
        println!("{}", file.display());
        files.push(file);
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unzip::stored;

    const NOW: i64 = 1_782_000_000_000;

    fn entry(id: &str, cve: &str, severity: Value, eco: &str, package: &str, fixed: &str) -> (String, String) {
        let mut events = vec![json!({"introduced": "0"})];
        if !fixed.is_empty() {
            events.push(json!({"fixed": fixed}));
        }
        let v = json!({"id": id, "upstream": [cve], "severity": severity, "affected": [{"package": {"name": package, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]});
        (format!("{id}.json"), v.to_string())
    }
    fn zip(files: &[(String, String)]) -> Vec<u8> {
        stored(&files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>())
    }

    struct Lab {
        dir: tempfile::TempDir,
        k: Keeper,
    }
    fn lab() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config { data_dir: dir.path().join("data"), ..Default::default() };
        cfg.vulnerabilities.dir = dir.path().join("lists");
        std::fs::create_dir(&cfg.vulnerabilities.dir).unwrap();
        let main = store::open(&cfg.data_dir).unwrap();
        assert_eq!(store::ensure_tenant(&main, "t").unwrap(), 1);
        let kev: Vec<Value> = (0..200).map(|i| json!({"cveID": format!("CVE-2020-{i}"), "dateAdded": "2020-01-01", "knownRansomwareCampaignUse": "Unknown"})).chain([json!({"cveID": "CVE-2026-1", "dateAdded": "2026-05-01", "knownRansomwareCampaignUse": "Known"})]).collect();
        std::fs::write(cfg.vulnerabilities.dir.join("known_exploited_vulnerabilities.json"), json!({"vulnerabilities": kev}).to_string()).unwrap();
        let wal = Wal::open(&dir.path().join("wal")).unwrap();
        let k = Keeper::open(cfg, wal, Default::default()).unwrap();
        Lab { dir, k }
    }
    impl Lab {
        fn list(&self, name: &str, data: &[u8]) {
            std::fs::write(self.dir.path().join("lists").join(name), data).unwrap();
        }
        fn machine(&self, host: &str, time: i64, parts: Value) {
            let c = store::open(&self.dir.path().join("data")).unwrap();
            for (k, v) in parts.as_object().unwrap() {
                c.execute("INSERT OR REPLACE INTO inventory VALUES(1,?1,?2,?3,?4)", params![host, k, time, v.to_string()]).unwrap();
            }
        }
        fn step(&mut self, now: i64) {
            assert!(self.k.step(now, &AtomicBool::new(false)).unwrap());
        }
        fn of(&self, host: &str) -> Value {
            of_host(&self.dir.path().join("data"), 1, host).unwrap()
        }
        /// package installed > fixed: weaknesses
        fn short(&self, host: &str) -> Vec<String> {
            let v = self.of(host);
            assert_eq!(v["problem"], "", "{v}");
            let s = |f: &Value, k: &str| f[k].as_str().unwrap().to_string();
            v["found"].as_array().unwrap().iter().map(|f| {
                let cves: Vec<&str> = f["cves"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
                format!("{}{} {} > {}: {}{}", if f["used"] == true { "! " } else { "" }, s(f, "package"), s(f, "installed"), s(f, "fixed"), cves.join(" "), if f["restart"] == true { ", restart" } else { "" })
            }).collect()
        }
    }

    #[test]
    fn systems_are_matched_to_their_lists() {
        let of = |d: &str, b: &str| System::of(d, b, true).map(|s| (s.name.clone(), s.archive.clone(), s.kind()));
        for (d, b, name, archive, kind) in [
            ("ubuntu 24.04", "", "Ubuntu:24.04:LTS", "Ubuntu:24.04:LTS", Kind::Deb), ("ubuntu 25.10", "", "Ubuntu:25.10", "Ubuntu:25.10", Kind::Deb), ("linuxmint 22", "ubuntu noble", "Ubuntu:24.04:LTS", "Ubuntu:24.04:LTS", Kind::Deb),
            ("debian 12", "", "Debian:12", "Debian:12", Kind::Deb), ("almalinux 9.4", "", "AlmaLinux:9", "AlmaLinux", Kind::Rpm), ("rhel 9.4", "", "Red Hat:enterprise_linux:9", "Red Hat", Kind::Rpm),
            ("centos 7", "", "Red Hat:enterprise_linux:7", "Red Hat", Kind::Rpm), ("alpine 3.20.3", "", "Alpine:v3.20", "Alpine", Kind::Apk), ("opensuse-leap 15.6", "", "openSUSE:Leap 15.6", "openSUSE", Kind::Rpm),
            ("sles 15.6", "", "SUSE: 15 SP6", "SUSE", Kind::Rpm), ("windows 10.0.20348.2700", "", "Windows 10.0.20348 server", "Windows", Kind::Dotted),
        ] {
            assert_eq!(of(d, b), Ok((name.into(), archive.into(), kind)), "{d}");
        }
        for d in ["arch", "centos 9", "fedora 42", "", "windows 10.0", "debian"] {
            assert!(of(d, "").is_err(), "{d}");
        }
        let meant = |d: &str, label: &str| System::of(d, "", false).unwrap().meant(label);
        assert!(meant("rhel 9.4", "Red Hat:enterprise_linux:9::baseos") && meant("rhel 10.1", "Red Hat:enterprise_linux:10.2") && !meant("rhel 9", "Red Hat:rhel_eus:9.4::baseos") && !meant("rhel 1", "Red Hat:enterprise_linux:10.0"));
        assert!(meant("sles 15.6", "SUSE:Linux Enterprise Module for Basesystem 15 SP6") && !meant("sles 15.6", "SUSE:Linux Enterprise Server 15 SP6-LTSS") && !meant("sles 15.6", "SUSE:Linux Enterprise Server 12 SP5"));
        assert!(meant("sles 16.0", "SUSE:Linux Enterprise Server 16.0") && !meant("ubuntu 24.04", "Ubuntu:Pro:24.04:LTS"));
    }

    #[test]
    fn severity_is_read_from_every_kind_of_list() {
        // From the examples of the standard.
        for (v, s) in [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)] {
            assert_eq!(cvss3(v), Some(s), "{v}");
        }
        assert_eq!((cvss3("CVSS:4.0/AV:N"), cvss3("CVSS:3.1/AV:X/AC:L"), cvss3("")), (None, None, None));
        let l = |v: Value| level(&serde_json::from_value(v).unwrap());
        assert_eq!(l(json!({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "Ubuntu", "score": "medium"}]})), 2, "the distribution knows better");
        assert_eq!((l(json!({"summary": "Important: x security update"})), l(json!({"summary": "x: y"}))), (3, 0));
    }

    #[test]
    fn a_debian_like_machine_is_compared_and_told_about_once() {
        let mut l = lab();
        let eco = "Ubuntu:24.04:LTS";
        l.list("Ubuntu_24.04_LTS.zip", &zip(&[
            entry("UBUNTU-CVE-2026-1", "CVE-2026-1", json!([{"type": "Ubuntu", "score": "high"}]), eco, "openssl", "3.0.13-0ubuntu3.5"),
            entry("UBUNTU-CVE-2026-2", "CVE-2026-2", json!([{"type": "Ubuntu", "score": "critical"}]), eco, "openssl", "3.0.13-0ubuntu3.4"),
            entry("UBUNTU-CVE-2026-3", "CVE-2026-3", json!([]), eco, "bash", ""),
            entry("UBUNTU-CVE-2026-4", "CVE-2026-4", json!([{"type": "Ubuntu", "score": "low"}]), eco, "linux", "6.8.0-50.51"),
            entry("UBUNTU-CVE-2026-5", "CVE-2026-5", json!([]), "Ubuntu:Pro:24.04:LTS", "curl", "9"),
            entry("USN-1-1", "CVE-2026-6", json!([]), eco, "curl", "9"),
        ]));
        let web = |openssl: &str| json!({
            "system": {"os": "Ubuntu 24.04", "distribution": "ubuntu 24.04", "kernel": "6.8.0-45-generic"},
            "packages": {"libssl3t64:amd64": openssl, "linux-image-6.8.0-45-generic:amd64": "6.8.0-45.45", "linux-image-6.8.0-60-generic:amd64": "6.8.0-60.60"},
            "sources": {"openssl": openssl, "bash": "5.2", "curl": "8", "linux": "6.8.0-45.45, 6.8.0-60.60"}});
        l.machine("web", NOW, web("3.0.13-0ubuntu3.4"));
        l.machine("old", NOW, json!({"system": {"os": "Ubuntu 24.04"}}));
        l.machine("arch", NOW, json!({"system": {"distribution": "arch"}}));
        l.step(NOW);
        assert_eq!(l.short("web"), ["! openssl 3.0.13-0ubuntu3.4 > 3.0.13-0ubuntu3.5: CVE-2026-1", "linux 6.8.0-45.45 > 6.8.0-50.51: CVE-2026-4, restart"]);
        assert!(l.of("old")["problem"].as_str().unwrap().contains("too old") && l.of("arch")["problem"].as_str().unwrap().contains("no public list"));
        assert_eq!((&l.of("web")["used"], &l.of("web")["high"], &l.of("web")["low"]), (&json!(1), &json!(1), &json!(1)));

        // Others get some time to turn up, then one message covers them all.
        let told = |l: &Lab| l.k.db.query_row("SELECT COUNT(*) FROM told WHERE said>0", [], |r| r.get::<_, i64>(0)).unwrap();
        l.machine("db", NOW, web("3.0.13-0ubuntu3"));
        l.step(NOW + 60_000);
        assert_eq!(l.short("db").len(), 2);
        assert_eq!(told(&l), 0);
        l.step(NOW + GATHER + 60_000);
        assert_eq!(told(&l), 2);
        let said = |l: &Lab| std::fs::read_dir(l.dir.path().join("wal")).unwrap().flatten().map(|f| String::from_utf8_lossy(&std::fs::read(f.path()).unwrap()).matches("attackers already use").count()).sum::<usize>();
        assert_eq!(said(&l), 1);
        l.step(NOW + 2 * GATHER);
        assert_eq!(said(&l), 1);

        // Repaired, and then restored from an old copy.
        l.machine("web", NOW + HOUR, web("3.0.13-0ubuntu3.5"));
        l.step(NOW + HOUR);
        assert_eq!((l.short("web").len(), told(&l)), (1, 1));
        l.machine("web", NOW + 2 * HOUR, web("3.0.13-0ubuntu3.4"));
        l.step(NOW + 2 * HOUR);
        l.step(NOW + 3 * HOUR);
        assert_eq!(said(&l), 1, "not before a day has passed");
        l.step(NOW + DAY + HOUR);
        assert_eq!(said(&l), 2);

        // Search by number and by name, and a machine that is gone.
        let q = |l: &Lab, q: &str| overview(&l.dir.path().join("data"), 1, q).unwrap()["found"].as_array().unwrap().len();
        assert_eq!((q(&l, "cve-2026-2"), q(&l, "CVE-2026-1"), q(&l, "openss"), q(&l, "CVE-2026-99"), q(&l, "CVE-2026")), (1, 2, 2, 0, 0));
        assert!(overview(&l.dir.path().join("data"), 2, "").unwrap()["machines"].as_array().unwrap().is_empty(), "other tenants see nothing");
        l.step(NOW + GONE + 5 * DAY);
        assert!(l.of("web").is_null());
    }

    #[test]
    fn a_weakness_that_is_used_later_and_a_list_that_goes_bad() {
        let mut l = lab();
        let eco = "Debian:12";
        l.list("Debian_12.zip", &zip(&[entry("DEBIAN-CVE-2026-7", "CVE-2026-7", json!([]), eco, "zlib", "1.3-2")]));
        l.machine("a", NOW, json!({"system": {"distribution": "debian 12", "kernel": "6"}, "packages": {"zlib1g:amd64": "1:1.3-1"}, "sources": {"zlib": "1.3-1"}}));
        l.step(NOW);
        assert_eq!(l.short("a"), ["zlib 1.3-1 > 1.3-2: CVE-2026-7"]);
        let kev: Vec<Value> = (0..200).map(|i| json!({"cveID": format!("CVE-2020-{i}")})).chain([json!({"cveID": "CVE-2026-7"})]).collect();
        l.list("known_exploited_vulnerabilities.json", json!({"vulnerabilities": kev}).to_string().as_bytes());
        // Broken off while it was copied.
        l.list("Debian_12.zip", b"PK\x03\x04 broken");
        l.step(NOW + DAY);
        assert_eq!(l.short("a"), ["! zlib 1.3-1 > 1.3-2: CVE-2026-7"], "the old list stays when the new one is damaged");
        let lists = overview(&l.dir.path().join("data"), 1, "").unwrap()["lists"].clone();
        assert!(lists[0]["problem"].as_str().unwrap().contains("ZIP") && lists[1]["problem"] == "", "{lists}");
        l.list("known_exploited_vulnerabilities.json", b"{\"vulnerabilities\": []}");
        l.step(NOW + 2 * DAY);
        assert_eq!(l.short("a").len(), 1);
    }

    #[test]
    fn red_hats_relatives_have_modules_epochs_and_many_names() {
        let mut l = lab();
        let e = |n: u32, package: &str, fixed: &str| entry(&format!("RLSA-2026:{n}"), &format!("CVE-2026-{n}"), json!([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]), "Rocky Linux:9", package, fixed);
        let both = ["glibc", "glibc-common"].map(|n| json!({"package": {"name": n, "ecosystem": "Rocky Linux:9"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:2.34-100.el9"}]}]}));
        let glibc = json!({"id": "RLSA-2026:10", "upstream": ["CVE-2026-10"], "affected": both});
        l.list("Rocky_Linux.zip", &zip(&[
            e(11, "nodejs", "1:20.10.0-1.module+el9.4.0+1"), e(12, "nodejs", "1:18.20.0-1.module+el9.4.0+1"), e(13, "bind", "32:9.16.23-20.el9"), e(14, "kernel-core", "0:5.14.0-500.el9_5"), e(15, "kernel-tools", "0:5.14.0-500.el9_5"),
            e(16, "php", "0:8.2.30-1.module+el9"), ("glibc.json".into(), glibc.to_string())]));
        l.machine("a", NOW, json!({"system": {"distribution": "rocky 9.4", "kernel": "5.14.0-427.13.1.el9_4.x86_64", "architecture": "x86_64"}, "packages": {
            "nodejs.x86_64": "1:18.19.0-1.module+el9.3.0+9", "bind.x86_64": "32:9.16.23-20.el9", "glibc.x86_64": "2.34-60.el9", "glibc.i686": "2.34-60.el9", "glibc-common.x86_64": "2.34-60.el9", "php.x86_64": "8.1.1-1.module+el9",
            "kernel-core.x86_64": "5.14.0-427.13.1.el9_4, 5.14.0-503.el9_5", "kernel-tools.x86_64": "5.14.0-427.13.1.el9_4"}}));
        l.step(NOW);
        assert_eq!(l.short("a"), ["kernel-core 5.14.0-427.13.1.el9_4 > 0:5.14.0-500.el9_5: CVE-2026-14, restart", "nodejs 1:18.19.0-1.module+el9.3.0+9 > 1:18.20.0-1.module+el9.4.0+1: CVE-2026-12", "glibc, glibc-common 2.34-60.el9 > 0:2.34-100.el9: CVE-2026-10"]);
    }

    #[test]
    fn suse_names_sources_but_machines_know_what_was_built() {
        let mut l = lab();
        let v = json!({"id": "SUSE-SU-2026:1-1", "upstream": ["CVE-2026-31"], "affected": [{"package": {"name": "openssl-3", "ecosystem": "openSUSE:Leap 15.6"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.4-9.1"}]}],
            "ecosystem_specific": {"binaries": [{"libopenssl3": "3.1.4-9.1", "openssl-3": "3.1.4-9.1"}]}}]});
        l.list("openSUSE.zip", &zip(&[("a.json".into(), v.to_string())]));
        l.machine("a", NOW, json!({"system": {"distribution": "opensuse-leap 15.6", "kernel": "6.4.0-150600.23.22-default"}, "packages": {"libopenssl3.x86_64": "3.1.4-8.1", "openssl-3.x86_64": "3.1.4-9.1"}}));
        l.step(NOW);
        assert_eq!(l.short("a"), ["libopenssl3 3.1.4-8.1 > 3.1.4-9.1: CVE-2026-31"]);
    }

    #[test]
    fn windows_is_compared_by_its_build() {
        let mut l = lab();
        let flaw = |cve: &str, threat: &str, fixes: &[(&str, &str)]| json!({"CVE": cve, "CVSSScoreSets": [{"BaseScore": 7.8}], "Threats": [{"Type": 3, "Description": {"Value": "Important"}}, {"Type": 1, "Description": {"Value": threat}}, {"Type": 0, "Description": {}}],
            "Remediations": fixes.iter().map(|(b, p)| json!({"FixedBuild": b, "ProductID": [p]})).chain([json!({"ProductID": ["1"]}), json!({"FixedBuild": "10.0.16", "ProductID": ["1"]})]).collect::<Vec<_>>()});
        let month = |v: Vec<Value>| json!({"ProductTree": {"FullProductName": [{"ProductID": "1", "Value": "Windows Server 2025"}, {"ProductID": "2", "Value": "Windows 11 Version 24H2 for x64-based Systems"}, {"ProductID": "3", "Value": "Microsoft Office"}]}, "Vulnerability": v}).to_string();
        let name = |back: u32| format!("Windows_{}.json", chrono::DateTime::from_timestamp_millis(NOW).unwrap().checked_sub_months(chrono::Months::new(back)).unwrap().format("%Y-%b"));
        l.list(&name(1), month(vec![
            flaw("CVE-2026-21", "Publicly Disclosed:No;Exploited:Yes", &[("10.0.26100.34029", "1"), ("10.0.26100.33917", "1"), ("10.0.26100.10248", "2")]),
            flaw("CVE-2026-22", "Exploited:No", &[("10.0.26100.33000", "1"), ("10.0.26100.99999", "3")]),
        ]).as_bytes());
        let m = |os: &str, build: &str| json!({"system": {"os": os, "distribution": format!("windows 10.0.26100.{build}")}, "packages": {}});
        l.machine("srv", NOW, m("Windows Server 2025 Standard build 26100", "32000"));
        l.machine("hot", NOW, m("Windows Server 2025 Standard build 26100", "33917"));
        l.machine("pc", NOW, m("Windows 11 Pro 24H2 build 26100", "10000"));
        l.machine("new", NOW, m("Windows 11 Pro 24H2 build 26100", "10248"));
        l.step(NOW);
        assert_eq!(l.short("srv"), ["! Windows 10.0.26100.32000 > 10.0.26100.33917: CVE-2026-21 CVE-2026-22"]);
        assert_eq!(l.short("pc"), ["! Windows 10.0.26100.10000 > 10.0.26100.10248: CVE-2026-21"]);
        assert!(l.short("hot").is_empty() && l.short("new").is_empty());
    }

    #[test]
    fn a_list_is_fetched_only_when_it_changed_and_never_half() {
        use std::io::{BufRead, BufReader};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/a.zip", server.local_addr().unwrap());
        let serving = std::thread::spawn(move || {
            let mut asked = vec![];
            for answer in ["200 OK\r\netag: \"v1\"\r\ncontent-length: 4\r\n\r\ndata", "304 Not Modified\r\n\r\n", "200 OK\r\ncontent-length: 9\r\n\r\ndata", "500 No\r\ncontent-length: 0\r\n\r\n"] {
                let (s, _) = server.accept().unwrap();
                let head: Vec<String> = BufReader::new(&s).lines().map_while(|l| l.ok().filter(|l| !l.is_empty())).collect();
                asked.push(head.iter().any(|h| h.eq_ignore_ascii_case("if-none-match: \"v1\"")));
                (&s).write_all(format!("HTTP/1.1 {}", answer.replacen("\r\n", "\r\nconnection: close\r\n", 1)).as_bytes()).unwrap();
            }
            asked
        });
        let d = tempfile::tempdir().unwrap();
        let (to, http) = (d.path().join("x"), crate::notify::client(None, Duration::from_secs(10), 3).unwrap());
        assert_eq!(fetch(&http, &url, "", &to, 1 << 20, None).unwrap().as_deref(), Some("\"v1\""));
        assert_eq!(std::fs::read(&to).unwrap(), b"data");
        assert_eq!(fetch(&http, &url, "\"v1\"", &to, 1 << 20, None).unwrap(), None);
        assert!(fetch(&http, &url, "", &to, 1 << 20, None).is_err() && fetch(&http, &url, "", &to, 1 << 20, None).is_err());
        assert_eq!(serving.join().unwrap(), [false, true, false, false]);
    }

    /// With the real lists, when somebody put them there: NABASIEM_LISTS=folder.
    #[test]
    #[ignore = "needs the real lists"]
    fn the_real_lists_can_be_read() {
        let mut l = lab();
        l.k.cfg.vulnerabilities.dir = std::env::var("NABASIEM_LISTS").unwrap().into();
        for (i, d) in ["ubuntu 24.04", "debian 12", "almalinux 9", "rocky 9", "rhel 9", "alpine 3.20", "opensuse-leap 15.6", "sles 15.6", "windows 10.0.20348.1000"].iter().enumerate() {
            l.machine(&format!("m{i}"), now_ms(), json!({"system": {"os": "Server", "distribution": d, "kernel": "none"}, "packages": {"openssl-libs.x86_64": "1:1.0", "libopenssl3.x86_64": "1.0"}, "sources": {"openssl": "1.0", "curl": "1.0"}}));
        }
        let t = Instant::now();
        l.step(now_ms());
        println!("{:?}", t.elapsed());
        for m in overview(&l.dir.path().join("data"), 1, "").unwrap()["machines"].as_array().unwrap() {
            println!("{m}");
        }
        for x in overview(&l.dir.path().join("data"), 1, "").unwrap()["lists"].as_array().unwrap() {
            println!("{x}");
        }
        println!("{} MB", std::fs::metadata(l.dir.path().join("data").join(FILE)).unwrap().len() >> 20);
    }
}
