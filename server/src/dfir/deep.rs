//! Reads the deep examination of a machine: traces of the past, one per line. Old log
//! lines go through the same parsers and rules as live ones, so that a rule written
//! today finds what happened last week.
use super::Reading;
use crate::brief::addresses_ai;
use crate::detect::Detector;
use crate::forensics::{copy_memory, fetch_file, odd_start, short, stop, take_away, telling, Clue, Fix};
use crate::investigate::odd_place;
use crate::model::{is_external_ip, Event, Level};
use crate::parse::{get_str, wrap, Parsers};
use crate::search::base_name;
use anyhow::{ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::Path;

const MAX_CLUES: usize = 150;
/// Of one part and level. The rest is in the evidence itself.
const MAX_EACH: usize = 12;
const DAY: i64 = 86_400_000;

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map_or(&[], |a| a.as_slice())
}
fn number(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}
pub fn day(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

fn times(n: usize, first: i64, last: i64) -> String {
    match n {
        1 => format!("on {}", day(first)),
        _ if last - first < 60_000 => format!("{n} times on {}", day(first)),
        _ => format!("{n} times from {} to {}", day(first), day(last)),
    }
}

/// Goes through an examination without keeping it. Returns whether it is complete.
pub fn rows(from: impl BufRead, take: &mut dyn FnMut(&Value, &str)) -> Result<bool> {
    let mut end = false;
    for l in from.lines() {
        // A line that nobody can read must not hide the others.
        let l = l?;
        let Ok(v) = super::json(l.as_bytes()) else { continue };
        end = v["end"] == true;
        take(&v, &l);
    }
    Ok(end)
}

#[derive(Default)]
struct Reader {
    clues: Vec<Clue>,
    counts: BTreeMap<String, usize>,
    /// Programs without a package that were there before the time in question.
    old: Vec<(i64, String)>,
    /// Small programs inside the kernel, by the program that holds them.
    kernel: BTreeMap<(String, i64, i64), (i64, Vec<String>)>,
}
impl Reader {
    fn add(&mut self, level: Level, part: &str, id: String, text: String, asks: Vec<Fix>) {
        let n = self.counts.entry(format!("{part} {}", level.as_str())).or_default();
        *n += 1;
        if *n > MAX_EACH || self.clues.len() >= MAX_CLUES || self.clues.iter().any(|c| c.id == id) {
            return;
        }
        let mut asks = asks.into_iter();
        self.clues.push(Clue { level, part: part.into(), text: short(&text), id: short(&id), ask: asks.next(), more: asks.collect() });
    }
}

/// Programs in which foreign code is worst, because they see passwords.
fn guards_the_door(path: &str) -> bool {
    let n = base_name(path).to_lowercase();
    ["sshd", "login", "su", "sudo", "passwd", "polkitd", "libpam", "pam_", "libcrypt", "libssl", "libkeyutils", "winlogon", "sshd-session", "sshd-auth", "agetty", "unix_chkpwd"].iter().any(|g| n.starts_with(g))
}

fn memory(r: &mut Reader, v: &Value) {
    let (image, pid, start, maker) = (text(v, "image"), number(v, "pid"), number(v, "start"), text(v, "maker"));
    // libpcre and libffi write small pieces of code in ordinary programs.
    let engine = !maker.is_empty() && !["libpcre", "libffi", "libllvm"].contains(&maker);
    // Installed by a user, as many editors are, or something that only took the name.
    let own = engine && v["maker_own"] == true;
    let engine = engine && !own;
    let who = format!("{image} (process {pid}, as {})", text(v, "user"));
    let asks = || vec![copy_memory(pid, start, image), stop(pid, start, image)];
    for c in list(v, "code") {
        let (at, size, from) = (text(c, "at"), number(c, "size"), text(c, "from"));
        // The container runtime copies itself to memory on purpose.
        if from.contains("runc_cloned") || from.contains("memfd:snap") {
            continue;
        }
        let place = if from.is_empty() { format!("{} KB at {at}", size / 1024) } else { format!("{} KB from {from}", size / 1024) };
        let words: Vec<&str> = list(c, "words").iter().filter_map(Value::as_str).take(3).collect();
        let said = if words.is_empty() { String::new() } else { format!(" It holds: {}.", words.join(", ")) };
        let threads = number(c, "threads") > 0;
        if let Some(rule) = list(c, "yara").first().and_then(Value::as_str) {
            r.add(Level::Critical, "memory", format!("yara {rule} {image}"), format!("{who} holds code in memory that matches the rule {rule} ({place}).{said}"), asks());
        } else if c["program"].is_u64() {
            r.add(if engine { Level::High } else { Level::Critical }, "memory", format!("program in {image}"), format!("{who} runs a whole program that exists only in memory ({place}). Intruders load their tools this way.{said}"), asks());
        } else if threads && !engine {
            r.add(Level::High, "memory", format!("thread in {image}"), format!("{who} runs a thread in code that no file holds ({place}).{said}"), asks());
        } else if !words.is_empty() {
            r.add(if engine { Level::Low } else if own { Level::Medium } else { Level::High }, "memory", format!("code in {image}"), format!("{who} may run code that no file holds ({place}).{said}"), asks());
        } else if !engine && maker.is_empty() && number(c, "used") >= 64 {
            r.add(Level::Medium, "memory", format!("code in {image}"), format!("{who} may run code that no file holds ({place}). Some ordinary programs do this, too."), asks());
        }
    }
    for a in list(v, "altered") {
        let (file, bytes, places) = (text(a, "file"), number(a, "bytes"), number(a, "places"));
        let door = guards_the_door(file) || guards_the_door(image);
        // One changed byte per place is how the kernel and debuggers watch a program.
        if bytes <= places {
            r.add(if door { Level::High } else { Level::Low }, "memory", format!("watched {file}"), format!("Something watches {file} inside {who} at {places} place(s). Debuggers and monitoring do this, and so do tools that read passwords."), if door { asks() } else { vec![] });
        } else {
            r.add(if door { Level::Critical } else { Level::High }, "memory", format!("altered {file} {image}"), format!("The code of {file} was changed inside {who}, in {places} place(s). First at {}.", text(&a["first"], "at")), asks());
        }
    }
    let main = text(&v["main"], "is");
    if !main.is_empty() {
        r.add(Level::Critical, "memory", format!("main {image}"), format!("{who} does not run its own file, but {}. Something else was put in its place.", if main == "no file" { "code that no file holds" } else { main }), asks());
    }
    if !list(v, "stray_threads").is_empty() && !engine && list(v, "code").iter().all(|c| number(c, "threads") == 0) {
        r.add(Level::High, "memory", format!("stray {image}"), format!("{who} has {} thread(s) that began in memory which belongs to no file and hides that it can run.", list(v, "stray_threads").len()), asks());
    }
}

fn sniffer(r: &mut Reader, v: &Value, since: i64) {
    let (image, what) = (text(v, "image"), text(v, "what"));
    if what == "bpf" {
        let (name, kind) = (text(v, "name"), text(v, "kind"));
        // Who holds it counts, not its name, because anyone can call theirs sd_devices.
        let usual = v["own"] == true || ["/usr/lib/systemd/systemd", "/lib/systemd/systemd"].contains(&image) || ["cgroup_skb", "cgroup_device", "cgroup_sock", "cgroup_sock_addr", "cgroup_sockopt", "cgroup_sysctl", "lirc_mode2", "syscall", "ext", "struct_ops"].contains(&kind);
        if !usual && !(kind == "socket_filter" && name.is_empty()) && number(v, "since") >= since {
            let held = r.kernel.entry((image.into(), number(v, "pid"), number(v, "start"))).or_insert((i64::MAX, vec![]));
            held.0 = held.0.min(number(v, "since"));
            held.1.push(format!("{} ({kind})", if name.is_empty() { "one without a name" } else { name }));
        }
        return;
    }
    let usual = ["dhclient", "dhcpcd", "networkmanager", "systemd-networkd", "wpa_supplicant", "lldpd", "hostapd", "keepalived", "suricata", "zeek", "snort", "avahi-daemon", "dhcpd", "dnsmasq", "ping", "fping", "traceroute", "mtr-packet", "radvd", "ospfd", "bgpd", "frr", "iwd", "udhcpc", "dockerd", "containerd", "charon", "arpwatch", "libvirtd", "vmnet-natd", "vmnet-dhcpd", "smokeping"];
    let name = base_name(image).to_lowercase();
    if image.is_empty() || usual.contains(&name.as_str()) {
        return;
    }
    let odd = odd_place(image).is_some();
    r.add(if odd { Level::Critical } else { Level::Medium }, "network", format!("sniffer {image}"), format!("{image} (process {}) reads network traffic directly, without an open port. Tools for looking at traffic do this, and so do hidden back doors.", v["pid"]), vec![copy_memory(number(v, "pid"), number(v, "start"), image), stop(number(v, "pid"), number(v, "start"), image)]);
}

fn startup(r: &mut Reader, v: &Value, since: i64) {
    let (path, place) = (text(v, "path"), text(v, "place"));
    let lines: Vec<&str> = list(v, "lines").iter().filter_map(Value::as_str).collect();
    let (recent, owned) = (number(v, "touched") >= since, !text(v, "package").is_empty());
    let shell = place == "shell start";
    let whole = ["network change", "start of the machine", "planned once"].contains(&place);
    if let Some((l, why)) = lines.iter().find_map(|l| Some((l, odd_start(l)?))) {
        r.add(Level::High, "autoruns", format!("startup {path}"), format!("{path} ({place}) {why}: {l}"), if whole && !owned { vec![take_away(path, text(v, "sha256"))] } else { vec![] });
    } else if place == "sign-in modules" {
        r.add(if recent { Level::High } else { Level::Medium }, "autoruns", format!("startup {path}"), format!("Every sign-in runs something extra, set in {path}: {}", lines.first().unwrap_or(&"")), vec![]);
    } else if recent && !shell && !owned {
        let level = if ["rights without a password", "ssh sign-in", "start of the machine", "network change"].contains(&place) { Level::Medium } else { Level::Low };
        r.add(level, "autoruns", format!("startup {path}"), format!("{path} ({place}) is not from a package and changed on {}: {}", day(number(v, "touched")), lines.first().unwrap_or(&"")), vec![]);
    }
}

fn package(r: &mut Reader, v: &Value, since: i64) {
    let (path, kind, sha) = (text(v, "path"), text(v, "kind"), text(v, "sha256"));
    let recent = number(v, "touched") >= since;
    let back = if v["dated_back"] == true { " Its date was set to one before it was made." } else { "" };
    match text(v, "what") {
        "altered" => {
            let level = if guards_the_door(path) || ["ls", "ps", "ss", "netstat", "top", "find", "lsof"].contains(&base_name(path)) { Level::Critical } else if kind.is_empty() { Level::Low } else { Level::High };
            r.add(level, "files", format!("altered {path}"), format!("{path} is not what the package {} installed. It changed on {}.{back} Install the package again after keeping a copy.", text(v, "package"), day(number(v, "touched"))), vec![fetch_file(path, sha)]);
        }
        // Drivers that are built on the machine itself lie here by design.
        "unowned" if kind == "kernel module" && path.contains("/updates/") => {}
        "unowned" => {
            if !recent {
                // Installed by hand long ago. One line for all of them is enough.
                return r.old.push((number(v, "touched"), path.to_string()));
            }
            let level = if kind == "kernel module" { Level::High } else { Level::Medium };
            r.add(level, "files", format!("unowned {path}"), format!("{path} lies among the programs of the system, but no package brought it. It appeared or changed on {}.{back}", day(number(v, "touched"))), vec![fetch_file(path, sha), take_away(path, sha)]);
        }
        _ if v["dated_back"] == true && recent => r.add(Level::Low, "files", format!("own {path}"), format!("{path} is new since {}.{back}", day(number(v, "touched"))), vec![]),
        _ => {}
    }
}

/// Everything Windows remembers about one program, from up to four sources.
#[derive(Default)]
struct Ran {
    path: String,
    runs: i64,
    first: i64,
    last: i64,
    sources: BTreeSet<&'static str>,
    sha1: String,
    from: String,
    gone: bool,
    driver: bool,
    loaded: Vec<String>,
}
/// The same path, whether a source writes the disk or not.
fn same(path: &str) -> String {
    let l = path.to_lowercase();
    match l.as_bytes() {
        [_, b':', ..] => l[2..].to_string(),
        _ => l,
    }
}
/// Names of tools that hardly anyone uses for ordinary work.
fn attack_tool(path: &str) -> bool {
    let n = base_name(path).to_lowercase();
    ["mimikatz", "rubeus", "sharphound", "bloodhound", "lazagne", "winpeas", "linpeas", "chisel", "ngrok", "xmrig", "procdump", "nanodump", "psexesvc", "paexec", "ligolo", "frpc", "plink", "rclone", "advanced_port_scanner", "netscan", "adfind", "seatbelt", "certify", "safetykatz", "gost", "pwdump", "secretsdump"].iter().any(|t| n.starts_with(t))
}

/// Files that PowerShell makes and deletes each time it starts, or when it compiles
/// something: `__PSScriptPolicyTest_abcd1234.xyz.ps1` and `abcd1234\abcd1234.dll`.
fn of_powershell(path: &str) -> bool {
    let random = |s: &str, n: usize| s.len() == n && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let (dir, name) = path.rsplit_once('\\').unwrap_or(("", path));
    let w: Vec<&str> = name.split('.').collect();
    match w[..] {
        [test, end, "ps1" | "psm1"] => test.strip_prefix("__PSScriptPolicyTest_").is_some_and(|r| random(r, 8)) && random(end, 3),
        [stem, "dll"] => random(stem, 8) && dir.ends_with(&format!("\\Temp\\{stem}")),
        _ => false,
    }
}
/// How much a file says that was there for a short time. The most telling is 0.
fn fleeting(path: &str) -> Option<u8> {
    let l = path.to_lowercase();
    if ![".exe", ".dll", ".ps1", ".bat", ".cmd", ".com", ".sys", ".scr", ".vbs", ".js", ".wsf", ".hta"].iter().any(|e| l.ends_with(e)) || of_powershell(path) {
        return None;
    }
    if attack_tool(path) {
        Some(0)
    } else if l.contains(r"\start menu\programs\startup\") {
        Some(1)
    } else if [r"\users\public\", r"\perflogs\", r"\$recycle.bin\"].iter().any(|d| l.contains(d)) {
        Some(2)
    } else {
        odd_place(path).map(|_| 3)
    }
}

#[derive(Default)]
struct Retro {
    lines: usize,
    first: i64,
    last: i64,
    /// Rule: level, title, how often, first, last, an example.
    hits: BTreeMap<String, (Level, String, usize, i64, i64, String)>,
    /// Account and address: how often, first, last.
    from_outside: BTreeMap<(String, String), (usize, i64, i64)>,
}

/// A log line as people read it. Windows writes pages of JSON for one event.
fn plainly(e: &Event, line: &str) -> String {
    if !line.starts_with('{') {
        return line.split_once("- - ").map_or(line, |x| x.1).to_string();
    }
    let f = |k: &str| get_str(&e.fields, k).unwrap_or_default();
    // What a line is about, in the words of Windows. The first ones say most.
    let said: Vec<String> = ["ServiceName", "ImagePath", "TaskName", "TargetUserName", "MemberName", "MemberSid"].iter().map(|k| f(k)).filter(|v| !v.is_empty() && v != "-").take(3).collect();
    match &e.cmdline {
        Some(c) => c.clone(),
        None if !said.is_empty() => said.join(", "),
        None => crate::investigate::describe(e).1,
    }
}

pub fn read(from: impl BufRead, parsers: &Parsers, rules: &Path) -> Result<Reading> {
    let (mut r, mut head, mut parts) = (Reader::default(), Value::Null, Vec::new());
    let mut detector: Option<Detector> = None;
    let (mut old, mut ran, mut seen) = (Retro::default(), BTreeMap::<String, Ran>::new(), BTreeSet::new());
    let mut short_lived: Vec<(u8, i64, String)> = Vec::new();
    let mut cleaned = 0;
    let mut failed = None;
    let complete = rows(from, &mut |v, raw| {
        let since = head["since"].as_i64().unwrap_or(0).max(head["taken"].as_i64().unwrap_or(0) - 30 * DAY);
        if v["examination"].is_i64() {
            head = v.clone();
        } else if v["part"].is_string() {
            parts.push(v.clone());
        }
        let part = text(v, "in");
        if !part.is_empty() && addresses_ai(raw) {
            let of = ["path", "image", "program", "source"].iter().map(|k| text(v, k)).find(|t| !t.is_empty()).unwrap_or("something");
            r.add(Level::High, part, format!("prompt {part} {of}"), format!("In {of} stands text that gives orders to an AI. Whoever wrote it expects one to read this."), vec![]);
        }
        match part {
            "memory" => memory(&mut r, v),
            "open_deleted" => {
                let (path, image) = (text(v, "path"), text(v, "image"));
                let who = format!("{image} (process {})", v["pid"]);
                if text(v, "kind") == "log" {
                    r.add(Level::Medium, "logs", format!("deleted {path}"), format!("{path} was deleted while {who} still wrote to it."), vec![]);
                } else if odd_place(path).is_some() && !path.contains("runc_cloned") && !path.contains("memfd:snap") {
                    r.add(Level::High, "files", format!("deleted {path}"), format!("{who} holds a {} open that has no file any more: {path}.", text(v, "kind")), vec![copy_memory(number(v, "pid"), number(v, "start"), image), stop(number(v, "pid"), number(v, "start"), image)]);
                }
            }
            "sniffers" => sniffer(&mut r, v, since),
            "startup" => startup(&mut r, v, since),
            "packages" => package(&mut r, v, since),
            "ran" => {
                let p = text(v, "program");
                let e = ran.entry(same(p)).or_default();
                if e.path.is_empty() || !e.path.contains(':') {
                    e.path = p.into();
                }
                e.runs = e.runs.max(number(v, "runs"));
                e.last = e.last.max(number(v, "last"));
                let first = list(v, "times").iter().filter_map(Value::as_i64).min().unwrap_or(number(v, "seen"));
                e.first = if e.first == 0 { first } else if first > 0 { e.first.min(first) } else { e.first };
                e.sources.insert(match text(v, "source") { "prefetch" => "prefetch", "userassist" => "started by a person", "shimcache" => "shimcache", _ => "amcache" });
                e.gone |= v["gone"] == true;
                e.driver |= v["driver"] == true;
                if !text(v, "sha1").is_empty() {
                    e.sha1 = text(v, "sha1").into();
                }
                e.loaded.extend(list(v, "loaded").iter().filter_map(Value::as_str).map(String::from));
            }
            "changes" => {
                let (path, what) = (text(v, "path"), list(v, "what"));
                let has = |w: &str| what.iter().any(|x| x == w);
                let low = path.to_lowercase();
                if has("deleted") && low.ends_with(".pf") {
                    cleaned += 1;
                }
                if has("deleted") && low.ends_with(".evtx") {
                    r.add(Level::High, "logs", format!("deleted {path}"), format!("The event log {path} was deleted on {}.", day(number(v, "last"))), vec![]);
                } else if low.ends_with(".dmp") && low.contains("lsass") {
                    r.add(Level::Critical, "files", format!("dump {path}"), format!("{path} was written on {}. A copy of this program's memory holds passwords.", day(number(v, "first"))), vec![]);
                } else if let Some(rank) = fleeting(path).filter(|_| has("created") && has("deleted")) {
                    short_lived.push((rank, number(v, "first"), path.into()));
                }
            }
            "downloads" => {
                let (path, url) = (text(v, "path"), text(v, "from"));
                ran.entry(same(path)).or_default().from = url.into();
                let host = url.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
                if host.parse::<std::net::Ipv4Addr>().is_ok() || telling(url).is_some() {
                    r.add(Level::High, "files", format!("download {path}"), format!("{path} was downloaded from {url}, an address without a name."), vec![fetch_file(path, text(v, "sha256")), take_away(path, text(v, "sha256"))]);
                }
            }
            // Windows copies old shortcuts into each new account.
            "dates" if text(v, "path").to_lowercase().ends_with(".lnk") && !text(v, "path").to_lowercase().contains(r"\startup\") => {}
            "dates" => r.add(Level::Medium, "files", format!("dated back {}", text(v, "path")), format!("{} says it was made on {}, but it was really made on {}. Some installers do this. Intruders do it to hide.", text(v, "path"), day(number(v, "shown")), day(number(v, "real"))), vec![fetch_file(text(v, "path"), text(v, "sha256"))]),
            "yara" => {
                for rule in list(v, "yara").iter().filter_map(Value::as_str).take(3) {
                    r.add(Level::High, "files", format!("yara {rule} {}", text(v, "path")), format!("{} matches the rule {rule}.", text(v, "path")), vec![fetch_file(text(v, "path"), ""), take_away(text(v, "path"), "")]);
                }
            }
            "logs" if failed.is_none() => {
                if detector.is_none() {
                    match Detector::load(rules) {
                        Ok(d) => detector = Some(d),
                        Err(e) => return failed = Some(e),
                    }
                }
                // The same line can lie in the journal and in a file.
                let line = text(v, "line");
                if !seen.insert(crate::model::sha256_hex(&[line])[..16].to_string()) {
                    return;
                }
                let raw = wrap(text(&head, "host"), text(v, "source"), number(&head, "utc_offset") as i32, line);
                let mut e = parsers.parse("examination", format!("0-{}", old.lines), number(&head, "taken"), &raw);
                old.lines += 1;
                old.first = if old.first == 0 { e.time } else { old.first.min(e.time) };
                old.last = old.last.max(e.time);
                for h in detector.as_mut().expect("just loaded").process(&mut e) {
                    let x = old.hits.entry(h.rule_id).or_insert_with(|| (h.level, h.title, 0, e.time, e.time, plainly(&e, line)));
                    (x.2, x.3, x.4) = (x.2 + 1, x.3.min(e.time), x.4.max(e.time));
                }
                if let (Some("success"), Some(ip), Some(user), 3002) = (e.outcome.as_deref(), &e.src_ip, &e.user, e.class_uid) {
                    if is_external_ip(ip) {
                        let x = old.from_outside.entry((user.clone(), ip.clone())).or_insert((0, e.time, e.time));
                        *x = (x.0 + 1, x.1.min(e.time), x.2.max(e.time));
                    }
                }
            }
            _ => {}
        }
    })?;
    if let Some(e) = failed {
        r.add(Level::Low, "old logs", "rules".into(), format!("The rules could not be loaded, so nobody looked for them in the old logs: {e:#}"), vec![]);
    }
    ensure!(head["examination"] == 1, "this is not an examination that this server understands");
    for p in ran.values() {
        let tool = attack_tool(&p.path);
        let odd = odd_place(&p.path);
        for l in p.loaded.iter().filter(|l| odd_place(l).is_some()).take(3) {
            r.add(Level::Medium, "programs", format!("loaded {l}"), format!("{} loaded {l}, which lies in a folder that anyone can write to.", p.path), vec![]);
        }
        if p.sources.is_empty() || !(tool || odd.is_some() || p.driver) {
            continue;
        }
        // Shimcache and Amcache show that a file was there. Only the other two show that it ran.
        let really = p.sources.contains("prefetch") || p.sources.contains("started by a person");
        let level = match (tool, really) { (true, true) => Level::Critical, (true, false) => Level::High, (false, true) => Level::High, _ => Level::Medium };
        let mut t = if p.driver { format!("The driver {} carries no signature", p.path) } else if really { format!("{} ran{}, last on {}", p.path, if p.runs > 1 { format!(" {} times", p.runs) } else { String::new() }, day(p.last)) } else { format!("{} was on this machine", p.path) };
        if !p.from.is_empty() {
            t += &format!(". It came from {}", p.from);
        }
        if tool {
            t += ". A tool with this name is used in attacks";
        }
        t += if p.gone { ". The file is gone now" } else { "" };
        if !p.sha1.is_empty() {
            t += &format!(". SHA-1 {}", p.sha1);
        }
        r.add(level, "programs", format!("ran {}", same(&p.path)), format!("{t} ({}).", p.sources.iter().copied().collect::<Vec<_>>().join(", ")), if p.gone || !p.path.contains(':') { vec![] } else { vec![fetch_file(&p.path, ""), take_away(&p.path, "")] });
    }
    for ((image, pid, start), (first, names)) in std::mem::take(&mut r.kernel) {
        let odd = odd_place(&image).is_some();
        let (n, some) = (names.len(), names.iter().take(4).cloned().collect::<Vec<_>>().join(", "));
        let them = format!("{} inside the kernel since {}: {some}{}", if n == 1 { "a small program".into() } else { format!("{n} small programs") }, day(first), if n > 4 { ", …" } else { "" });
        let who = if image.is_empty() { format!("No running program holds {them}") } else { format!("{image} (process {pid}) holds {them}") };
        r.add(if odd { Level::High } else { Level::Low }, "kernel", format!("bpf {image}"), format!("{who}. Monitoring and network software does this, and so do some rootkits."), if odd { vec![copy_memory(pid, start, &image), stop(pid, start, &image)] } else { vec![] });
    }
    if !r.old.is_empty() {
        let mut old = std::mem::take(&mut r.old);
        old.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
        let some: Vec<String> = old.iter().take(4).map(|(t, p)| format!("{p} ({})", &day(*t)[..10.min(day(*t).len())])).collect();
        let one = old.len() == 1;
        r.add(Level::Low, "files", "unowned".into(), format!("{} among those of the system came with no package, but {} there before the time in question: {}{}.", if one { "One program".into() } else { format!("{} programs", old.len()) }, if one { "was" } else { "were" }, some.join(", "), if old.len() > 4 { " and others" } else { "" }), vec![]);
    }
    short_lived.sort();
    let mut names = BTreeSet::new();
    short_lived.retain(|(_, _, p)| names.insert(same(p)));
    for (rank, first, path) in short_lived.iter().take(6) {
        let (level, why) = match rank {
            0 => (Level::High, "A tool with this name is used in attacks."),
            1 => (Level::Medium, "Everything in this folder starts when someone signs in."),
            _ => (Level::Medium, "Installers do this, and so do intruders."),
        };
        r.add(level, "files", format!("fleeting {path}"), format!("{path} was made on {} and deleted again. {why}", day(*first)), vec![]);
    }
    if let Some((_, _, path)) = short_lived.get(6) {
        r.add(Level::Low, "files", "fleeting more".into(), format!("{} more programs or scripts were made and deleted again, such as {path}.", short_lived.len() - 6), vec![]);
    }
    if cleaned >= 10 {
        r.add(Level::High, "logs", "prefetch".into(), format!("{cleaned} notes about programs that ran (prefetch files) were deleted. Cleaning tools and intruders do this."), vec![]);
    }
    for (level, title, n, first, last, line) in old.hits.values().filter(|h| h.0 >= Level::Medium) {
        let when = times(*n, *first, *last);
        r.add(*level, "old logs", format!("rule {title}"), format!("Before this server had the logs: {title}, {when}. First: {line}"), vec![]);
    }
    for ((user, ip), (n, first, last)) in old.from_outside.iter().take(10) {
        r.add(Level::Low, "old logs", format!("sign-in {user} {ip}"), format!("{user} signed in from {ip} {}, before this server had the logs.", times(*n, *first, *last)), vec![]);
    }
    if !complete {
        r.add(Level::Low, "examination", "cut".into(), "The examination was cut off, so some parts are missing.".into(), vec![]);
    }
    let mut counts = Map::new();
    r.counts.iter().for_each(|(k, n)| drop(counts.insert(k.clone(), json!(n))));
    r.clues.sort_by_key(|c| std::cmp::Reverse(c.level));
    Ok(Reading {
        clues: r.clues, alive: vec![],
        summary: json!({"parts": parts, "since": head["since"], "taken": head["taken"], "complete": complete, "lines": old.lines, "lines_from": old.first, "lines_to": old.last, "found": counts}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rows: &[Value]) -> Reading {
        let now = 1_766_000_000_000i64;
        let mut t = json!({"examination": 1, "host": "web01", "system": "linux", "taken": now, "since": now - 30 * DAY, "utc_offset": 0}).to_string();
        rows.iter().for_each(|r| t += &format!("\n{r}"));
        t += "\n{\"part\":\"memory\",\"rows\":1,\"ms\":5}\nbroken\n{\"end\":true}";
        let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        read(t.as_bytes(), &Parsers::load(&top.join("parsers")).unwrap(), &top.join("rules")).unwrap()
    }
    fn all(r: &Reading) -> Vec<String> {
        r.clues.iter().map(|c| format!("{} {}", c.level.as_str(), c.text)).collect()
    }

    #[test]
    fn foreign_code_is_told_from_the_code_that_ordinary_programs_write() {
        let p = |image: &str, maker: &str, code: Value, altered: Value| json!({"in": "memory", "pid": 7, "start": 5, "image": image, "user": "www", "maker": maker, "code": code, "altered": altered});
        let r = run(&[
            p("/usr/sbin/nginx", "libpcre", json!([{"at": "7f00", "size": 65536, "used": 900}]), json!([])),
            p("/usr/bin/node", "node", json!([{"at": "7f00", "size": 65536, "used": 900, "words": ["https://x"]}]), json!([])),
            p("/usr/sbin/apache2", "", json!([{"at": "7f00", "size": 8192, "used": 4000, "program": 0, "words": ["/bin/sh"]}]), json!([])),
            p("/usr/sbin/sshd", "", json!([]), json!([{"file": "/usr/lib/libpam.so.0", "bytes": 40, "places": 2, "first": {"at": "7e"}}])),
            p("/usr/bin/x", "", json!([]), json!([{"file": "/usr/lib/libc.so.6", "bytes": 1, "places": 1, "first": {"at": "7e"}}])),
            p("/usr/bin/runc", "", json!([{"from": "/memfd:runc_cloned:/proc/self/exe (deleted)", "size": 1, "program": 0}]), json!([])),
        ]);
        let t = all(&r);
        assert_eq!(t.iter().filter(|x| x.starts_with("critical")).count(), 2, "{t:#?}");
        assert!(t[0].contains("apache2") || t[1].contains("apache2"));
        assert!(!t.iter().any(|x| x.contains("nginx") || x.contains("runc")) && t.iter().any(|x| x.starts_with("low") && x.contains("libc.so.6")), "{t:#?}");
        let c = r.clues.iter().find(|c| c.text.contains("apache2")).unwrap();
        assert_eq!((c.ask.as_ref().unwrap().action.as_str(), c.more[0].action.as_str()), ("collect_memory", "stop_process"));
        assert_eq!((r.summary["complete"].as_bool(), r.summary["parts"][0]["part"].as_str()), (Some(true), Some("memory")));
        // Anyone can call a program "node". Only one that users cannot replace is believed.
        let mut v = p("/tmp/node", "node", json!([{"at": "7f00", "size": 65536, "used": 900, "words": ["/bin/sh"]}]), json!([]));
        let level = |v: &Value| all(&run(std::slice::from_ref(v))).iter().any(|x| x.starts_with("medium") && x.contains("/tmp/node"));
        assert!(!level(&v));
        v["maker_own"] = true.into();
        assert!(level(&v), "{:?}", all(&run(&[v])));
    }

    #[test]
    fn old_log_lines_meet_todays_rules() {
        let l = |s: &str| json!({"in": "logs", "source": "journal", "line": s});
        let mut rows: Vec<Value> = (0..12).map(|i| l(&format!("<38>1 2025-12-10T03:00:{i:02}.000000Z web01 sshd 77 - - Failed password for root from 203.0.113.9 port 4{i} ssh2"))).collect();
        rows.push(l("<38>1 2025-12-10T03:01:00.000000Z web01 sshd 77 - - Accepted password for root from 203.0.113.9 port 45 ssh2"));
        rows.push(rows[12].clone());
        let r = run(&rows);
        let t = all(&r);
        assert_eq!(r.summary["lines"], 13);
        assert!(t.iter().any(|x| x.contains("Before this server had the logs") && x.contains("2025-12-10")), "{t:#?}");
        assert!(t.iter().any(|x| x.starts_with("low root") && x.contains("signed in from 203.0.113.9 on 2025-12-10 03:01 UTC,")), "{t:#?}");
    }

    #[test]
    fn windows_traces_of_one_program_become_one_observation() {
        let r = run(&[
            json!({"in": "ran", "source": "prefetch", "program": "\\USERS\\PUBLIC\\SVC.EXE", "runs": 3, "last": 1_765_000_000_000i64, "times": [1_765_000_000_000i64]}),
            json!({"in": "ran", "source": "amcache", "program": "c:\\users\\public\\svc.exe", "sha1": "ab12", "seen": 1_764_000_000_000i64, "gone": true}),
            json!({"in": "ran", "source": "shimcache", "program": "C:\\Tools\\mimikatz.exe", "gone": true}),
            json!({"in": "downloads", "path": "C:\\Users\\Public\\svc.exe", "from": "http://203.0.113.9/svc.exe"}),
            json!({"in": "changes", "path": "C:\\Windows\\Temp\\a.ps1", "what": ["created", "deleted"], "first": 1, "last": 2}),
            json!({"in": "dates", "path": "C:\\Users\\a\\x.dll", "shown": 1_000_000_000_000i64, "real": 1_765_000_000_000i64}),
        ]);
        let t = all(&r);
        assert!(t.iter().any(|x| x.starts_with("high c:\\users\\public\\svc.exe ran 3 times") && x.contains("came from http://203.0.113.9/svc.exe") && x.contains("gone now") && x.contains("SHA-1 ab12") && x.contains("amcache, prefetch")), "{t:#?}");
        assert!(t.iter().any(|x| x.starts_with("high C:\\Tools\\mimikatz.exe was on this machine")) && t.iter().any(|x| x.starts_with("medium") && x.contains("a.ps1")) && t.iter().any(|x| x.contains("2001-09-09")), "{t:#?}");
    }

    /// Taken from a real Windows Server 2022, where these drowned in what PowerShell does.
    #[test]
    fn what_was_deleted_again_is_told_in_order_of_weight() {
        let made = |p: &str| json!({"in": "changes", "path": p, "what": ["created", "deleted"], "first": 1_765_000_000_000i64, "last": 1_765_000_100_000i64});
        let mut rows: Vec<_> = (0..40).map(|i| made(&format!("C:\\Windows\\Temp\\__PSScriptPolicyTest_k2qkxi{i:02}.nnn.ps1"))).collect();
        rows.extend((0..9).map(|i| made(&format!("C:\\Windows\\Temp\\setup{i}.exe"))));
        rows.extend([made("C:\\Windows\\Temp\\gznjxycj\\gznjxycj.dll"), made("C:\\Users\\Public\\kworker.exe"), made("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\upd.cmd"), made("C:\\Users\\Public\\t\\mimikatz.exe"),
            made("C:\\Windows\\Temp\\__PSScriptPolicyTest_evil.ps1"),
            json!({"in": "dates", "path": "C:\\Users\\Default\\AppData\\Roaming\\Shows Desktop.lnk", "shown": 1_000_000_000_000i64, "real": 1_765_000_000_000i64}),
            json!({"in": "logs", "source": "System", "line": json!({"Event": {"System": {"Provider": {"#attributes": {"Name": "Service Control Manager"}}, "EventID": 7045, "Channel": "System", "Computer": "W", "TimeCreated": {"#attributes": {"SystemTime": "2025-12-01T05:56:00Z"}}},
                "EventData": {"ServiceName": "WinNetHelper", "ImagePath": "C:\\Users\\Public\\kworker.exe -s", "AccountName": "LocalSystem"}}}).to_string()})]);
        let t = all(&run(&rows));
        let gone: Vec<_> = t.iter().filter(|x| x.contains("deleted again")).collect();
        assert!(gone.len() == 7 && gone.iter().any(|x| x.starts_with("high C:\\Users\\Public\\t\\mimikatz.exe")) && gone.iter().any(|x| x.contains("upd.cmd") && x.contains("when someone signs in")) && gone.iter().any(|x| x.contains("kworker.exe")), "{gone:#?}");
        assert!(gone.iter().any(|x| x.starts_with("low 7 more")) && !t.iter().any(|x| x.contains("k2qkxi") || x.contains("gznjxycj") || x.contains(".lnk")), "{gone:#?}");
        assert!(t.iter().any(|x| x.contains("First: WinNetHelper, C:\\Users\\Public\\kworker.exe -s")), "{t:#?}");
    }

    #[test]
    fn altered_software_and_odd_startups_stand_out() {
        let r = run(&[
            json!({"in": "packages", "what": "altered", "path": "/usr/sbin/sshd", "kind": "program", "package": "openssh-server", "touched": 1_765_500_000_000i64, "sha256": "aa", "dated_back": true}),
            json!({"in": "packages", "what": "unowned", "path": "/usr/bin/kauditd0", "kind": "program", "touched": 1_765_500_000_000i64}),
            json!({"in": "packages", "what": "unowned", "path": "/usr/bin/vmware", "kind": "script", "touched": 1_600_000_000_000i64}),
            json!({"in": "startup", "place": "sign-in modules", "path": "/etc/pam.d/sshd", "lines": ["auth optional pam_exec.so quiet expose_authtok /usr/lib/x.sh"], "touched": 1_765_500_000_000i64}),
            json!({"in": "startup", "place": "shell start", "path": "/root/.bashrc", "lines": ["eval \"$(dircolors -b)\""], "touched": 1_765_500_000_000i64}),
            json!({"in": "sniffers", "what": "packets", "image": "/dev/shm/x", "pid": 9, "start": 3}),
            json!({"in": "sniffers", "what": "packets", "image": "/usr/sbin/dhclient", "pid": 9, "start": 3}),
            json!({"in": "sniffers", "what": "bpf", "name": "on_exec", "kind": "tracing", "since": 1_765_500_000_000i64, "image": "/usr/local/bin/nabasiem-agent", "own": true, "pid": 7, "start": 3}),
            json!({"in": "sniffers", "what": "bpf", "name": "restrict_filesy", "kind": "lsm", "since": 1_765_500_000_000i64, "image": "/usr/lib/systemd/systemd", "pid": 1, "start": 1}),
            json!({"in": "sniffers", "what": "bpf", "name": "sd_devices", "kind": "kprobe", "since": 1_765_500_000_000i64, "image": "/var/tmp/y", "pid": 8, "start": 3}),
            json!({"in": "sniffers", "what": "bpf", "name": "a", "kind": "tracing", "since": 1_765_500_000_000i64}),
            json!({"in": "sniffers", "what": "bpf", "name": "b", "kind": "tracing", "since": 1_765_500_100_000i64}),
        ]);
        let t = all(&r);
        assert!(t.iter().any(|x| x.starts_with("critical /usr/sbin/sshd is not what") && x.contains("Its date was set")) && t.iter().any(|x| x.starts_with("medium /usr/bin/kauditd0")) && t.iter().any(|x| x.starts_with("low One program") && x.contains("/usr/bin/vmware")), "{t:#?}");
        let kernel: Vec<_> = t.iter().filter(|x| x.contains("inside the kernel")).collect();
        assert!(kernel.len() == 2 && t.iter().any(|x| x.starts_with("high /var/tmp/y (process 8) holds a small program") && x.contains("sd_devices")) && t.iter().any(|x| x.starts_with("low No running program holds 2 small programs")), "{kernel:#?}");
        assert!(t.iter().any(|x| x.starts_with("high Every sign-in")) && t.iter().any(|x| x.starts_with("critical /dev/shm/x")) && !t.iter().any(|x| x.contains("dircolors") || x.contains("dhclient")), "{t:#?}");
    }
}
