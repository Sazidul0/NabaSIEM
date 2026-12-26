//! Investigates an incident the way an analyst would: which programs were
//! involved and who started them, what they connected to and changed, who signed
//! in before, and where else the same things were seen.
//!
//! All of it is plain code with an upper limit on every query. It costs no
//! tokens, gives the same answer each time, and says what could not be seen.
use crate::forensics::odd_start;
use crate::model::{installed, is_external_ip, Entity, Event, Level, CLASS_AUTH, CLASS_FILE, CLASS_NETWORK, CLASS_PROCESS};
use crate::parse::{get_str, Parsers};
use crate::search::{base_name, base_user};
use crate::store;
use anyhow::Result;
use rusqlite::{params, params_from_iter, types::Value as Sql, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

mod route;
pub use route::Hop;

/// So many start-up entries that change at one moment are no intruder.
const BULK: usize = 10;
/// Records of the alerts themselves that an investigation starts from.
const MAX_RECORDS: usize = 300;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const MAX_WINDOW: i64 = 3 * DAY;
const MAX_PROCS: usize = 300;
const MAX_ANCESTORS: usize = 15;
const MAX_CHILDREN: usize = 60;
const MAX_ACTIVITY: usize = 800;
const MAX_ACTIVITY_EACH: i64 = 60;
const MAX_CHANGES: i64 = 300;
const MAX_IPS: usize = 20;
const MAX_MOMENTS: usize = 400;
const MAX_HOSTS: usize = 10;
/// Text logs carry whole seconds, so a line may seem older than its process.
const SLACK: i64 = 1_500;
/// With less history than this, "never seen before" means little.
const ENOUGH_HISTORY: i64 = 3 * DAY;

/// Programs that start everything else. Their other children say nothing about
/// an incident.
const STARTERS: &[&str] = &[
    "systemd", "init", "openrc-init", "launchd", "sshd", "sshd-session", "login", "cron", "crond", "atd", "dockerd", "containerd", "containerd-shim-runc-v2", "gnome-shell",
    "services.exe", "wininit.exe", "winlogon.exe", "smss.exe", "userinit.exe", "explorer.exe", "svchost.exe", "sihost.exe", "taskhostw.exe",
];

#[derive(Clone, Debug, Serialize)]
pub struct Proc {
    /// The event that recorded its start.
    pub event: String,
    pub host: String,
    pub pid: i64,
    pub start: i64,
    pub end: Option<i64>,
    pub image: String,
    pub cmdline: String,
    pub user: String,
    /// Position of its parent in the list.
    pub parent: Option<usize>,
    /// Named by an alert, not just related to one.
    pub alerted: bool,
    pub connections: usize,
    pub files: usize,
    /// Fingerprint of its program.
    pub hash: Option<String>,
    #[serde(skip)]
    ppid: Option<i64>,
    #[serde(skip)]
    pub until: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Moment {
    pub time: i64,
    pub until: i64,
    pub count: i64,
    pub host: String,
    /// alert, program, connection, file, login, account, change or agent
    pub kind: &'static str,
    pub text: String,
    pub level: Option<Level>,
    pub event: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub level: Level,
    pub text: String,
    pub evidence: Vec<String>,
    /// A search that shows more.
    pub search: Option<String>,
    /// Who and what the text names, so that a brief can hide it.
    #[serde(skip)]
    pub names: Vec<Entity>,
    /// Only repeats what an alert says. A brief has the alerts already.
    #[serde(skip)]
    pub from_alert: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Seen {
    pub kind: String,
    pub value: String,
    pub first: i64,
    pub hosts: i64,
    pub hours: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Case {
    pub from: i64,
    pub to: i64,
    pub findings: Vec<Finding>,
    pub processes: Vec<Proc>,
    pub timeline: Vec<Moment>,
    pub seen: Vec<Seen>,
    /// What nobody was watching, or what this answer leaves out.
    pub gaps: Vec<String>,
    /// From machine to machine, in the order of time.
    pub route: Vec<Hop>,
    /// Other open incidents that are a part of the same story, and why.
    #[serde(skip)]
    pub related: Vec<(i64, String)>,
    /// The same facts in a form that a response plan can act on.
    #[serde(skip)]
    pub leads: Vec<Lead>,
    /// Files, addresses and domains that others may know something about, the oddest first.
    #[serde(skip)]
    pub things: Vec<Thing>,
}

#[derive(Clone, Debug)]
pub struct Thing {
    /// hash, ip or domain
    pub kind: &'static str,
    pub value: String,
    /// How to call it in a sentence.
    pub called: String,
    pub event: String,
}

/// Something that calls for a response. `event` shows it.
#[derive(Clone, Debug)]
pub enum Lead {
    /// Starts by itself since the incident. `was` is empty when it is new. `gone` = somebody removed it later.
    Autorun { host: String, name: String, value: String, was: String, event: String, gone: bool },
    /// A program of the incident left this file where files matter.
    File { host: String, path: String, by: String, event: String, time: i64, gone: bool, shared: bool },
    /// `forced` = after many failed attempts from the same address.
    SignIn { host: String, user: String, ip: String, forced: bool, event: String },
    Account { host: String, user: String, event: String },
    Moved { from: String, to: String, user: String, event: String },
    /// Someone had all rights on the machine in a way nobody meant to give.
    Root { host: String, event: String },
    /// The same file on a machine outside the incident.
    Elsewhere { host: String, hash: String },
}

struct Row {
    pid: i64,
    start: i64,
    id: String,
    ppid: Option<i64>,
    image: String,
}

struct Digger<'a> {
    c: &'a Connection,
    parsers: &'a Parsers,
    tenant: &'a str,
    tid: i64,
    /// Machines with an agent of their own, by the names of their tokens.
    agents: Vec<String>,
    /// Address -> machine.
    machines: HashMap<String, String>,
    /// The incident, or 0.
    id: i64,
    /// First and last alert.
    first: i64,
    last: i64,
    /// Machine -> its own first alert.
    began: HashMap<String, i64>,
    inside: Vec<route::Inside>,
    case: Case,
    at: HashMap<(String, i64, i64), usize>,
}

/// Where a change makes a program run by itself later, or opens a way back in.
fn stays(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase().replace('\\', "/");
    let any = |v: &[&str]| v.iter().any(|x| p.contains(x));
    if any(&["/etc/cron", "/var/spool/cron", "/etc/systemd/", "/lib/systemd/system", "/.config/systemd/", "/etc/init", "/etc/rc", "/etc/ld.so.preload", "/etc/profile", "/.bashrc", "/.profile",
        "/.bash_profile", "/.bash_log", "/.zshrc", "/.zprofile", "/.zshenv", "/.config/autostart/", "/etc/update-motd.d", "/etc/local.d/", "/etc/periodic/", "/etc/runlevels/", "/start menu/programs/startup", "/windows/system32/tasks/", "/system32/grouppolicy/", "/currentversion/run", "/services/"])
        || p.ends_with("profile.ps1") || p.ends_with(".pth") || p.ends_with("customize.py") {
        return Some("which makes programs start by themselves");
    }
    if any(&["authorized_keys", "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/pam.d", "/security/pam_", "/ssh/sshd_config", "/etc/group"]) {
        return Some("which decides who can sign in");
    }
    if any(&["/usr/local/share/ca-certificates/", "/etc/ssl/certs/", "/etc/pki/ca-trust/source/", "/etc/ca-certificates/"]) {
        return Some("which decides whose certificates are trusted");
    }
    if ["/etc/hosts", "/etc/nsswitch.conf"].iter().any(|x| p.ends_with(x)) {
        return Some(NAMES);
    }
    None
}

/// Files that everybody shares. What an intruder added is only a part of them, so
/// taking away the whole file would do damage.
pub fn is_shared(path: &str) -> bool {
    let p = path.to_lowercase().replace('\\', "/");
    ["/var/spool/cron/", "/etc/crontabs/"].iter().any(|d| p.starts_with(d))
        || ["/etc/crontab", "/etc/anacrontab", "/etc/inittab", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/profile", "/etc/ld.so.preload"].contains(&p.as_str())
        || ["/.bashrc", "/.profile", "/.bash_profile", "/.bash_login", "/.bash_logout", "/.zshrc", "/.zprofile", "/.zshenv", "profile.ps1"].iter().any(|n| p.ends_with(n))
}

/// Our own services, by the exact places where the installer puts them.
fn is_own_service(name: &str) -> bool {
    let name = name.strip_suffix(".new").unwrap_or(name);
    let at = |d: &str| ["nabasiem-agent", "nabasiem-respond"].iter().any(|n| name == format!("/etc/systemd/system/{n}.service") || name == format!("/etc/systemd/system/multi-user.target.wants/{n}.service") || name == format!("{d}/{n}"));
    at("/etc/init.d") || at("/etc/runlevels/default") || name == "service NabaSIEMAgent"
}

/// What account tools leave behind for a moment while they work.
fn is_scratch(path: &str) -> bool {
    let name = base_name(path);
    let account = |n: &str| ["passwd", "shadow", "group", "gshadow", "subuid", "subgid"].contains(&n);
    account(name.trim_end_matches(['-', '+'])) && name.ends_with(['-', '+']) || name.split_once('.').is_some_and(|(n, x)| account(n) && (x == "lock" || x.bytes().all(|b| b.is_ascii_digit())))
}

/// Programs whose purpose is to change accounts. What they did still matters, how does not.
const NAMES: &str = "which decides where names on the network lead";
/// Change such files as their daily work.
const TOOLS: [&str; 30] = ["useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "passwd", "chpasswd", "gpasswd", "chage", "adduser", "deluser", "visudo", "systemd-sysusers",
    "dpkg", "rpm", "dnf", "dnf5", "yum", "apt-get", "apt", "zypper", "pacman", "apk", "snapd", "systemd-hwdb", "update-initramfs", "msiexec.exe", "tiworker.exe", "trustedinstaller.exe"];

/// Whether this really is one of them. Anybody can give a program such a name, but
/// only an administrator can put it into these folders.
fn is_tool(image: &str) -> bool {
    TOOLS.contains(&base_name(&image.trim_end_matches(" (deleted)").to_lowercase())) && installed(image)
}

/// Our own agent, at the place where it is installed. Only an administrator can put
/// a program there. What it changes is what people ordered.
pub fn is_agent(image: &str) -> bool {
    let p = image.to_lowercase().replace('\\', "/");
    ["/usr/local/bin/nabasiem-agent", "/usr/bin/nabasiem-agent", "c:/program files/nabasiem-agent/nabasiem-agent.exe"].contains(&p.trim_end_matches(" (deleted)"))
}

/// Whether something that starts by itself uses only programs of the system, and none of
/// those that do whatever they are told.
fn known_programs(value: &str) -> bool {
    let paths = value.split(|c: char| c.is_whitespace() || "\"'=;|&()<>,".contains(c)).filter(|w| w.starts_with('/') || w.get(1..3) == Some(":\\"));
    let mut n = 0;
    paths.inspect(|_| n += 1).all(|p| installed(p) && !crate::forensics::gives_a_shell(&base_name(&p.to_lowercase()).replace(".exe", ""))) && n > 0
}

/// Only the way it starts is different, not what. Windows switches that by itself, for
/// example for its update service. Something that was off before is another matter.
fn only_when(was: &str, now: &str) -> bool {
    let what = |v: &str| v.strip_suffix(')').and_then(|v| v.rsplit_once(" (")).map(|x| x.0.to_string());
    !was.ends_with("(disabled)") && what(was).is_some_and(|w| Some(w) == what(now))
}

/// Windows names the group as the target. Everybody else names the account there.
fn group(e: &Event) -> String {
    get_str(&e.fields, "Group").filter(|g| !g.is_empty()).or_else(|| get_str(&e.fields, "TargetUserName")).unwrap_or_default()
}

/// How much it means to become a member. Windows translates the names, but not the numbers.
fn group_level(source: &str, sid: &str, name: &str) -> Level {
    let n = name.to_lowercase();
    let ends = |all: &[&str]| all.iter().any(|x| sid.ends_with(&format!("-{x}")));
    if source == "nabasiem-endpoint" || ends(&["544", "547", "548", "549", "550", "551", "552", "555", "562", "578", "580", "512", "518", "519", "520"])
        || ["administrators", "domain admins", "enterprise admins", "schema admins", "account operators", "backup operators", "remote desktop users", "dnsadmins", "wheel", "sudo", "admin", "root", "docker", "lxd"].contains(&n.as_str()) {
        Level::High
    } else if ends(&["513", "514", "515", "545", "546"]) || ["users", "none", "guests"].contains(&n.as_str()) {
        Level::Informational
    } else {
        Level::Medium
    }
}

/// Where programs rarely belong, and how to say it.
pub fn odd_place(image: &str) -> Option<(Level, &'static str)> {
    let p = image.to_lowercase().replace('\\', "/");
    if p.starts_with("memfd:") || p.starts_with("/memfd:") {
        return Some((Level::High, "ran from memory, without a file on disk"));
    }
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"].iter().any(|d| p.starts_with(d)) || ["/appdata/local/temp/", "/windows/temp/", "/users/public/", "/$recycle.bin/", "/perflogs/"].iter().any(|d| p.contains(d)) {
        return Some((Level::Medium, "ran from a folder that anyone can write to"));
    }
    None
}

pub fn is_starter(image: &str) -> bool {
    STARTERS.contains(&base_name(image).to_lowercase().as_str())
}

fn or(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

/// The other side of a connection, with its port when known.
fn remote(e: &Event) -> Option<(String, String)> {
    let inward = matches!(e.activity.as_deref(), Some("accept"));
    let ip = if inward { &e.src_ip } else { &e.dst_ip };
    let port = get_str(&e.fields, if inward { "SourcePort" } else { "DestinationPort" });
    ip.as_ref().map(|i| (i.clone(), port.filter(|_| !inward).map(|p| format!(" port {p}")).unwrap_or_default()))
}

fn file(e: &Event) -> Option<String> {
    ["TargetFilename", "TargetObject", "ObjectName", "path", "name"].iter().find_map(|k| get_str(&e.fields, k))
}

/// One line of plain language about an event.
pub fn describe(e: &Event) -> (&'static str, String) {
    let who = e.process.as_deref().map(base_name).unwrap_or("A program");
    let field = |k: &str| get_str(&e.fields, k).unwrap_or_default();
    match (e.class_uid, e.activity.as_deref().unwrap_or("")) {
        (CLASS_AUTH, a) => {
            let from = e.src_ip.as_ref().map(|i| format!(" from {i}")).unwrap_or_default();
            let what = match (a, e.outcome.as_deref()) {
                (_, Some("failure")) => "failed to sign in",
                ("logoff", _) => "signed out",
                (_, Some("success")) => "signed in",
                _ => "tried to sign in",
            };
            ("login", format!("{} {what}{from}", e.user.as_deref().unwrap_or("Someone")))
        }
        (CLASS_NETWORK, "accept") => ("connection", format!("{who} accepted a connection from {}", remote(e).map(|r| r.0).unwrap_or_default())),
        (CLASS_NETWORK, "listen") => ("connection", format!("{who} opened port {}", if field("DestinationPort").is_empty() { field("SourcePort") } else { field("DestinationPort") })),
        (CLASS_NETWORK, _) => ("connection", format!("{who} connected to {}", remote(e).map(|r| r.0 + &r.1).unwrap_or_default())),
        (4003, _) => ("connection", format!("{who} looked up {}", or(&e.domain))),
        (CLASS_FILE | 201002, a) => {
            let did = match a {
                "create" | "added" => "created",
                "delete" | "removed" => "deleted",
                "rename" => "renamed",
                "change_mode" => "changed the rights of",
                _ => "changed",
            };
            let who = if e.process.is_none() { "Someone" } else { who };
            let how = if get_str(&e.fields, "FromTemplate").as_deref() == Some("true") { ", the same as in every new account" } else { "" };
            ("file", format!("{who} {did} {}{how}", file(e).unwrap_or_default()))
        }
        (3001 | 3006, a) if !field("TargetUserName").is_empty() && e.source == "nabasiem-endpoint" => {
            let name = field("TargetUserName");
            ("account", match a {
                "create_user" => format!("The account {} was created", base_user(&name)),
                "delete_user" => format!("The account {} was removed", base_user(&name)),
                "add_to_group" => format!("{name} is now an administrator through {}", field("Group")),
                "remove_from_group" => format!("{name} is no longer an administrator through {}", field("Group")),
                _ => format!("The account {name} changed from \"{}\" to \"{}\"", field("PreviousValue"), field("Value")),
            })
        }
        (_, "autorun_added" | "autorun_changed") if field("Value").ends_with("(disabled)") => ("change", format!("{} was switched off", field("Name"))),
        (_, a @ ("autorun_added" | "autorun_changed" | "autorun_removed")) => ("change", format!("{} {} start by itself: {}", field("Name"), if a == "autorun_removed" { "no longer makes a program" } else { "makes a program" }, field("Value")).trim_end_matches([':', ' ']).to_string()),
        (_, a @ ("package_added" | "package_changed" | "package_removed")) => ("software", format!("{} {} {}", field("Name"), field("Value"), match a { "package_added" => "was installed", "package_removed" => "was removed", _ => "is a different version now" })),
        (_, a @ ("port_opened" | "port_closed")) => ("connection", format!("{} {} port {} on {}", if who == "A program" { "Someone" } else { who }, if a == "port_opened" { "opened" } else { "closed" }, field("SourcePort"), field("SourceIp"))),
        (_, "load_module") => ("change", format!("{who} loaded {} into the kernel", if field("ImageLoaded").is_empty() { "something".into() } else { field("ImageLoaded") })),
        (_, a @ ("module_added" | "module_removed")) => ("change", format!("The kernel module {} is {}", field("Name"), if a == "module_added" { "new" } else { "gone" })),
        (3001 | 3006, a) => ("account", e.message.clone().unwrap_or_else(|| {
            let name = Some(field("TargetUserName")).filter(|n| !n.is_empty()).unwrap_or_else(|| or(&e.user).to_string());
            let name = base_user(&name);
            match a {
                "create_user" => format!("The account {name} was created"),
                "delete_user" => format!("The account {name} was removed"),
                "change_user" => format!("The account {name} was changed"),
                "reset_password" => format!("The password of {name} was set"),
                // Windows names the group as the target.
                "add_to_group" | "remove_from_group" => {
                    let member = if field("Group").is_empty() { Some(field("MemberName")).filter(|m| m.len() > 1).unwrap_or_else(|| "An account".into()) } else { name.to_string() };
                    format!("{member} was {} the group {}", if a == "add_to_group" { "added to" } else { "taken out of" }, group(e))
                }
                _ => format!("{}: {name}", a.replace('_', " ")),
            }
        })),
        (CLASS_PROCESS, "launch" | "seen") => ("program", e.cmdline.clone().filter(|c| !c.is_empty()).or_else(|| e.process.clone()).unwrap_or_default()),
        (CLASS_PROCESS, "terminate") => ("program", format!("{who} ended")),
        (_, a @ ("history_emptied" | "history_shortened" | "history_removed" | "history_linked")) => ("file", format!("{} {} {}{}", if e.process.is_none() { "Someone" } else { who },
            match a { "history_emptied" => "emptied", "history_shortened" => "took the newest commands out of", "history_removed" => "deleted", _ => "put a link in the place of" }, file(e).unwrap_or_default(),
            if a == "history_linked" { format!(", which leads to {}", field("LinkTarget")) } else { String::new() })),
        (_, "environment") => ("change", format!("{who} was started with {}={}", field("Variable"), field("Value"))),
        (CLASS_PROCESS, "became_root") => ("account", format!("{who} gained root rights")),
        (CLASS_PROCESS, "trace") => ("program", format!("{who} took control of process {}", field("TargetProcessId"))),
        (CLASS_PROCESS, "elevate") => ("program", format!("{} ran as administrator: {}", or(&e.user), or(&e.cmdline))),
        (2004, a) if e.service.as_deref() == Some("windefend") => ("change", match a {
            "protection_off" => "Windows Defender was switched off, wholly or in part".into(),
            "protection_changed" => format!("The settings of Windows Defender changed: {}", field("NewValue")),
            _ => format!("Windows Defender found {} in {}{}", field("ThreatName"), field("Path"), Some(field("ActionName")).filter(|a| !a.is_empty()).map(|a| format!(" ({a})")).unwrap_or_default()),
        }),
        (_, a) if e.source.starts_with("nabasiem-agent") => ("agent", e.message.clone().unwrap_or_else(|| a.replace('_', " "))),
        (_, "inventory") => ("change", format!("The agent listed the machine's {}", field("part"))),
        (_, a) => ("change", e.message.clone().or_else(|| e.finding.as_ref().map(|f| f.title.clone())).unwrap_or_else(|| format!("{} {}", e.source, a.replace('_', " ")))),
    }
}

impl Digger<'_> {
    fn row(&self, sql: &str, args: impl rusqlite::Params) -> Result<Option<Row>> {
        Ok(self.c.prepare_cached(sql)?.query_row(args, read_row).optional()?)
    }
    /// The process that had this number at this time.
    fn owner(&self, host: &str, pid: i64, time: i64) -> Result<Option<Row>> {
        self.row("SELECT pid,start,block,idx,ppid,image FROM procs WHERE tid=?1 AND host=?2 AND pid=?3 AND start<=?4 ORDER BY start DESC LIMIT 1",
            params![self.tid, host, pid, time])
    }
    /// When the number was given to another process, or the end of time.
    fn reused(&self, host: &str, pid: i64, start: i64) -> Result<i64> {
        Ok(self.c.prepare_cached("SELECT MIN(start) FROM procs WHERE tid=?1 AND host=?2 AND pid=?3 AND start>?4")?
            .query_row(params![self.tid, host, pid, start], |r| r.get::<_, Option<i64>>(0))?.unwrap_or(i64::MAX))
    }

    /// Adds a process once. Returns its position, or None when the list is full.
    fn add(&mut self, host: &str, r: Row) -> Result<Option<usize>> {
        let key = (host.to_string(), r.pid, r.start);
        if let Some(i) = self.at.get(&key) {
            return Ok(Some(*i));
        }
        if self.case.processes.len() >= MAX_PROCS {
            return Ok(None);
        }
        let until = self.reused(host, r.pid, r.start)?;
        // Two sources may report one start, such as Sysmon and the Security log.
        let twin = self.case.processes.iter().position(|p| p.host == host && p.pid == r.pid && (p.start - r.start).abs() < 2_000
            && base_name(&p.image).eq_ignore_ascii_case(base_name(&r.image)));
        if let Some(i) = twin {
            self.at.insert(key, i);
            self.case.processes[i].until = self.case.processes[i].until.max(until);
            return Ok(Some(i));
        }
        self.at.insert(key, self.case.processes.len());
        self.case.processes.push(Proc {
            event: r.id, host: host.into(), pid: r.pid, start: r.start, end: None, image: r.image, cmdline: String::new(), user: String::new(), parent: None,
            alerted: false, connections: 0, files: 0, hash: None, ppid: r.ppid, until,
        });
        Ok(Some(self.case.processes.len() - 1))
    }

    /// Notes a parent, unless that would make a process its own ancestor. Forged or
    /// damaged records could otherwise send every walk up the tree in circles.
    fn adopt(&mut self, child: usize, parent: usize) -> bool {
        let mut at = Some(parent);
        while let Some(p) = at {
            if p == child {
                return false;
            }
            at = self.case.processes[p].parent;
        }
        self.case.processes[child].parent.get_or_insert(parent);
        true
    }

    fn climb(&mut self, mut i: usize) -> Result<Vec<usize>> {
        let mut up = Vec::new();
        while up.len() < MAX_ANCESTORS {
            let p = &self.case.processes[i];
            if p.parent.is_some() {
                break;
            }
            let (host, Some(ppid), start) = (p.host.clone(), p.ppid, p.start) else { break };
            let Some(r) = self.owner(&host, ppid, start)? else { break };
            let Some(n) = self.add(&host, r)? else { break };
            if !self.adopt(i, n) {
                break;
            }
            up.push(n);
            i = n;
        }
        Ok(up)
    }

    fn descend(&mut self, from: usize) -> Result<()> {
        let mut queue = VecDeque::from([from]);
        while let Some(i) = queue.pop_front() {
            let p = self.case.processes[i].clone();
            let rows: Vec<Row> = self.c
                .prepare_cached("SELECT pid,start,block,idx,ppid,image FROM procs WHERE tid=?1 AND host=?2 AND ppid=?3 AND start>=?4 AND start<?5 ORDER BY start LIMIT 5000")?
                .query_map(params![self.tid, p.host, p.pid, p.start.max(self.case.from), p.until.min(self.case.to + 1)], read_row)?
                .collect::<rusqlite::Result<_>>()?;
            let (all, mut kinds) = (rows.len(), HashMap::<String, usize>::new());
            // A loop starts the same few programs again and again. It must not hide the one that is different.
            let rows: Vec<Row> = if all <= MAX_CHILDREN { rows } else {
                let some = |r: &Row, n: usize, kinds: &mut HashMap<String, usize>| { let k = kinds.entry(r.image.clone()).or_default(); *k += 1; *k <= 5 || n + 10 >= all };
                rows.into_iter().enumerate().filter(|(n, r)| some(r, *n, &mut kinds)).map(|x| x.1).take(MAX_CHILDREN * 2).collect()
            };
            if rows.len() < all {
                self.gap(format!("{} on {} started {all} programs. {} of them are shown.", base_name(&p.image), p.host, rows.len()));
            }
            for r in rows {
                let known = self.at.len();
                let Some(n) = self.add(&p.host, r)? else {
                    self.gap(format!("Only {MAX_PROCS} processes are shown."));
                    return Ok(());
                };
                self.adopt(n, i);
                if self.at.len() > known && n != i {
                    queue.push_back(n);
                }
            }
        }
        Ok(())
    }

    fn gap(&mut self, text: String) {
        if !self.case.gaps.contains(&text) {
            self.case.gaps.push(text);
        }
    }
    fn finding(&mut self, level: Level, text: String, evidence: Vec<String>, search: Option<String>, names: &[(&str, &str)]) {
        let names = names.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| Entity::new(k, v)).collect();
        self.case.findings.push(Finding { level, text, evidence, search, names, from_alert: false });
    }

    fn ids(&self, sql: &str, args: Vec<Sql>) -> Result<Vec<String>> {
        Ok(self.c.prepare_cached(sql)?.query_map(params_from_iter(args), |r| Ok(format!("{}-{}", r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?.collect::<rusqlite::Result<_>>()?)
    }
    fn events(&self, ids: &[String]) -> Result<Vec<Event>> {
        store::events_by_id(self.c, self.parsers, self.tenant, ids)
    }

    /// What others said about the files and addresses. Programs of the system are left out:
    /// there are many, and nobody would learn anything.
    fn reputation(&mut self, evidence: &[Event]) -> Result<()> {
        let mut all: Vec<(u8, Thing)> = vec![];
        let mut add = |rank: u8, kind, value: &str, called: &str, event: &str| {
            let value = value.to_lowercase();
            if !value.is_empty() && !all.iter().any(|(_, t)| t.value == value) {
                all.push((rank, Thing { kind, value, called: called.into(), event: event.into() }));
            }
        };
        for p in &self.case.processes {
            if let Some(h) = p.hash.as_deref().filter(|_| !installed(&p.image)) {
                add(if odd_place(&p.image).is_some() { 0 } else { 1 + u8::from(!p.alerted) }, "hash", h, &p.image, &p.event);
            }
        }
        for e in evidence {
            let of = file(e).or_else(|| e.process.clone()).unwrap_or_else(|| "a file".into());
            if let Some(h) = e.hash.as_deref().filter(|_| !installed(&of)) {
                add(1, "hash", h, &of, &e.id);
            }
            for ip in [&e.src_ip, &e.dst_ip].into_iter().flatten().filter(|ip| crate::model::is_external_ip(ip)) {
                add(3, "ip", ip, ip, &e.id);
            }
            if let Some(d) = e.domain.as_deref().filter(|d| d.contains('.') && d.len() < 254 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')) {
                add(4, "domain", d, d, &e.id);
            }
        }
        all.retain(|(_, t)| t.kind != "hash" || matches!(t.value.len(), 32 | 40 | 64) && t.value.bytes().all(|b| b.is_ascii_hexdigit()));
        all.sort_by_key(|x| x.0);
        let mut said = 0;
        for (_, t) in &all {
            for a in crate::reputation::known(self.c, &t.value)? {
                if said < 6 {
                    said += 1;
                    let names = [(t.kind, t.value.as_str())];
                    let text = a.text.replace("{}", &t.called) + ".";
                    self.finding(a.level, text, vec![t.event.clone()], Some(format!("{}:\"{}\"", t.kind, t.value)), if t.kind == "ip" { &names } else { &[] });
                }
            }
        }
        self.case.things = all.into_iter().map(|x| x.1).collect();
        Ok(())
    }

    /// Puts an event on the timeline, folding repeats into one entry.
    fn moment(&mut self, e: &Event, level: Option<Level>) {
        let (kind, text) = describe(e);
        let host = or(&e.host).to_lowercase();
        if let Some(m) = self.case.timeline.iter_mut().find(|m| m.host == host && m.text == text && m.kind == kind) {
            if m.event.as_deref() != Some(&e.id) {
                m.count += 1;
                (m.time, m.until) = (m.time.min(e.time), m.until.max(e.time));
            }
            return;
        }
        self.case.timeline.push(Moment { time: e.time, until: e.time, count: 1, host, kind, text, level, event: Some(e.id.clone()) });
    }
}

fn read_row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row { pid: r.get(0)?, start: r.get(1)?, id: format!("{}-{}", r.get::<_, i64>(2)?, r.get::<_, i64>(3)?), ppid: r.get(4)?, image: r.get::<_, Option<String>>(5)?.unwrap_or_default() })
}

pub struct Alert {
    pub title: String,
    pub level: Level,
    pub first: i64,
    pub last: i64,
    pub count: i64,
    pub host: String,
    pub evidence: Vec<String>,
}

/// Everything about one incident. None when it does not exist.
pub fn incident(c: &Connection, parsers: &Parsers, tenant: &str, id: i64) -> Result<Option<Case>> {
    let alerts: Vec<Alert> = c
        // The gravest first, then the newest, because there is a limit to how many are examined.
        .prepare_cached("SELECT title,level,first_seen,last_seen,count,entities,evidence FROM alerts WHERE incident_id=?1 AND tenant=?2
             ORDER BY CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC LIMIT 1000")?
        .query_map(params![id, tenant], |r| {
            let entities: Vec<Entity> = serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default();
            Ok(Alert {
                title: r.get(0)?, level: Level::parse(&r.get::<_, String>(1)?), first: r.get(2)?, last: r.get(3)?, count: r.get(4)?,
                host: entities.iter().find(|e| e.kind == "host").map(|e| e.value.clone()).unwrap_or_default(),
                evidence: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    if alerts.is_empty() {
        // One that began with evidence from a machine that sends no logs.
        let known: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2)", params![id, tenant], |r| r.get(0))?;
        return Ok(known.then(Case::default));
    }
    let entities: Vec<Entity> = c
        .prepare_cached("SELECT kind,value FROM incident_entities WHERE incident_id=?1 AND tenant=?2 ORDER BY linking DESC,kind,value LIMIT 200")?
        .query_map(params![id, tenant], |r| Ok(Entity { kind: r.get(0)?, value: r.get(1)? }))?
        .collect::<rusqlite::Result<_>>()?;
    dig(c, parsers, tenant, id, alerts, entities).map(Some)
}

/// The same for a single event, whether or not it raised an alert.
pub fn event(c: &Connection, parsers: &Parsers, tenant: &str, id: &str) -> Result<Option<Case>> {
    let Some(e) = store::events_by_id(c, parsers, tenant, &[id.to_string()])?.pop() else { return Ok(None) };
    let a = Alert { title: String::new(), level: Level::Informational, first: e.time, last: e.time, count: 1, host: or(&e.host).to_lowercase(), evidence: vec![e.id.clone()] };
    dig(c, parsers, tenant, 0, vec![a], e.entities()).map(Some)
}

fn dig(c: &Connection, parsers: &Parsers, tenant: &str, id: i64, alerts: Vec<Alert>, entities: Vec<Entity>) -> Result<Case> {
    let Some(tid) = store::tenant_id(c, tenant)? else { return Ok(Case::default()) };
    let first = alerts.iter().map(|a| a.first).min().unwrap_or(0);
    let last = alerts.iter().map(|a| a.last).max().unwrap_or(0);
    let (from, to) = (first - HOUR, (last + HOUR).min(first + MAX_WINDOW));
    let agents: Vec<String> = c
        .prepare_cached("SELECT name FROM tokens WHERE tenant=?1 AND role='agent' AND revoked IS NULL")?
        .query_map([tenant], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut began = HashMap::new();
    for a in &alerts {
        began.entry(a.host.clone()).and_modify(|t: &mut i64| *t = a.first.min(*t)).or_insert(a.first);
    }
    let mut d = Digger { c, parsers, tenant, tid, agents, machines: HashMap::new(), id, first, last, began, inside: vec![], case: Case { from, to, ..Default::default() }, at: HashMap::new() };
    d.machines = d.machines()?;
    if last + HOUR > to {
        d.gap("The incident runs over several days. Only its first three are examined.".into());
    }
    let hosts: Vec<String> = entities.iter().filter(|e| e.kind == "host").map(|e| e.value.clone()).take(MAX_HOSTS).collect();
    let ips: Vec<String> = entities.iter().filter(|e| e.kind == "ip").map(|e| e.value.clone()).take(MAX_IPS).collect();
    for (kind, what, most) in [("host", "machines", MAX_HOSTS), ("ip", "addresses", MAX_IPS)] {
        let n = entities.iter().filter(|e| e.kind == kind).count();
        if n > most {
            d.gap(format!("The incident touches {n} {what}. Only the first {most} are examined."));
        }
    }

    // Start from the evidence.
    let mut ids: Vec<String> = Vec::new();
    let mut left_out = 0;
    for a in &alerts {
        // The first ones show how it began, the last ones what came of it.
        let n = a.evidence.len();
        for (_, e) in a.evidence.iter().enumerate().filter(|(i, _)| *i < 4 || i + 6 >= n) {
            if ids.len() < MAX_RECORDS && !ids.contains(e) {
                ids.push(e.clone());
            }
        }
        left_out += usize::from(ids.len() >= MAX_RECORDS);
    }
    if left_out > 1 {
        d.gap(format!("The incident holds more alerts than can be examined together. {} of {}, the less serious and older ones, are only counted.", left_out - 1, alerts.len()));
    }
    let evidence = d.events(&ids)?;
    d.hearsay(&evidence)?;
    let mut starts = Vec::new();
    for e in &evidence {
        let (Some(h), Some(pid)) = (&e.host, e.pid) else { continue };
        if let Some(r) = d.owner(&h.to_lowercase(), pid, e.time + if e.starts_process() { 0 } else { SLACK })? {
            if let Some(i) = d.add(&h.to_lowercase(), r)? {
                d.case.processes[i].alerted = true;
                if !starts.contains(&i) {
                    starts.push(i);
                }
            }
        }
    }
    // Closest first: ancestors, then descendants, then relatives.
    let mut above = Vec::new();
    for i in &starts {
        above.extend(d.climb(*i)?);
    }
    for i in &starts {
        d.descend(*i)?;
    }
    for i in above {
        if !is_starter(&d.case.processes[i].image) {
            d.descend(i)?;
        }
    }

    let launches: Vec<String> = d.case.processes.iter().map(|p| p.event.clone()).collect();
    let by_id: HashMap<String, Event> = d.events(&launches)?.into_iter().map(|e| (e.id.clone(), e)).collect();
    for p in &mut d.case.processes {
        if let Some(e) = by_id.get(&p.event) {
            (p.cmdline, p.user, p.hash) = (or(&e.cmdline).into(), or(&e.user).into(), e.hash.clone());
        }
    }
    d.activity(&starts)?;
    d.logins(&hosts, &ips)?;
    d.changes(&hosts)?;
    d.spread(&hosts, &ips, &entities, &starts)?;
    d.route(&hosts)?;
    d.reputation(&evidence)?;
    d.blind_spots(&hosts)?;

    // The alerts themselves, and the evidence that is not on the timeline yet.
    for e in &evidence {
        if !matches!(e.class_uid, CLASS_AUTH) {
            d.moment(e, None);
        }
    }
    for i in 0..d.case.processes.len() {
        let p = d.case.processes[i].clone();
        if let Some(e) = by_id.get(&p.event).filter(|_| p.start >= from && !is_starter(&p.image)) {
            d.moment(e, None);
        }
    }
    let mut t = std::mem::take(&mut d.case.timeline);
    if t.len() > MAX_MOMENTS {
        // Drop from the most frequent kind first, never a rare one.
        let n: BTreeMap<&str, usize> = t.iter().fold(BTreeMap::new(), |mut m, x| {
            *m.entry(x.kind).or_default() += 1;
            m
        });
        let most = n.iter().max_by_key(|x| x.1).map_or("", |x| x.0).to_string();
        let mut over = t.len() - MAX_MOMENTS;
        d.gap(format!("{over} similar entries are left out of the timeline."));
        t.retain(|m| m.kind != most || { let keep = over == 0; over = over.saturating_sub(1); keep });
    }
    t.extend(alerts.iter().filter(|a| !a.title.is_empty()).map(|a| Moment {
        time: a.first, until: a.last, count: a.count, host: a.host.clone(), kind: "alert", text: a.title.clone(), level: Some(a.level), event: a.evidence.first().cloned(),
    }));
    t.sort_by_key(|m| (m.time, m.kind != "alert"));
    d.case.timeline = t;
    // A serious alert that no finding explains must not be missing from the story.
    let mut told: HashSet<String> = HashSet::new();
    let tells = |f: &Finding, e: &Event| f.evidence.contains(&e.id) && e.cmdline.as_deref().filter(|_| e.starts_process()).is_none_or(|c| f.text.contains(c));
    for a in alerts.iter().filter(|a| a.level >= Level::High && !a.title.is_empty()) {
        let Some(e) = a.evidence.iter().find_map(|id| evidence.iter().find(|e| &e.id == id)).filter(|e| !told.contains(&e.id) && !d.case.findings.iter().any(|f| tells(f, e))) else { continue };
        let (_, text) = describe(e);
        let on = if a.host.is_empty() { String::new() } else { format!(" on {}", a.host) };
        told.insert(e.id.clone());
        d.case.findings.push(Finding { level: a.level, text: format!("{}{on}: {}", a.title, crate::forensics::middle(&text, 300)), evidence: vec![e.id.clone()], search: None, names: vec![], from_alert: true });
    }
    d.case.findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    Ok(d.case)
}

impl Digger<'_> {
    /// Whether an event may take something off the list. Where a machine has an agent of its
    /// own, only that one can say that a file, an account or a program is gone. Otherwise one
    /// stolen token could talk away what an intruder left behind.
    fn vouched(&self, e: &Event) -> bool {
        let (Some(h), Some(s)) = (&e.host, e.sender.as_deref()) else { return true };
        s == crate::agents::SELF || store::belongs(s, h) || !self.agents.iter().any(|a| store::belongs(a, h))
    }

    /// Anyone who may send log lines can write about any machine. Where a machine has an
    /// agent of its own, whoever decides should know that the evidence came from elsewhere.
    fn hearsay(&mut self, evidence: &[Event]) -> Result<()> {
        let mut from: BTreeMap<String, (BTreeSet<&str>, usize, usize)> = BTreeMap::new();
        for e in evidence {
            let (Some(h), Some(s)) = (&e.host, e.sender.as_deref()) else { continue };
            let n = from.entry(h.to_lowercase()).or_default();
            n.1 += 1;
            if s != crate::agents::SELF && !store::belongs(s, h) {
                n.0.insert(s);
                n.2 += 1;
            }
        }
        for (h, (names, all, others)) in from.into_iter().filter(|x| x.1.2 > 0) {
            if self.agents.iter().any(|a| store::belongs(a, &h)) {
                let names = names.into_iter().take(5).collect::<Vec<_>>().join(", ");
                self.gap(format!("{others} of {all} records about {h} did not come from its own agent, but from {names}. Whoever holds that token can write about any machine, so check {h} itself before you act there."));
            }
        }
        Ok(())
    }

    /// What the processes did.
    fn activity(&mut self, starts: &[usize]) -> Result<()> {
        if let Some(&i) = starts.iter().max_by_key(|i| self.depth(**i)) {
            let (mut chain, mut at) = (vec![], Some(i));
            while let Some(n) = at {
                chain.push(base_name(&self.case.processes[n].image).to_string());
                at = self.case.processes[n].parent.filter(|_| chain.len() < MAX_ANCESTORS);
            }
            chain.reverse();
            let p = self.case.processes[i].clone();
            let by = if p.user.is_empty() { String::new() } else { format!(", as {}", p.user) };
            if chain.len() > 1 {
                self.finding(Level::Medium, format!("On {} the program chain was {}{by}.", p.host, chain.join(" > ")), vec![p.event.clone()], Some(format!("host:{} pid:{}", p.host, p.pid)), &[("host", &p.host), ("user", &p.user)]);
            }
        }
        let mut wanted: HashMap<String, usize> = HashMap::new();
        for i in 0..self.case.processes.len() {
            let p = &self.case.processes[i];
            // A service such as sshd does much that has nothing to do with this.
            if is_starter(&p.image) && !p.alerted {
                continue;
            }
            let args = vec![Sql::from(self.tid), p.host.clone().into(), p.pid.into(), p.start.max(self.case.from).into(), p.until.saturating_sub(1).min(self.case.to).into(), MAX_ACTIVITY_EACH.into()];
            // The first ones and the last ones, so that many harmless acts do not hide the one that follows.
            let ids = self.ids(
                "SELECT block,idx FROM (SELECT block,idx,time FROM events WHERE tid=?1 AND host=?2 AND pid=?3 AND time BETWEEN ?4 AND ?5 ORDER BY time LIMIT ?6)
                 UNION SELECT block,idx FROM (SELECT block,idx,time FROM events WHERE tid=?1 AND host=?2 AND pid=?3 AND time BETWEEN ?4 AND ?5 ORDER BY time DESC LIMIT ?6/2)", args)?;
            if ids.len() as i64 > MAX_ACTIVITY_EACH {
                let (what, host) = (base_name(&p.image).to_string(), p.host.clone());
                self.gap(format!("{what} on {host} did more than is examined here. Only its first {MAX_ACTIVITY_EACH} acts and its last {} count.", MAX_ACTIVITY_EACH / 2));
            }
            for id in ids {
                if wanted.len() >= MAX_ACTIVITY {
                    self.gap(format!("Only {MAX_ACTIVITY} actions of these processes are examined."));
                    break;
                }
                wanted.insert(id, i);
            }
        }
        let ids: Vec<String> = wanted.keys().cloned().collect();
        let mut out: BTreeMap<String, (BTreeSet<String>, Vec<String>)> = BTreeMap::new();
        // Program, machine and meaning, with the files and the events.
        let mut touched: BTreeMap<(String, String, &str, bool), (BTreeSet<String>, Vec<String>)> = BTreeMap::new();
        for e in self.events(&ids)? {
            let i = wanted[&e.id];
            if e.starts_process() {
                continue;
            }
            match (e.class_uid, e.activity.as_deref()) {
                (CLASS_PROCESS, Some("terminate")) => {
                    if self.vouched(&e) {
                        self.case.processes[i].end = Some(e.time);
                    }
                    continue;
                }
                (CLASS_NETWORK, a) => {
                    self.case.processes[i].connections += 1;
                    let to = remote(&e).filter(|_| !matches!(a, Some("accept" | "listen")));
                    if let Some((ip, port)) = to.filter(|(ip, _)| !is_external_ip(ip)) {
                        let p = &self.case.processes[i];
                        self.inside.push(route::Inside { program: base_name(&p.image).into(), host: p.host.clone(), ip, port: port.trim_start_matches(" port ").into(), time: e.time, event: e.id.clone() });
                    }
                    if let Some((ip, port)) = remote(&e).filter(|(ip, _)| is_external_ip(ip)) {
                        if !matches!(a, Some("accept" | "listen")) {
                            let name = base_name(&self.case.processes[i].image).to_string();
                            let f = out.entry(format!("{ip}{port}")).or_default();
                            f.0.insert(name);
                            f.1.push(e.id.clone());
                        }
                    }
                }
                (CLASS_FILE | 201002, _) => {
                    self.case.processes[i].files += 1;
                    let path = file(&e).unwrap_or_default();
                    let p = &self.case.processes[i];
                    let (name, host, tool) = (base_name(&p.image).to_string(), p.host.clone(), (is_tool(&p.image) || is_agent(&p.image)) && !e.own_view());
                    if is_scratch(&path) {
                        continue;
                    }
                    let sure = self.vouched(&e);
                    if sure && matches!(e.activity.as_deref(), Some("delete" | "rename")) {
                        self.taken_away(&host, &path, e.time);
                    }
                    // Editors write a new file and give it the old one's name.
                    if let Some(from) = get_str(&e.fields, "SourceFilename").filter(|f| sure && !f.is_empty()) {
                        self.taken_away(&host, &from, e.time);
                    }
                    if let Some(why) = stays(&path) {
                        // Files that hold more than the attacker's part are for people to clean.
                        // Nor is updating the agent an attack on the machine it protects.
                        if !tool && !is_own_service(&path) && !matches!(e.activity.as_deref(), Some("delete" | "rename")) && why == "which makes programs start by themselves" {
                            self.case.leads.push(Lead::File { host: host.clone(), path: path.clone(), by: name.clone(), event: e.id.clone(), time: e.time, gone: false, shared: is_shared(&path) });
                        }
                        let t = touched.entry((name, host, why, tool)).or_default();
                        t.0.insert(path);
                        t.1.push(e.id.clone());
                    } else if get_str(&e.fields, "Mode").and_then(|m| u32::from_str_radix(&m, 8).ok()).is_some_and(|m| m & 0o6000 != 0) {
                        self.finding(Level::High, format!("{name} set {path} on {host} to run with the rights of its owner, whoever starts it."), vec![e.id.clone()], Some(format!("host:{host} \"{path}\"")), &[("host", &host)]);
                    }
                }
                (CLASS_PROCESS, Some("became_root")) => {
                    let p = self.case.processes[i].clone();
                    self.case.leads.push(Lead::Root { host: p.host.clone(), event: e.id.clone() });
                    self.finding(Level::High, format!("{} on {} gained root rights without a program meant for that.", base_name(&p.image), p.host), vec![e.id.clone()], None, &[("host", &p.host)]);
                }
                (CLASS_PROCESS, Some("trace")) => {
                    let p = self.case.processes[i].clone();
                    self.finding(Level::High, format!("{} on {} took control of another process.", base_name(&p.image), p.host), vec![e.id.clone()], None, &[("host", &p.host)]);
                }
                _ => {}
            }
            self.moment(&e, None);
        }
        for ((name, host, why, tool), (files, ids)) in touched {
            let level = if tool { Level::Low } else if why == NAMES { Level::Medium } else { Level::High };
            let n = files.len();
            let list: Vec<String> = files.into_iter().take(4).collect();
            let more = if n > 4 { format!(" and {} more", n - 4) } else { String::new() };
            let search = (n == 1).then(|| format!("host:{host} \"{}\"", list[0])).unwrap_or(format!("host:{host} {name}"));
            self.finding(level, format!("{name} changed {}{more} on {host}, {why}.", list.join(", ")), ids.into_iter().take(5).collect(), Some(search), &[("host", &host)]);
        }
        let mut odd: BTreeMap<(String, String), (Level, &str, Vec<String>)> = BTreeMap::new();
        for p in self.case.processes.iter().filter(|p| p.start >= self.case.from) {
            if let Some((level, what)) = odd_place(&p.image) {
                let o = odd.entry((p.image.clone(), p.host.clone())).or_insert((level, what, vec![]));
                o.0 = o.0.max(if p.connections > 0 { Level::High } else { level });
                o.2.push(p.event.clone());
            }
        }
        if odd.len() > 10 {
            self.finding(Level::High, format!("{} different programs ran from places where anyone can write. The first ten follow.", odd.len()), vec![], None, &[]);
        }
        for ((image, host), (level, what, ids)) in odd.into_iter().take(10) {
            self.finding(level, format!("{image} on {host} {what}."), ids.into_iter().take(5).collect(), Some(format!("host:{host} \"{image}\"")), &[("host", &host)]);
        }
        let more = out.len().saturating_sub(5);
        for (to, (names, ids)) in out.into_iter().take(5) {
            let names: Vec<String> = names.into_iter().collect();
            let ip = to.split(' ').next().unwrap_or("").to_string();
            self.finding(Level::Medium, format!("{} connected out to {to}.", names.join(" and ")), ids.into_iter().take(3).collect(), Some(format!("ip:{ip}")), &[("ip", &ip)]);
        }
        if more > 0 {
            self.finding(Level::Low, format!("These programs also connected to {more} other outside addresses."), vec![], None, &[]);
        }
        Ok(())
    }

    /// A file that is no longer there needs no cleaning up.
    fn taken_away(&mut self, on: &str, what: &str, at: i64) {
        for l in &mut self.case.leads {
            if let Lead::File { host, path, time, gone, .. } = l {
                *gone |= host == on && path == what && *time <= at;
            }
        }
    }

    fn depth(&self, mut i: usize) -> usize {
        let mut n = 0;
        while let Some(p) = self.case.processes[i].parent.filter(|_| n < MAX_ANCESTORS) {
            i = p;
            n += 1;
        }
        n
    }

    /// Who signed in to these machines, and what happened just before.
    fn logins(&mut self, hosts: &[String], ips: &[String]) -> Result<()> {
        for h in hosts {
            let failed: Vec<(Option<String>, i64, i64, i64)> = self.c
                .prepare_cached(
                    "SELECT src_ip,COUNT(*),MIN(time),MAX(time) FROM (SELECT src_ip,time FROM events WHERE tid=?1 AND host=?2 AND class_uid=3002 AND time BETWEEN ?3 AND ?4 AND outcome='failure' LIMIT 20000)
                     GROUP BY src_ip ORDER BY 2 DESC LIMIT 20")?
                .query_map(params![self.tid, h, self.case.from, self.case.to], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (ip, n, a, b) in &failed {
                let from = ip.as_ref().map(|i| format!(" from {i}")).unwrap_or_default();
                self.case.timeline.push(Moment { time: *a, until: *b, count: *n, host: h.clone(), kind: "login", text: format!("Failed sign-ins{from}"), level: None, event: None });
            }
            let args = vec![Sql::from(self.tid), h.clone().into(), self.case.from.into(), self.case.to.into()];
            let ok = self.events(&self.ids("SELECT block,idx FROM events WHERE tid=?1 AND host=?2 AND class_uid=3002 AND time BETWEEN ?3 AND ?4 AND outcome='success' ORDER BY time DESC LIMIT 200", args)?)?;
            if ok.len() >= 200 {
                self.gap(format!("There were more than 200 sign-ins to {h}. Only the last ones are examined."));
            }
            self.came_from(h, &ok, hosts);
            let mut told = BTreeSet::new();
            for e in &ok {
                self.moment(e, None);
                let (Some(ip), Some(user)) = (&e.src_ip, &e.user) else { continue };
                let tries = failed.iter().find(|f| f.0.as_ref() == Some(ip) && f.2 <= e.time).map_or(0, |f| f.1);
                if !told.insert((ip.clone(), user.clone())) || (tries < 5 && !is_external_ip(ip) && !ips.contains(ip)) {
                    continue;
                }
                let search = Some(format!("host:{h} ip:{ip}"));
                if tries >= 5 || ips.contains(ip) {
                    self.case.leads.push(Lead::SignIn { host: h.clone(), user: user.clone(), ip: ip.clone(), forced: tries >= 5, event: e.id.clone() });
                }
                if is_external_ip(ip) {
                    self.hop(e, ip, h, format!("{} signed in{}", base_user(user), if tries >= 5 { " after guessing" } else { "" }));
                }
                if tries >= 5 {
                    self.finding(Level::High, format!("{user} signed in to {h} from {ip} after {tries} failed attempts from that address."), vec![e.id.clone()], search, &[("user", user), ("host", h), ("ip", ip)]);
                } else {
                    let what = if is_external_ip(ip) { "an outside address" } else { "an address in this incident" };
                    self.finding(Level::Medium, format!("{user} signed in to {h} from {ip}, {what}."), vec![e.id.clone()], search, &[("user", user), ("host", h), ("ip", ip)]);
                }
            }
        }
        Ok(())
    }

    /// Accounts, services, scheduled programs, software and wiped logs.
    fn changes(&mut self, hosts: &[String]) -> Result<()> {
        for h in hosts {
            let args = vec![Sql::from(self.tid), h.clone().into(), self.case.from.into(), self.case.to.into()];
            let which = "SELECT block,idx,time FROM events WHERE tid=?1 AND host=?2 AND time BETWEEN ?3 AND ?4 AND (class_uid IN (1005,1006,1008,3001,3006,5019) OR (class_uid=1001 AND pid IS NULL)) ORDER BY time";
            let ids = self.ids(&format!("SELECT block,idx FROM (SELECT * FROM ({which} LIMIT {MAX_CHANGES}) UNION SELECT * FROM ({which} DESC LIMIT {MAX_CHANGES}/2)) ORDER BY time"), args)?;
            if ids.len() as i64 > MAX_CHANGES {
                self.gap(format!("More changed on {h} than is examined here. Only the first {MAX_CHANGES} changes and the last {} count.", MAX_CHANGES / 2));
            }
            let events = self.events(&ids)?;
            // One change often arrives twice: as a file or a line in a log, and as what it means.
            let means: Vec<(String, String)> = events.iter().filter(|e| e.source == "nabasiem-endpoint").filter_map(|e| Some((e.activity.clone()?, get_str(&e.fields, if e.class_uid == 5019 { "Name" } else { "Group" })?.to_lowercase()))).collect();
            let told_better = |e: &Event, a: &str| match a {
                "added" | "changed" => file(e).is_some_and(|p| {
                    let p = p.to_lowercase();
                    means.iter().any(|(k, n)| k.starts_with("autorun_") && (*n == p || n.strip_prefix("task ").is_some_and(|t| p.ends_with(&format!(r"\tasks\{t}")))))
                }),
                "add_to_group" if e.source != "nabasiem-endpoint" => means.iter().any(|(k, n)| k == "add_to_group" && *n == group(e).to_lowercase()),
                _ => false,
            };
            // Management tools, restored backups and image updates change many start-up entries at
            // one moment. An intruder adds a few. What starts something odd still counts by itself.
            let ordinary = |e: &Event| {
                let get = |k: &str| get_str(&e.fields, k).unwrap_or_default();
                matches!(e.activity.as_deref(), Some("autorun_added" | "autorun_changed")) && odd_start(&get("Value")).is_none() && known_programs(&get("Value")) && get("PackageUpdate") != "true" && !get("Value").ends_with("(disabled)") && !only_when(&get("PreviousValue"), &get("Value"))
            };
            let mut at_once: HashMap<i64, usize> = HashMap::new();
            events.iter().filter(|e| ordinary(e)).for_each(|e| *at_once.entry(e.time).or_default() += 1);
            let in_bulk = |e: &Event| ordinary(e) && at_once.get(&e.time).is_some_and(|n| *n >= BULK);
            if let Some(first) = events.iter().find(|e| in_bulk(e)) {
                let names: Vec<String> = events.iter().filter(|e| in_bulk(e)).filter_map(|e| get_str(&e.fields, "Name")).collect();
                let list = names.iter().take(30).map(String::as_str).collect::<Vec<_>>().join(", ");
                let more = if names.len() > 30 { format!(" and {} more", names.len() - 30) } else { String::new() };
                self.finding(Level::Medium, format!("{} things that start by themselves changed on {h} at one moment, and all of them start programs that belong to the system. That looks like an update or a management tool, so no steps are proposed for them. Check that you know each: {list}{more}", names.len()), vec![first.id.clone()], Some(format!("host:{h} activity:autorun_changed")), &[("host", h)]);
            }
            for e in &events {
                let a = or(&e.activity).to_string();
                let seen_by_scan = matches!(a.as_str(), "added" | "changed" | "removed");
                // Files changed by a process in the tree are covered already.
                if e.class_uid == CLASS_FILE && !seen_by_scan {
                    continue;
                }
                let text = describe(e).1;
                let part = |k: &str| get_str(&e.fields, k).unwrap_or_default();
                // Installing software adds services, accounts and files all the time.
                let by_update = get_str(&e.fields, "PackageUpdate").as_deref() == Some("true");
                let level = match a.as_str() {
                    _ if told_better(e, &a) => Level::Informational,
                    "autorun_added" | "autorun_changed" if part("Value").ends_with("(disabled)") || only_when(&part("PreviousValue"), &part("Value")) => Level::Informational,
                    "add_to_group" => group_level(&e.source, &part("TargetSid"), &group(e)),
                    "removed" => Level::Low,
                    "autorun_added" | "autorun_changed" if in_bulk(e) => Level::Informational,
                    "autorun_added" | "autorun_changed" | "create_user" if by_update => Level::Low,
                    "autorun_added" | "autorun_changed" if odd_start(&part("Value")).is_none() => Level::Medium,
                    "create_user" => Level::Medium,
                    "clear_log" | "log_emptied" | "log_deleted" | "autorun_added" | "autorun_changed" | "install_service" | "create_task" | "audit_stopped" => Level::High,
                    "history_emptied" | "history_shortened" | "history_removed" | "history_linked" => Level::Medium,
                    "environment" if part("Variable").starts_with("HIST") || matches!(part("ChangeableBy").as_str(), "anyone" | "user") => Level::Medium,
                    // Only programs on the machine itself can reach it there.
                    "port_opened" if part("SourceIp").starts_with("127.") || part("SourceIp") == "::1" => Level::Informational,
                    "agent_silent" | "agent_stopped" | "load_module" | "module_added" | "port_opened" | "change_user" | "reset_password" => Level::Medium,
                    _ if get_str(&e.fields, "FromTemplate").as_deref() == Some("true") => Level::Low,
                    _ if seen_by_scan && file(e).is_some_and(|p| stays(&p).is_some()) => Level::High,
                    _ => Level::Informational,
                };
                let sure = self.vouched(e);
                match a.as_str() {
                    // Switched off counts as gone.
                    "autorun_removed" | "delete_user" | "removed" if !sure => {}
                    "autorun_removed" | "autorun_changed" | "autorun_added" if sure && (a == "autorun_removed" || part("Value").ends_with("(disabled)")) => {
                        for l in &mut self.case.leads {
                            if let Lead::Autorun { host, name, gone, .. } = l {
                                *gone |= host == h && *name == part("Name");
                            }
                        }
                    }
                    "autorun_added" | "autorun_changed" if !only_when(&part("PreviousValue"), &part("Value")) && !by_update && !in_bulk(e) && !is_own_service(&part("Name")) =>
                        self.case.leads.push(Lead::Autorun { host: h.clone(), name: part("Name"), value: part("Value"), was: part("PreviousValue"), event: e.id.clone(), gone: false }),
                    "delete_user" => self.case.leads.retain(|l| !matches!(l, Lead::Account { host, user, .. } if host == h && base_user(user).eq_ignore_ascii_case(base_user(&part("TargetUserName"))))),
                    "removed" => self.taken_away(h, &file(e).unwrap_or_default(), e.time),
                    "create_user" if !part("TargetUserName").is_empty() => self.case.leads.push(Lead::Account { host: h.clone(), user: part("TargetUserName"), event: e.id.clone() }),
                    _ => {}
                }
                if level > Level::Informational && self.case.findings.len() < 60 && !self.case.findings.iter().any(|f| f.text.starts_with(&text)) {
                    let place = if text.to_lowercase().contains(h.as_str()) { String::new() } else { format!(" (on {h})") };
                    self.finding(level, format!("{}{place}", text.trim_end_matches('.')), vec![e.id.clone()], Some(format!("host:{h} activity:{a}")), &[("host", h), ("user", or(&e.user))]);
                }
                self.moment(e, None);
            }
            // Speaks for a harmless explanation, so whoever judges this has to hear it.
            let added: Vec<&Event> = events.iter().filter(|e| matches!(e.activity.as_deref(), Some("package_added" | "package_changed"))).collect();
            if !added.is_empty() {
                let names = added.iter().take(5).filter_map(|e| get_str(&e.fields, "Name")).collect::<Vec<_>>().join(", ");
                let more = if added.len() > 5 { format!(" and {} more", added.len() - 5) } else { String::new() };
                self.finding(Level::Low, format!("Software was installed or updated on {h} during this time: {names}{more}. That can add services, accounts and files"), added.iter().take(3).map(|e| e.id.clone()).collect(), Some(format!("host:{h} activity:package_added")), &[("host", h)]);
            }
        }
        Ok(())
    }

    /// Accounts that are well known elsewhere, but show up on a machine for the first time.
    /// Stolen passwords look like this, although nothing about the sign-in itself is wrong.
    fn strangers(&mut self, hosts: &[String], entities: &[Entity]) -> Result<()> {
        let mut names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for full in entities.iter().filter(|e| e.kind == "user").map(|e| &e.value).chain(self.case.processes.iter().map(|p| &p.user)).map(|u| u.to_lowercase()) {
            let short = base_user(&full).to_string();
            if !short.is_empty() && (names.len() < 20 || names.contains_key(&short)) {
                names.entry(short.clone()).or_default().extend([short, full]);
            }
        }
        // The sign-in comes shortly before the first alert.
        let (began, long_ago) = (self.case.from - HOUR, self.case.from - ENOUGH_HISTORY);
        for (name, forms) in names {
            let places: Vec<(String, i64)> = self.c
                .prepare_cached("SELECT host,MIN(first) FROM sightings WHERE tid=?1 AND kind='user' AND value IN (SELECT value FROM json_each(?2)) GROUP BY host LIMIT 1000")?
                .query_map(params![self.tid, serde_json::to_string(&forms)?], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let known = places.iter().filter(|(h, first)| !hosts.contains(h) && *first < long_ago).count();
            // Whoever looks after many machines comes to a new one every day.
            if known == 0 || places.len() > 20 {
                continue;
            }
            for (host, _) in places.iter().filter(|(h, first)| hosts.contains(h) && *first >= began).take(5) {
                let old: bool = self.c.prepare_cached("SELECT EXISTS(SELECT 1 FROM events WHERE tid=?1 AND host=?2 AND time<?3)")?.query_row(params![self.tid, host, long_ago], |r| r.get(0))?;
                if old {
                    let text = format!("The account {name} was never seen on {host} before this incident, but is known from {known} other machine(s).");
                    self.finding(Level::Medium, text, vec![], Some(format!("host:{host} user:\"{name}\"")), &[("host", host), ("user", &name)]);
                }
            }
        }
        Ok(())
    }

    /// Where else the same things were seen, and how unusual they are here.
    fn spread(&mut self, hosts: &[String], ips: &[String], entities: &[Entity], starts: &[usize]) -> Result<()> {
        let oldest: i64 = self.c.query_row("SELECT COALESCE(MIN(received),0) FROM blocks", [], |r| r.get(0))?;
        let judged = oldest > 0 && self.case.from - oldest > ENOUGH_HISTORY;
        let mut ask: Vec<(String, String, String, bool)> = Vec::new();
        for e in entities.iter().filter(|e| matches!(e.kind.as_str(), "user" | "hash" | "domain")).take(20) {
            // Local accounts carry their machine in the name.
            if !e.value.contains('@') || e.kind != "user" {
                ask.push((e.kind.clone(), e.value.clone(), e.value.clone(), false));
            }
        }
        for p in self.case.processes.iter().filter(|p| !p.image.is_empty()) {
            let v = p.image.to_lowercase();
            if !ask.iter().any(|a| a.0 == "program" && a.1 == v) && ask.len() < 80 {
                ask.push(("program".into(), v, p.event.clone(), true));
            }
        }
        for (kind, value, event, program) in ask {
            let (n, first, hours, mine): (i64, Option<i64>, Option<i64>, i64) = self.c
                .prepare_cached("SELECT COUNT(*),MIN(first),SUM(hours),COALESCE(SUM(host IN (SELECT value FROM json_each(?4))),0) FROM (SELECT * FROM sightings WHERE tid=?1 AND kind=?2 AND value=?3 LIMIT 5000)")?
                .query_row(params![self.tid, kind, value, serde_json::to_string(hosts)?], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            let Some(first) = first else { continue };
            self.case.seen.push(Seen { kind: kind.clone(), value: value.clone(), first, hosts: n, hours: hours.unwrap_or(0) });
            let search = |f: &str| Some(format!("{f}:\"{value}\""));
            if program && judged && first >= self.case.from && n <= 2 {
                self.finding(Level::Medium, format!("The program {value} was never seen before this incident."), vec![event], search("process"), &[]);
            } else if !program && n > mine && n <= 50 && kind != "user" {
                self.finding(Level::Medium, format!("The {} {value} was also seen on {} other machine(s).", if kind == "hash" { "file with fingerprint" } else { "domain" }, n - mine), vec![], search(&kind), &[(&kind, &value)]);
            }
        }
        self.strangers(hosts, entities)?;
        // Unusual programs of the incident that also ran elsewhere. Copies change their name, not their fingerprint.
        let odd: BTreeSet<String> = self.case.processes.iter().filter(|p| p.start >= self.case.from && odd_place(&p.image).is_some()).filter_map(|p| p.hash.as_ref().map(|h| h.to_lowercase())).collect();
        for hash in odd.into_iter().take(20) {
            let others: Vec<String> = self.c
                .prepare_cached("SELECT host FROM sightings WHERE tid=?1 AND kind='hash' AND value=?2 AND host NOT IN (SELECT value FROM json_each(?3)) ORDER BY host LIMIT 50")?
                .query_map(params![self.tid, hash, serde_json::to_string(hosts)?], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            if !others.is_empty() {
                let list = others.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                let names: Vec<(&str, &str)> = others.iter().take(5).map(|h| ("host", h.as_str())).collect();
                self.finding(Level::High, format!("A program of this incident also ran on {} other machine(s): {list}.", others.len()), vec![], Some(format!("hash:{hash}")), &names);
                self.case.leads.extend(others.iter().map(|h| Lead::Elsewhere { host: h.clone(), hash: hash.clone() }));
            }
        }
        if !judged {
            self.gap("There is too little history yet to say which programs are unusual here.".into());
        }

        // Outside addresses that also touched other machines.
        for ip in ips.iter().filter(|i| is_external_ip(i)) {
            let mut others: BTreeMap<String, bool> = BTreeMap::new();
            for col in ["src_ip", "dst_ip"] {
                let mut st = self.c.prepare_cached(&format!(
                    "SELECT host,MAX(class_uid=3002 AND outcome='success') FROM (SELECT host,class_uid,outcome FROM events WHERE tid=?1 AND {col}=?2 AND time BETWEEN ?3 AND ?4 LIMIT 20000) WHERE host IS NOT NULL GROUP BY host LIMIT 50"))?;
                for r in st.query_map(params![self.tid, ip, self.case.from - DAY, self.case.to + DAY], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))? {
                    let (h, signed_in) = r?;
                    if !hosts.contains(&h) {
                        *others.entry(h).or_default() |= signed_in;
                    }
                }
            }
            if !others.is_empty() {
                let into: Vec<&String> = others.iter().filter(|x| *x.1).map(|x| x.0).collect();
                let list = others.keys().take(5).cloned().collect::<Vec<_>>().join(", ");
                let names: Vec<(&str, &str)> = others.keys().take(5).map(|h| ("host", h.as_str())).chain([("ip", ip.as_str())]).collect();
                let (level, extra) = if into.is_empty() { (Level::Medium, String::new()) } else { (Level::High, format!(" It signed in to {}.", into.iter().take(5).map(|s| s.as_str()).collect::<Vec<_>>().join(", "))) };
                self.finding(level, format!("{ip} also contacted {} other machine(s): {list}.{extra}", others.len()), vec![], Some(format!("ip:{ip}")), &names);
            }
        }

        // From an affected machine to the next one. Its addresses come from the inventory.
        for h in hosts {
            let data: Option<String> = self.c.prepare_cached("SELECT data FROM inventory WHERE tid=?1 AND host=?2 AND part='network'")?.query_row(params![self.tid, h], |r| r.get(0)).optional()?;
            let list: Vec<String> = data.and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok())
                .and_then(|v| Some(v["addresses"].as_array()?.iter().filter_map(|a| a.as_str().map(String::from)).collect())).unwrap_or_default();
            let since = starts.iter().map(|i| self.case.processes[*i].start).min().unwrap_or(self.case.from + HOUR);
            for ip in list.iter().filter(|i| !i.starts_with("127.") && *i != "::1").take(10) {
                let args = vec![Sql::from(self.tid), ip.clone().into(), since.into(), (self.case.to + DAY).into(), h.clone().into()];
                let ids = self.ids("SELECT block,idx FROM events WHERE tid=?1 AND src_ip=?2 AND time BETWEEN ?3 AND ?4 AND class_uid=3002 AND outcome='success' AND host<>?5 ORDER BY time LIMIT 20", args)?;
                let mut told = BTreeSet::new();
                for e in self.events(&ids)? {
                    let (to, user) = (or(&e.host).to_lowercase(), or(&e.user).to_string());
                    if told.insert((to.clone(), user.clone())) {
                        self.hop(&e, h, &to, format!("{} signed in", base_user(&user)));
                        self.case.leads.push(Lead::Moved { from: h.clone(), to: to.clone(), user: base_user(&user).to_string(), event: e.id.clone() });
                        self.finding(Level::High, format!("After this began, {} signed in from {h} to {to}.", base_user(&user)), vec![e.id.clone()], Some(format!("host:{to} ip:{ip}")), &[("host", h), ("host", &to), ("user", &user)]);
                        self.moment(&e, None);
                    }
                }
            }
        }
        Ok(())
    }

    /// An honest account of what was not being watched.
    fn blind_spots(&mut self, hosts: &[String]) -> Result<()> {
        for h in hosts {
            let has = |class: &str| -> Result<bool> {
                Ok(self.c.prepare_cached(&format!("SELECT EXISTS(SELECT 1 FROM events WHERE tid=?1 AND host=?2 AND time BETWEEN ?3 AND ?4 AND class_uid={class})"))?
                    .query_row(params![self.tid, h, self.case.from, self.case.to], |r| r.get(0))?)
            };
            let (network, logins) = (has("4001")?, has("3002")?);
            let mut missing = Vec::new();
            if !has("1007")? {
                missing.push("which programs ran");
            }
            if !network {
                missing.push("its connections");
            }
            if !logins {
                missing.push("sign-ins");
            }
            if !missing.is_empty() {
                self.gap(format!("Nothing was recorded on {h} about {}.", missing.join(" or ")));
            }
            let quiet: Option<i64> = self.c
                .prepare_cached("SELECT last_seen FROM agents WHERE tenant=?1 AND host=?2 COLLATE NOCASE AND state<>'ok' AND last_seen<?3 ORDER BY last_seen DESC LIMIT 1")?
                .query_row(params![self.tenant, h, self.case.to], |r| r.get(0)).optional()?;
            if quiet.is_some() {
                self.gap(format!("The agent on {h} stopped reporting during this time or before it."));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_alone_makes_no_system_tool() {
        for real in ["/usr/sbin/useradd", "/usr/bin/dpkg", "/bin/passwd", r"C:\Windows\System32\msiexec.exe"] {
            assert!(is_tool(real), "{real}");
        }
        for fake in ["/tmp/useradd", "useradd", "/usr/bin/../../tmp/dpkg", "/home/a/usr/bin/dpkg", r"C:\Users\a\msiexec.exe", r"D:\Windows\System32\msiexec.exe", "/usr/bin/bash"] {
            assert!(!is_tool(fake), "{fake}");
        }
    }

    #[test]
    fn files_that_matter_are_known_on_both_systems() {
        for p in ["/etc/cron.d/x", "/home/a/.bashrc", r"C:\Windows\System32\Tasks\evil", r"C:\Users\a\Documents\PowerShell\Microsoft.PowerShell_profile.ps1"] {
            assert_eq!(stays(p), Some("which makes programs start by themselves"), "{p}");
        }
        for p in ["/etc/sudoers.d/m", "/usr/lib/x86_64-linux-gnu/security/pam_unix.so", r"C:\ProgramData\ssh\administrators_authorized_keys"] {
            assert_eq!(stays(p), Some("which decides who can sign in"), "{p}");
        }
        assert_eq!((stays("/etc/hosts"), stays(r"C:\Windows\System32\drivers\etc\hosts"), stays("/etc/motd")), (Some(NAMES), Some(NAMES), None));
        assert!(is_scratch("/etc/passwd-") && is_scratch("/etc/shadow.1234") && !is_scratch("/etc/passwd"));
    }
}
