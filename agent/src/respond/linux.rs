//! The measures on Linux. Tools of the system are started by their full path, with
//! fixed options; only checked names and addresses are passed to them.
use super::files::{self, Kept};
use super::{Hole, Order, Wall};
use crate::sys;
use crate::watch::facts;
use crate::watch::linux::{boot_ms, is_kernel, read_program, running, Users};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub fn has_every_right() -> bool {
    // SAFETY: has no conditions.
    unsafe { libc::geteuid() == 0 }
}
fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
}
/// Runs a tool with something to read. Returns what it said when it worked.
fn run(name: &str, args: &[&str], input: &str) -> Result<String> {
    let path = tool(name).with_context(|| format!("'{name}' is not installed on this machine"))?;
    let out = sys::output(Command::new(&path).args(args).env("LC_ALL", "C"), input).with_context(|| format!("running {}", path.display()))?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        bail!("{name} refused: {}", said.trim().lines().take(3).collect::<Vec<_>>().join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
fn works(name: &str, args: &[&str]) -> bool {
    run(name, args, "").is_ok()
}

// ---- Programs

struct Alive {
    ppid: u32,
    start: i64,
    image: String,
    cmdline: String,
    kernel: bool,
    uid: u32,
}
fn alive(pid: u32, boot: i64) -> Option<Alive> {
    let p = read_program(pid, &mut Users::default(), boot, None)?;
    let uid = fs::metadata(format!("/proc/{pid}")).ok()?.uid();
    Some(Alive { uid, ppid: p.ppid, start: p.start, kernel: is_kernel(pid), image: p.image, cmdline: p.cmdline })
}

/// The process the order means.
fn target(o: &Order) -> Result<(u32, Alive)> {
    let pid = o.args["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).context("the order names no process")?;
    let p = alive(pid, boot_ms()).with_context(|| format!("process {pid} has ended already"))?;
    o.means(pid, &p.image, p.start)?;
    Ok((pid, p))
}
/// Its number, and when it really started.
#[cfg(feature = "dfir")]
pub fn program(o: &Order) -> Result<(u32, i64)> {
    target(o).map(|(pid, p)| (pid, p.start))
}

/// Units of installed software that nobody should switch off from afar, by how they begin.
const KEEP_RUNNING: [&str; 17] = ["systemd-", "dbus", "NetworkManager", "network", "netplan", "wpa_supplicant", "ssh", "getty", "serial-getty", "polkit", "firewalld", "nftables", "iptables", "auditd", "rsyslog", "chrony", "nabasiem"];

/// Why a file must not be taken away, even though no package lists it. Many files that a
/// machine cannot do without are written on the spot, such as /etc/passwd.
pub fn needed(p: &Path, known: bool) -> Option<&'static str> {
    let under = |all: &[&str]| all.iter().any(|d| p.starts_with(d));
    // Where intruders put what is to start by itself.
    if under(&["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/systemd/system", "/etc/systemd/user", "/etc/init.d", "/etc/profile.d",
        "/etc/update-motd.d", "/etc/udev/rules.d", "/etc/ld.so.preload", "/etc/ld.so.conf.d", "/etc/modules-load.d", "/etc/xdg/autostart", "/etc/local.d", "/etc/sudoers.d"]) {
        return None;
    }
    if under(&["/etc", "/boot", "/efi", "/var/lib/dpkg", "/var/lib/rpm", "/var/lib/pacman", "/lib/apk", "/usr/lib/sysimage"]) {
        return Some("this machine may need it to start or to let people sign in");
    }
    (!known && under(&["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"]) && !under(&["/usr/local"])).then_some("it lies among the programs of the system, and the order does not name its fingerprint")
}

/// What nobody should stop from afar: without these the machine itself stops. Only the
/// system's own count. Anybody can give a program such a name.
const VITAL: [&str; 9] = ["systemd", "init", "openrc-init", "systemd-journald", "systemd-udevd", "systemd-logind", "dbus-daemon", "dbus-broker", "dbus-broker-launch"];

fn check_target(pid: u32, p: &Alive) -> Result<()> {
    let name = p.image.rsplit('/').next().unwrap_or("");
    ensure!(!p.kernel, "process {pid} is part of the kernel");
    ensure!(pid != 1 && !(p.uid < 1000 && VITAL.contains(&name) && sys::out_of_reach(Path::new(&p.image))), "{} keeps this machine running", p.image);
    let mut me = std::process::id();
    while me > 1 {
        ensure!(me != pid, "the agent itself runs below process {pid}");
        me = alive(me, 0).map_or(0, |p| p.ppid);
    }
    Ok(())
}

pub fn process(o: &Order) -> Result<String> {
    let (pid, p) = target(o)?;
    check_target(pid, &p)?;
    Ok(p.image)
}

/// The program of a process, readable even when its file was deleted.
#[cfg(feature = "dfir")]
pub fn program_file(o: &Order) -> Result<(File, String)> {
    let (pid, p) = target(o)?;
    let f = sys::within(crate::watch::linux::PATIENCE, &format!("the program of process {pid}"), move || sys::open_log(Path::new(&format!("/proc/{pid}/exe")), true));
    Ok((f.with_context(|| format!("opening the program of process {pid}"))?, p.image))
}

/// Refers to one process for good, unlike its number. None before Linux 5.3.
fn handle(pid: u32) -> Option<OwnedFd> {
    // SAFETY: makes a new descriptor that nobody else owns.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0);
        (fd >= 0).then(|| OwnedFd::from_raw_fd(fd as i32))
    }
}
fn signal(pid: u32, fd: Option<&OwnedFd>, sig: i32) -> std::io::Result<()> {
    // SAFETY: signals one process, by descriptor where there is one.
    let r = unsafe {
        match fd {
            Some(f) => libc::syscall(libc::SYS_pidfd_send_signal, f.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0),
            None => libc::kill(pid as libc::pid_t, sig) as libc::c_long,
        }
    };
    if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn service_of(pid: u32) -> Option<String> {
    let text = sys::head(format!("/proc/{pid}/cgroup"), 64 << 10).ok().map(|b| String::from_utf8_lossy(&b).into_owned())?;
    text.lines().find_map(|l| l.rsplit('/').next().filter(|n| n.ends_with(".service") && !n.starts_with("user@")).map(String::from))
}

/// Freezes a process and everything it started, then ends them all. Killing one
/// after the other would leave the rest time to start new ones.
pub fn stop(o: &Order) -> Result<String> {
    let boot = boot_ms();
    let (pid, _) = target(o)?;
    let root = handle(pid);
    // Looked up again now that the handle exists: from here on it cannot be another one.
    let (_, p) = target(o)?;
    check_target(pid, &p)?;
    let service = service_of(pid);
    let began = sys::now_ms();
    signal(pid, root.as_ref(), libc::SIGSTOP).with_context(|| format!("stopping process {pid}"))?;
    let mut tree: HashMap<u32, Option<OwnedFd>> = HashMap::from([(pid, root)]);
    let me = std::process::id();
    for _ in 0..10 {
        let parents: Vec<(u32, u32)> = running().into_iter().filter(|q| !tree.contains_key(q)).filter_map(|q| Some((q, alive(q, boot)?.ppid))).collect();
        let fresh: Vec<u32> = parents.iter().filter(|(q, up)| *q != me && tree.contains_key(up)).map(|x| x.0).collect();
        if fresh.is_empty() {
            break;
        }
        for q in fresh {
            let h = handle(q);
            if signal(q, h.as_ref(), libc::SIGSTOP).is_ok() {
                tree.insert(q, h);
            }
        }
    }
    for (q, h) in &tree {
        let _ = signal(*q, h.as_ref(), libc::SIGKILL);
    }
    let until = Instant::now() + Duration::from_secs(5);
    let zombie = |q: u32| sys::head(format!("/proc/{q}/stat"), 4096).ok().and_then(|s| Some(String::from_utf8_lossy(&s).rsplit_once(')')?.1.trim_start().starts_with(['Z', 'X']))).unwrap_or(true);
    while !tree.keys().all(|q| zombie(*q)) {
        ensure!(Instant::now() < until, "process {pid} does not end. It may be waiting for a disk or a network drive");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut text = format!("{} was stopped", p.image);
    if tree.len() > 1 {
        let _ = write!(text, ", with {} program(s) it had started", tree.len() - 1);
    }
    // Services come back by themselves. Whoever approved this should know.
    std::thread::sleep(Duration::from_millis(1500));
    if let Some(q) = running().into_iter().find(|q| !tree.contains_key(q) && alive(*q, boot).is_some_and(|a| a.start >= began - 100 && a.image == p.image && a.cmdline == p.cmdline)) {
        let _ = write!(text, ". The same program runs again as process {q}");
    }
    if let Some(s) = service {
        let _ = write!(text, ". It belonged to {s}, which may start it again");
    }
    Ok(text)
}

// ---- Addresses

pub fn own_addresses() -> Vec<IpAddr> {
    facts::addresses().into_iter().map(|a| a.1).collect()
}

const HERE: &str = "nabasiem";
const CHAINS: [(&str, &str); 3] = [("INPUT", "NABASIEM_IN"), ("OUTPUT", "NABASIEM_OUT"), ("FORWARD", "NABASIEM_FWD")];

pub fn wall_works() -> Result<()> {
    if tool("nft").is_some() {
        return run("nft", &["-c", "-f", "-"], &format!("add table inet {HERE}\n")).map(|_| ());
    }
    ensure!(tool("iptables-restore").is_some(), "neither 'nft' nor 'iptables' is installed on this machine. Install the package 'nftables'");
    run("iptables", &["-w", "5", "-S", "INPUT"], "").map(|_| ())
}

/// The whole table as text. The kernel takes it at once or not at all.
fn nft(w: &Wall) -> String {
    // Adding first makes the deletion work when there is no table yet.
    let mut s = format!("add table inet {HERE}\ndelete table inet {HERE}\n");
    if w.is_empty() {
        return s;
    }
    let family = |ip: &IpAddr| if ip.is_ipv4() { "ip" } else { "ip6" };
    for (hook, side) in [("input", "saddr"), ("output", "daddr"), ("forward", "")] {
        let _ = write!(s, "table inet {HERE} {{\n chain {hook} {{\n  type filter hook {hook} priority -300; policy accept;\n");
        if hook != "forward" {
            let _ = writeln!(s, "  {} \"lo\" accept", if hook == "input" { "iif" } else { "oif" });
        }
        if let Some((_, servers)) = &w.alone {
            if hook != "forward" {
                let port = if hook == "input" { "sport" } else { "dport" };
                match (w.hole, hook) {
                    (Some(Hole::Ask(a, p)), "input") => { let _ = writeln!(s, "  {} saddr {} udp sport {} udp dport {p} accept", family(&a.ip()), a.ip(), a.port()); }
                    (Some(Hole::Ask(a, p)), _) => { let _ = writeln!(s, "  {} daddr {} udp sport {p} udp dport {} accept", family(&a.ip()), a.ip(), a.port()); }
                    // Only answers come in, no new connections.
                    (Some(Hole::Try(a)), "input") => { let _ = writeln!(s, "  {} saddr {} tcp sport {} tcp flags & (syn | ack) != syn accept", family(&a.ip()), a.ip(), a.port()); }
                    (Some(Hole::Try(a)), _) => { let _ = writeln!(s, "  meta skuid 0 {} daddr {} tcp dport {} accept", family(&a.ip()), a.ip(), a.port()); }
                    (None, _) => {}
                }
                for a in servers {
                    let ip = a.ip().to_canonical();
                    let _ = writeln!(s, "  {} {side} {ip} tcp {port} {} accept", family(&ip), a.port());
                }
                // Keeps its own address, and finds its neighbours.
                let (from, to) = if hook == "input" { (67, 68) } else { (68, 67) };
                let (from6, to6) = if hook == "input" { (547, 546) } else { (546, 547) };
                let _ = writeln!(s, "  udp sport {from} udp dport {to} accept\n  udp sport {from6} udp dport {to6} accept");
                let _ = writeln!(s, "  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} accept");
                if hook == "input" {
                    let _ = writeln!(s, "  icmp type destination-unreachable accept\n  icmpv6 type packet-too-big accept");
                }
            }
            let _ = writeln!(s, "  drop");
        } else {
            for (_, ip) in &w.block {
                let ip = ip.to_canonical();
                for side in if side.is_empty() { vec!["saddr", "daddr"] } else { vec![side] } {
                    let _ = writeln!(s, "  {} {side} {ip} drop", family(&ip));
                }
            }
        }
        s.push_str(" }\n}\n");
    }
    s
}

/// The same for systems without nft. One text for each version of the protocol.
fn iptables(w: &Wall, six: bool) -> String {
    let mut s = String::from("*filter\n");
    CHAINS.iter().for_each(|(_, c)| { let _ = writeln!(s, ":{c} - [0:0]"); });
    let mut add = |c: usize, rule: String| { let _ = writeln!(s, "-A {} {rule}", CHAINS[c].1); };
    if !w.is_empty() {
        add(0, "-i lo -j ACCEPT".into());
        add(1, "-o lo -j ACCEPT".into());
    }
    if let Some((_, servers)) = &w.alone {
        for a in servers.iter().filter(|a| a.ip().to_canonical().is_ipv6() == six) {
            let ip = a.ip().to_canonical();
            add(0, format!("-s {ip} -p tcp --sport {} -j ACCEPT", a.port()));
            add(1, format!("-d {ip} -p tcp --dport {} -j ACCEPT", a.port()));
        }
        match w.hole {
            Some(Hole::Ask(a, p)) if a.is_ipv6() == six => {
                add(0, format!("-s {} -p udp --sport {} --dport {p} -j ACCEPT", a.ip(), a.port()));
                add(1, format!("-d {} -p udp --sport {p} --dport {} -j ACCEPT", a.ip(), a.port()));
            }
            Some(Hole::Try(a)) if a.is_ipv6() == six => {
                add(0, format!("-s {} -p tcp --sport {} ! --syn -j ACCEPT", a.ip(), a.port()));
                add(1, format!("-d {} -p tcp --dport {} -m owner --uid-owner 0 -j ACCEPT", a.ip(), a.port()));
            }
            _ => {}
        }
        let (server, client, icmp) = if six { (547, 546, "ipv6-icmp") } else { (67, 68, "icmp --icmp-type destination-unreachable") };
        add(0, format!("-p udp --sport {server} --dport {client} -j ACCEPT"));
        add(1, format!("-p udp --sport {client} --dport {server} -j ACCEPT"));
        add(0, format!("-p {icmp} -j ACCEPT"));
        if six {
            for t in [133, 135, 136] {
                add(1, format!("-p ipv6-icmp --icmpv6-type {t} -j ACCEPT"));
            }
        }
        (0..3).for_each(|c| add(c, "-j DROP".into()));
    } else {
        for ip in w.block.iter().map(|b| b.1.to_canonical()).filter(|i| i.is_ipv6() == six) {
            add(0, format!("-s {ip} -j DROP"));
            add(1, format!("-d {ip} -j DROP"));
            add(2, format!("-s {ip} -j DROP"));
            add(2, format!("-d {ip} -j DROP"));
        }
    }
    s + "COMMIT\n"
}

pub fn set_wall(w: &Wall) -> Result<()> {
    let r = write_wall(w);
    *MADE.lock().unwrap_or_else(|p| p.into_inner()) = if r.is_ok() && !w.is_empty() { in_kernel() } else { None };
    r
}
fn write_wall(w: &Wall) -> Result<()> {
    if tool("nft").is_none() {
        return write_tables(w);
    }
    run("nft", &["-f", "-"], &nft(w))?;
    // From before nft was installed. Left there, they would block for ever.
    if tool("iptables").is_some() && works("iptables", &["-w", "5", "-S", CHAINS[0].1]) {
        write_tables(&Wall::default())?;
    }
    Ok(())
}
/// Repeats something until it fails, which is when nothing is left to do.
fn while_works(name: &str, args: &[&str]) {
    for _ in 0..20 {
        if !works(name, args) {
            break;
        }
    }
}
/// Where our chain is called, looking from the `from`th rule on.
fn place_of(name: &str, table: &str, chain: &str, from: usize) -> Option<usize> {
    let rules = run(name, &["-w", "5", "-S", table], "").ok()?;
    let ours = format!("-A {table} -j {chain}");
    rules.lines().filter(|l| l.starts_with("-A")).enumerate().map(|(i, l)| (i + 1, l)).find(|(i, l)| *i >= from && l.trim() == ours).map(|x| x.0)
}
fn is_first(name: &str, table: &str, chain: &str) -> bool {
    place_of(name, table, chain, 1) == Some(1)
}
fn write_tables(w: &Wall) -> Result<()> {
    for (name, six) in [("iptables", false), ("ip6tables", true)] {
        // A machine without version 6 has no such tables either.
        if six && (!Path::new("/proc/net/if_inet6").exists() || !works(name, &["-w", "5", "-S", "INPUT"])) {
            continue;
        }
        if !w.is_empty() {
            run(&format!("{name}-restore"), &["--noflush"], &iptables(w, six))?;
        }
        for (from, chain) in CHAINS {
            let leave = || while_works(name, &["-w", "5", "-D", from, "-j", chain]);
            if !w.is_empty() && !is_first(name, from, chain) {
                // A rule before ours that lets everything through would make ours worthless.
                run(name, &["-w", "5", "-I", from, "1", "-j", chain], "")?;
                let mut n = 2;
                while let Some(at) = place_of(name, from, chain, n) {
                    run(name, &["-w", "5", "-D", from, &at.to_string()], "")?;
                    n = at;
                }
            } else if w.is_empty() {
                leave();
                let _ = run(name, &["-w", "5", "-F", chain], "");
                let _ = run(name, &["-w", "5", "-X", chain], "");
            }
        }
    }
    Ok(())
}

/// Our rules as the kernel tells them.
fn in_kernel() -> Option<String> {
    if tool("nft").is_some() {
        return run("nft", &["list", "table", "inet", HERE], "").ok();
    }
    let mut all = String::new();
    for name in ["iptables", "ip6tables"] {
        for (from, chain) in CHAINS {
            // Six may be missing. Then it is missing the next time, too.
            let there = is_first(name, from, chain);
            let rules = run(name, &["-w", "5", "-S", chain], "").unwrap_or_default();
            if name == "iptables" && !there {
                return None;
            }
            let _ = write!(all, "{name} {there} {rules}");
        }
    }
    Some(all)
}
/// How they looked right after they were made. Empty after a start, so they are made again.
static MADE: Mutex<Option<String>> = Mutex::new(None);

/// Whether every rule is still there. An empty table would look fine by its name.
pub fn wall_stands(_: &Wall) -> bool {
    let made = MADE.lock().unwrap_or_else(|p| p.into_inner()).clone();
    made.is_some() && made == in_kernel()
}

// ---- Accounts

fn account(name: &str) -> Result<u32> {
    let plain = !name.is_empty() && name.len() <= 64 && !name.starts_with('-') && name.chars().all(|c| c.is_alphanumeric() || "._-@$".contains(c));
    ensure!(plain, "'{name}' is not a usable account name");
    // One odd byte in the real name of any user must not get in the way.
    let passwd = sys::read_text("/etc/passwd", 64 << 20);
    let uid = passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7 && f[0] == name).then(|| f[2].parse().ok())?
    });
    uid.with_context(|| format!("{name} is not an account of this machine. If it comes from a directory, disable it there"))
}

pub fn user(name: &str) -> Result<Value> {
    let uid = account(name)?;
    ensure!(uid != 0, "{name} has root rights by its number. Disabling it can lock everybody out");
    // SAFETY: has no conditions.
    ensure!(uid != unsafe { libc::getuid() }, "the agent runs as {name}");
    ensure!(tool("usermod").is_some(), "'usermod' is not installed on this machine");
    let shadow = sys::read_text("/etc/shadow", 64 << 20);
    let f: Vec<&str> = shadow.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name && f.len() >= 8).with_context(|| format!("{name} has no entry in /etc/shadow"))?;
    Ok(json!({"uid": uid, "locked": f[1].starts_with('!'), "expire": f[7]}))
}

/// Numbers that this account may use inside of its containers.
fn numbers_of(name: &str, uid: u32) -> Vec<std::ops::Range<u32>> {
    let mut all: Vec<std::ops::Range<u32>> = std::iter::once(uid..uid + 1).collect();
    for l in sys::read_text("/etc/subuid", 8 << 20).lines() {
        let f: Vec<&str> = l.split(':').collect();
        if let (true, Some(from), Some(n)) = (f.first().is_some_and(|n| *n == name || *n == uid.to_string()), f.get(1).and_then(|x| x.parse::<u32>().ok()), f.get(2).and_then(|x| x.parse::<u32>().ok())) {
            // Never the system's own numbers, whatever stands in the file.
            if from >= 1000 {
                all.push(from..from.saturating_add(n));
            }
        }
    }
    all
}

/// Ends all that runs for an account. Programs that start others faster than they can be
/// listed only end when the kernel ends them all at once.
fn end_all_of(uid: u32) -> Result<()> {
    use std::os::unix::process::CommandExt;
    // SAFETY: has no conditions.
    ensure!(uid != 0 && uid != unsafe { libc::getuid() }, "the programs of this account keep the machine or the agent running");
    // Its sessions, with whatever runs in them under other rights, such as a shell from sudo.
    let slice = format!("/user.slice/user-{uid}.slice");
    let mine = sys::read_text("/proc/self/cgroup", 64 << 10);
    if !mine.contains(&slice) {
        let _ = fs::write(format!("/sys/fs/cgroup{slice}/cgroup.kill"), "1");
    }
    let mut c = Command::new("/");
    c.uid(uid);
    // SAFETY: only makes one call, which is allowed after a fork. It runs once the account was
    // changed. If that fails, so does the start, and this is never reached.
    unsafe {
        c.pre_exec(move || {
            if libc::getuid() == uid && libc::geteuid() == uid {
                libc::kill(-1, libc::SIGKILL);
            }
            Err(std::io::ErrorKind::Interrupted.into())
        });
    }
    let _ = c.spawn();
    Ok(())
}

pub fn disable_user(name: &str) -> Result<String> {
    let uid = account(name)?;
    // The lock stops passwords. The past date also stops keys.
    run("usermod", &["--lock", "--expiredate", "1", name], "")?;
    let numbers = numbers_of(name, uid);
    let of_it = |p: &u32| *p != std::process::id() && fs::metadata(format!("/proc/{p}")).is_ok_and(|m| numbers.iter().any(|r| r.contains(&m.uid())));
    let before = running().iter().filter(|p| of_it(p)).count();
    for _ in 0..5 {
        end_all_of(uid)?;
        for p in running().into_iter().filter(&of_it) {
            let h = handle(p);
            // Looked at again, now that the number cannot go to another program.
            if of_it(&p) {
                let _ = signal(p, h.as_ref(), libc::SIGKILL);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        if !running().iter().any(of_it) {
            break;
        }
    }
    let zombie = |p: u32| sys::head(format!("/proc/{p}/stat"), 4096).is_ok_and(|s| String::from_utf8_lossy(&s).rsplit_once(')').is_some_and(|x| x.1.trim_start().starts_with(['Z', 'X'])));
    // Whatever it started with other rights, for example with sudo.
    let from_it = |p: &u32| *p != std::process::id() && sys::read_text(format!("/proc/{p}/loginuid"), 64).trim() == uid.to_string();
    let rest: Vec<u32> = running().into_iter().filter(|p| (of_it(p) || from_it(p)) && !zombie(*p)).collect();
    let mut said = format!("{name} can no longer sign in");
    if before > 0 {
        let _ = write!(said, ", and {before} program(s) of this account were ended");
    }
    if !rest.is_empty() {
        let few: Vec<String> = rest.iter().take(5).map(|p| format!("{} ({p})", alive(*p, 0).map_or("?".into(), |a| a.image))).collect();
        let _ = write!(said, ". But {} program(s) that it started still run, perhaps with other rights: {}. Look at them", rest.len(), few.join(", "));
    }
    if !facts::administrators().into_iter().any(|a| !a.starts_with(&format!("{name} (")) && !a.ends_with("(uid 0)")) {
        said.push_str(". No administrator is left on this machine besides root");
    }
    Ok(said)
}

/// Whether nothing is left of the password in this line of /etc/shadow but the lock.
fn only_locked(line: &str, name: &str) -> bool {
    line.strip_prefix(name).and_then(|l| l.strip_prefix(':')).is_some_and(|l| l.split(':').next() == Some("!"))
}

pub fn enable_user(name: &str, undo: &Value) -> Result<String> {
    let uid = account(name)?;
    ensure!(undo["uid"].as_u64().is_none_or(|u| u == uid as u64), "{name} is another account now. The one that was disabled had the number {}", undo["uid"]);
    let expire = undo["expire"].as_str().unwrap_or("");
    // Given as days since 1970, as in the file. Empty = never.
    run("usermod", &["--expiredate", expire, name], "")?;
    if undo["locked"] != true {
        if let Err(e) = run("usermod", &["--unlock", name], "") {
            // It had no password at all. The system does not bring that back, and nor should we.
            ensure!(sys::read_text("/etc/shadow", 64 << 20).lines().any(|l| only_locked(l, name)), e);
            return Ok(format!("{name} can sign in again, but not with a password: it had none before, and the system does not unlock such an account. Set one with 'passwd {name}' if it needs one"));
        }
    }
    Ok(format!("{name} can sign in again"))
}

// ---- What starts by itself

fn unit(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let dir = path.parent()?;
    let of_system = ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system", "/run/systemd/system"].iter().any(|d| dir.starts_with(d));
    let kind = [".service", ".timer", ".socket", ".path"].iter().any(|k| name.ends_with(k));
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || "._-@:\\".contains(c)) && !name.starts_with('-');
    (of_system && kind && plain).then(|| name.to_string())
}

/// The name of a service, on a system with OpenRC.
fn openrc(path: &Path) -> Option<&str> {
    let name = path.strip_prefix("/etc/init.d").ok()?.to_str()?;
    let plain = !name.is_empty() && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    (plain && Path::new("/sbin/openrc-run").exists()).then_some(name)
}

/// Lines that are in `now` but were not in `was`.
fn added<'a>(now: &'a str, was: &str) -> Vec<&'a str> {
    let old: HashSet<&str> = was.lines().map(str::trim).collect();
    now.lines().map(str::trim).filter(|l| !l.is_empty() && !old.contains(l)).collect()
}

/// `value` is what the server saw there, and `was` what it had been before.
pub fn autorun(vault: &Path, name: &str, value: &str, was: &str, max: u64) -> Result<Value> {
    let all = facts::autoruns();
    let now = all.get(name).and_then(Value::as_str).with_context(|| format!("{name} no longer starts anything by itself"))?;
    ensure!(value.is_empty() || crate::feed::cut(now, 4000) == value, "{name} was changed since. It now says: {}", crate::feed::cut(now, 300));
    if let Some((path, hash)) = name.split_once(" key ") {
        let path = Path::new(path);
        let line = sys::read_text(path, 8 << 20).lines().map(str::trim).find(|l| facts::short_hash(l) == hash).context("that key is no longer there")?.to_string();
        let kept = files::keep(vault, path, None, max, false)?;
        return Ok(json!({"kept": kept, "lines": [line]}));
    }
    let path = Path::new(name);
    if let Some(u) = unit(path) {
        let on = run("systemctl", &["is-enabled", &u], "").is_ok_and(|s| s.trim() == "enabled");
        let active = works("systemctl", &["is-active", "--quiet", &u]);
        if belongs_to(&fs::canonicalize(path).unwrap_or(path.into())).is_some() {
            ensure!(!KEEP_RUNNING.iter().any(|k| u.starts_with(k)), "{u} keeps this machine running, reachable or watched. Look at it by hand");
            return Ok(json!({"unit": u, "enabled": on, "active": active}));
        }
        return Ok(json!({"unit": u, "enabled": on, "active": active, "kept": files::keep(vault, path, None, max, true)?}));
    }
    if let Some(n) = openrc(path) {
        let levels: Vec<String> = glob::glob("/etc/runlevels/*").into_iter().flatten().flatten().filter(|l| l.join(n).symlink_metadata().is_ok()).filter_map(|l| Some(l.file_name()?.to_str()?.to_string())).collect();
        let active = works("rc-service", &[n, "status"]);
        ensure!(belongs_to(path).is_none(), "{name} belongs to installed software. Look at it by hand");
        return Ok(json!({"openrc": n, "levels": levels, "active": active, "kept": files::keep(vault, path, None, max, true)?}));
    }
    if !was.is_empty() {
        // It was there before. Only what was added goes.
        let lines = added(value, was);
        let text = sys::read_text(path, 8 << 20);
        ensure!(!lines.is_empty() && !value.starts_with("content ") && value.len() < 3900 && lines.iter().all(|l| text.lines().any(|t| t.trim() == *l)),
            "{name} existed before and was changed. Compare it with a backup, because the agent cannot tell which part is new");
        return Ok(json!({"kept": files::keep(vault, path, None, max, false)?, "lines": lines}));
    }
    Ok(json!({"kept": files::keep(vault, path, None, max, true)?}))
}

/// Makes sure that nothing of a unit runs any more, and says so if it does. A unit can forbid
/// being stopped, or take for ever to stop. Its programs cannot forbid being killed.
fn end_unit(u: &str, pause: Duration, ctl: &dyn Fn(&[&str]) -> Result<String>) -> String {
    let state = || ctl(&["show", "-p", "ActiveState", u]).map(|s| s.trim().trim_start_matches("ActiveState=").to_string());
    for round in 0..12 {
        match state().as_deref() {
            Ok("inactive" | "failed") => return format!("{u} was stopped and no longer starts by itself"),
            Err(e) => return format!("{u} no longer starts by itself, but whether it still runs could not be found out: {e:#}"),
            Ok(_) if round % 4 == 0 => {
                let _ = ctl(&["kill", "--signal=SIGKILL", u]);
                let _ = ctl(&["stop", "--no-block", u]);
            }
            Ok(_) => {}
        }
        std::thread::sleep(pause);
    }
    format!("{u} no longer starts by itself, BUT IT STILL RUNS and could not be stopped. Stop its programs, or restart the machine")
}

pub fn disable_autorun(name: &str, undo: &Value) -> Result<String> {
    let kept: Option<Kept> = serde_json::from_value(undo["kept"].clone()).ok();
    if let Some(u) = undo["unit"].as_str() {
        let _ = run("systemctl", &["disable", "--now", u], "");
        match &kept {
            Some(k) => files::remove(k)?,
            None => drop(run("systemctl", &["mask", "--now", u], "")?),
        }
        run("systemctl", &["daemon-reload"], "")?;
        return Ok(end_unit(u, Duration::from_millis(500), &|a| run("systemctl", a, "")));
    }
    let k = kept.context("nothing was kept")?;
    if let Some(n) = undo["openrc"].as_str() {
        // While its script is still there, or its supervisor starts it again and again.
        let _ = run("rc-service", &[n, "stop"], "");
        let runs = works("rc-service", &[n, "status"]);
        for l in undo["levels"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let _ = run("rc-update", &["del", n, l], "");
        }
        files::remove(&k)?;
        return Ok(if runs { format!("{n} no longer starts by itself, BUT IT STILL RUNS and could not be stopped. Stop its programs, or restart the machine") } else { format!("{n} was stopped and no longer starts by itself") });
    }
    if let Some(lines) = undo["lines"].as_array() {
        let gone: Vec<&str> = lines.iter().filter_map(Value::as_str).collect();
        edit(&k, |l| !gone.contains(&l.trim()))?;
        return Ok(format!("{} line(s) were taken out of {}", gone.len(), k.path.display()));
    }
    files::remove(&k)?;
    Ok(format!("{name} no longer starts by itself. A copy is kept on the machine"))
}

pub fn enable_autorun(vault: &Path, name: &str, undo: &Value) -> Result<String> {
    let kept: Option<Kept> = serde_json::from_value(undo["kept"].clone()).ok();
    if let Some(lines) = undo["lines"].as_array() {
        let k = kept.context("nothing was kept")?;
        let add: Vec<&str> = lines.iter().filter_map(Value::as_str).collect();
        if fs::symlink_metadata(&k.path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            // Somebody took the rest away as well. Then only these lines come back.
            put(k.path.parent().context("no folder")?, k.path.file_name().context("no name")?, &k, &mut |f| {
                f.write_all(add.iter().map(|l| format!("{l}\n")).collect::<String>().as_bytes())?;
                f.sync_all()?;
                set_rights(f, &k)
            })?;
            relabel(&k.path);
            return Ok(format!("{} is back with {} line(s)", k.path.display(), add.len()));
        }
        let mut f = writable(&k, false)?;
        let text = String::from_utf8_lossy(&contents(&mut f, &k)?).into_owned();
        let missing: Vec<&&str> = add.iter().filter(|a| !text.lines().any(|l| l.trim() == **a)).collect();
        let start = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
        f.write_all((start.to_string() + &missing.iter().map(|l| format!("{l}\n")).collect::<String>()).as_bytes())?;
        return Ok(format!("{} line(s) are back in {}", missing.len(), k.path.display()));
    }
    match &kept {
        Some(k) => files::restore(vault, k)?,
        None => {
            let u = undo["unit"].as_str().context("nothing was kept")?;
            run("systemctl", &["unmask", u], "")?;
        }
    }
    if let Some(n) = undo["openrc"].as_str() {
        for l in undo["levels"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            run("rc-update", &["add", n, l], "")?;
        }
        if undo["active"] == true {
            run("rc-service", &[n, "start"], "")?;
        }
    }
    if let Some(u) = undo["unit"].as_str() {
        run("systemctl", &["daemon-reload"], "")?;
        if undo["enabled"] == true {
            run("systemctl", &["enable", u], "")?;
        }
        if undo["active"] == true {
            run("systemctl", &["start", u], "")?;
        }
    }
    Ok(format!("{name} starts by itself again"))
}

/// The file that was kept, opened for changes. Unless it has to be the `same`, a new one of the
/// same owner in the same place will do: 'crontab -e' and most editors replace a file.
fn writable(k: &Kept, same: bool) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    ensure!(sys::on_own_disk(&k.path), "{} lies on a file system that a user made", k.path.display());
    let f = fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(&k.path).with_context(|| format!("opening {}", k.path.display()))?;
    let m = f.metadata()?;
    ensure!(m.is_file() && m.nlink() == 1 && ((m.dev(), m.ino()) == k.id || !same && m.uid() == k.owner.0), "{} was replaced since", k.path.display());
    // A folder above it may be a link now.
    ensure!(fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))? == k.path, "{} leads somewhere else now", k.path.display());
    Ok(f)
}
/// All that is in a file of a user, who may have made it endless meanwhile.
fn contents(f: &mut File, k: &Kept) -> Result<Vec<u8>> {
    const MOST: u64 = 8 << 20;
    let mut b = Vec::new();
    f.take(MOST + 1).read_to_end(&mut b)?;
    ensure!(b.len() as u64 <= MOST, "{} has become too large to change it. Look at it by hand", k.path.display());
    Ok(b)
}
/// Changes a file in place, which keeps its owner, rights and labels.
fn edit(k: &Kept, stays: impl Fn(&str) -> bool) -> Result<()> {
    let mut f = writable(k, true)?;
    let b = contents(&mut f, k)?;
    let left: Vec<u8> = b.split_inclusive(|c| *c == b'\n').filter(|l| stays(&String::from_utf8_lossy(l))).flatten().copied().collect();
    f.rewind()?;
    f.write_all(&left)?;
    f.set_len(left.len() as u64)?;
    f.sync_all()?;
    Ok(())
}

// ---- Files

pub fn plain_name(p: &Path) -> Result<()> {
    ensure!(!["/proc", "/sys", "/dev"].iter().any(|d| p.starts_with(d)) || p.starts_with("/dev/shm"), "{} is not a file on a disk", p.display());
    Ok(())
}
pub fn same_path(a: &Path, b: &Path) -> bool {
    a == b
}

/// The same folder without links. Those of the system, such as /bin, are followed.
pub fn resolve(dir: &Path) -> Result<PathBuf> {
    Ok(sys::resolve(dir)?)
}

/// The installed software a file is part of.
pub fn belongs_to(path: &Path) -> Option<String> {
    let p = path.to_str()?;
    // Older packages name /bin where the file now lies in /usr/bin.
    for p in [p, p.strip_prefix("/usr").filter(|s| ["/bin/", "/sbin/", "/lib"].iter().any(|d| s.starts_with(d))).unwrap_or(p)] {
        let said = [("dpkg", &["-S", p][..]), ("rpm", &["-qf", "--qf", "%{NAME}\\n", p][..]), ("pacman", &["-Qqo", p][..]), ("apk", &["info", "-W", p][..])].into_iter()
            .filter(|(t, _)| tool(t).is_some()).find_map(|(t, a)| run(t, a, "").ok().filter(|s| t != "apk" || s.contains("owned by")));
        if let Some(s) = said {
            let line = s.lines().find(|l| !l.starts_with("diversion")).unwrap_or("").trim();
            let name = line.rsplit_once(" owned by ").map_or(line.split(": ").next().unwrap_or(line), |x| x.1);
            return Some(format!("the package {name}"));
        }
    }
    None
}

/// Those of many files that installed software brought. One question for all is much faster.
pub fn brought(files: &[PathBuf]) -> HashSet<PathBuf> {
    let mut found = HashSet::new();
    for part in files.chunks(500) {
        // Older packages name /bin where the file now lies in /usr/bin.
        let old = |p: &Path| p.strip_prefix("/usr").ok().filter(|p| ["bin", "sbin", "lib", "lib64"].iter().any(|d| p.starts_with(d))).map(|p| Path::new("/").join(p));
        if let Some(t) = tool("dpkg").filter(|_| Path::new("/var/lib/dpkg/status").is_file()) {
            // It names those it knows, and fails if there is one that it does not know.
            let Ok(o) = sys::output(Command::new(t).arg("-S").args(part).args(part.iter().filter_map(|p| old(p))).env("LC_ALL", "C"), "") else { continue };
            let known: HashSet<PathBuf> = String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.starts_with("diversion")).filter_map(|l| Some(l.rsplit_once(": ")?.1.into())).collect();
            found.extend(part.iter().filter(|p| known.contains(*p) || old(p).is_some_and(|o| known.contains(&o))).cloned());
        } else if let Some(t) = tool("rpm") {
            // One line for each file, in the same order.
            let Ok(o) = sys::output(Command::new(t).args(["-qf", "--qf", "+\\n"]).args(part).env("LC_ALL", "C"), "") else { continue };
            let said = String::from_utf8_lossy(&o.stdout).into_owned();
            let lines: Vec<&str> = said.lines().collect();
            if lines.len() == part.len() {
                found.extend(part.iter().zip(lines).filter(|(_, l)| *l == "+").map(|(p, _)| p.clone()));
            } else {
                found.extend(part.iter().take(50).filter(|p| belongs_to(p).is_some()).cloned());
            }
        } else {
            found.extend(part.iter().take(50).filter(|p| belongs_to(p).is_some()).cloned());
        }
    }
    found
}

pub fn rights(_: &File) -> String {
    String::new()
}
pub fn set_rights(f: &File, k: &Kept) -> Result<()> {
    // SAFETY: the descriptor is open. The owner first, because changing it clears some rights.
    unsafe {
        ensure!(libc::fchown(f.as_raw_fd(), k.owner.0, k.owner.1) == 0, "giving the file back to its owner: {}", std::io::Error::last_os_error());
        ensure!(libc::fchmod(f.as_raw_fd(), k.mode as libc::mode_t) == 0, "setting its rights: {}", std::io::Error::last_os_error());
    }
    Ok(())
}
/// Puts something new into a folder that a user may own. The folder is held open and
/// everything happens inside of what is held. Whoever swaps it for a link to /etc
/// meanwhile gets nothing there.
pub fn put(dir: &Path, name: &OsStr, k: &Kept, fill: &mut dyn FnMut(&mut File) -> Result<()>) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if !dir.exists() {
        let near = dir.ancestors().find(|d| d.exists()).context("no folder")?;
        ensure!(sys::out_of_reach(near), "the folder {} is gone. Make it again first", dir.display());
        fs::create_dir_all(dir)?;
    }
    let d = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir).with_context(|| format!("opening {}", dir.display()))?;
    let here = PathBuf::from(format!("/proc/self/fd/{}", d.as_raw_fd()));
    ensure!(fs::read_link(&here)? == dir, "{} is a link now", dir.display());
    // Left there when the machine lost its power while something was put back.
    for f in fs::read_dir(&here)?.flatten().filter(|f| f.file_name().to_str().and_then(|n| n.strip_prefix('.')?.strip_suffix(".nabasiem")).is_some_and(|n| n.len() == 32)) {
        let _ = fs::remove_file(here.join(f.file_name()));
    }
    let at = here.join(name);
    let taken = || format!("there is another file at {} now", dir.join(name).display());
    ensure!(fs::symlink_metadata(&at).is_err(), taken());
    if let Some(to) = &k.link {
        std::os::unix::fs::symlink(to, &at)?;
        // It counts as part of the system if it belongs to root. Held open while its owner is
        // set, so that it is still the link that was just made.
        let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(&at)?;
        let m = f.metadata()?;
        // SAFETY: the descriptor is open. An empty name means what it refers to.
        let done = m.is_symlink() && m.uid() == unsafe { libc::geteuid() } && unsafe { libc::fchownat(f.as_raw_fd(), c"".as_ptr(), k.owner.0, k.owner.1, libc::AT_EMPTY_PATH) } == 0;
        ensure!(done, "the link is back, but still belongs to the agent: {}", std::io::Error::last_os_error());
    } else {
        // Written next to its place, so that it appears whole or not at all.
        let tmp = here.join(format!(".{}.nabasiem", sys::random_hex()?));
        let mut f = sys::private_file().create_new(true).open(&tmp)?;
        let r = fill(&mut f).and_then(|()| match fs::hard_link(&tmp, &at) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(taken()),
            // Some disks know no second names. There a file could be replaced, but only in this folder.
            Err(_) => Ok(fs::rename(&tmp, &at)?),
            Ok(()) => Ok(()),
        });
        let _ = fs::remove_file(&tmp);
        r?;
    }
    d.sync_all()?;
    Ok(())
}
/// SELinux decides by label who may use a file.
pub fn relabel(p: &Path) {
    if Path::new("/sys/fs/selinux/enforce").exists() {
        if let Some(p) = p.to_str() {
            let _ = run("restorecon", &["-F", p], "");
        }
    }
}

pub fn delete(k: &Kept) -> Result<()> {
    let (dir, name) = (k.path.parent().context("no folder")?, k.path.file_name().context("no name")?);
    let d = sys::open_log(dir, false)?;
    ensure!(fs::read_link(format!("/proc/self/fd/{}", d.as_raw_fd()))? == dir, "{} is a link now", dir.display());
    let name = std::ffi::CString::new(name.as_bytes())?;
    if k.link.is_none() {
        // "Immutable" is a common way to make a file hard to remove.
        let f = sys::open_log(&k.path, false)?;
        ensure!(sys::meta(&f)?.id == k.id, "{} was replaced a moment ago", k.path.display());
        let mut flags: libc::c_long = 0;
        // SAFETY: both calls read or write one number of ours.
        unsafe {
            if libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETFLAGS as _, &mut flags) == 0 && flags & 0x30 != 0 {
                flags &= !0x30;
                libc::ioctl(f.as_raw_fd(), libc::FS_IOC_SETFLAGS as _, &flags);
            }
        }
    }
    // SAFETY: the name ends in zero, and the folder is the one checked above.
    if unsafe { libc::unlinkat(d.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    d.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn wall(alone: bool) -> Wall {
        let server: Vec<SocketAddr> = vec!["192.0.2.1:7443".parse().unwrap(), "[2001:db8::1]:7443".parse().unwrap()];
        Wall { block: vec![(1, "203.0.113.9".parse().unwrap()), (2, "2001:db8::9".parse().unwrap())], alone: alone.then_some((3, server)), hole: None }
    }

    /// Asks the real tools whether they understand the rules. Needs no rights to change anything.
    #[test]
    fn rules_are_complete() {
        let t = nft(&wall(false));
        assert_eq!(t.matches("ip saddr 203.0.113.9 drop").count(), 2, "{t}");
        assert_eq!(t.matches("ip6 daddr 2001:db8::9 drop").count(), 2, "{t}");
        assert!(!t.contains("  drop\n"), "{t}");
        let t = nft(&wall(true));
        assert_eq!(t.matches("  drop\n").count(), 3, "{t}");
        assert!(t.contains("ip daddr 192.0.2.1 tcp dport 7443 accept") && t.contains("ip6 saddr 2001:db8::1 tcp sport 7443 accept"), "{t}");
        assert_eq!(nft(&Wall::default()).lines().count(), 2);
        let (four, six) = (iptables(&wall(true), false), iptables(&wall(true), true));
        assert!(four.contains("-A NABASIEM_OUT -d 192.0.2.1 -p tcp --dport 7443 -j ACCEPT") && !four.contains("2001:"), "{four}");
        assert!(six.contains("-A NABASIEM_OUT -d 2001:db8::1 -p tcp --dport 7443 -j ACCEPT") && !six.contains("192.0.2.1"), "{six}");
        assert_eq!(four.matches("-j DROP").count(), 3);
        assert_eq!(iptables(&wall(false), false).matches("203.0.113.9 -j DROP").count(), 4);
    }

    #[test]
    fn only_new_lines_go() {
        assert_eq!(added("a\nb\n c ", "a\nc"), ["b"]);
        assert!(unit(Path::new("/etc/systemd/system/x.service")).is_some() && unit(Path::new("/etc/systemd/system/a.wants/x.timer")).is_some());
        for no in ["/etc/cron.d/x.service", "/etc/systemd/system/x.conf", "/etc/systemd/system/--now.service", "/etc/systemd/system/a b.service"] {
            assert!(unit(Path::new(no)).is_none(), "{no}");
        }
    }

    #[test]
    fn only_programs_of_an_ordinary_account_are_ended() {
        // SAFETY: has no conditions.
        let me = unsafe { libc::getuid() };
        assert!(end_all_of(0).is_err() && end_all_of(me).is_err());
        assert!(numbers_of("nobody-of-this-name", 4_000_000).contains(&(4_000_000..4_000_001)));
    }

    /// The attacker writes the unit, and so decides what 'stop' does.
    #[test]
    fn a_unit_that_does_not_stop_is_not_called_stopped() {
        use std::cell::RefCell;
        let said = RefCell::new(Vec::new());
        // What it is after so many looks, and whether it dies when it is killed.
        let go = |states: &[&str], dies: bool| {
            let (looks, killed) = (RefCell::new(0), RefCell::new(false));
            said.borrow_mut().clear();
            end_unit("x.service", Duration::ZERO, &|a| {
                if a[0] != "show" {
                    said.borrow_mut().push(a[0].to_string());
                    *killed.borrow_mut() |= a[0] == "kill";
                    bail!("Operation refused, unit x.service may be requested by dependency only");
                }
                let n = looks.replace_with(|n| *n + 1);
                Ok(format!("ActiveState={}\n", if dies && *killed.borrow() { "failed" } else { states[n.min(states.len() - 1)] }))
            })
        };
        assert!(go(&["inactive"], false).contains("was stopped") && said.borrow().is_empty());
        assert!(go(&["active"], true).contains("was stopped") && *said.borrow() == ["kill", "stop"]);
        assert!(go(&["deactivating", "deactivating", "failed"], false).contains("was stopped"));
        // It starts again and again, or nothing can end it.
        for s in [&["active"][..], &["activating"]] {
            let t = go(s, false);
            assert!(t.contains("STILL RUNS") && !t.contains("was stopped") && said.borrow().iter().filter(|s| *s == "kill").count() == 3, "{t}");
        }
        let t = end_unit("x.service", Duration::ZERO, &|_| bail!("no bus"));
        assert!(t.contains("could not be found out") && !t.contains("was stopped"), "{t}");
    }

    #[test]
    fn an_account_without_a_password_is_told_from_one_that_kept_it() {
        assert!(only_locked("ann:!:20000:0:99999:7:::", "ann"));
        for l in ["ann:!$6$abc:20000::::::", "ann::20000::::::", "ann:*:1::::::", "joann:!:1::::::", "anna:!:1::::::", ""] {
            assert!(!only_locked(l, "ann"), "{l}");
        }
    }

    #[test]
    fn a_hole_is_as_small_as_it_can_be() {
        let ask = Wall { hole: Some(Hole::Ask("192.0.2.53:53".parse().unwrap(), 40_001)), ..wall(true) };
        let t = nft(&ask);
        assert!(t.contains("ip saddr 192.0.2.53 udp sport 53 udp dport 40001 accept") && t.contains("ip daddr 192.0.2.53 udp sport 40001 udp dport 53 accept"), "{t}");
        let to = Wall { hole: Some(Hole::Try("[2001:db8::7]:7443".parse().unwrap())), ..wall(true) };
        let t = nft(&to);
        assert!(t.contains("ip6 saddr 2001:db8::7 tcp sport 7443 tcp flags & (syn | ack) != syn accept") && t.contains("meta skuid 0 ip6 daddr 2001:db8::7 tcp dport 7443 accept"), "{t}");
        for w in [&ask, &to] {
            // One line more on each side, before the end that drops the rest.
            assert_eq!(nft(w).lines().count(), nft(&wall(true)).lines().count() + 2);
            assert_eq!(iptables(w, false).lines().count() + iptables(w, true).lines().count(), iptables(&wall(true), false).lines().count() + iptables(&wall(true), true).lines().count() + 2);
        }
        assert!(iptables(&to, true).contains("-A NABASIEM_OUT -d 2001:db8::7 -p tcp --dport 7443 -m owner --uid-owner 0 -j ACCEPT") && !iptables(&to, false).contains("owner"));
        assert_eq!(nft(&Wall { hole: Some(Hole::Try("192.0.2.7:1".parse().unwrap())), ..Default::default() }).lines().count(), 2, "nothing is cut off, so there is no wall to open");
    }

    #[test]
    fn a_name_alone_protects_no_program() {
        let p = |image: &str, uid| Alive { ppid: 1, start: 0, image: image.into(), cmdline: String::new(), kernel: false, uid };
        let init = ["/usr/lib/systemd/systemd-journald", "/lib/systemd/systemd-journald", "/usr/bin/dbus-daemon", "/sbin/init"].into_iter().find(|p| Path::new(p).is_file());
        if let Some(i) = init {
            assert!(check_target(4_000_000, &p(i, 0)).is_err());
            assert!(check_target(4_000_000, &p(i, 1000)).is_ok(), "that one belongs to a person");
        }
        assert!(check_target(4_000_000, &p("/tmp/systemd", 0)).is_ok());
    }
}
