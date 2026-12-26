//! Watches programs, connections and file changes on Linux. The kernel reports each
//! one as it happens (bpf/watch.bpf.c). Where that is not possible, /proc is read
//! every second instead, and the console says so.
use super::{hash::Hashes, shell, Ctx, Watched, Writer};
use crate::programs::{Net, Program, Programs};
use crate::sys;
use anyhow::{Context, Result};
use aya::maps::{HashMap as KernelMap, MapData, PerCpuArray, RingBuf};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/watch.o"));

/// Programs that install software. The files they replace show up as an update.
const INSTALLERS: [&str; 9] = ["/usr/bin/dpkg", "/usr/bin/rpm", "/usr/bin/dnf", "/usr/bin/dnf5", "/usr/bin/yum", "/usr/bin/zypper", "/usr/bin/pacman", "/sbin/apk", "/usr/lib/snapd/snapd"];

/// Names of users, read again when the file changes.
#[derive(Default)]
pub struct Users {
    names: HashMap<u32, String>,
    read: Option<(i64, u64)>,
}
impl Users {
    pub fn name(&mut self, uid: u32) -> String {
        if uid == u32::MAX {
            return String::new();
        }
        let now = sys::meta_at(Path::new("/etc/passwd"), true).ok().map(|m| (m.touched, m.len));
        if now != self.read || self.names.is_empty() {
            self.read = now;
            let text = sys::read_text("/etc/passwd", 64 << 20);
            self.names = text.lines().rev().filter_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                Some((f.nth(1)?.parse().ok()?, name.to_string()))
            }).collect();
        }
        self.names.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
    }
}

/// The moment the machine started, in ms since 1970.
pub fn boot_ms() -> i64 {
    sys::now_ms() - sys::up_ms()
}

/// Whether the path of a program means another file to it than to the rest of the machine.
/// Anyone may give a program a view of its own, in which /usr/bin/ls is whatever they like.
fn other_view(pid: u32, image: &str, container: &str) -> bool {
    if !container.is_empty() {
        // People may name their own control groups like those of containers.
        return sys::read_text(format!("/proc/{pid}/cgroup"), 64 << 10).contains("/user.slice/");
    }
    // This link leads to the very file. Gone already or not ours to see says nothing.
    let Ok(real) = sys::meta_at(Path::new(&format!("/proc/{pid}/exe")), true) else { return false };
    !real.gone && image.starts_with('/') && sys::meta_at(Path::new(image), true).ok().map(|m| m.id) != Some(real.id)
}

/// The number of the container a program runs in, from the names of its control groups.
fn container(pid: u32) -> String {
    let text = sys::read_text(format!("/proc/{pid}/cgroup"), 64 << 10);
    text.split(['/', '-', '.', ':', '\n']).find(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit())).map(|w| w[..12].to_string()).unwrap_or_default()
}

fn joined(args: &[u8]) -> String {
    // Some programs overwrite their arguments and leave a row of zeros.
    let end = args.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let args = &args[..end];
    let parts: Vec<_> = args.split(|b| *b == 0).map(|a| {
        let a = String::from_utf8_lossy(a);
        // Keeps the borders of arguments visible without changing simple commands.
        if a.is_empty() { "''".into() } else { a.into_owned() }
    }).collect();
    if args.is_empty() { String::new() } else { parts.join(" ") }
}

const MAX_ARGS: u64 = 64 << 10;

/// Reads a file of /proc that shows a piece of the memory of that program, or a list of it.
pub fn of_memory(file: PathBuf, max: u64) -> Vec<u8> {
    let pid: String = file.iter().filter_map(|p| p.to_str()).find(|p| p.starts_with(|c: char| c.is_ascii_digit())).unwrap_or("").into();
    sys::within(PATIENCE, &format!("the memory of process {pid}"), move || sys::head(file, max)).unwrap_or_default()
}
/// An honest program answers within microseconds, also on a machine that is very busy.
pub const PATIENCE: std::time::Duration = std::time::Duration::from_secs(3);

/// Whether these fields of /proc/N/stat, from the state on, are those of a part of the
/// kernel. Its name proves nothing, because every program can choose one.
fn of_kernel(f: &[&str]) -> bool {
    f.get(6).and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n & 0x0020_0000 != 0)
}
pub fn is_kernel(pid: u32) -> bool {
    let stat = sys::head(format!("/proc/{pid}/stat"), 4096).unwrap_or_default();
    String::from_utf8_lossy(&stat).rsplit_once(')').is_some_and(|(_, r)| of_kernel(&r.split_whitespace().collect::<Vec<_>>()))
}

/// What /proc says about a running program.
pub fn read_program(pid: u32, users: &mut Users, boot: i64, hashes: Option<&mut Hashes>) -> Option<Program> {
    let dir = PathBuf::from(format!("/proc/{pid}"));
    // The name in it can hold any bytes, chosen by the program.
    let stat = sys::head(dir.join("stat"), 4096).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    let (head, rest) = stat.rsplit_once(')')?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: i64 = f.get(19)?.parse().ok()?;
    // SAFETY: asks for one number.
    let per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1);
    // Its first thread may have ended while others go on. Then those still know the program.
    let known = |d: &Path| fs::read_link(d.join("exe")).ok();
    let kernel = of_kernel(&f);
    let task = if kernel || known(&dir).is_some() { None } else { fs::read_dir(dir.join("task")).into_iter().flatten().flatten().map(|t| t.path()).find(|t| known(t).is_some()) };
    let own = task.as_deref().unwrap_or(&dir);
    // A program can make its arguments look gigabytes long.
    let args = of_memory(own.join("cmdline"), MAX_ARGS);
    let cmdline = joined(&args);
    let name = head.split_once('(').map_or("", |x| x.1);
    let image = match known(own) {
        Some(p) => clean(&p.to_string_lossy()),
        // The kernel's own have no file, and those that ended are only waiting to be cleared away.
        None if kernel || matches!(f.first(), Some(&"Z" | &"X")) => format!("[{name}]"),
        // For others the right to look may be missing.
        None => cmdline.split(' ').next().filter(|a| a.starts_with('/')).unwrap_or(name.trim_start_matches('[')).to_string(),
    };
    let uid = fs::metadata(&dir).ok()?.uid();
    let login = sys::read_text(dir.join("loginuid"), 64).trim().parse().ok().unwrap_or(u32::MAX);
    let container = container(pid);
    let other_view = !kernel && other_view(pid, &image, &container);
    Some(Program {
        other_view,
        pid, ppid: f.get(1)?.parse().ok()?, start: boot + ticks * 1000 / per_second, cmdline,
        sha256: hashes.and_then(|h| h.of(&own.join("exe"))), image,
        user: if container.is_empty() { users.name(uid) } else { uid.to_string() },
        login: if login != uid { users.name(login) } else { String::new() },
        cwd: fs::read_link(own.join("cwd")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        container, ..Default::default()
    })
}

fn clean(path: &str) -> String {
    path.strip_suffix(" (deleted)").unwrap_or(path).to_string()
}

pub fn running() -> Vec<u32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

fn table(boot: i64) -> Programs {
    let mut users = Users::default();
    let mut hashes = Hashes::default();
    let mut t = Programs::new(Box::new(move |pid| read_program(pid, &mut users, boot, Some(&mut hashes))));
    let mut users = Users::default();
    for pid in running() {
        if let Some(p) = read_program(pid, &mut users, boot, None) {
            t.known(p);
        }
    }
    t.connect_parents();
    t
}

/// The parts that report to us from inside the kernel.
struct Kernel {
    all: aya::Ebpf,
    ring: RingBuf<MapData>,
    lost: u64,
}

impl Kernel {
    /// Loads everything it can. Returns what could not be attached.
    fn load(files: bool, net: bool) -> Result<(Self, Vec<String>)> {
        let mut all = aya::Ebpf::load(OBJECT)?;
        let mut failed = Vec::new();
        let types = aya::Btf::from_sys_fs().context("this kernel does not describe its data types (BTF)")?;
        // Name, kernel function, and what it is for. The first form that works is used.
        const PROGRAMS: [(&[&str], &str, u8); 14] = [
            (&["on_fork"], "sched_process_fork", 0), (&["on_exec"], "sched_process_exec", 0), (&["on_exit"], "sched_process_exit", 0), (&["on_module"], "module_load", 0),
            (&["on_trace_new", "on_trace_old"], "security_ptrace_access_check", 0), (&["on_creds_new", "on_creds_old"], "commit_creds", 0),
            (&["on_state"], "inet_sock_set_state", 1), (&["on_accept_four", "on_accept_two", "on_accept_old"], "inet_csk_accept", 1),
            (&["on_udp4_new", "on_udp4_old"], "udp_sendmsg", 1), (&["on_udp6_new", "on_udp6_old"], "udpv6_sendmsg", 1),
            (&["on_open_new", "on_open_old"], "security_file_open", 2), (&["on_rename_new", "on_rename_old"], "security_path_rename", 2),
            (&["on_unlink_new", "on_unlink_old"], "security_path_unlink", 2), (&["on_chmod_new", "on_chmod_old"], "security_path_chmod", 2),
        ];
        for (names, place, group) in PROGRAMS {
            if (group == 1 && !net) || (group == 2 && !files) {
                continue;
            }
            let mut why = None;
            for name in names {
                match attach(all.program_mut(name).context("missing program")?, place, &types) {
                    Ok(()) => {
                        why = None;
                        break;
                    }
                    // The reason of the preferred way tells more.
                    Err(e) => why = why.or(Some(e)),
                }
            }
            if let Some(e) = why {
                if matches!(place, "sched_process_fork" | "sched_process_exec" | "sched_process_exit") {
                    return Err(e.context(format!("the kernel refused {place}")));
                }
                failed.push(format!("{place} ({})", e.root_cause().to_string().lines().next().unwrap_or("")));
            }
        }
        let ring = RingBuf::try_from(all.take_map("events").context("missing map")?)?;
        Ok((Self { all, ring, lost: 0 }, failed))
    }

    fn lost(&mut self) -> u64 {
        let total = (|| {
            let m: PerCpuArray<_, u64> = PerCpuArray::try_from(self.all.map("lost")?).ok()?;
            Some(m.get(&0, 0).ok()?.iter().sum::<u64>())
        })().unwrap_or(self.lost);
        total - std::mem::replace(&mut self.lost, total).min(total)
    }

    /// Hands over numbers that were looked up elsewhere, because whoever empties the ring must
    /// not wait for a disk.
    fn watch(&mut self, w: &Watched) -> Result<()> {
        let mut m: KernelMap<_, u64, u32> = KernelMap::try_from(self.all.map_mut("watched").context("missing map")?)?;
        let all = w.numbers();
        let wanted: HashSet<u64> = all.iter().map(|n| n.0).collect();
        let old: Vec<u64> = m.keys().flatten().collect();
        for ino in old.iter().filter(|i| !wanted.contains(i)) {
            let _ = m.remove(ino);
        }
        // Those of users come last, for when there is no room for all.
        all.iter().try_for_each(|(ino, how)| m.insert(ino, how, 0)).map_err(Into::into)
    }
}

fn attach(p: &mut aya::programs::Program, place: &str, types: &aya::Btf) -> Result<()> {
    use aya::programs::Program as P;
    match p {
        P::RawTracePoint(p) => {
            p.load()?;
            p.attach(place)?;
        }
        P::FEntry(p) => {
            p.load(place, types)?;
            p.attach()?;
        }
        P::FExit(p) => {
            p.load(place, types)?;
            p.attach()?;
        }
        P::KProbe(p) => {
            p.load()?;
            p.attach(place, 0)?;
        }
        _ => anyhow::bail!("unexpected kind"),
    }
    Ok(())
}

/// Turns the names written by the kernel, innermost first, into a path.
fn path(names: &[u8]) -> String {
    let mut parts: Vec<_> = names.split(|b| *b == 0).filter(|p| !p.is_empty()).map(String::from_utf8_lossy).collect();
    match parts.len() {
        0 => return "/".into(),
        // Lives in memory only and is in no folder. Written as /proc/PID/exe says it.
        1 if parts[0].starts_with("memfd:") => return format!("/{}", parts[0]),
        _ => {}
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

struct Head {
    kind: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    time: i64,
    start: i64,
    a: u32,
    b: u32,
    c: u32,
}

fn address(family: u16, b: &[u8]) -> IpAddr {
    if family == 2 {
        return IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
    }
    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap())).to_canonical()
}

struct Reader<'a> {
    ctx: &'a Ctx,
    boot: i64,
    programs: Programs,
    users: Users,
    hashes: Hashes,
    /// A program that was started only to see whether the kernel reports it, and when.
    test: Option<(u32, Instant)>,
    tested: Option<Instant>,
    told: shell::Told,
}

/// Does nothing and ends at once.
const TEST: &str = "/usr/bin/true";
const TEST_EVERY: Duration = Duration::from_secs(300);
const TEST_TIME: Duration = Duration::from_secs(20);

impl Reader<'_> {
    /// Somebody with enough rights can take the parts out of the kernel that report to us.
    /// It would then look as if nothing happened on this machine.
    fn test(&mut self) {
        if let Some((_, at)) = self.test {
            if at.elapsed() > TEST_TIME {
                self.ctx.status.set("deaf", "The kernel no longer reports to the agent which programs start. Somebody may have switched that off. Restart the agent, and look at this machine");
                self.test = None;
            }
        } else if self.tested.is_none_or(|t| t.elapsed() > TEST_EVERY) && Path::new(TEST).is_file() {
            if self.tested.replace(Instant::now()).is_some() {
                // It was answered. Otherwise the time would have run out before.
                self.ctx.status.clear("deaf");
            }
            if let Ok(mut c) = std::process::Command::new(TEST).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() {
                self.test = Some((c.id(), Instant::now()));
                let _ = c.wait();
            }
        }
    }

    /// Reports the few variables that make a program load something, or a shell forget
    /// something. Children inherit them, so it is said once for each login of a user.
    fn environment(&mut self, pid: u32, now: i64, out: &mut Vec<String>) {
        if !self.ctx.monitor.programs {
            return;
        }
        // Shorter than elsewhere, because this happens for every program and others wait meanwhile.
        let env = sys::within(Duration::from_millis(500), &format!("the environment of process {pid}"), move || sys::head(format!("/proc/{pid}/environ"), shell::MOST_ENVIRONMENT));
        let mut all = shell::telling(&env.unwrap_or_default());
        let Some(p) = self.programs.get(pid).filter(|_| !all.is_empty()) else { return };
        let (user, cwd, container) = (p.user.clone(), PathBuf::from(&p.cwd), p.container.clone());
        if shell::is_secure(&of_memory(format!("/proc/{pid}/auxv").into(), 4096)) {
            all.retain(|(name, _)| !name.starts_with("LD_") && !name.ends_with("ENV"));
        }
        let login = sys::read_text(format!("/proc/{pid}/sessionid"), 64);
        for (name, value) in all {
            if !self.told.news(&user, (&login, &container, name, &value), now) {
                continue;
            }
            let (places, inside) = (shell::places(name, &value, &cwd), !container.is_empty());
            let by = if places.is_empty() { "" } else { sys::within(PATIENCE, &format!("a file that process {pid} loads"), move || Ok(shell::changeable(&places, inside))).unwrap_or("user") };
            // Many programs bring libraries of their own.
            if name == "LD_LIBRARY_PATH" && by != "anyone" {
                continue;
            }
            let v = self.programs.act("environment", pid, now, out);
            out.push(shell::describe(v, name, &value, by).line());
        }
    }

    fn event(&mut self, b: &[u8], out: &mut Vec<String>) {
        const HEAD: usize = 48;
        if b.len() < HEAD {
            return;
        }
        let u = |i: usize| u32::from_ne_bytes(b[i..i + 4].try_into().unwrap());
        let ms = |i: usize| self.boot + (u64::from_ne_bytes(b[i..i + 8].try_into().unwrap()) / 1_000_000) as i64;
        let s = |i: usize| u16::from_ne_bytes(b[i..i + 2].try_into().unwrap());
        let h = Head { kind: u(0), pid: u(4), ppid: u(8), uid: u(12), time: ms(16), start: ms(24), a: u(32), b: u(36), c: u(40) };
        let data = &b[HEAD..];
        let l1 = (s(44) as usize).min(data.len());
        let l2 = (s(46) as usize).min(data.len() - l1);
        let (one, two, rest) = (&data[..l1], &data[l1..l1 + l2], &data[l1 + l2..]);
        let t = &mut self.programs;
        match h.kind {
            1 => t.copied(h.ppid, h.pid, h.start),
            2 => {
                let mut args = rest.to_vec();
                if h.c as usize > args.len() {
                    // Longer than the kernel part copies. The program may still be there.
                    args = Some(of_memory(format!("/proc/{}/cmdline", h.pid).into(), MAX_ARGS)).filter(|a| a.len() > args.len()).unwrap_or(args);
                }
                let exe = PathBuf::from(format!("/proc/{}/exe", h.pid));
                let image = path(one);
                let same = fs::read_link(&exe).is_ok_and(|p| clean(&p.to_string_lossy()).trim_start_matches('/') == image.trim_start_matches('/'));
                let container = container(h.pid);
                let sha256 = if same { self.hashes.of(&exe) } else if container.is_empty() { self.hashes.of(Path::new(&image)) } else { None };
                // The rights it runs with. Differs from the caller for sudo and the like.
                let user = if container.is_empty() { self.users.name(h.b) } else { h.b.to_string() };
                let login = if h.a != h.b { h.a } else { h.uid };
                let login = if login != h.b && login != u32::MAX { self.users.name(login) } else { String::new() };
                let other_view = other_view(h.pid, &image, &container);
                if self.test.is_some_and(|t| t.0 == h.pid) {
                    self.test = None;
                }
                if h.ppid == std::process::id() && image == TEST {
                    return;
                }
                t.started(Program { other_view, pid: h.pid, ppid: h.ppid, start: h.start, image, cmdline: joined(&args), user, login, cwd: path(two), sha256, container, ..Default::default() }, h.time, out);
                self.environment(h.pid, h.time, out);
            }
            3 => t.ended(h.pid, h.time, Some(if h.a & 0x7f != 0 { 128 + (h.a & 0x7f) as i64 } else { (h.a >> 8 & 0xff) as i64 }), out),
            // Our own way to the server is not news.
            4 | 5 if h.pid == std::process::id() => {}
            4..=8 if data.len() >= 38 => {
                let family = s(HEAD + 36);
                let (local, remote) = ((address(family, data), s(HEAD + 32)), (address(family, &data[16..]), s(HEAD + 34)));
                let (what, protocol) = match h.kind {
                    4 => (Net::Connect { worked: true }, "tcp"),
                    5 => (Net::Connect { worked: false }, "tcp"),
                    6 => (Net::Accept, "tcp"),
                    7 => (Net::Listen, "tcp"),
                    _ => (Net::Connect { worked: true }, "udp"),
                };
                t.net(what, protocol, h.pid, local, remote, h.time, out);
            }
            9..=13 => {
                let (p, q) = (path(one), path(two));
                let known = |x: &str| self.ctx.watched.covers(Path::new(x));
                let image = t.get(h.pid).map(|x| x.image.clone()).unwrap_or_default();
                let installer = INSTALLERS.contains(&image.as_str());
                let update = t.below(h.pid, &INSTALLERS);
                let (kind, target, from, to) = match h.kind {
                    11 if h.a & 2 != 0 && known(&q) => (if h.b != 0 { "file_write" } else { "file_create" }, &q, p.as_str(), ""),
                    11 => ("file_rename", &p, "", q.as_str()),
                    9 => ("file_write", &p, "", ""),
                    10 => ("file_create", &p, "", ""),
                    12 => ("file_delete", &p, "", ""),
                    _ => ("file_mode", &p, "", ""),
                };
                // Nothing is said about these here. Whoever compares them later asks who it was.
                if h.kind != 13 && (shell::is_history(Path::new(&p)) || shell::is_history(Path::new(&q))) {
                    let user = self.users.name(h.uid);
                    let mut all = self.ctx.writers.lock().unwrap();
                    let mut keep = |x: &str, deleted| all.keep(Path::new(x), Writer { update, image: image.clone(), user: user.clone(), pid: h.pid, at: h.time, deleted });
                    keep(&p, matches!(h.kind, 11 | 12));
                    if h.kind == 11 {
                        keep(&q, false);
                    }
                }
                let gives_rights = h.kind == 13 && h.a & 0o6000 != 0;
                if !known(target) && !gives_rights {
                    return;
                }
                let user = t.get(h.pid).map(|x| x.user.clone()).unwrap_or_else(|| self.users.name(h.uid));
                self.ctx.writers.lock().unwrap().note(Path::new(target), Writer { update, image, user, pid: h.pid, at: h.time, deleted: h.kind == 12 || kind == "file_rename" });
                // Rights given to a file its maker just created are not a change.
                if installer || (h.kind == 13 && h.b & 0o777 == 0 && !gives_rights) {
                    return;
                }
                let Some(mut v) = t.act_once(kind, target, h.pid, h.time, out) else { return };
                v = v.with("TargetFilename", target.as_str()).with("SourceFilename", from).with("NewFilename", to);
                if h.kind == 13 {
                    v = v.with("Mode", format!("{:04o}", h.a)).with("PreviousMode", format!("{:04o}", h.b & 0o7777));
                }
                out.push(v.line());
            }
            14 => {
                let target = t.get(h.a).map(|p| p.image.clone()).unwrap_or_default();
                if let Some(v) = t.act_once("trace", &h.a.to_string(), h.pid, h.time, out) {
                    out.push(v.with("TargetProcessId", h.a).with("TargetImage", target).line());
                }
            }
            15 => {
                let name = String::from_utf8_lossy(data.split(|b| *b == 0).next().unwrap_or_default()).into_owned();
                let v = t.act("module_load", h.pid, h.time, out).with("ImageLoaded", name);
                out.push(v.line());
            }
            16 => {
                let from = self.users.name(h.a);
                let v = t.act("became_root", h.pid, h.time, out).with("PreviousUser", from);
                out.push(v.line());
            }
            _ => {}
        }
    }
}

pub fn lost_note(n: u64, why: &str) -> String {
    serde_json::json!({"nabasiem_agent": "lines_lost", "path": "programs", "message": format!("{n} events on this machine were not recorded because {why}")}).to_string()
}

/// Tries what `run` would do, for the person installing the agent.
pub fn check(watched: &Watched) -> Result<Vec<String>> {
    let (mut k, failed) = Kernel::load(true, true)?;
    k.watch(watched)?;
    Ok(failed)
}

pub fn run(ctx: &Ctx) {
    let boot = boot_ms();
    let loaded = Kernel::load(ctx.monitor.integrity, ctx.monitor.connections);
    let programs = table(boot);
    let mut r = Reader { ctx, boot, programs, users: Users::default(), hashes: Hashes::default(), test: None, tested: None, told: Default::default() };
    // What began while the agent was off and still runs is reported now.
    let until = super::load::<i64>(&ctx.state_dir, super::SEEN_UNTIL).ok().flatten();
    let late = until.map(|t| r.programs.since(t, boot)).unwrap_or_default();
    if !late.is_empty() && !ctx.feed.events(late, None, &ctx.stop) {
        return;
    }
    match loaded {
        Ok((k, failed)) => {
            if !failed.is_empty() {
                ctx.status.set("watch", format!("This kernel does not report everything. Missing: {}", failed.join(", ")));
            }
            ctx.told.store(ctx.monitor.integrity && !failed.iter().any(|f| f.starts_with("security_")), Ordering::Relaxed);
            listen(&mut r, k);
        }
        Err(e) => {
            // What follows the first line is a log of every instruction the kernel looked at.
            let why = format!("{e:#}");
            let why = crate::feed::cut(why.lines().next().unwrap_or(""), 300);
            ctx.status.set("watch", format!("The kernel does not report events to the agent ({why}). Programs are listed once a second instead, so short ones can be missed"));
            poll(&mut r);
        }
    }
}

fn listen(r: &mut Reader, mut k: Kernel) {
    let (mut minute, mut second) = (None::<Instant>, Instant::now());
    let mut out = Vec::new();
    // Keep going for a moment after the order to stop, for what is already on its way.
    let mut last_round = false;
    loop {
        crate::status::alive();
        if minute.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            minute = Some(Instant::now());
            if r.ctx.monitor.integrity {
                if let Err(e) = k.watch(&r.ctx.watched) {
                    r.ctx.status.set("watch", format!("The list of watched files could not be handed to the kernel: {e:#}"));
                }
            }
            // The clock may have been set.
            r.boot = boot_ms();
            r.ctx.seen_until_now();
        }
        let mut fd = libc::pollfd { fd: k.ring.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid entry.
        unsafe { libc::poll(&mut fd, 1, 200) };
        while let Some(item) = k.ring.next() {
            r.event(&item, &mut out);
            if out.len() >= 1000 {
                break;
            }
        }
        if second.elapsed() > Duration::from_secs(1) {
            second = Instant::now();
            r.programs.tick(sys::now_ms(), &mut out);
            r.told.tick(sys::now_ms(), &mut out);
            r.test();
            let n = k.lost();
            if n > 0 {
                out.push(lost_note(n, "they came faster than the agent could take them"));
            }
        }
        if last_round {
            r.programs.flush(sys::now_ms(), &mut out);
        }
        if !out.is_empty() && !r.ctx.feed.events(std::mem::take(&mut out), None, &r.ctx.stop) {
            return;
        }
        if last_round {
            return r.ctx.seen_until_now();
        }
        last_round = r.ctx.stop.load(Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct Socket {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub state: u8,
    pub inode: u64,
}

/// Reads one of the tables below /proc/net.
pub fn sockets(name: &str) -> Vec<Socket> {
    // Those that listen come first, so they are there even when others are too many.
    let text = sys::read_text(format!("/proc/net/{name}"), 64 << 20);
    text.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let side = |s: &str| {
            let (a, p) = s.split_once(':')?;
            // Each group of four bytes is one number in the order of this processor.
            let mut b = hex::decode(a).ok()?;
            b.chunks_mut(4).for_each(|c| c.reverse());
            Some((address(if b.len() == 4 { 2 } else { 10 }, &b), u16::from_str_radix(p, 16).ok()?))
        };
        Some(Socket { local: side(f.get(1)?)?, remote: side(f.get(2)?)?, state: u8::from_str_radix(f.get(3)?, 16).ok()?, inode: f.get(9)?.parse().ok()? })
    }).collect()
}

/// Which program holds which socket. Looks at every open file of every program.
pub fn owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut found = HashMap::new();
    for pid in running() {
        for e in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            let Ok(l) = fs::read_link(e.path()) else { continue };
            let inode = l.to_str().and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok());
            if let Some(i) = inode.filter(|i| wanted.contains(i)) {
                found.entry(i).or_insert(pid);
            }
        }
        if found.len() == wanted.len() {
            break;
        }
    }
    found
}

fn poll(r: &mut Reader) {
    let mut known: Option<HashSet<u64>> = None;
    let mut round = 0u32;
    while !r.ctx.stop.load(Ordering::Relaxed) {
        let (now, mut out) = (sys::now_ms(), Vec::new());
        let old: HashMap<u32, i64> = r.programs.pids().into_iter().collect();
        let mut alive = HashSet::new();
        let mut fresh = Vec::new();
        for pid in running() {
            alive.insert(pid);
            // The start time tells a new program from an old one with the same number.
            let began = || String::from_utf8_lossy(&sys::head(format!("/proc/{pid}/stat"), 4096).ok()?).rsplit_once(')')?.1.split_whitespace().nth(19)?.parse::<i64>().ok();
            let per_second = 100;
            if old.get(&pid).is_none_or(|s| began().is_some_and(|b| (r.boot + b * 1000 / per_second - s).abs() > 1000)) {
                fresh.extend(read_program(pid, &mut r.users, r.boot, Some(&mut r.hashes)));
            }
        }
        for pid in old.keys().filter(|p| !alive.contains(p)) {
            r.programs.ended(*pid, now, None, &mut out);
        }
        // Parents first.
        fresh.sort_by_key(|p| (p.start, p.pid));
        for p in fresh {
            let pid = p.pid;
            r.programs.started(p, now, &mut out);
            r.environment(pid, now, &mut out);
        }
        if r.ctx.monitor.connections && round.is_multiple_of(3) {
            let all: Vec<Socket> = ["tcp", "tcp6"].iter().flat_map(|t| sockets(t)).filter(|s| matches!(s.state, 1 | 2 | 10)).collect();
            let listening: HashSet<u16> = all.iter().filter(|s| s.state == 10).map(|s| s.local.1).collect();
            let now_open: HashSet<u64> = all.iter().map(|s| s.inode).collect();
            if let Some(before) = &known {
                let new: HashSet<u64> = now_open.difference(before).copied().filter(|i| *i != 0).collect();
                let who = if new.is_empty() { HashMap::new() } else { owners(&new) };
                for s in all.iter().filter(|s| new.contains(&s.inode)) {
                    let what = if s.state == 10 { Net::Listen } else if listening.contains(&s.local.1) { Net::Accept } else { Net::Connect { worked: s.state == 1 } };
                    r.programs.net(what, "tcp", who.get(&s.inode).copied().unwrap_or(0), s.local, s.remote, now, &mut out);
                }
            }
            known = Some(now_open);
        }
        r.programs.tick(now, &mut out);
        r.told.tick(now, &mut out);
        if !r.ctx.feed.events(out, None, &r.ctx.stop) {
            return;
        }
        if round.is_multiple_of(60) {
            r.ctx.seen_until_now();
        }
        round += 1;
        r.ctx.nap(Duration::from_secs(1));
    }
    r.ctx.seen_until_now();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_from_the_kernel() {
        assert_eq!(path(b"bash\0bin\0usr\0"), "/usr/bin/bash");
        assert_eq!(path(b""), "/");
        assert_eq!(path(b"memfd:x\0"), "/memfd:x");
        assert_eq!(joined(b"sh\0-c\0\0echo hi\0\0\0"), "sh -c '' echo hi");
        assert_eq!(joined(b""), "");
    }

    #[test]
    fn this_program_is_described_correctly() {
        let (boot, mut users) = (boot_ms(), Users::default());
        let me = read_program(std::process::id(), &mut users, boot, Some(&mut Hashes::default())).unwrap();
        assert_eq!(me.image, std::env::current_exe().unwrap().to_string_lossy());
        assert!((sys::now_ms() - me.start).abs() < 600_000 && me.ppid > 1 && me.sha256.as_ref().unwrap().len() == 64 && !me.user.is_empty(), "{me:?}");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let all = sockets("tcp");
        let s = all.iter().find(|s| s.local.1 == l.local_addr().unwrap().port() && s.state == 10).unwrap();
        assert_eq!(owners(&HashSet::from([s.inode])).get(&s.inode), Some(&std::process::id()));
        assert!(all.iter().any(|s| s.remote == (c.peer_addr().unwrap().ip(), c.peer_addr().unwrap().port())));
    }

    #[test]
    fn what_a_shell_exported_is_seen_in_the_next_program_and_said_once() {
        let t = tempfile::tempdir().unwrap();
        let cfg = crate::config::Config { state_dir: t.path().into(), monitor: crate::config::Monitor { programs: true, ..Default::default() }, ..Default::default() };
        let (feed, _rx) = crate::feed::Feed::new(100);
        let ctx = Ctx::new(&cfg, feed, Default::default(), Default::default());
        let boot = boot_ms();
        let mut r = Reader { ctx: &ctx, boot, programs: Programs::new(Box::new(|_| None)), users: Users::default(), hashes: Hashes::default(), test: None, tested: None, told: Default::default() };
        let mut seen = |export: &str| {
            let mut c = std::process::Command::new("sh").args(["-c", &format!("export SECRET=hunter2 {export}; exec sleep 30")]).stderr(std::process::Stdio::null()).spawn().unwrap();
            let sleeps = || fs::read_link(format!("/proc/{}/exe", c.id())).is_ok_and(|p| !p.ends_with("sh") && !p.ends_with("dash") && !p.ends_with("bash"));
            (0..200).take_while(|_| !sleeps()).for_each(|_| std::thread::sleep(Duration::from_millis(10)));
            let mut out = vec![];
            r.programs.started(read_program(c.id(), &mut r.users, boot, None).unwrap(), sys::now_ms(), &mut out);
            r.environment(c.id(), sys::now_ms(), &mut out);
            let _ = c.kill();
            let _ = c.wait();
            assert!(!out.concat().contains("hunter2"));
            out.iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["nabasiem_event"] == "environment").collect::<Vec<_>>()
        };
        let first = seen("LD_PRELOAD=/tmp/none.so HISTFILE= LD_LIBRARY_PATH=/usr/lib");
        assert_eq!(first.iter().map(|v| (v["Variable"].as_str().unwrap(), v["Value"].as_str().unwrap(), v["ChangeableBy"].as_str())).collect::<Vec<_>>(),
            [("LD_PRELOAD", "/tmp/none.so", Some("anyone")), ("HISTFILE", "(empty)", None)], "{first:?}");
        assert!(first[0]["Image"].is_string() && first[0]["User"].is_string(), "{first:?}");
        assert!(seen("LD_PRELOAD=/tmp/none.so HISTFILE=").is_empty());
        assert_eq!(seen("LD_PRELOAD=/tmp/none.so LD_LIBRARY_PATH=/tmp/lib").len(), 1);
    }

    #[test]
    fn a_program_that_lies_about_its_path_is_known() {
        let t = tempfile::tempdir().unwrap();
        let fake = t.path().join("fake");
        fs::copy("/usr/bin/sleep", &fake).unwrap();
        let look = |pid| read_program(pid, &mut Users::default(), boot_ms(), None).unwrap();
        assert!(!look(std::process::id()).other_view);
        // Anyone may do this, without any rights.
        let c = std::process::Command::new("unshare").args(["-rm", "sh", "-c", r#"mount --bind "$0" /usr/bin/env && exec /usr/bin/env 30"#]).arg(&fake).spawn();
        let Ok(mut c) = c else { return };
        let mut found = None;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(50));
            found = Some(look(c.id())).filter(|p| p.image == "/usr/bin/env");
            if found.is_some() || c.try_wait().unwrap().is_some() {
                break;
            }
        }
        if let Some(p) = found {
            assert!(p.other_view, "{p:?}");
        } else {
            eprintln!("skipped, because this machine lets nobody make a view of their own");
        }
        let _ = c.kill();
        let _ = c.wait();
    }
}
