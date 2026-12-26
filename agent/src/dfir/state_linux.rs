//! What a Linux machine can tell about a break-in.
use super::{history, Look, Part, MAX_FILES};
use crate::feed::cut;
use crate::sys;
use crate::watch::facts;
use crate::watch::hash::Hashes;
use crate::watch::linux::{boot_ms, of_memory, owners, read_program, running, sockets, Users};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const ORDER: &[(&str, Part)] = &[
    ("processes", processes), ("connections", connections), ("neighbours", neighbours), ("sessions", sessions), ("kernel", kernel), ("mounts", mounts),
    ("temp_files", temp_files), ("autoruns", |_| Ok(Value::Object(facts::autoruns()))), ("users", |_| fact("users")), ("admins", |_| fact("admins")), ("ports", |_| fact("ports")),
    ("network", |_| fact("network")), ("history", typed), ("sign_ins", sign_ins), ("names", names), ("logs", logs), ("changed_files", changed_files),
];

fn read(p: impl AsRef<Path>) -> String {
    sys::read_text(p, 8 << 20)
}
fn lines(p: &str, max: usize) -> Value {
    read(p).lines().take(max).map(|l| cut(l, 1000).to_string()).collect::<Vec<_>>().into()
}
fn fact(name: &str) -> Result<Value, String> {
    facts::one(name).map(Value::Object)
}

fn processes(look: &mut Look) -> Result<Value, String> {
    let (boot, mut users, mut hashes) = (boot_ms(), Users::default(), Hashes::default());
    let mut listed = running();
    let mut hidden = HashSet::new();
    // A program that is missing from the list but answers when asked by its number.
    let max: u32 = read("/proc/sys/kernel/pid_max").trim().parse().unwrap_or(32_768);
    let known: HashSet<u32> = listed.iter().copied().collect();
    let stop = Instant::now() + Duration::from_secs(4);
    for pid in 1..max {
        if pid % 4096 == 0 && Instant::now() > stop {
            break;
        }
        // SAFETY: signal 0 only asks whether the process exists.
        let there = unsafe { libc::kill(pid as i32, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if there && !known.contains(&pid) {
            // Threads answer, too. So do programs that started just now.
            let own = read(format!("/proc/{pid}/status")).lines().any(|l| l.strip_prefix("Tgid:").is_some_and(|t| t.trim().parse() == Ok(pid)));
            if own && !running().contains(&pid) && Path::new(&format!("/proc/{pid}")).exists() {
                hidden.insert(pid);
                listed.push(pid);
            }
        }
    }
    // On a busy machine the time may not be enough to read every program. What is odd comes first.
    let odd = |pid: &u32| fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|e| {
        let e = e.to_string_lossy();
        e.ends_with(" (deleted)") || ["/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:", "/home/"].iter().any(|d| e.starts_with(d))
    });
    listed.sort_by_cached_key(|p| (!hidden.contains(p) && !odd(p), *p));
    let mut out = Vec::new();
    for pid in listed {
        let late = look.late();
        let Some(p) = read_program(pid, &mut users, boot, (!late).then_some(&mut hashes)) else { continue };
        let dir = PathBuf::from(format!("/proc/{pid}"));
        let mut v = json!({"pid": p.pid, "ppid": p.ppid, "start": p.start, "image": p.image, "cmdline": cut(&p.cmdline, 4000), "user": p.user});
        let mut put = |k: &str, x: Value| {
            if !x.is_null() && x != "" && x != false {
                v[k] = x;
            }
        };
        put("sha256", json!(p.sha256));
        put("login", p.login.into());
        put("cwd", p.cwd.into());
        put("container", p.container.into());
        put("hidden", hidden.contains(&pid).into());
        let exe = fs::read_link(dir.join("exe")).map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
        put("deleted", exe.ends_with(" (deleted)").into());
        let status = read(dir.join("status"));
        let get = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or("").to_string();
        put("tracer", Some(get("TracerPid:")).filter(|t| t != "0" && !t.is_empty()).and_then(|t| t.parse::<u32>().ok()).into());
        if !p.image.starts_with('[') {
            put("capabilities", Some(get("CapEff:")).filter(|c| !c.trim_start_matches('0').is_empty()).into());
        }
        // Only the variables that load foreign code. The rest often holds passwords.
        let env = of_memory(dir.join("environ"), 256 << 10);
        let preload: Vec<String> = env.split(|b| *b == 0).map(String::from_utf8_lossy).filter(|e| e.starts_with("LD_PRELOAD=") || e.starts_with("LD_AUDIT=") || e.starts_with("LD_LIBRARY_PATH=")).map(|e| e.into_owned()).collect();
        put("preload", if preload.is_empty() { Value::Null } else { preload.into() });
        // A shell that talks to a socket instead of a person.
        let std = |n: u32| fs::read_link(dir.join(format!("fd/{n}"))).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default();
        put("socket_in_out", (std(0).starts_with("socket:") && std(1).starts_with("socket:")).then(|| std(0)).into());
        put("mapped", mapped(&dir));
        out.push(v);
    }
    Ok(out.into())
}

/// Libraries that were loaded from where none belong, or deleted since.
fn mapped(dir: &Path) -> Value {
    let odd: std::collections::BTreeSet<String> = String::from_utf8_lossy(&of_memory(dir.join("maps"), 8 << 20)).lines().filter(|l| l.split(' ').nth(1).is_some_and(|r| r.contains('x')))
        .filter_map(|l| l.find('/').map(|i| l[i..].to_string()))
        .filter(|p| ["/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:"].iter().any(|d| p.starts_with(d))).take(20).collect();
    if odd.is_empty() { Value::Null } else { odd.into_iter().collect::<Vec<_>>().into() }
}

const STATES: [&str; 12] = ["", "connected", "connecting", "answering", "closing", "closing", "closed", "closed", "closing", "closing", "listening", "closing"];

fn connections(_: &mut Look) -> Result<Value, String> {
    let all: Vec<(&str, _)> = ["tcp", "tcp6", "udp", "udp6"].iter().flat_map(|t| sockets(t).into_iter().map(|s| (&t[..3], s))).collect();
    let who = owners(&all.iter().map(|(_, s)| s.inode).collect());
    let (boot, mut users) = (boot_ms(), Users::default());
    let mut images: HashMap<u32, String> = HashMap::new();
    Ok(all.into_iter().take(20_000).map(|(t, s)| {
        let pid = who.get(&s.inode).copied();
        let image = pid.map(|p| images.entry(p).or_insert_with(|| read_program(p, &mut users, boot, None).map_or(String::new(), |p| p.image)).clone());
        json!({"protocol": t, "local": s.local.0, "local_port": s.local.1, "remote": s.remote.0, "remote_port": s.remote.1, "inode": s.inode,
            "state": if t == "udp" { "" } else { STATES.get(s.state as usize).unwrap_or(&"") }, "pid": pid, "image": image})
    }).collect::<Vec<_>>().into())
}

fn neighbours(_: &mut Look) -> Result<Value, String> {
    Ok(json!({"arp": lines("/proc/net/arp", 2000), "routes": lines("/proc/net/route", 2000), "routes6": lines("/proc/net/ipv6_route", 2000)}))
}

/// Who is signed in, from the programs that run for them. The usual list of
/// sessions is easy to change, and some systems no longer have one.
fn sessions(_: &mut Look) -> Result<Value, String> {
    let (boot, mut users) = (boot_ms(), Users::default());
    let mut all: BTreeMap<u32, Value> = BTreeMap::new();
    for pid in running() {
        let id = read(format!("/proc/{pid}/sessionid")).trim().parse().unwrap_or(u32::MAX);
        if id == u32::MAX {
            continue;
        }
        let Some(p) = read_program(pid, &mut users, boot, None) else { continue };
        let uid = read(format!("/proc/{pid}/loginuid")).trim().parse().unwrap_or(u32::MAX);
        let tty = fs::read_link(format!("/proc/{pid}/fd/0")).ok().map(|t| t.to_string_lossy().into_owned()).filter(|t| t.starts_with("/dev/pts/") || t.starts_with("/dev/tty"));
        let e = all.entry(id).or_insert_with(|| json!({"session": id, "user": users.name(uid), "since": p.start, "programs": 0}));
        e["programs"] = (e["programs"].as_u64().unwrap_or(0) + 1).into();
        if p.start < e["since"].as_i64().unwrap_or(i64::MAX) {
            e["since"] = p.start.into();
        }
        if let Some(t) = tty {
            e["terminal"] = t.into();
        }
    }
    Ok(all.into_values().collect::<Vec<_>>().into())
}

fn kernel(_: &mut Look) -> Result<Value, String> {
    let listed: Vec<String> = facts::modules().keys().cloned().collect();
    // Loaded modules have a state here. One that is not in the list hides.
    let hidden: Vec<String> = glob::glob("/sys/module/*/initstate").into_iter().flatten().flatten()
        .filter_map(|p| Some(p.parent()?.file_name()?.to_string_lossy().into_owned())).filter(|n| !listed.contains(n)).collect();
    let one = |p: &str| read(p).trim().to_string();
    let versions = one("/proc/sys/kernel/osrelease");
    Ok(json!({"version": versions, "started_with": one("/proc/cmdline"), "tainted": one("/proc/sys/kernel/tainted"), "modules": listed, "hidden_modules": hidden,
        "core_pattern": one("/proc/sys/kernel/core_pattern"), "modprobe": one("/proc/sys/kernel/modprobe"), "preload": lines("/etc/ld.so.preload", 50),
        "booted": boot_ms()}))
}

fn mounts(_: &mut Look) -> Result<Value, String> {
    Ok(lines("/proc/self/mounts", 2000))
}

fn temp_files(look: &mut Look) -> Result<Value, String> {
    let roots = ["/dev/shm", "/tmp", "/var/tmp", "/run/user"].iter().map(PathBuf::from).collect();
    let stop = Instant::now() + Duration::from_secs(8);
    let found = look.walk(roots, 6, MAX_FILES, stop, |_| false, |_, m| m.is_file || m.is_link);
    Ok(found.iter().map(|(p, m)| look.file(p, m)).collect::<Vec<_>>().into())
}

fn typed(look: &mut Look) -> Result<Value, String> {
    let names = [".bash_history", ".zsh_history", ".ash_history", ".sh_history", ".local/share/fish/fish_history", ".python_history", ".mysql_history", ".psql_history", ".viminfo", ".wget-hsts", ".lesshst"];
    let patterns: Vec<String> = ["/root", "/home/*", "/var/www", "/var/lib/*"].iter().flat_map(|h| names.iter().map(move |n| format!("{h}/{n}"))).collect();
    Ok(history(look, &patterns.iter().map(String::as_str).collect::<Vec<_>>()))
}

/// The classic binary records of who signed in and who failed to.
fn sign_ins(_: &mut Look) -> Result<Value, String> {
    let mut out = Map::new();
    for f in ["wtmp", "btmp"] {
        let path = PathBuf::from("/var/log").join(f);
        let Ok(file) = sys::open_log(&path, false) else { continue };
        let len = sys::meta(&file).map_or(0, |m| m.len);
        let from = len.saturating_sub(4000 * RECORD as u64) / RECORD as u64 * RECORD as u64;
        let mut b = vec![0u8; (len - from) as usize];
        if sys::read_exact_at(&file, &mut b, from).is_ok() {
            out.insert(f.into(), records(&b));
        }
    }
    Ok(out.into())
}
const RECORD: usize = 384;

fn records(b: &[u8]) -> Value {
    let (mut all, mut wiped, mut backwards, mut before) = (Vec::new(), 0, 0, 0);
    for r in b.chunks_exact(RECORD) {
        // Tools that hide a sign-in often fill its record with zeros.
        if r.iter().all(|x| *x == 0) {
            wiped += 1;
            continue;
        }
        let number = |at: usize| i32::from_le_bytes(r[at..at + 4].try_into().expect("four bytes"));
        let text = |at: usize, n: usize| String::from_utf8_lossy(r[at..at + n].split(|x| *x == 0).next().unwrap_or_default()).into_owned();
        let time = number(340) as u32 as i64;
        backwards += (time < before - 300) as u32;
        before = time;
        let what = match number(0) as i16 {
            2 => "started the machine",
            6 => "tried to sign in",
            7 => "signed in",
            8 => "signed out",
            _ => continue,
        };
        all.push(json!({"time": time * 1000, "what": what, "user": text(44, 32), "terminal": text(8, 32), "from": text(76, 256)}));
    }
    let n = all.len().saturating_sub(300);
    json!({"last": all.split_off(n), "wiped": wiped, "clock_went_back": backwards})
}

fn names(_: &mut Look) -> Result<Value, String> {
    let plain = |p: &str| Value::from(read(p).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(500).map(|l| cut(l, 500).to_string()).collect::<Vec<_>>());
    let ssh: Vec<String> = glob::glob("/etc/ssh/sshd_config.d/*.conf").into_iter().flatten().flatten().map(|p| p.to_string_lossy().into_owned()).chain(["/etc/ssh/sshd_config".to_string()]).collect();
    Ok(json!({"hosts": plain("/etc/hosts"), "resolv": plain("/etc/resolv.conf"), "sshd": ssh.iter().map(|p| (p.clone(), plain(p))).collect::<Map<_, _>>(), "sudoers": plain("/etc/sudoers")}))
}

fn logs(look: &mut Look) -> Result<Value, String> {
    let stop = Instant::now() + Duration::from_secs(3);
    let found = look.walk(vec!["/var/log".into()], 3, MAX_FILES, stop, |_| false, |_, m| m.is_file || m.is_link);
    Ok(found.iter().map(|(p, m)| json!({"path": p.to_string_lossy(), "size": m.len, "changed": m.changed, "link": if m.is_link { fs::read_link(p).ok().map(|l| l.to_string_lossy().into_owned()) } else { None }})).collect::<Vec<_>>().into())
}

/// Files changed since the incident began, and all that run with the rights of their owner.
fn changed_files(look: &mut Look) -> Result<Value, String> {
    let roots = ["/etc", "/usr/local", "/opt", "/srv", "/var/www", "/root", "/home", "/var/spool", "/boot", "/usr/bin", "/usr/sbin", "/usr/lib", "/lib", "/var/lib", "/usr"];
    let mut seen = HashSet::new();
    let roots: Vec<PathBuf> = roots.iter().filter_map(|r| fs::canonicalize(r).ok()).filter(|r| seen.insert(r.clone())).collect();
    let busy = |p: &Path| ["/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/snapd", "/var/lib/nabasiem", "/var/lib/flatpak", "/usr/share", "/usr/src"].iter().any(|d| p.starts_with(d))
        || p.components().any(|c| [".cache", "node_modules", ".git", "__pycache__"].iter().any(|x| c.as_os_str() == *x));
    let since = look.since;
    look.at_most(20);
    let stop = Instant::now() + Duration::from_secs(12);
    let mut twice = HashSet::new();
    // A pack of changed files says less than a few, so programs and settings come first.
    let mut found = look.walk(roots, 12, 200_000, stop, busy, |p, m| {
        let rights = m.mode & 0o6000 != 0 && m.is_file;
        (rights || (m.touched >= since && (m.is_file || m.is_link))) && twice.insert(p.to_path_buf())
    });
    found.sort_by_key(|(p, m)| (m.mode & 0o6000 == 0, !p.starts_with("/etc"), m.mode & 0o111 == 0, std::cmp::Reverse(m.touched)));
    if found.len() > MAX_FILES {
        look.short.get_or_insert(format!("{} files changed. The {MAX_FILES} most telling ones are listed", found.len()));
        found.truncate(MAX_FILES);
    }
    // Browsers and others bring programs of this kind, too.
    let strong: Vec<PathBuf> = found.iter().filter(|(_, m)| m.mode & 0o6000 != 0 && m.is_file).map(|(p, _)| p.clone()).collect();
    let from = super::super::deep::parts::packages_of(&strong);
    Ok(found.iter().map(|(p, m)| {
        let mut v = look.file(p, m);
        if m.mode & 0o6000 != 0 {
            v["package"] = from.get(p).cloned().into();
        }
        v
    }).collect::<Vec<_>>().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_records_are_read_and_wiped_ones_noticed() {
        let rec = |kind: i16, user: &str, from: &str, t: i32| {
            let mut r = vec![0u8; RECORD];
            r[..2].copy_from_slice(&kind.to_le_bytes());
            r[8..13].copy_from_slice(b"pts/0");
            r[44..44 + user.len()].copy_from_slice(user.as_bytes());
            r[76..76 + from.len()].copy_from_slice(from.as_bytes());
            r[340..344].copy_from_slice(&t.to_le_bytes());
            r
        };
        let b = [rec(7, "ann", "192.0.2.5", 1000), vec![0; RECORD], rec(7, "eve", "203.0.113.9", 5000), rec(8, "", "", 2000), vec![1, 2, 3]].concat();
        let v = records(&b);
        assert_eq!((v["wiped"].as_u64(), v["clock_went_back"].as_u64(), v["last"].as_array().unwrap().len()), (Some(1), Some(1), 3));
        assert_eq!((&v["last"][1]["user"], &v["last"][1]["from"], &v["last"][1]["time"]), (&json!("eve"), &json!("203.0.113.9"), &json!(5_000_000)));
    }

    #[test]
    fn a_shell_on_a_socket_and_a_deleted_program_stand_out() {
        use std::os::fd::{FromRawFd, IntoRawFd};
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let exe = t.path().join("sleeper");
        fs::copy("/bin/sleep", &exe).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let (a, _keep) = std::os::unix::net::UnixStream::pair().unwrap();
        // SAFETY: each descriptor is handed over once.
        let end = |s: &std::os::unix::net::UnixStream| unsafe { std::process::Stdio::from_raw_fd(s.try_clone().unwrap().into_raw_fd()) };
        let mut c = std::process::Command::new(&exe).arg("30").stdin(end(&a)).stdout(end(&a)).env("LD_PRELOAD", "/tmp/none.so").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        fs::remove_file(&exe).unwrap();
        let mut look = Look { since: 0, until: Instant::now() + Duration::from_secs(20), short: None };
        let all = processes(&mut look).unwrap();
        c.kill().unwrap();
        c.wait().unwrap();
        let p = all.as_array().unwrap().iter().find(|p| p["pid"] == c.id()).unwrap();
        assert!(p["deleted"] == true && p["socket_in_out"].as_str().unwrap().starts_with("socket:") && p["preload"].as_array().unwrap().contains(&json!("LD_PRELOAD=/tmp/none.so")) && p["sha256"].is_string(), "{p}");
        assert!(all.as_array().unwrap().iter().all(|p| p["hidden"].is_null()), "nothing hides here");
    }
}
