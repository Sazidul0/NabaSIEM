//! Where Linux keeps what the inventory asks for.
use super::inventory::Part;
use super::linux::{owners, sockets, Socket};
use crate::sys;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Files that attackers change to stay, to hide or to gain rights.
pub const IMPORTANT: &[&str] = &[
    "/etc", "/boot", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/systemd/system", "/lib/systemd/system",
    "/usr/lib/*/security", "/lib/security", "/lib64/security", "/var/spool/cron", "/usr/local/lib/systemd", "/usr/local/share/ca-certificates",
    // What a shell or a session runs by itself.
    "/root/.ssh", "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/root/.bash_login", "/root/.bash_logout", "/root/.zshrc", "/root/.zprofile", "/root/.zshenv", "/root/.config/autostart", "/root/.config/systemd",
    "/home/*/.ssh", "/home/*/.bashrc", "/home/*/.profile", "/home/*/.bash_profile", "/home/*/.bash_login", "/home/*/.bash_logout", "/home/*/.zshrc", "/home/*/.zprofile", "/home/*/.zshenv", "/home/*/.config/autostart", "/home/*/.config/systemd",
    // What Python runs at each start.
    "/usr/lib/python3/dist-packages/*.pth", "/usr/lib/python3*/site-packages/*.pth", "/usr/local/lib/python3*/*-packages/*.pth", "/home/*/.local/lib/python3*/site-packages/*.pth", "/root/.local/lib/python3*/site-packages/*.pth",
    "/usr/lib/python3*/sitecustomize.py", "/usr/local/lib/python3*/*-packages/[su]*customize.py", "/home/*/.local/lib/python3*/site-packages/[su]*customize.py", "/root/.local/lib/python3*/site-packages/[su]*customize.py",
];
/// Change all the time without meaning anything.
pub const UNIMPORTANT: &[&str] = &[
    "/etc/mtab", "/etc/adjtime", "/etc/ld.so.cache", "/etc/.pwd.lock", "/etc/cups/subscriptions.conf*", "/etc/cups/printers.conf*", "/etc/blkid.tab*", "/boot/grub/grubenv", "/boot/grub2/grubenv",
    // What passwd, useradd and the like leave behind while they work.
    "/etc/passwd[-+]", "/etc/shadow[-+]", "/etc/group[-+]", "/etc/gshadow[-+]", "/etc/subuid[-+]", "/etc/subgid[-+]",
    "/etc/passwd.*", "/etc/shadow.*", "/etc/group.*", "/etc/gshadow.*", "/etc/subuid.*", "/etc/subgid.*", "/etc/nshadow", "/etc/npasswd",
    "**/*.swp", "**/*.swx", "**/*.swpx", "**/4913", "**/.goutputstream-*",
];
pub fn expand(p: &str) -> String {
    p.into()
}
/// Whether an entry that starts something came with installed software. A setting
/// that was changed is never taken for that, because everyone changes the same files.
pub fn from_software(name: &str, _value: &str, changed: bool) -> bool {
    let p = std::fs::canonicalize(name).unwrap_or(name.into());
    !name.contains(" key ") && !(changed && (p.starts_with("/etc/") || p.starts_with("/var/spool/cron"))) && crate::respond::package_of(&p).is_some()
}

/// Change when software is installed, updated or removed.
pub fn package_places() -> Vec<PathBuf> {
    ["/var/lib/dpkg/status", "/var/lib/rpm", "/usr/lib/sysimage/rpm", "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/lib/apk/db/installed", "/var/lib/pacman/local", "/var/lib/snapd/state.json"]
        .into_iter().map(PathBuf::from).collect()
}

pub fn read(p: impl AsRef<Path>) -> String {
    sys::read_text(p, 8 << 20)
}
fn first_line(p: &str) -> String {
    read(p).lines().next().unwrap_or("").trim().to_string()
}
pub fn find(patterns: &[&str]) -> Vec<PathBuf> {
    Search::default().all(patterns)
}

/// What a pattern matches below a folder that a user may own, but not more than `most`.
pub fn below(dir: &Path, pattern: &Path, most: usize) -> Vec<PathBuf> {
    let text = pattern.to_string_lossy();
    let (mut out, mut s) = (Vec::new(), Search { entries: 20_000, until: Instant::now() + Duration::from_secs(2), cut: None });
    s.step(dir, &text.split('/').collect::<Vec<_>>(), 0, &mut out);
    out.truncate(most);
    out
}

/// Looks for files by pattern in folders that users may own. A link that a user made is
/// never entered, and a tree without end costs no more than a large one.
struct Search {
    /// How many more may be looked at. One with a very long path counts as several.
    entries: usize,
    until: Instant,
    /// Why not everything was looked at.
    cut: Option<String>,
}
impl Default for Search {
    fn default() -> Self {
        Self { entries: 100_000, until: Instant::now() + Duration::from_secs(20), cut: None }
    }
}
const DEEPEST: usize = 12;
impl Search {
    fn all(&mut self, patterns: &[&str]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for p in patterns {
            let parts: Vec<&str> = p.trim_start_matches('/').split('/').collect();
            self.step(Path::new("/"), &parts, 0, &mut out);
        }
        out
    }
    fn step(&mut self, dir: &Path, parts: &[&str], depth: usize, out: &mut Vec<PathBuf>) {
        let Some((part, rest)) = parts.split_first() else { return };
        if *part == "**" {
            // Any number of folders, also none.
            self.step(dir, rest, depth, out);
            if depth < DEEPEST {
                for d in self.entries(dir, "*") {
                    if fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
                        self.step(&d, parts, depth + 1, out);
                    }
                }
            } else {
                self.cut = Some(format!("{} is too deep", dir.display()));
            }
            return;
        }
        let next = if part.contains(['*', '?', '[']) { self.entries(dir, part) } else { vec![dir.join(part)] };
        for p in next {
            if rest.is_empty() {
                if fs::symlink_metadata(&p).is_ok() {
                    out.push(p);
                }
            } else if sys::resolve(&p).is_ok_and(|d| d.is_dir()) {
                self.step(&p, rest, depth, out);
            }
        }
    }
    /// The entries of a folder whose names match, in order.
    fn entries(&mut self, dir: &Path, name: &str) -> Vec<PathBuf> {
        let Ok(name) = glob::Pattern::new(name) else { return Vec::new() };
        if !sys::on_own_disk(dir) {
            self.cut = Some(format!("{} lies on a file system that a user made", dir.display()));
            return Vec::new();
        }
        let mut found = Vec::new();
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            if self.entries == 0 || Instant::now() > self.until {
                self.cut = Some(format!("there are too many files, the last in {}", dir.display()));
                break;
            }
            self.entries = self.entries.saturating_sub(1 + dir.as_os_str().len() / 256);
            if name.matches(&e.file_name().to_string_lossy()) {
                found.push(e.path());
            }
        }
        found.sort();
        found
    }
}

/// What starts by itself is text, and short. Bytes for one file and for all together.
const ENTRY: u64 = 512 << 10;
const ENTRIES: u64 = 32 << 20;
/// Of what one entry says. The server compares no more than this.
const SAID: usize = 4_000;
/// Lines of one file that each count as an entry, and open ports. Anybody can make many.
const LINES: usize = 500;
const PORTS: usize = 5_000;

/// Reads files that users may own. One that cannot be read says so instead of looking empty.
struct Texts {
    left: u64,
}
impl Texts {
    fn read(&mut self, p: &Path) -> String {
        if self.left < ENTRY {
            return "not read, because there is too much of it".into();
        }
        let t = sys::try_text(p, ENTRY).unwrap_or_else(|e| format!("cannot be read: {e}"));
        self.left -= t.len() as u64;
        t
    }
}
pub fn short_hash(text: &str) -> String {
    hex::encode(&Sha256::digest(text.as_bytes())[..8])
}

/// One part, read now.
pub fn one(name: &str) -> Result<Part, String> {
    Ok(match name {
        "users" => users(&read("/etc/passwd")),
        "admins" => admins(&read("/etc/passwd"), &read("/etc/group")),
        "ports" => ports().0,
        "network" => network(),
        _ => return Err("there is no such part".into()),
    })
}

#[derive(Default)]
pub struct Facts {
    /// The last package list, and what the databases looked like then.
    packages: Option<(Vec<Option<(i64, u64)>>, [Part; 2])>,
}

impl Facts {
    /// Settings of people can be read here whether they are signed in or not.
    pub fn theirs(&mut self) -> Option<(super::inventory::Theirs, fn(&str) -> bool)> {
        None
    }
    /// Leaves out a part that cannot be read, and says why.
    pub fn collect(&mut self, trouble: &mut Vec<String>) -> BTreeMap<String, Part> {
        let passwd = read("/etc/passwd");
        let mut all = BTreeMap::from([("system".to_string(), system()), ("network".into(), network()), ("autoruns".into(), autoruns()), ("modules".into(), modules())]);
        if passwd.is_empty() {
            trouble.push("/etc/passwd cannot be read".into());
        } else {
            all.insert("users".into(), users(&passwd));
            all.insert("admins".into(), admins(&passwd, &read("/etc/group")));
        }
        let (ports, more) = ports();
        if more > 0 {
            trouble.push(format!("{more} more open ports are not listed. Look at which program opens so many"));
        }
        all.insert("ports".into(), ports);
        match self.packages() {
            Ok([packages, sources]) => {
                all.insert("packages".into(), packages);
                if !sources.is_empty() {
                    all.insert("sources".into(), sources);
                }
            }
            Err(e) => trouble.push(e),
        }
        all
    }

    /// The packages, and what they were built from, because lists of weaknesses go by that.
    fn packages(&mut self) -> Result<[Part; 2], String> {
        let state: Vec<_> = package_places().iter().map(|p| sys::meta_at(p, true).ok().map(|m| (m.changed, m.len))).collect();
        if let Some((s, p)) = &self.packages {
            if *s == state {
                return Ok(p.clone());
            }
        }
        let (mut p, mut sources) = (Part::new(), Part::new());
        dpkg(&read("/var/lib/dpkg/status"), &mut p, &mut sources);
        apk(&read("/lib/apk/db/installed"), &mut p, &mut sources);
        for d in find(&["/var/lib/pacman/local/*-*-*"]) {
            let name = d.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let mut at = name.rmatch_indices('-').map(|x| x.0);
            if let (Some(_), Some(i)) = (at.next(), at.next()) {
                p.insert(name[..i].into(), name[i + 1..].into());
            }
        }
        if ["/var/lib/rpm", "/usr/lib/sysimage/rpm"].iter().any(|d| !find(&[&format!("{d}/rpmdb.sqlite"), &format!("{d}/Packages*")]).is_empty()) {
            let out = sys::output(Command::new("rpm").args(["-qa", "--qf", "%{NAME}.%{ARCH} %|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\\n"]), "").map_err(|e| format!("rpm does not start: {e}"))?;
            if !out.status.success() {
                return Err(format!("rpm says: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            for (n, v) in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_once(' ')) {
                // Several kernels can be installed side by side.
                let old = p.get(n).and_then(Value::as_str).map(|o| format!("{o}, {v}"));
                p.insert(n.into(), old.unwrap_or_else(|| v.into()).into());
            }
        }
        for d in find(&["/snap/*/current"]) {
            if let (Some(n), Ok(v)) = (d.parent().and_then(|p| p.file_name()), fs::read_link(&d)) {
                p.insert(format!("snap {}", n.to_string_lossy()), v.to_string_lossy().into());
            }
        }
        let both = [p, sources];
        self.packages = Some((state, both.clone()));
        Ok(both)
    }
}

/// Several versions of one thing can be there side by side.
fn also(p: &mut Part, name: &str, version: &str) {
    let old = p.get(name).and_then(Value::as_str).unwrap_or("");
    if !old.split(", ").any(|o| o == version) {
        let v = if old.is_empty() { version.into() } else { format!("{old}, {version}") };
        p.insert(name.into(), v.into());
    }
}
fn dpkg(status: &str, p: &mut Part, sources: &mut Part) {
    for block in status.split("\n\n") {
        let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim();
        if get("Status:").ends_with(" installed") && !get("Package:").is_empty() {
            p.insert(format!("{}:{}", get("Package:"), get("Architecture:")), get("Version:").into());
            // "Source: name (version)", or nothing when both are those of the package.
            let (name, version) = get("Source:").split_once(' ').unwrap_or((get("Source:"), ""));
            let version = version.trim_matches(['(', ')']);
            also(sources, if name.is_empty() { get("Package:") } else { name }, if version.is_empty() { get("Version:") } else { version });
        }
    }
}
fn apk(db: &str, p: &mut Part, sources: &mut Part) {
    for block in db.split("\n\n") {
        let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
        if !get("P:").is_empty() {
            p.insert(get("P:").into(), get("V:").into());
            also(sources, if get("o:").is_empty() { get("P:") } else { get("o:") }, get("V:"));
        }
    }
}

fn users(passwd: &str) -> Part {
    passwd.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7).then(|| (f[0].to_string(), json!(format!("uid={} gid={} home={} shell={}", f[2], f[3], f[5], f[6]))))
    }).collect()
}

pub fn administrators() -> Vec<String> {
    admins(&read("/etc/passwd"), &read("/etc/group")).keys().cloned().collect()
}
/// Everyone with a direct way to root rights. Members of docker and lxd have one too.
fn admins(passwd: &str, group: &str) -> Part {
    let mut p = Part::new();
    let accounts: Vec<Vec<&str>> = passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 7).collect();
    for f in accounts.iter().filter(|f| f[2] == "0") {
        p.insert(format!("{} (uid 0)", f[0]), "".into());
    }
    for g in group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|g| g.len() >= 4 && ["root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "disk"].contains(&g[0])) {
        let first = accounts.iter().filter(|f| f[3] == g[2] && f[2] != "0").map(|f| f[0]);
        for m in g[3].split(',').filter(|m| !m.is_empty()).chain(first) {
            p.insert(format!("{m} ({})", g[0]), "".into());
        }
    }
    p
}

/// Open ports, and how many are left out.
fn ports() -> (Part, usize) {
    let short_lived = first_line("/proc/sys/net/ipv4/ip_local_port_range").split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(32768u16);
    let mut all: Vec<(&str, Socket)> = Vec::new();
    for t in ["tcp", "tcp6"] {
        all.extend(sockets(t).into_iter().filter(|s| s.state == 10).map(|s| ("tcp", s)));
    }
    for t in ["udp", "udp6"] {
        // High numbers belong to programs that ask something and wait for the answer.
        all.extend(sockets(t).into_iter().filter(|s| s.remote.1 == 0 && s.local.1 < short_lived).map(|s| ("udp", s)));
    }
    // Those that others can reach come first.
    all.sort_by_key(|(_, s)| (s.local.0.is_loopback(), s.local.1));
    let more = all.len().saturating_sub(PORTS);
    all.truncate(PORTS);
    let who = owners(&all.iter().map(|(_, s)| s.inode).collect::<HashSet<_>>());
    let list = all.into_iter().map(|(t, s)| {
        let image = who.get(&s.inode).and_then(|pid| fs::read_link(format!("/proc/{pid}/exe")).ok()).map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string()).unwrap_or_default();
        (format!("{t} {}:{}", s.local.0, s.local.1), image.into())
    }).collect();
    (list, more)
}

fn active_lines(text: &str) -> String {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect::<Vec<_>>().join("\n")
}

pub fn autoruns() -> Part {
    let mut p = Part::new();
    let mut put = |path: &Path, v: String| {
        if v.len() > SAID {
            p.insert(path.to_string_lossy().into(), format!("{} ... content {}", crate::feed::cut(&v, SAID - 40), short_hash(&v)).into());
        } else if !v.is_empty() {
            p.insert(path.to_string_lossy().into(), v.into());
        }
    };
    let (mut search, mut texts) = (Search::default(), Texts { left: ENTRIES });
    let link = |f: &Path| fs::read_link(f).ok().map(|t| format!("-> {}", t.display()));
    for f in search.all(&["/etc/systemd/system/**/*", "/etc/systemd/user/**/*", "/usr/lib/systemd/system/*.*", "/usr/local/lib/systemd/system/*", "/run/systemd/system/*.*", "/home/*/.config/systemd/user/**/*", "/root/.config/systemd/user/**/*"]) {
        let ext = f.extension().unwrap_or_default().to_string_lossy().into_owned();
        if !["service", "timer", "socket", "path", "conf"].contains(&ext.as_str()) {
            continue;
        }
        if let Some(l) = link(&f) {
            put(&f, l);
        } else if f.is_file() {
            let text = texts.read(&f);
            let v: Vec<&str> = text.lines().map(str::trim).filter(|l| ["Exec", "On", "Listen", "Path", "Unit=", "User="].iter().any(|k| l.starts_with(k)) && l.contains('=')).collect();
            put(&f, if v.is_empty() { format!("content {}", short_hash(&text)) } else { v.join("; ") });
        }
    }
    for f in search.all(&["/etc/crontab", "/etc/cron.d/*", "/etc/anacrontab", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/ld.so.preload", "/etc/crontabs/*", "/etc/inittab", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/modules-load.d/*"]) {
        if f.is_file() {
            // Some systems reach the same file by two names.
            put(&fs::canonicalize(&f).unwrap_or(f.clone()), active_lines(&texts.read(&f)));
        }
    }
    for f in search.all(&["/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/etc/periodic/*/*", "/etc/init.d/*", "/etc/local.d/*", "/etc/profile.d/*", "/etc/update-motd.d/*", "/etc/udev/rules.d/*"]) {
        if f.is_file() {
            // A short one is shown as it is, so that people see what it does.
            let all = texts.read(&f);
            let text = active_lines(&all);
            put(&f, if !text.is_empty() && text.len() <= 600 && !all.contains('\0') { text } else { format!("content {}", short_hash(&all)) });
        }
    }
    for f in search.all(&["/etc/xdg/autostart/*.desktop", "/home/*/.config/autostart/*.desktop", "/root/.config/autostart/*.desktop"]) {
        put(&f, texts.read(&f).lines().find(|l| l.starts_with("Exec=")).unwrap_or("").into());
    }
    for f in search.all(&["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys2"]) {
        let text = active_lines(&texts.read(&f));
        let more: Vec<&str> = text.lines().skip(LINES).collect();
        if !more.is_empty() {
            put(Path::new(&format!("{} more keys", f.display())), format!("{} that are not listed, content {}", more.len(), short_hash(&more.join("\n"))));
        }
        for l in text.lines().take(LINES) {
            // The key itself is long. Its hash and comment are enough to recognise it.
            put(Path::new(&format!("{} key {}", f.display(), short_hash(l))), l.rsplit_once(' ').map_or("", |x| x.1).to_string() + " may log in");
        }
    }
    if let Some(why) = search.cut {
        // Somebody may hide behind this, so it is a finding of its own.
        put(Path::new("(not everything was looked at)"), why);
    }
    p
}

pub fn modules() -> Part {
    read("/proc/modules").lines().filter_map(|l| Some((l.split(' ').next()?.to_string(), "".into()))).collect()
}

/// Card and address, without those that only work on this machine or cable.
pub fn addresses() -> Vec<(String, std::net::IpAddr)> {
    let mut addresses = Vec::new();
    // SAFETY: walks the list the system returns, then frees it once.
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) == 0 {
            let mut at = list;
            while let Some(a) = at.as_ref() {
                at = a.ifa_next;
                let Some(sa) = a.ifa_addr.as_ref() else { continue };
                let ip: std::net::IpAddr = match i32::from(sa.sa_family) {
                    libc::AF_INET => u32::from_be((*a.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr).to_be_bytes().into(),
                    libc::AF_INET6 => (*a.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr.into(),
                    _ => continue,
                };
                let name = std::ffi::CStr::from_ptr(a.ifa_name).to_string_lossy().into_owned();
                let local6 = matches!(ip, std::net::IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80);
                if !ip.is_loopback() && !local6 {
                    addresses.push((name, ip));
                }
            }
            libc::freeifaddrs(list);
        }
    }
    addresses
}

fn network() -> Part {
    let mut addresses: Vec<(String, String)> = addresses().into_iter().map(|(n, ip)| (n, ip.to_string())).collect();
    addresses.sort();
    let mut cards = Part::new();
    for d in find(&["/sys/class/net/*"]) {
        let name = d.file_name().unwrap_or_default().to_string_lossy().into_owned();
        // Containers come and go with a card each.
        if name != "lo" && !name.starts_with("veth") {
            cards.insert(name, read(d.join("address")).trim().into());
        }
    }
    let servers: Vec<String> = read("/etc/resolv.conf").lines().filter_map(|l| l.strip_prefix("nameserver")).map(|s| s.trim().into()).collect();
    let mut p = Part::new();
    p.insert("addresses".into(), addresses.iter().map(|a| a.1.clone()).collect());
    p.insert("interfaces".into(), Value::Object(cards));
    p.insert("name_servers".into(), servers.into());
    p
}

/// Name and version for programs, such as "ubuntu 24.04", and what a smaller one is built from.
fn distribution(release: &str) -> (String, String) {
    let get = |k: &str| release.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").trim_matches(['"', '\'']).to_lowercase();
    let id = get("ID");
    let from = [("ubuntu", get("UBUNTU_CODENAME")), ("debian", get("DEBIAN_CODENAME"))].into_iter().find(|(n, c)| *n != id && id != "debian" && !c.is_empty());
    (format!("{id} {}", get("VERSION_ID")).trim().to_string(), from.map_or(String::new(), |(n, c)| format!("{n} {c}")))
}

fn system() -> Part {
    let mut p = Part::new();
    let memory: u64 = read("/proc/meminfo").lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok()).unwrap_or(0);
    let booted: i64 = read("/proc/stat").lines().find_map(|l| l.strip_prefix("btime ")?.parse().ok()).unwrap_or(0);
    let cpu = read("/proc/cpuinfo");
    let (distribution, based_on) = distribution(&read("/etc/os-release"));
    let on = |f: &str| if Path::new(f).exists() { "yes" } else { "no" };
    let guard = match first_line("/sys/fs/selinux/enforce").as_str() {
        "1" => "SELinux, enforcing".to_string(),
        "0" => "SELinux, only warning".into(),
        _ if first_line("/sys/module/apparmor/parameters/enabled") == "Y" => "AppArmor".into(),
        _ => "none".into(),
    };
    for (k, v) in [
        ("os", sys::os_name()), ("distribution", distribution), ("based_on", based_on), ("kernel", first_line("/proc/sys/kernel/osrelease")), ("architecture", std::env::consts::ARCH.into()),
        ("cpu", cpu.lines().find_map(|l| l.strip_prefix("model name")).map(|l| l.trim_start_matches([' ', '\t', ':']).to_string()).unwrap_or_default()),
        ("cpus", std::thread::available_parallelism().map_or(0, |n| n.get()).to_string()), ("memory_mb", (memory / 1024).to_string()),
        ("model", first_line("/sys/class/dmi/id/product_name")), ("booted", sys::utc(booted.max(0) as u64 * 1_000_000)[..19].to_string() + "Z"),
        ("access_control", guard), ("restart_needed", on("/run/reboot-required").into()),
    ] {
        if !v.is_empty() {
            p.insert(k.into(), v.into());
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_lists_are_understood() {
        let (mut p, mut s) = (Part::new(), Part::new());
        dpkg("Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2-1\nDescription: x\n\nPackage: old\nStatus: deinstall ok config-files\nVersion: 1\n\n\
              Package: libssl3\nStatus: install ok installed\nSource: openssl\nArchitecture: amd64\nVersion: 3.0-1\n\nPackage: libc6\nStatus: hold ok installed\nSource: glibc (2.36-9)\nArchitecture: amd64\nVersion: 2.36-9+b1\n\n\
              Package: libc-bin\nStatus: install ok installed\nSource: glibc\nArchitecture: amd64\nVersion: 2.36-8\n", &mut p, &mut s);
        apk("C:Q1\nP:musl-utils\nV:1.2.5-r0\no:musl\n\nP:musl\nV:1.2.5-r0\no:musl\n\nP:zlib\nV:1.3\n", &mut p, &mut s);
        assert_eq!(Value::Object(p), json!({"bash:amd64": "5.2-1", "libssl3:amd64": "3.0-1", "libc6:amd64": "2.36-9+b1", "libc-bin:amd64": "2.36-8", "musl": "1.2.5-r0", "musl-utils": "1.2.5-r0", "zlib": "1.3"}));
        assert_eq!(Value::Object(s), json!({"bash": "5.2-1", "openssl": "3.0-1", "glibc": "2.36-9, 2.36-8", "musl": "1.2.5-r0", "zlib": "1.3"}));
        let d = |t: &str| { let (a, b) = distribution(t); format!("{a}|{b}") };
        assert_eq!(d("ID=ubuntu\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble"), "ubuntu 24.04|");
        assert_eq!(d("ID=linuxmint\nVERSION_ID=\"22\"\nUBUNTU_CODENAME=noble"), "linuxmint 22|ubuntu noble");
        assert_eq!(d("ID=\"rhel\"\nVERSION_ID='9.4'"), "rhel 9.4|");
        assert_eq!(d("ID=debian\nVERSION_ID=\"13\"\nDEBIAN_CODENAME=trixie"), "debian 13|");
        assert_eq!(d(""), "|");
    }

    #[test]
    fn administrators_come_from_groups_and_numbers() {
        let passwd = "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nann:x:1000:1000::/home/ann:/bin/bash\nbob:x:1001:27::/home/bob:/bin/bash\nbroken";
        let p = admins(passwd, "sudo:x:27:ann\ndocker:x:99:ann,\nusers:x:100:zoe\n");
        assert_eq!(p.keys().collect::<Vec<_>>(), ["ann (docker)", "ann (sudo)", "bob (sudo)", "root (uid 0)", "toor (uid 0)"]);
        assert_eq!(users(passwd).len(), 4);
    }

    #[test]
    fn this_machine_can_be_described() {
        let mut trouble = vec![];
        let all = Facts::default().collect(&mut trouble);
        assert!(trouble.is_empty(), "{trouble:?}");
        assert!(all["system"].contains_key("os") && !all["users"].is_empty() && !all["autoruns"].is_empty(), "{:?}", all["system"]);
        assert!(all["packages"].len() > 10);
    }

    #[test]
    fn the_search_never_enters_a_users_link_and_has_an_end() {
        let t = tempfile::tempdir().unwrap();
        let at = |n: &str| t.path().join(n);
        fs::create_dir_all(at("own/a.wants/deep")).unwrap();
        fs::create_dir_all(at("elsewhere")).unwrap();
        for f in ["own/x.service", "own/a.wants/y.service", "own/a.wants/deep/z.service", "elsewhere/secret.service"] {
            fs::write(at(f), "").unwrap();
        }
        std::os::unix::fs::symlink(at("elsewhere"), at("own/link")).unwrap();
        std::os::unix::fs::symlink("/", at("own/root")).unwrap();
        let names = |s: &mut Search, p: &str| {
            let p = at(p).to_string_lossy().into_owned();
            s.all(&[&p]).iter().map(|p| p.strip_prefix(t.path()).unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>()
        };
        let mut s = Search::default();
        assert_eq!(names(&mut s, "own/**/*.service"), ["own/x.service", "own/a.wants/y.service", "own/a.wants/deep/z.service"]);
        // SAFETY: has no conditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(names(&mut s, "own/*/*.service"), ["own/a.wants/y.service"], "links of root are followed, others are not");
        }
        assert_eq!(names(&mut s, "own/x.ser*"), ["own/x.service"]);
        assert!(s.cut.is_none());
        let mut few = Search { entries: 3, ..Default::default() };
        names(&mut few, "own/**/*");
        assert!(few.cut.unwrap().contains("too many"));
        fs::create_dir_all(at(&format!("own/{}", "d/".repeat(DEEPEST + 3)))).unwrap();
        let mut s = Search::default();
        names(&mut s, "own/**/*.none");
        assert!(s.cut.unwrap().contains("too deep"));
    }
}
