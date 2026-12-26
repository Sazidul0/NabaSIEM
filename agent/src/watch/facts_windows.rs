//! Where Windows keeps what the inventory asks for.
use super::inventory::{shown, Part, Theirs};
use super::windows::{account, running, sockets};
use crate::sys::{self, text, text_at, wide};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupGetMembers, NetUserEnum, FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_0, UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD, UF_PASSWD_NOTREQD, USER_INFO_20,
};
use windows_sys::Win32::Networking::WinSock::{SOCKADDR_IN, SOCKADDR_IN6};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{CreateWellKnownSid, WinBuiltinAdministratorsSid, PSID};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};

/// Files that attackers change to stay, to hide or to gain rights.
pub const IMPORTANT: &[&str] = &[
    r"%SystemRoot%\System32\drivers\etc", r"%SystemRoot%\System32\*.exe", r"%SystemRoot%\System32\drivers\*.sys", r"%SystemRoot%\*.exe", r"%SystemRoot%\System32\Tasks",
    r"%SystemRoot%\System32\WindowsPowerShell\v1.0\*.ps1", r"%SystemRoot%\System32\GroupPolicy", r"%SystemRoot%\System32\wbem\*.mof",
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup", r"%SystemDrive%\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    r"%SystemDrive%\Users\*\Documents\WindowsPowerShell", r"%SystemDrive%\Users\*\Documents\PowerShell", r"%SystemDrive%\Users\*\.ssh", r"%ProgramData%\ssh",
];
/// Change all the time without meaning anything.
pub const UNIMPORTANT: &[&str] = &[
    r"%ProgramData%\ssh\logs\*", r"%SystemDrive%\Users\*\.ssh\known_hosts*", r"%SystemRoot%\System32\Tasks\Microsoft\Windows\SoftwareProtectionPlatform\*",
    r"%SystemRoot%\System32\Tasks\Microsoft\Windows\UpdateOrchestrator\*", r"%SystemRoot%\System32\Tasks\Microsoft\Windows\Flighting\*",
];
pub fn expand(p: &str) -> String {
    let mut out = p.to_string();
    for (name, usual) in [("SystemRoot", r"C:\Windows"), ("ProgramData", r"C:\ProgramData"), ("SystemDrive", "C:")] {
        out = out.replace(&format!("%{name}%"), &std::env::var(name).unwrap_or(usual.into()));
    }
    out
}
/// What a pattern matches below a folder that a user may own, but not more than `most`.
pub fn below(dir: &Path, pattern: &Path, most: usize) -> Vec<PathBuf> {
    let all = format!(r"{}\{}", glob::Pattern::escape(&dir.to_string_lossy()), pattern.display());
    glob::glob_with(&all, sys::MATCH).into_iter().flatten().flatten().take(most).collect()
}
/// Whether an entry that starts something came with installed software. Installers put
/// their programs where only administrators may write.
pub fn from_software(name: &str, value: &str, changed: bool) -> bool {
    let v = value.to_lowercase();
    !changed && !name.contains(r"\Winlogon\") && [r"\program files", r"\windows\system32\", r"%programfiles", r"%systemroot%\system32\"].iter().any(|d| v.contains(d))
        && !["powershell", "cmd.exe", "mshta", "rundll32", "regsvr32", "wscript", "cscript"].iter().any(|t| v.contains(t))
}

/// Change when software is installed, updated or removed.
pub fn package_places() -> Vec<PathBuf> {
    [r"%SystemRoot%\servicing\Sessions", r"%SystemRoot%\servicing\Sessions\Sessions.xml", r"%SystemRoot%\Logs\CBS\CBS.log", r"%SystemRoot%\Installer"].iter().map(|p| expand(p).into()).collect()
}

pub struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// A root that is not open is refused by Windows, so nothing can go wrong with it.
    pub(crate) fn open(root: HKEY, path: &str) -> Option<Self> {
        let mut h = null_mut();
        // SAFETY: the path ends in zero.
        (unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) } == ERROR_SUCCESS).then_some(Self(h))
    }
    pub fn names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut b = [0u16; 512];
        for i in 0..20_000 {
            let mut n = b.len() as u32;
            // SAFETY: the buffer is as long as we say.
            if unsafe { RegEnumKeyExW(self.0, i, b.as_mut_ptr(), &mut n, null(), null_mut(), null_mut(), null_mut()) } != ERROR_SUCCESS {
                break;
            }
            out.push(text(&b));
        }
        out
    }
    /// All values of this key as text.
    pub fn values(&self) -> Vec<(String, String)> {
        self.exact_values().into_iter().map(|(n, v)| (shown(&n), v)).collect()
    }
    /// The same with the names as Windows has them, which can hold characters of zero.
    pub fn exact_values(&self) -> Vec<(Vec<u16>, String)> {
        const MOST: usize = 512 << 10;
        let mut out = Vec::new();
        // No name is longer than this.
        let (mut name, mut data) = (vec![0u16; 16_384], vec![0u16; 16 * 1024]);
        for i in 0..50_000 {
            loop {
                let (mut n, mut kind, mut len) = (name.len() as u32, 0u32, (data.len() * 2) as u32);
                // SAFETY: both buffers are as long as we say.
                match unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut n, null(), &mut kind, data.as_mut_ptr().cast(), &mut len) } {
                    ERROR_SUCCESS => out.push((name[..(n as usize).min(name.len())].to_vec(), value(kind, &data, len as usize))),
                    ERROR_MORE_DATA if data.len() < MOST => {
                        data.resize((len as usize / 2 + 1).clamp(data.len() * 2, MOST), 0);
                        continue;
                    }
                    // Too large for anything that starts a program. It is there all the same.
                    ERROR_MORE_DATA => out.push((name[..(n as usize).min(name.len())].to_vec(), format!("{len} bytes"))),
                    _ => return out,
                }
                break;
            }
        }
        out
    }
    pub fn get(&self, name: &str) -> Option<String> {
        self.values().into_iter().find(|v| v.0.eq_ignore_ascii_case(name)).map(|v| v.1).filter(|v| !v.is_empty())
    }
}

fn value(kind: u32, data: &[u16], len: usize) -> String {
    let w = &data[..(len / 2).min(data.len())];
    match kind {
        REG_SZ | REG_EXPAND_SZ => text(w),
        REG_MULTI_SZ => String::from_utf16_lossy(w).trim_end_matches('\0').replace('\0', " "),
        REG_DWORD if len >= 4 => (w[0] as u32 | (w[1] as u32) << 16).to_string(),
        _ => format!("{len} bytes"),
    }
}

/// Settings of every user who is signed in, and of the machine. Accounts of Entra ID have
/// numbers that begin with S-1-12-1.
pub fn users_hives() -> Vec<(String, HKEY, String)> {
    // SAFETY: a fixed key that needs no closing.
    let loaded = Key::open(HKEY_USERS, "").map(|k| k.names()).unwrap_or_default();
    let mut all = vec![("HKLM".to_string(), HKEY_LOCAL_MACHINE, String::new())];
    all.extend(loaded.into_iter().filter(|s| (s.starts_with("S-1-5-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes")).map(|s| (format!("HKU\\{s}"), HKEY_USERS, format!("{s}\\"))));
    all
}

#[derive(Default)]
pub struct Facts {
    theirs: Theirs,
}

impl Facts {
    /// What the last look found in the settings of those who are signed in, and who has any.
    pub fn theirs(&mut self) -> Option<(Theirs, impl Fn(&str) -> bool)> {
        let all = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList").map(|k| k.names());
        Some((std::mem::take(&mut self.theirs), move |who: &str| all.as_ref().is_none_or(|a| a.iter().any(|n| n.eq_ignore_ascii_case(who)))))
    }
    /// Leaves out a part that cannot be read, and says why.
    pub fn collect(&mut self, trouble: &mut Vec<String>) -> BTreeMap<String, Part> {
        let (autoruns, mut packages) = (autoruns(), updates());
        self.theirs.clear();
        for (shown, root, under) in users_hives() {
            let brought = packages_of(root, &under);
            if root == HKEY_USERS {
                let own = format!("{shown}\\");
                let starts = autoruns.iter().filter(|(k, _)| k.starts_with(&own)).map(|(k, v)| (k.clone(), v.clone())).collect();
                self.theirs.insert(under.trim_end_matches('\\').into(), BTreeMap::from([("autoruns".into(), starts), ("packages".into(), brought.clone())]));
            }
            packages.extend(brought);
        }
        let mut all = BTreeMap::from([("system".to_string(), system()), ("network".into(), network()), ("autoruns".into(), autoruns), ("packages".into(), packages), ("ports".into(), ports())]);
        for (name, part) in [("users", users()), ("admins", admins())] {
            match part {
                Ok(p) => drop(all.insert(name.into(), p)),
                Err(e) => trouble.push(e),
            }
        }
        all
    }
}

/// One part, freshly read.
pub fn one(name: &str) -> Result<Part, String> {
    Ok(match name {
        "users" => users()?,
        "admins" => admins()?,
        "ports" => ports(),
        "network" => network(),
        _ => return Err(format!("there is no part '{name}'")),
    })
}

/// Every address of this machine that others can reach.
pub fn addresses() -> Vec<std::net::IpAddr> {
    network()["addresses"].as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse().ok()).collect()
}

fn users() -> Result<Part, String> {
    let mut p = Part::new();
    let mut resume = 0u32;
    loop {
        let (mut b, mut n, mut total): (*mut u8, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: Windows allocates the list. It is read up to `n` entries and freed once.
        unsafe {
            let r = NetUserEnum(null(), 20, FILTER_NORMAL_ACCOUNT, &mut b, 128 * 1024, &mut n, &mut total, &mut resume);
            if r != 0 && r != ERROR_MORE_DATA {
                return Err(format!("the accounts cannot be listed (error {r})"));
            }
            for u in std::slice::from_raw_parts(if n == 0 { std::ptr::NonNull::dangling().as_ptr() } else { b.cast::<USER_INFO_20>() }, n as usize) {
                let mut v = vec![if u.usri20_flags & UF_ACCOUNTDISABLE != 0 { "disabled" } else { "active" }];
                if u.usri20_flags & UF_PASSWD_NOTREQD != 0 {
                    v.push("may have no password");
                }
                if u.usri20_flags & UF_DONT_EXPIRE_PASSWD != 0 {
                    v.push("password never expires");
                }
                p.insert(text_at(u.usri20_name), v.join(", ").into());
            }
            if !b.is_null() {
                NetApiBufferFree(b.cast());
            }
            // A domain controller holds every account of the domain.
            if r != ERROR_MORE_DATA || p.len() > 20_000 {
                return Ok(p);
            }
        }
    }
}

/// The number of an account as text.
///
/// # Safety
/// `sid` has to point to an account number that Windows has written.
unsafe fn number(sid: PSID) -> String {
    let mut p = null_mut();
    // SAFETY: Windows allocates the text, which is freed once.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut p) == 0 {
            return "an account that no longer exists".into();
        }
        let s = text_at(p);
        LocalFree(p.cast());
        s
    }
}

fn admins() -> Result<Part, String> {
    let mut p = Part::new();
    // The group has another name in every language, but always the same number.
    // SAFETY: buffers are as long as we say; the list is freed once.
    unsafe {
        let (mut sid, mut n) = ([0u64; 16], 128u32);
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid.as_mut_ptr().cast(), &mut n) == 0 {
            return Err("the group of administrators cannot be found".into());
        }
        let full = account(sid.as_mut_ptr().cast());
        let group = full.rsplit('\\').next().unwrap_or("").to_string();
        let (mut b, mut n, mut total): (*mut u8, u32, u32) = (null_mut(), 0, 0);
        let r = NetLocalGroupGetMembers(null(), wide(&group).as_ptr(), 0, &mut b, u32::MAX, &mut n, &mut total, null_mut());
        if r != 0 {
            return Err(format!("the members of {group} cannot be listed (error {r})"));
        }
        for m in std::slice::from_raw_parts(if n == 0 { std::ptr::NonNull::dangling().as_ptr() } else { b.cast::<LOCALGROUP_MEMBERS_INFO_0>() }, n as usize) {
            // The number tells who it is. The name can be missing for a while, or for ever.
            let (name, id) = (account(m.lgrmi0_sid), number(m.lgrmi0_sid));
            p.insert(format!("{} ({group})", if name.is_empty() { &id } else { &name }), id.into());
        }
        if !b.is_null() {
            NetApiBufferFree(b.cast());
        }
    }
    Ok(p)
}

fn ports() -> Part {
    let names: HashMap<u32, String> = running().into_iter().map(|p| (p.0, p.2)).collect();
    // High numbers are given out for a moment, to programs that ask something.
    sockets(true).into_iter().filter(|s| s.state == 2 && (s.protocol == "tcp" || s.local.1 < 49_152))
        .map(|s| (format!("{} {}:{}", s.protocol, s.local.0, s.local.1), names.get(&s.pid).cloned().unwrap_or_default().into())).collect()
}

/// Software of the machine or of one person.
fn packages_of(root: HKEY, under: &str) -> Part {
    let mut p = Part::new();
    for path in [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"] {
        let Some(k) = Key::open(root, &format!("{under}{path}")) else { continue };
        for name in k.names() {
            let Some(k) = Key::open(root, &format!("{under}{path}\\{name}")) else { continue };
            let v: HashMap<String, String> = k.values().into_iter().collect();
            if let Some(title) = v.get("DisplayName").filter(|t| !t.is_empty()) {
                p.insert(brief(title), v.get("DisplayVersion").map(|v| brief(v)).unwrap_or_default().into());
            }
        }
    }
    p
}
fn updates() -> Part {
    let mut p = Part::new();
    if let Some(k) = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages") {
        // Updates of Windows itself.
        for n in k.names().iter().filter(|n| n.starts_with("Package_for_KB")) {
            let kb = n.trim_start_matches("Package_for_").split(['~', '_']).next().unwrap_or(n);
            p.insert(format!("Windows update {kb}"), "".into());
        }
    }
    p
}

/// Any value in these keys names a program to start.
pub const RUN: [&str; 6] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];
/// Long texts are kept by their beginning and a fingerprint. Anybody can write into settings
/// of their own whatever they like.
fn brief(v: &str) -> String {
    if v.len() <= 8000 {
        return v.into();
    }
    format!("{}... content {}", crate::feed::cut(v, 4000), hex::encode(&Sha256::digest(v)[..8]))
}

pub fn autoruns() -> Part {
    let mut p = Part::new();
    for (shown, root, under) in users_hives() {
        for path in RUN {
            let all = Key::open(root, &format!("{under}{path}")).map(|k| k.values()).unwrap_or_default();
            let more = all.len().saturating_sub(2000);
            for (n, v) in all.into_iter().take(2000) {
                p.insert(format!("{shown}\\{path}\\{n}"), brief(&v).into());
            }
            if more > 0 {
                p.insert(format!("{shown}\\{path}\\(more)"), "more entries than anybody needs, which are not listed".into());
            }
        }
        // Single values that name a program to start.
        for (path, names) in [
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", &["Shell", "Userinit", "Taskman", "VmApplet"][..]),
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", &["AppInit_DLLs", "Load", "Run"][..]),
            (r"SYSTEM\CurrentControlSet\Control\Session Manager", &["BootExecute"][..]),
            (r"SYSTEM\CurrentControlSet\Control\Lsa", &["Authentication Packages", "Security Packages", "Notification Packages"][..]),
            (r"Environment", &["UserInitMprLogonScript"][..]),
        ] {
            if let Some(k) = Key::open(root, &format!("{under}{path}")) {
                for n in names {
                    if let Some(v) = k.get(n) {
                        p.insert(format!("{shown}\\{path}\\{n}"), brief(&v).into());
                    }
                }
            }
        }
    }
    // A "debugger" starts in place of the program it is set for.
    let ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    if let Some(k) = Key::open(HKEY_LOCAL_MACHINE, ifeo) {
        for n in k.names() {
            if let Some(v) = Key::open(HKEY_LOCAL_MACHINE, &format!("{ifeo}\\{n}")).and_then(|k| k.get("Debugger")) {
                p.insert(format!("HKLM\\{ifeo}\\{n}\\Debugger"), v.into());
            }
        }
    }
    let services = r"SYSTEM\CurrentControlSet\Services";
    if let Some(k) = Key::open(HKEY_LOCAL_MACHINE, services) {
        for n in k.names() {
            let Some(k) = Key::open(HKEY_LOCAL_MACHINE, &format!("{services}\\{n}")) else { continue };
            let v: HashMap<String, String> = k.values().into_iter().collect();
            let Some(image) = v.get("ImagePath").filter(|i| !i.is_empty()) else { continue };
            // Services hosted by svchost name their code in a second place.
            let dll = Key::open(HKEY_LOCAL_MACHINE, &format!("{services}\\{n}\\Parameters")).and_then(|k| k.get("ServiceDll")).map(|d| format!(", {d}")).unwrap_or_default();
            let when = match v.get("Start").map(String::as_str) {
                Some("0") => "at boot",
                Some("1") => "with the system",
                Some("2") => "automatically",
                Some("3") => "when asked",
                _ => "disabled",
            };
            p.insert(format!("service {n}"), format!("{image}{dll} ({when})").into());
        }
    }
    let tasks = PathBuf::from(expand(r"%SystemRoot%\System32\Tasks"));
    let mut todo = vec![tasks.clone()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(e.path()),
                Ok(t) if t.is_file() => {
                    let name = e.path().strip_prefix(&tasks).unwrap_or(&e.path()).display().to_string();
                    p.insert(format!("task {name}"), task(&e.path()).into());
                }
                _ => {}
            }
        }
    }
    for pattern in [r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup\*", r"%SystemDrive%\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*"] {
        for f in glob::glob_with(&expand(pattern), sys::MATCH).into_iter().flatten().flatten().filter(|f| f.is_file() && f.file_name().is_some_and(|n| n != "desktop.ini")).take(5_000) {
            p.insert(f.display().to_string(), startup_file(&f).into());
        }
    }
    p
}

/// Small scripts are shown as they are, because what they start is what matters.
fn startup_file(path: &Path) -> String {
    let b = sys::read_part(path, 8 << 20);
    let script = path.extension().is_some_and(|x| ["cmd", "bat", "ps1", "vbs", "js", "url"].iter().any(|s| x.eq_ignore_ascii_case(s)));
    let text = match b.strip_prefix(&[0xff, 0xfe]) {
        Some(w) => String::from_utf16_lossy(&w.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        None => String::from_utf8_lossy(&b).into_owned(),
    };
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if script && b.len() < 1000 && !lines.is_empty() {
        return lines.join("; ");
    }
    format!("content {}", hex::encode(&Sha256::digest(&b)[..8]))
}

/// What a scheduled task starts. The files are XML, usually in UTF-16.
fn task(path: &Path) -> String {
    let b = sys::read_part(path, 8 << 20);
    let xml = match b.strip_prefix(&[0xff, 0xfe]) {
        Some(w) => String::from_utf16_lossy(&w.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        None => String::from_utf8_lossy(&b).trim_start_matches('\u{feff}').to_string(),
    };
    let what = roxmltree::Document::parse(&xml).ok().map(|d| {
        let get = |n: roxmltree::Node, k: &str| n.children().find(|c| c.tag_name().name() == k).and_then(|c| c.text()).unwrap_or("").trim().to_string();
        let off = d.descendants().any(|n| n.tag_name().name() == "Enabled" && n.parent().is_some_and(|p| p.tag_name().name() == "Settings") && n.text().is_some_and(|t| t.trim() == "false"));
        let what = d.descendants().filter_map(|n| match n.tag_name().name() {
            "Exec" => Some(format!("{} {}", get(n, "Command"), get(n, "Arguments")).trim().to_string()),
            "ComHandler" => Some(format!("COM {}", get(n, "ClassId"))),
            _ => None,
        }).collect::<Vec<_>>().join("; ");
        if off && !what.is_empty() { what + " (disabled)" } else { what }
    });
    what.filter(|w| !w.is_empty()).unwrap_or_else(|| format!("content {}", hex::encode(&Sha256::digest(&b)[..8])))
}

fn network() -> Part {
    let (mut addresses, mut cards, mut servers) = (Vec::<String>::new(), Part::new(), Vec::<String>::new());
    let mut n = 64 * 1024u32;
    // SAFETY: the buffer is aligned and as long as we say. Every pointer in the list
    // leads into it, or is null.
    unsafe {
        for _ in 0..4 {
            let mut b = vec![0u64; n as usize / 8 + 1];
            let r = GetAdaptersAddresses(0, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, null(), b.as_mut_ptr().cast(), &mut n);
            if r == 111 {
                continue; // Too small. `n` now holds the size it needs.
            }
            let mut at = if r == 0 { b.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>() } else { null() };
            while let Some(a) = at.as_ref() {
                at = a.Next;
                let ip = |s: *mut windows_sys::Win32::Networking::WinSock::SOCKADDR| -> Option<std::net::IpAddr> {
                    match s.as_ref()?.sa_family {
                        2 => Some((*s.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes().into()),
                        23 => Some((*s.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte.into()),
                        _ => None,
                    }
                };
                let outside = |i: &std::net::IpAddr| !i.is_loopback() && !matches!(i, std::net::IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80);
                let mut u = a.FirstUnicastAddress;
                while let Some(x) = u.as_ref() {
                    addresses.extend(ip(x.Address.lpSockaddr).filter(outside).map(|i| i.to_string()));
                    u = x.Next;
                }
                let mut d = a.FirstDnsServerAddress;
                while let Some(x) = d.as_ref() {
                    servers.extend(ip(x.Address.lpSockaddr).filter(|i| !i.to_string().starts_with("fec0:")).map(|i| i.to_string()));
                    d = x.Next;
                }
                let mac: Vec<String> = a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)].iter().map(|b| format!("{b:02x}")).collect();
                if !mac.is_empty() {
                    cards.insert(text_at(a.FriendlyName), mac.join(":").into());
                }
            }
            break;
        }
    }
    addresses.sort();
    servers.sort();
    servers.dedup();
    BTreeMap::from([("addresses", json!(addresses)), ("interfaces", Value::Object(cards)), ("name_servers", json!(servers))]).into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn system() -> Part {
    let mut p = Part::new();
    // SAFETY: the struct says how large it is.
    let (memory, up) = unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        GlobalMemoryStatusEx(&mut m);
        (m.ullTotalPhys >> 20, GetTickCount64() as i64)
    };
    // To the minute, because it is worked out from two clocks.
    let booted = sys::utc(((sys::now_ms() - up) / 60_000 * 60_000).max(0) as u64 * 1000);
    let joined = sys::registry(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Domain").unwrap_or_default();
    for (k, v) in [
        ("os", sys::os_name()), ("distribution", sys::distribution()), ("architecture", std::env::consts::ARCH.into()), ("cpu", sys::registry(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString").unwrap_or_default().trim().into()),
        ("cpus", std::thread::available_parallelism().map_or(0, |n| n.get()).to_string()), ("memory_mb", memory.to_string()),
        ("model", sys::registry(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName").unwrap_or_default()), ("domain", joined), ("booted", booted[..16].to_string() + "Z"),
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
    fn this_machine_can_be_described() {
        let mut trouble = vec![];
        let all = Facts::default().collect(&mut trouble);
        assert!(trouble.is_empty(), "{trouble:?}");
        assert!(all["system"].contains_key("os") && !all["autoruns"].is_empty() && !all["users"].is_empty(), "{all:?}");
        assert!(all["autoruns"].keys().any(|k| k.starts_with("service ")));
    }

    #[test]
    fn tasks_are_read_in_both_encodings() {
        let t = tempfile::tempdir().unwrap();
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?><Task xmlns="x"><Actions><Exec><Command>C:\x.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>"#;
        let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain(xml.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        for b in [wide, xml.as_bytes().to_vec()] {
            let (file, mut short) = (t.path().join("t"), [0u16; 1024]);
            std::fs::write(&file, b).unwrap();
            // Every folder may have a short name as well, such as RUNNER~1. That is no link.
            let from: Vec<u16> = file.to_string_lossy().encode_utf16().chain([0]).collect();
            // SAFETY: the text ends in zero, and the buffer is as long as we say.
            let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(from.as_ptr(), short.as_mut_ptr(), 1024) } as usize;
            for p in [file, String::from_utf16(&short[..n]).unwrap().into()] {
                assert_eq!(task(&p), r"C:\x.exe -q", "{}", p.display());
            }
        }
    }
}
