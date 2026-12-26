//! The measures on Windows. Most are calls to Windows itself. The few tools are
//! started by their full path, with fixed options and only checked names.
use super::files::{self, Kept};
use super::{Order, Wall};
use crate::programs::Program;
use crate::sys::{self, text_at, wide};
use crate::watch::facts::{self, expand, Key};
use crate::watch::inventory::{key_and_value, shown};
use crate::watch::windows::{allow, look_at, running, Owned};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Wdk::System::Registry::{KeyValuePartialInformation, NtDeleteValueKey, NtQueryValueKey, NtSetValueKey};
use windows_sys::Win32::Foundation::{LocalFree, RtlNtStatusToDosError, HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetUserGetInfo, NetUserSetInfo, UF_ACCOUNTDISABLE, USER_INFO_1008, USER_INFO_20};
use windows_sys::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{LookupAccountNameW, SetFileSecurityW, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileDispositionInfoEx, FileRenameInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, READ_CONTROL,
};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::RemoteDesktop::{WTSEnumerateSessionsW, WTSFreeMemory, WTSLogoffSession, WTSQuerySessionInformationW, WTSDomainName, WTSUserName, WTS_INFO_CLASS, WTS_SESSION_INFOW};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{IsProcessCritical, OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

/// Orders are only taken by the service, and that runs as the system itself.
pub fn has_every_right() -> bool {
    true
}
const NO_WINDOW: u32 = 0x0800_0000;

fn run(name: &str, args: &[&str]) -> Result<String> {
    let path = PathBuf::from(expand(r"%SystemRoot%\System32")).join(name);
    let out = sys::output(Command::new(&path).args(args).creation_flags(NO_WINDOW), "").with_context(|| format!("starting {}", path.display()))?;
    let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    ensure!(out.status.success(), "{name} refused: {}", said.split_whitespace().take(60).collect::<Vec<_>>().join(" "));
    Ok(said)
}
fn last(doing: &str) -> anyhow::Error {
    anyhow::Error::from(io::Error::last_os_error()).context(doing.to_string())
}

// ---- Programs

fn target(o: &Order) -> Result<(u32, Program)> {
    let pid = o.args["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).context("the order names no process")?;
    let p = look_at(pid).with_context(|| format!("process {pid} has ended already"))?;
    ensure!(p.start > 0, "Windows protects process {pid} ({})", p.image);
    o.means(pid, &p.image, p.start)?;
    Ok((pid, p))
}
/// Its number, and when it really started.
#[cfg(feature = "dfir")]
pub fn program(o: &Order) -> Result<(u32, i64)> {
    target(o).map(|(pid, p)| (pid, p.start))
}

/// What nobody should stop from afar: without these Windows itself stops.
const VITAL: [&str; 10] = ["smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "registry", "memcompression"];

fn check_target(pid: u32, p: &Program) -> Result<()> {
    let image = p.image.to_lowercase();
    let name = image.rsplit('\\').next().unwrap_or("");
    // Some folders inside System32 can be written to by everyone.
    let of_windows = !image.contains('\\') || image.strip_prefix(&expand(r"%SystemRoot%\System32\").to_lowercase()).is_some_and(|r| !r.contains('\\'));
    ensure!(pid > 4 && !(of_windows && VITAL.contains(&name)), "{} keeps this machine running", p.image);
    let mut vital = 0;
    // SAFETY: the handle is checked and owned, and the answer is one number.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !h.is_null() {
            IsProcessCritical(Owned(h).0, &mut vital);
        }
    }
    ensure!(vital == 0, "Windows stops when {} (process {pid}) ends", p.image);
    let up: HashMap<u32, u32> = running().into_iter().map(|p| (p.0, p.1)).collect();
    let mut me = std::process::id();
    for _ in 0..50 {
        ensure!(me != pid, "the agent itself runs below process {pid}");
        match up.get(&me) {
            Some(p) if *p != 0 => me = *p,
            _ => break,
        }
    }
    Ok(())
}

pub fn process(o: &Order) -> Result<String> {
    let (pid, p) = target(o)?;
    check_target(pid, &p)?;
    Ok(p.image)
}

#[cfg(feature = "dfir")]
pub fn program_file(o: &Order) -> Result<(File, String)> {
    let (_, p) = target(o)?;
    ensure!(sys::on_own_disk(Path::new(&p.image)), "{} is not on a disk of this machine. Opening it would sign in to another one", p.image);
    Ok((sys::open_log(Path::new(&p.image), false).with_context(|| format!("opening {}", p.image))?, p.image))
}

fn open_to_stop(pid: u32) -> Option<Owned> {
    // SAFETY: the handle is checked and owned.
    let h = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!h.is_null()).then(|| Owned(h))
}

/// Ends a process and everything it started. As long as the handles are open, no
/// other program can be given one of these numbers.
pub fn stop(o: &Order) -> Result<String> {
    allow(&["SeDebugPrivilege"]);
    let pid = target(o)?.0;
    let root = open_to_stop(pid).ok_or_else(|| last(&format!("opening process {pid}")))?;
    let (_, p) = target(o)?;
    check_target(pid, &p)?;
    let service = service_of(pid);
    let began = sys::now_ms();
    // SAFETY: the handle is open and allows this.
    ensure!(unsafe { TerminateProcess(root.0, 1) } != 0, last(&format!("Windows protects {}", p.image)));
    let mut tree: HashMap<u32, (Owned, i64)> = HashMap::from([(pid, (root, p.start))]);
    let mut refused = Vec::new();
    for _ in 0..10 {
        let mut fresh = 0;
        for (q, up, name) in running() {
            let Some(from) = tree.get(&up).map(|x| x.1) else { continue };
            if tree.contains_key(&q) || q == std::process::id() || refused.iter().any(|r: &(u32, i64, String)| r.0 == q) {
                continue;
            }
            let (Some(h), Some(start)) = (open_to_stop(q), look_at(q).map(|c| c.start)) else { continue };
            // Its parent's number belonged to someone else before.
            if start < from {
                continue;
            }
            // SAFETY: as above.
            if unsafe { TerminateProcess(h.0, 1) } == 0 {
                refused.push((q, start, name));
                continue;
            }
            tree.insert(q, (h, start));
            fresh += 1;
        }
        if fresh == 0 {
            break;
        }
    }
    let until = Instant::now() + Duration::from_secs(5);
    for (h, _) in tree.values() {
        let left = until.saturating_duration_since(Instant::now()).as_millis() as u32;
        // SAFETY: the handle is open and allows waiting.
        ensure!(unsafe { WaitForSingleObject(h.0, left) } == WAIT_OBJECT_0, "process {pid} does not end. A driver may be holding it");
    }
    let mut text = format!("{} was stopped", p.image);
    if tree.len() > 1 {
        let _ = write!(text, ", with {} program(s) it had started", tree.len() - 1);
    }
    // Some end by themselves together with the program they belong to.
    refused.retain(|r| look_at(r.0).is_some_and(|c| c.start == r.1));
    if !refused.is_empty() {
        let _ = write!(text, ". Windows would not end {}", refused.iter().map(|r| r.2.as_str()).collect::<Vec<_>>().join(", "));
    }
    std::thread::sleep(Duration::from_millis(1500));
    if let Some(q) = running().into_iter().filter(|q| !tree.contains_key(&q.0)).filter_map(|q| look_at(q.0)).find(|q| q.start >= began - 100 && q.image == p.image && q.cmdline == p.cmdline) {
        let _ = write!(text, ". The same program runs again as process {}", q.pid);
    }
    if let Some(s) = service {
        let _ = write!(text, ". It belonged to the service {s}, which may start it again");
    }
    Ok(text)
}

// ---- Services

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}
fn manager() -> Result<Service> {
    // SAFETY: the handle is checked and owned.
    let m = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) };
    if m.is_null() { Err(last("talking to the service manager")) } else { Ok(Service(m)) }
}
fn service(name: &str) -> Result<Service> {
    let m = manager()?;
    // SAFETY: the name ends in zero, and the handle is checked and owned.
    let s = unsafe { OpenServiceW(m.0, wide(name).as_ptr(), SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP) };
    if s.is_null() { Err(last(&format!("opening the service {name}"))) } else { Ok(Service(s)) }
}
fn state(s: &Service) -> u32 {
    // SAFETY: the struct is ours.
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        if QueryServiceStatus(s.0, &mut st) == 0 { SERVICE_STOPPED } else { st.dwCurrentState }
    }
}

fn service_of(pid: u32) -> Option<String> {
    let m = manager().ok()?;
    let mut b = vec![0u64; 32 * 1024];
    let (mut need, mut n, mut next) = (0, 0, 0);
    loop {
        // SAFETY: the buffer is aligned and as long as we say. The names lie inside it.
        unsafe {
            let ok = EnumServicesStatusExW(m.0, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, b.as_mut_ptr().cast(), (b.len() * 8) as u32, &mut need, &mut n, &mut next, null());
            let all = std::slice::from_raw_parts(b.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), n as usize);
            if let Some(s) = all.iter().find(|s| s.ServiceStatusProcess.dwProcessId == pid) {
                return Some(text_at(s.lpServiceName));
            }
            if ok != 0 || n == 0 {
                return None;
            }
        }
    }
}

fn set_start(name: &str, kind: u32) -> Result<()> {
    let s = service(name)?;
    // SAFETY: only the way it starts is changed.
    ensure!(unsafe { ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, kind, SERVICE_NO_CHANGE, null(), null(), null_mut(), null(), null(), null(), null()) } != 0, last(&format!("changing the service {name}")));
    Ok(())
}

// ---- Addresses

pub fn own_addresses() -> Vec<IpAddr> {
    facts::addresses()
}

const RULES: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

pub fn wall_works() -> Result<()> {
    let get = |path: String, name: &str| Key::open(HKEY_LOCAL_MACHINE, &path).and_then(|k| k.get(name));
    // Whoever switched it off can hardly say later in which kind of network the machine is.
    for (local, policy, name) in [("DomainProfile", "DomainProfile", "the domain"), ("StandardProfile", "PrivateProfile", "private networks"), ("PublicProfile", "PublicProfile", "public networks")] {
        let policy = format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{policy}");
        let on = get(policy.clone(), "EnableFirewall").or_else(|| get(format!("{RULES}\\{local}"), "EnableFirewall"));
        ensure!(on.as_deref() != Some("0"), "Windows Firewall is switched off for {name}. Without it nothing can be blocked");
        ensure!(get(policy, "AllowLocalPolicyMerge").as_deref() != Some("0"), "a policy of the domain makes Windows ignore firewall rules that are set on the machine itself");
    }
    ensure!(state(&service_to_look("MpsSvc")?) == SERVICE_RUNNING, "the service of Windows Firewall does not run");
    Ok(())
}
fn service_to_look(name: &str) -> Result<Service> {
    let m = manager()?;
    // SAFETY: the name ends in zero, and the handle is checked and owned.
    let s = unsafe { OpenServiceW(m.0, wide(name).as_ptr(), SERVICE_QUERY_STATUS) };
    if s.is_null() { Err(last(&format!("opening the service {name}"))) } else { Ok(Service(s)) }
}

/// Everything except these ranges of addresses. Rules that block win over rules that allow,
/// so the only way to leave one address open is not to name it.
fn others(open: &[(u128, u128)], max: u128, show: impl Fn(u128) -> String) -> String {
    let mut open = open.to_vec();
    open.sort_unstable();
    let (mut from, mut out) = (Some(0u128), Vec::new());
    for (a, b) in open {
        let Some(f) = from else { break };
        if f < a {
            out.push(if f == a - 1 { show(f) } else { format!("{}-{}", show(f), show(a - 1)) });
        }
        from = if b >= max { None } else { Some(f.max(b + 1)) };
    }
    out.extend(from.map(|f| if f == max { show(f) } else { format!("{}-{}", show(f), show(max)) }));
    out.join(",")
}

/// UDP without the ports on which a machine is given its own address.
const UDP: [&str; 2] = ["protocol=udp", "localport=0-67,69-545,547-65535"];
/// Where the servers that hand out addresses are: networks inside, and calls to everybody.
const NEAR: [(&str, &str); 6] = [("10.0.0.0", "10.255.255.255"), ("100.64.0.0", "100.127.255.255"), ("169.254.0.0", "169.254.255.255"), ("172.16.0.0", "172.31.255.255"), ("192.168.0.0", "192.168.255.255"), ("255.255.255.255", "255.255.255.255")];
const NEAR6: [(&str, &str); 2] = [("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ("ff02::", "ff02:ffff:ffff:ffff:ffff:ffff:ffff:ffff")];

fn number(a: &str) -> u128 {
    match a.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => u32::from(v) as u128,
        Ok(IpAddr::V6(v)) => u128::from(v),
        Err(_) => 0,
    }
}
fn show4(v: u128) -> String {
    Ipv4Addr::from(v as u32).to_string()
}
fn show6(v: u128) -> String {
    Ipv6Addr::from(v).to_string()
}
/// The servers that gave this machine its address. Some networks use public ones.
fn address_servers() -> Vec<Ipv4Addr> {
    const ALL: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let cards = Key::open(HKEY_LOCAL_MACHINE, ALL).map(|k| k.names()).unwrap_or_default();
    let mut all: Vec<Ipv4Addr> = cards.iter().filter_map(|c| Key::open(HKEY_LOCAL_MACHINE, &format!(r"{ALL}\{c}"))?.get("DhcpServer")?.parse().ok()).collect();
    all.sort();
    all.dedup();
    all
}

/// Name and settings of every rule that is needed.
fn rules(w: &Wall, address_servers: &[Ipv4Addr]) -> BTreeMap<String, Vec<String>> {
    let mut all = BTreeMap::new();
    let mut add = |id: i64, what: &str, args: &[&str]| {
        for dir in ["in", "out"] {
            all.insert(format!("NabaSIEM-{id}-{what}-{dir}"), [&format!("dir={dir}") as &str].iter().chain(args).map(|s| s.to_string()).collect::<Vec<_>>());
        }
    };
    for (id, ip) in &w.block {
        add(*id, "block", &[&format!("remoteip={}", ip.to_canonical())]);
    }
    if let Some((id, servers)) = &w.alone {
        let ips: Vec<IpAddr> = servers.iter().map(|s| s.ip().to_canonical()).collect();
        let one = |v: u128| (v, v);
        let four: Vec<_> = ips.iter().filter_map(|i| if let IpAddr::V4(v) = i { Some(one(u32::from(*v) as u128)) } else { None }).collect();
        let six: Vec<_> = ips.iter().filter_map(|i| if let IpAddr::V6(v) = i { Some(one(u128::from(*v))) } else { None }).collect();
        let far4 = format!("remoteip={}", others(&four, u32::MAX as u128, show4));
        let far6 = format!("remoteip={}", others(&six, u128::MAX, show6));
        for (v, far) in [("4", &far4), ("6", &far6)] {
            add(*id, &format!("tcp{v}"), &["protocol=tcp", far]);
            add(*id, &format!("udp{v}"), &[UDP[0], UDP[1], far]);
        }
        // Being given an address stays possible, but only from servers that do that. Otherwise
        // the two ports would be a way out.
        let near: Vec<_> = NEAR.iter().map(|(a, b)| (number(a), number(b))).chain(address_servers.iter().map(|a| one(u32::from(*a) as u128))).collect();
        let near6: Vec<_> = NEAR6.iter().map(|(a, b)| (number(a), number(b))).collect();
        add(*id, "lease4", &[UDP[0], "localport=68", &format!("remoteip={}", others(&near, u32::MAX as u128, show4))]);
        add(*id, "lease4p", &[UDP[0], "localport=68", "remoteport=0-66,68-65535"]);
        add(*id, "lease4x", &[UDP[0], "localport=68", &far6]);
        add(*id, "lease6", &[UDP[0], "localport=546", &format!("remoteip={}", others(&near6, u128::MAX, show6))]);
        add(*id, "lease6p", &[UDP[0], "localport=546", "remoteport=0-546,548-65535"]);
        add(*id, "lease6x", &[UDP[0], "localport=546", &far4]);
        add(*id, "ping4", &["protocol=icmpv4"]);
        // The rest of ICMPv6 finds neighbours, without which version 6 does not work at all.
        add(*id, "ping6", &["protocol=icmpv6:128,any"]);
        add(*id, "pong6", &["protocol=icmpv6:129,any"]);
        // Ways to wrap one connection into another.
        for p in ["41", "47", "50", "51", "132"] {
            add(*id, &format!("proto{p}"), &[&format!("protocol={p}")]);
        }
        for (i, ip) in ips.iter().enumerate().filter(|(i, ip)| !ips[..*i].contains(ip)) {
            let ports: Vec<_> = servers.iter().filter(|s| s.ip().to_canonical() == *ip).map(|s| one(s.port() as u128)).collect();
            add(*id, &format!("server{i}t"), &["protocol=tcp", &format!("remoteip={ip}"), &format!("remoteport={}", others(&ports, 65_535, |p| p.to_string()))]);
            add(*id, &format!("server{i}u"), &[UDP[0], UDP[1], &format!("remoteip={ip}")]);
        }
    }
    all
}

/// What we asked for, and how Windows wrote it down right after. Empty after a start, so all
/// are made again. The same rule can come with other addresses, when the server moves or
/// another machine gives out addresses.
static MADE: Mutex<BTreeMap<String, (Vec<String>, String)>> = Mutex::new(BTreeMap::new());

/// Our rules as Windows keeps them.
fn there() -> BTreeMap<String, String> {
    let all = Key::open(HKEY_LOCAL_MACHINE, &format!("{RULES}\\FirewallRules")).map(|k| k.values()).unwrap_or_default();
    all.iter().filter_map(|(_, v)| {
        let name = v.split('|').find_map(|f| f.strip_prefix("Name="))?;
        name.starts_with("NabaSIEM-").then(|| (name.to_string(), v.clone()))
    }).collect()
}

pub fn set_wall(w: &Wall) -> Result<()> {
    let (want, now) = (rules(w, &address_servers()), there());
    let mut made = MADE.lock().unwrap_or_else(|p| p.into_inner());
    let remove = |name: &str| run("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &format!("name={name}")]);
    for name in now.keys().filter(|n| !want.contains_key(*n)) {
        remove(name)?;
    }
    // One after the other, so that all but one hold at every moment.
    for (name, args) in want.iter().filter(|(n, args)| now.get(*n).is_none_or(|v| made.get(*n).is_none_or(|m| (&m.0, &m.1) != (*args, v)))) {
        if now.contains_key(name) {
            remove(name)?;
        }
        let name = format!("name={name}");
        let mut all = vec!["advfirewall", "firewall", "add", "rule", &name, "action=block", "enable=yes", "profile=any"];
        all.extend(args.iter().map(String::as_str));
        run("netsh.exe", &all)?;
    }
    *made = there().into_iter().filter(|(_, v)| v.contains("|Action=Block|") && v.contains("|Active=TRUE|")).filter_map(|(n, v)| Some((n.clone(), (want.get(&n)?.clone(), v)))).collect();
    drop(made);
    ensure!(wall_stands(w), "Windows Firewall did not keep the rules");
    Ok(())
}

pub fn wall_stands(w: &Wall) -> bool {
    let (want, now) = (rules(w, &address_servers()), there());
    let made = MADE.lock().unwrap_or_else(|p| p.into_inner());
    want.len() == now.len() && made.len() == now.len() && want.iter().all(|(n, args)| made.get(n).is_some_and(|m| m.0 == *args && now.get(n) == Some(&m.1))) && (want.is_empty() || wall_works().is_ok())
}

// ---- Accounts

/// Whether this stands before the accounts of this machine. Windows cuts long names there.
fn of_this_machine(m: &str) -> bool {
    let full = sys::hostname();
    [full.split('.').next().unwrap_or(""), &sys::short_name()].iter().any(|h| !h.is_empty() && h.to_lowercase() == m.to_lowercase())
}
/// The number of an account, which no later account with the same name will have.
fn number_of(plain: &str) -> Result<String> {
    let name = wide(format!("{}\\{plain}", sys::short_name()));
    let (mut sid, mut domain, mut n, mut d, mut kind) = ([0u64; 16], [0u16; 256], 128u32, 256u32, 0);
    // SAFETY: the buffers are as long as we say, and what Windows allocates is freed once.
    unsafe {
        ensure!(LookupAccountNameW(null(), name.as_ptr(), sid.as_mut_ptr().cast(), &mut n, domain.as_mut_ptr(), &mut d, &mut kind) != 0, last(&format!("looking up the number of {plain}")));
        let mut p = null_mut();
        ensure!(ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut p) != 0, last("reading the number of an account"));
        let s = text_at(p);
        LocalFree(p.cast());
        Ok(s)
    }
}

/// The name without the machine in front, when it is an account of this machine.
fn plain_account(name: &str) -> Result<String> {
    let plain = match name.split_once('\\') {
        Some((m, n)) if of_this_machine(m) || m == "." => n,
        Some((m, _)) => bail!("{name} is an account of {m}, not of this machine. Disable it there"),
        None => name,
    };
    ensure!(!plain.is_empty() && plain.chars().count() <= 64 && !plain.chars().any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>".contains(c)), "'{name}' is not a usable account name");
    Ok(plain.to_string())
}
fn flags(name: &str) -> Result<u32> {
    let mut b = null_mut();
    // SAFETY: Windows allocates one struct, which is read and freed once.
    unsafe {
        match NetUserGetInfo(null(), wide(name).as_ptr(), 20, &mut b) {
            0 => {
                let f = (*b.cast::<USER_INFO_20>()).usri20_flags;
                NetApiBufferFree(b.cast());
                Ok(f)
            }
            2221 => bail!("{name} is not an account of this machine. If it comes from a directory, disable it there"),
            e => Err(io::Error::from_raw_os_error(e as i32)).with_context(|| format!("looking up the account {name}")),
        }
    }
}
fn set_flags(name: &str, flags: u32) -> Result<()> {
    let info = USER_INFO_1008 { usri1008_flags: flags };
    // SAFETY: one struct in.
    match unsafe { NetUserSetInfo(null(), wide(name).as_ptr(), 1008, (&raw const info).cast(), null_mut()) } {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)).with_context(|| format!("changing the account {name}")),
    }
}

pub fn user(name: &str) -> Result<Value> {
    ensure!(sys::registry(r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType").as_deref() != Some("LanmanNT"),
        "this machine is a domain controller, where every account belongs to the whole domain. Disable it with the tools of the domain");
    let plain = plain_account(name)?;
    let f = flags(&plain)?;
    // Otherwise nobody could sign in to repair anything.
    let admins: Vec<String> = facts::one("admins").unwrap_or_default().keys().filter_map(|k| k.rsplit_once(" (").map(|x| x.0.to_string())).collect();
    // An account of the domain may have the same name.
    let is = |a: &str| plain_account(a).is_ok_and(|n| n.to_lowercase() == plain.to_lowercase());
    if admins.iter().any(|a| is(a)) {
        let other = admins.iter().any(|a| !is(a) && plain_account(a).map_or(true, |n| flags(&n).is_ok_and(|f| f & UF_ACCOUNTDISABLE == 0)));
        ensure!(other, "{plain} is the last administrator of this machine who can sign in. Disabling it would lock everybody out");
    }
    Ok(json!({"name": plain, "disabled": f & UF_ACCOUNTDISABLE != 0, "sid": number_of(&plain)?}))
}

/// The user of a session, or the domain that user belongs to.
fn of_session(id: u32, what: WTS_INFO_CLASS) -> String {
    let (mut p, mut len) = (null_mut(), 0);
    // SAFETY: Windows allocates one text, which is freed once.
    unsafe {
        if WTSQuerySessionInformationW(null_mut(), id, what, &mut p, &mut len) == 0 {
            return String::new();
        }
        let s = text_at(p);
        WTSFreeMemory(p.cast());
        s
    }
}

pub fn disable_user(name: &str) -> Result<String> {
    let plain = plain_account(name)?;
    set_flags(&plain, flags(&plain)? | UF_ACCOUNTDISABLE)?;
    let mut out = 0;
    let same = |n: &str| n.to_lowercase() == plain.to_lowercase();
    // SAFETY: Windows allocates the list, which is freed once.
    unsafe {
        let (mut list, mut n): (*mut WTS_SESSION_INFOW, u32) = (null_mut(), 0);
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut n) != 0 {
            for s in std::slice::from_raw_parts(list, n as usize) {
                if same(&of_session(s.SessionId, WTSUserName)) && of_this_machine(&of_session(s.SessionId, WTSDomainName)) {
                    out += (WTSLogoffSession(null_mut(), s.SessionId, 0) != 0) as u32;
                }
            }
            WTSFreeMemory(list.cast());
        }
    }
    allow(&["SeDebugPrivilege"]);
    let mut n = 0;
    let mine = || -> Vec<(u32, i64, String)> {
        let of_them = |u: &str| u.split_once('\\').is_some_and(|(m, u)| same(u) && of_this_machine(m));
        running().into_iter().filter_map(|p| look_at(p.0)).filter(|p| p.pid != std::process::id() && of_them(&p.user)).map(|p| (p.pid, p.start, p.image)).collect()
    };
    let until = Instant::now() + Duration::from_secs(10);
    let left = loop {
        let left = mine();
        if left.is_empty() || Instant::now() > until {
            break left;
        }
        for (pid, start, _) in left {
            // The number may belong to someone else by now.
            let Some(h) = open_to_stop(pid).filter(|_| look_at(pid).is_some_and(|p| p.start == start)) else { continue };
            // SAFETY: the handle is open and allows this.
            n += (unsafe { TerminateProcess(h.0, 1) } != 0) as usize;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let more = [(out as usize, "session(s) were signed out"), (n, "program(s) of this account were ended")].iter().filter(|x| x.0 > 0).map(|(n, t)| format!(". {n} {t}")).collect::<String>();
    let still = if left.is_empty() { String::new() } else { format!(". Still running, because they start again or cannot be ended: {}", left.iter().take(5).map(|p| format!("{} ({})", p.2, p.0)).collect::<Vec<_>>().join(", ")) };
    Ok(format!("{plain} can no longer sign in{more}{still}"))
}

pub fn enable_user(name: &str, undo: &Value) -> Result<String> {
    let plain = undo["name"].as_str().unwrap_or(name);
    if undo["disabled"] == true {
        return Ok(format!("{plain} was disabled before this, and stays so"));
    }
    if let Some(sid) = undo["sid"].as_str() {
        ensure!(number_of(plain)? == sid, "{plain} is another account with the same name now. Look at it by hand");
    }
    set_flags(plain, flags(plain)? & !UF_ACCOUNTDISABLE)?;
    Ok(format!("{plain} can sign in again"))
}

// ---- What starts by itself

/// A value in the registry, named the way the inventory shows it.
fn place(name: &str) -> Option<(HKEY, String, String)> {
    let (root, rest) = name.split_once('\\')?;
    let root = match root {
        "HKLM" => HKEY_LOCAL_MACHINE,
        "HKU" => HKEY_USERS,
        _ => return None,
    };
    // The settings of a person stand below their number.
    let below = if root == HKEY_USERS { rest.split_once('\\')?.1 } else { rest };
    let (_, value) = key_and_value(below, &facts::RUN)?;
    Some((root, rest[..rest.len() - value.len() - 1].into(), value.into()))
}
/// The name of a value as Windows has it, from how it is shown.
fn exact_name(root: HKEY, path: &str, value: &str) -> Result<Vec<u16>> {
    let mut all = Key::open(root, path).map(|k| k.exact_values()).unwrap_or_default().into_iter().map(|v| v.0).filter(|n| shown(n).eq_ignore_ascii_case(value));
    let one = all.next().with_context(|| format!("{value} is no longer there"))?;
    ensure!(all.next().is_none(), "there are two entries that look like {value}. Remove them by hand");
    Ok(one)
}
/// A name for the functions below, which take it with its length. The others end it at the first zero.
fn by_length(name: &[u16]) -> UNICODE_STRING {
    UNICODE_STRING { Length: (name.len() * 2) as u16, MaximumLength: (name.len() * 2) as u16, Buffer: name.as_ptr().cast_mut() }
}
fn nt(status: i32, what: &str, name: &[u16]) -> Result<()> {
    // SAFETY: has no conditions.
    let e = || io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32);
    if status >= 0 { Ok(()) } else { Err(e()).with_context(|| format!("{what} {}", shown(name))) }
}
struct Entry(HKEY);
impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: closed once.
        unsafe { RegCloseKey(self.0) };
    }
}
impl Entry {
    fn open(root: HKEY, path: &str) -> Result<Self> {
        let mut h = null_mut();
        // SAFETY: the path ends in zero.
        match unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &mut h) } {
            0 => Ok(Self(h)),
            e => {
                let who = path.split('\\').next().unwrap_or("");
                ensure!(root != HKEY_USERS || Key::open(root, who).is_some(), "the settings of {who} can only be changed while that person is signed in. Try it again then");
                Err(io::Error::from_raw_os_error(e as i32)).with_context(|| format!("opening {path}"))
            }
        }
    }
    /// Kind and bytes, exactly as they are.
    fn read(&self, name: &[u16]) -> Result<(u32, Vec<u8>)> {
        // Three numbers, and then the bytes: a place that is not used, the kind, and how many.
        let (mut b, mut n) = (vec![0u32; 16 << 10], 0u32);
        loop {
            // SAFETY: the buffer is aligned and as long as we say.
            let s = unsafe { NtQueryValueKey(self.0, &by_length(name), KeyValuePartialInformation, b.as_mut_ptr().cast(), (b.len() * 4) as u32, &mut n) };
            // Too small. It says how much it needs.
            if s < 0 && n as usize > b.len() * 4 && n < 16 << 20 {
                b.resize(n as usize / 4 + 1, 0);
                continue;
            }
            nt(s, "reading", name)?;
            let all: Vec<u8> = b[3..].iter().flat_map(|w| w.to_le_bytes()).take(b[2] as usize).collect();
            ensure!(all.len() == b[2] as usize, "{} is too long to keep a copy of it", shown(name));
            return Ok((b[1], all));
        }
    }
    fn write(&self, name: &[u16], kind: u32, b: &[u8]) -> Result<()> {
        // SAFETY: name and bytes are as long as we say.
        nt(unsafe { NtSetValueKey(self.0, &by_length(name), 0, kind, b.as_ptr().cast(), b.len() as u32) }, "writing", name)
    }
    fn remove(&self, name: &[u16]) -> Result<()> {
        // SAFETY: the name is as long as we say.
        match unsafe { NtDeleteValueKey(self.0, &by_length(name)) } {
            // It is gone already.
            STATUS_OBJECT_NAME_NOT_FOUND => Ok(()),
            s => nt(s, "removing", name),
        }
    }
}
/// The exact name from what was written down. Older agents only kept the text.
fn kept_name(undo: &Value, shown: &str) -> Vec<u16> {
    match undo["exact"].as_array() {
        Some(a) => a.iter().filter_map(|c| u16::try_from(c.as_u64()?).ok()).collect(),
        None => shown.encode_utf16().collect(),
    }
}

fn task_name(name: &str) -> Result<String> {
    ensure!(!name.is_empty() && !name.chars().any(|c| c.is_control() || "\"*?<>|/".contains(c)), "'{name}' is not a usable name of a task");
    Ok(format!("\\{name}"))
}

/// `value` is what the server saw there, and `was` what it had been before.
pub fn autorun(vault: &Path, name: &str, value: &str, was: &str, max: u64) -> Result<Value> {
    let all = facts::autoruns();
    let now = all.get(name).and_then(Value::as_str).with_context(|| format!("{name} no longer starts anything by itself"))?;
    ensure!(value.is_empty() || crate::feed::cut(now, 4000) == value, "{name} was changed since. It now says: {}", crate::feed::cut(now, 300));
    if let Some(s) = name.strip_prefix("service ") {
        let key = Key::open(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{s}")).context("the service is gone")?;
        let start: u32 = key.get("Start").and_then(|v| v.parse().ok()).context("the service does not say how it starts")?;
        ensure!(was.is_empty(), "the service {s} existed before and was changed. Other parts of Windows may need it, so set it back by hand to: {was}");
        if let Some(owner) = program_of(now).and_then(|p| belongs_to(&p)) {
            bail!("the program of the service {s} belongs to {owner}. Look at it by hand");
        }
        return Ok(json!({"service": s, "start": start, "active": state(&service(s)?) == SERVICE_RUNNING}));
    }
    if let Some(t) = name.strip_prefix("task ") {
        task_name(t)?;
        let mut b = Vec::new();
        sys::open_log(&PathBuf::from(expand(r"%SystemRoot%\System32\Tasks")).join(t), false).and_then(|f| f.take(8 << 20).read_to_end(&mut b)).with_context(|| format!("reading the task {t}"))?;
        let plain: Vec<u8> = b.iter().copied().filter(|c| *c != 0).collect();
        let settings = String::from_utf8_lossy(&plain).split("<Settings>").nth(1).unwrap_or("").to_string();
        return Ok(json!({"task": t, "enabled": !settings.contains("<Enabled>false</Enabled>")}));
    }
    if let Some((root, path, v)) = place(name) {
        let exact = exact_name(root, &path, &v)?;
        let (kind, data) = Entry::open(root, &path)?.read(&exact)?;
        let needed = ["winlogon", "session manager", "lsa"].iter().any(|k| path.to_lowercase().ends_with(k)) && name.starts_with("HKLM");
        let mut undo = json!({"key": path, "value": v, "exact": exact, "kind": kind, "data": hex::encode(data)});
        if !was.is_empty() || needed {
            ensure!(!was.is_empty(), "Windows needs {name}. Set it back by hand");
            ensure!(matches!(kind, REG_SZ | REG_EXPAND_SZ) && was.len() < 3900, "{name} existed before and holds a list. Set it back by hand to: {was}");
            undo["back_to"] = was.into();
        }
        return Ok(undo);
    }
    ensure!(was.is_empty(), "{name} existed before and was changed. Compare it with a backup, because the agent cannot tell which part is new");
    Ok(json!({"kept": files::keep(vault, Path::new(name), None, max, true)?}))
}

pub fn disable_autorun(name: &str, undo: &Value) -> Result<String> {
    if let Some(s) = undo["service"].as_str() {
        set_start(s, SERVICE_DISABLED)?;
        let h = service(s)?;
        // SAFETY: the struct is ours.
        unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut std::mem::zeroed()) };
        let until = Instant::now() + Duration::from_secs(20);
        while state(&h) != SERVICE_STOPPED && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
        let still = if state(&h) == SERVICE_STOPPED { "and was stopped" } else { "but does not stop. Stop its process, too" };
        return Ok(format!("The service {s} no longer starts by itself {still}"));
    }
    if let Some(t) = undo["task"].as_str() {
        let full = task_name(t)?;
        run("schtasks.exe", &["/change", "/tn", &full, "/disable"])?;
        let _ = run("schtasks.exe", &["/end", "/tn", &full]);
        return Ok(format!("The task {t} was switched off"));
    }
    if undo["key"].is_string() {
        let (root, path, v) = place(name).context("that is not a place in the registry")?;
        let (e, v) = (Entry::open(root, &path)?, kept_name(undo, &v));
        return Ok(match undo["back_to"].as_str() {
            Some(old) => {
                e.write(&v, undo["kind"].as_u64().unwrap_or(1) as u32, &wide(old).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>())?;
                format!("{name} says again: {old}")
            }
            None => {
                e.remove(&v)?;
                format!("{name} was removed. What it said is kept on the machine")
            }
        });
    }
    files::remove(&serde_json::from_value(undo["kept"].clone())?)?;
    Ok(format!("{name} no longer starts by itself. A copy is kept on the machine"))
}

pub fn enable_autorun(vault: &Path, name: &str, undo: &Value) -> Result<String> {
    if let Some(s) = undo["service"].as_str() {
        set_start(s, undo["start"].as_u64().unwrap_or(3) as u32)?;
        if undo["active"] == true {
            // SAFETY: the handle is open and allows this.
            unsafe { StartServiceW(service(s)?.0, 0, null()) };
        }
    } else if let Some(t) = undo["task"].as_str() {
        if undo["enabled"] == true {
            run("schtasks.exe", &["/change", "/tn", &task_name(t)?, "/enable"])?;
        }
    } else if undo["key"].is_string() {
        let (root, path, v) = place(name).context("that is not a place in the registry")?;
        Entry::open(root, &path)?.write(&kept_name(undo, &v), undo["kind"].as_u64().unwrap_or(1) as u32, &hex::decode(undo["data"].as_str().unwrap_or(""))?)?;
    } else {
        files::restore(vault, &serde_json::from_value(undo["kept"].clone())?)?;
    }
    Ok(format!("{name} starts by itself again"))
}

/// The file a command starts, with or without quotes around it.
fn program_of(command: &str) -> Option<PathBuf> {
    let c = command.trim().trim_start_matches(r"\??\");
    let c = if c.to_lowercase().starts_with(r"\systemroot\") { format!("%SystemRoot%{}", &c[11..]) } else if c.to_lowercase().starts_with(r"system32\") { format!(r"%SystemRoot%\{c}") } else { c.to_string() };
    let c = expand(&c.replace("%systemroot%", "%SystemRoot%").replace("%windir%", "%SystemRoot%"));
    if let Some(q) = c.strip_prefix('"') {
        return q.split('"').next().map(PathBuf::from);
    }
    // Windows tries each space as the end of the name, and so does this.
    let ends = c.char_indices().filter(|(_, x)| *x == ' ' || *x == ',').map(|(i, _)| i).chain([c.len()]);
    ends.map(|i| PathBuf::from(&c[..i])).find(|p| sys::on_own_disk(p) && p.is_file())
}

// ---- Files

fn bare(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}
pub fn plain_name(p: &Path) -> Result<()> {
    let disk = matches!(p.components().next(), Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    ensure!(disk, "{} is not a file on a disk of this machine", p.display());
    let rest = &bare(p)[2..];
    ensure!(!rest.contains(':'), "{} names a hidden stream of a file", p.display());
    ensure!(!rest.split('\\').any(|c| c.ends_with('.') || c.ends_with(' ')), "{} is a name that Windows reads in more than one way", p.display());
    Ok(())
}
pub fn same_path(a: &Path, b: &Path) -> bool {
    bare(a).to_lowercase() == bare(b).to_lowercase()
}

const OF_WINDOWS: &str = "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Owner and rights as text. By name, without following a link.
fn owner(path: &Path) -> Option<String> {
    if !sys::on_own_disk(path) {
        return None;
    }
    // SAFETY: every pointer comes from the call before it, and what Windows allocated is freed.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if GetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd) != 0 {
            return None;
        }
        let s = sddl(sd, OWNER_SECURITY_INFORMATION);
        LocalFree(sd);
        s
    }
}
/// # Safety
/// `sd` must be a valid descriptor.
unsafe fn sddl(sd: PSECURITY_DESCRIPTOR, what: u32) -> Option<String> {
    let mut p = null_mut();
    if ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut p, null_mut()) == 0 {
        return None;
    }
    let s = text_at(p);
    LocalFree(p.cast());
    Some(s)
}

/// Goes down to a folder and holds every one on the way, so that nobody can rename or
/// delete them meanwhile. Only links that belong to the system are followed, such as
/// "C:\Documents and Settings". Returns where it really is.
fn walk_to(dir: &Path) -> Result<(PathBuf, Vec<File>)> {
    // The system's own links refuse to be listed, even by the system.
    allow(&["SeBackupPrivilege"]);
    let open = |p: &Path, rights: u32, link: bool| sys::hold(p, rights | READ_CONTROL | FILE_READ_ATTRIBUTES, !link);
    let (mut at, mut held) = (PathBuf::new(), Vec::new());
    for c in dir.components() {
        at.push(c);
        if matches!(c, Component::Prefix(_)) {
            continue;
        }
        let what = || format!("opening the folder {}", bare(&at));
        // Without the right to list, Windows would not hold it.
        let mut f = open(&at, FILE_LIST_DIRECTORY, true).or_else(|_| open(&at, 0, true)).with_context(what)?;
        if sys::meta(&f)?.is_link {
            let owner = described(&f, OWNER_SECURITY_INFORMATION);
            ensure!(["O:SY", "O:BA", OF_WINDOWS].contains(&owner.as_str()), "{} is a link that somebody made", bare(&at));
            f = open(&at, FILE_LIST_DIRECTORY, false).with_context(what)?;
        }
        at = sys::real_path(&f, &at)?;
        held.push(f);
    }
    Ok((at, held))
}
/// The same folder without links.
pub fn resolve(dir: &Path) -> Result<PathBuf> {
    Ok(walk_to(dir)?.0)
}

/// Why a file must not be taken away, even though it does not belong to Windows.
pub fn needed(p: &Path, known: bool) -> Option<&'static str> {
    let p = bare(p).to_lowercase();
    let windows = expand("%SystemRoot%").to_lowercase();
    let disk = &windows[..2.min(windows.len())];
    let under = |d: &str| p.starts_with(&format!("{d}\\"));
    if ["boot", "efi", "recovery"].iter().any(|d| under(&format!("{disk}\\{d}"))) || ["bootmgr", "bootnxt", "pagefile.sys", "swapfile.sys", "hiberfil.sys"].iter().any(|f| p == format!("{disk}\\{f}"))
        || under(&format!("{windows}\\system32\\config")) || under(&format!("{windows}\\boot")) {
        return Some("this machine may need it to start or to let people sign in");
    }
    (!known && under(&windows) && !under(&format!("{windows}\\temp"))).then_some("it lies among the programs of the system, and the order does not name its fingerprint")
}

pub fn belongs_to(path: &Path) -> Option<String> {
    owner(path).filter(|o| o == OF_WINDOWS).map(|_| "Windows".into())
}

pub fn rights(f: &File) -> String {
    described(f, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
}
fn described(f: &File, what: u32) -> String {
    // SAFETY: as in `owner`.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if GetSecurityInfo(f.as_raw_handle() as HANDLE, SE_FILE_OBJECT, what, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd) != 0 {
            return String::new();
        }
        let s = sddl(sd, what).unwrap_or_default();
        LocalFree(sd);
        s
    }
}
pub fn set_rights(f: &File, k: &Kept) -> Result<()> {
    ensure!(!k.rights.is_empty(), "the rights of the file were not recorded");
    // Windows lets nobody make a file belong to someone else without this.
    allow(&["SeRestorePrivilege", "SeTakeOwnershipPrivilege"]);
    let path = wide(sys::real_path(f, Path::new(""))?);
    // SAFETY: the text ends in zero, and the descriptor is freed once.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(&k.rights).as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) != 0, last("reading the recorded rights"));
        let ok = SetFileSecurityW(path.as_ptr(), OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd) != 0;
        let why = last("giving the file its rights back");
        LocalFree(sd);
        ensure!(ok, why);
    }
    Ok(())
}
/// Puts something new into a folder that a user may own. All folders above are held, and
/// one that holds a file cannot be turned into a link, so the place stays what it is.
pub fn put(dir: &Path, name: &OsStr, k: &Kept, fill: &mut dyn FnMut(&mut File) -> Result<()>) -> Result<()> {
    ensure!(dir.is_dir(), "the folder {} is gone. Make it again first", bare(dir));
    let (real, _held) = walk_to(dir)?;
    ensure!(same_path(&real, dir), "{} is a link now", bare(dir));
    let (tmp, at) = (real.join(format!(".{}.nabasiem", sys::random_hex()?)), real.join(name));
    let mut f = std::fs::OpenOptions::new().access_mode(FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE).share_mode(0).create_new(true).write(true).open(&tmp)?;
    let mut work = || {
        let got = sys::real_path(&f, &tmp)?;
        ensure!(same_path(&got, &tmp), "{} leads to {} now", bare(dir), bare(&got));
        ensure!(sys::meta_at(&at, false).is_err(), "there is another file at {} now", bare(&at));
        if let Some(to) = &k.link {
            if sys::on_own_disk(to) && to.is_dir() { std::os::windows::fs::symlink_dir(to, &at)? } else { std::os::windows::fs::symlink_file(to, &at)? }
            return Ok(false);
        }
        fill(&mut f)?;
        rename(&f, &at).with_context(|| format!("naming {}", bare(&at)))?;
        Ok(true)
    };
    let r = work();
    if !matches!(r, Ok(true)) {
        let x = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the handle is open for this, and the struct has the size we pass.
        unsafe { SetFileInformationByHandle(f.as_raw_handle() as HANDLE, FileDispositionInfo, (&raw const x).cast(), size_of_val(&x) as u32) };
    }
    r.map(|_| ())
}
/// Gives an open file a new name on the same disk. Never replaces another.
fn rename(f: &File, to: &Path) -> Result<()> {
    let name = to.as_os_str().encode_wide().collect::<Vec<u16>>();
    let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = size_of::<FILE_RENAME_INFO>() + name.len() * 2;
    // Whole numbers of eight bytes, so that the struct is aligned. All zero = do not replace.
    let mut b = vec![0u64; size.div_ceil(8)];
    // SAFETY: the buffer has room for the struct and the name behind it.
    unsafe {
        let p = b.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*p).FileNameLength = name.len() as u32 * 2;
        std::ptr::copy_nonoverlapping(name.as_ptr(), p.cast::<u8>().add(head).cast::<u16>(), name.len());
        ensure!(SetFileInformationByHandle(f.as_raw_handle() as HANDLE, FileRenameInfo, p.cast(), size as u32) != 0, last("renaming"));
    }
    Ok(())
}
pub fn relabel(_: &Path) {}

pub fn delete(k: &Kept) -> Result<()> {
    let f = sys::open_to_delete(&k.path)?;
    ensure!(sys::meta(&f)?.id == k.id, "{} was replaced a moment ago", bare(&k.path));
    let h = f.as_raw_handle() as HANDLE;
    // SAFETY: the handle is open for this, and each struct has the size we pass.
    unsafe {
        let x = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE };
        if SetFileInformationByHandle(h, FileDispositionInfoEx, (&raw const x).cast(), size_of_val(&x) as u32) != 0 {
            return Ok(());
        }
        // Older disks do not know the way above.
        let x = FILE_DISPOSITION_INFO { DeleteFile: true };
        if SetFileInformationByHandle(h, FileDispositionInfo, (&raw const x).cast(), size_of_val(&x) as u32) != 0 {
            return Ok(());
        }
    }
    let why = io::Error::last_os_error();
    let users: Vec<String> = running().into_iter().filter_map(|p| look_at(p.0)).filter(|p| same_path(Path::new(&p.image), &k.path)).map(|p| p.pid.to_string()).collect();
    ensure!(users.is_empty(), "it is still running as process {}. Stop that first", users.join(", "));
    Err(why.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_leave_only_the_server_open() {
        let ip = |s: &str| u32::from(s.parse::<Ipv4Addr>().unwrap()) as u128;
        assert_eq!(others(&[(ip("192.0.2.5"), ip("192.0.2.5"))], u32::MAX as u128, show4), "0.0.0.0-192.0.2.4,192.0.2.6-255.255.255.255");
        assert_eq!(others(&[(0, 0), (1, 1), (7, 7)], 7, |v| v.to_string()), "2-6");
        assert_eq!(others(&[], 7, |v| v.to_string()), "0-7");
        assert_eq!(others(&[(6, 6), (6, 6)], 7, |v| v.to_string()), "0-5,7");
        assert_eq!(others(&[(1, 5), (2, 3)], 7, |v| v.to_string()), "0,6-7");
        let w = Wall { block: vec![(1, "203.0.113.9".parse().unwrap())], alone: Some((2, vec!["192.0.2.1:7443".parse().unwrap()])) };
        let r = rules(&w, &["203.0.113.67".parse().unwrap()]);
        let lease = &r["NabaSIEM-2-lease4-out"];
        assert!(lease[2] == "localport=68" && lease[3].contains("0.0.0.0-9.255.255.255,") && lease[3].contains("203.0.113.68-255.255.255.254") && !lease[3].contains("203.0.113.67"), "{lease:?}");
        assert_eq!(r["NabaSIEM-1-block-out"], ["dir=out", "remoteip=203.0.113.9"]);
        assert!(r["NabaSIEM-2-tcp4-out"][2].contains("192.0.2.0,192.0.2.2-255") && r["NabaSIEM-2-server0t-in"][3] == "remoteport=0-7442,7444-65535", "{r:?}");
        assert!(rules(&Wall::default(), &[]).is_empty());
    }

    #[test]
    fn names_that_mean_two_things_are_refused() {
        for no in [r"\\server\share\x.exe", r"\\.\PhysicalDrive0", r"C:\a\x.txt:hidden", r"C:\a\x.exe.", r"C:\a \x.exe"] {
            assert!(plain_name(Path::new(no)).is_err(), "{no}");
        }
        assert!(plain_name(Path::new(r"C:\Users\Public\x.exe")).is_ok() && plain_name(Path::new(r"\\?\C:\Users\Public\x.exe")).is_ok());
        assert!(same_path(Path::new(r"\\?\C:\Users\X"), Path::new(r"c:\users\x")));
        assert!(plain_account("OTHER\\ann").is_err() && plain_account("a/b").is_err() && plain_account("eve").is_ok());
        assert!(task_name("a\" /delete").is_err() && task_name(r"Microsoft\Windows\X").unwrap() == r"\Microsoft\Windows\X");
        assert!(task_name("100% done").is_ok());
        assert_eq!(place(r"HKLM\SOFTWARE\A\Run\b").map(|p| (p.1, p.2)), Some((r"SOFTWARE\A\Run".into(), "b".into())));
        for start in ["HKLM", r"HKU\S-1-5-21-1-2-3-1001"] {
            let under = start.split_once('\\').map(|x| format!("{}\\", x.1)).unwrap_or_default();
            assert_eq!(place(&format!(r"{start}\{}\a\b", facts::RUN[0])).map(|p| (p.1, p.2)), Some((format!("{under}{}", facts::RUN[0]), r"a\b".into())));
        }
    }

    #[test]
    fn the_program_of_a_command_is_found() {
        let cmd = expand(r"%SystemRoot%\System32\cmd.exe");
        for c in [format!("\"{cmd}\" /c x"), format!("{cmd} /c x"), r"\SystemRoot\System32\cmd.exe".into(), r"System32\cmd.exe".into(), format!(r"\??\{cmd}, C:\x.dll (automatically)")] {
            assert_eq!(program_of(&c).map(|p| p.to_string_lossy().to_lowercase()), Some(cmd.to_lowercase()), "{c}");
        }
        assert_eq!(belongs_to(Path::new(&cmd)).as_deref(), Some("Windows"));
        assert!(sys::out_of_reach(Path::new(&cmd)) && sys::on_own_disk(Path::new(&cmd)) && !sys::on_own_disk(Path::new(r"\\server\share\x.exe")));
        assert!(needed(Path::new(&expand(r"%SystemRoot%\System32\config\SAM")), true).is_some() && needed(Path::new(r"C:\Users\Public\x.exe"), false).is_none());
        assert!(belongs_to(&std::env::current_exe().unwrap()).is_none());
    }
}
