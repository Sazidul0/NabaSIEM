//! Watches programs and connections on Windows by looking twice a second. Programs
//! that run for less can be missed, so where Windows itself records every start
//! (event 4688, or Sysmon) those records are used and this only follows along.
use super::{hash::Hashes, Ctx};
use crate::programs::{Net, Program, Programs};
use crate::sys::{self, text, wide};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
use windows_sys::Win32::Security::Authentication::Identity::{AuditFree, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupAccountSidW, LookupPrivilegeValueW, TokenUser, PSID, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

pub struct Owned(pub HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: closed once, by its only owner.
        unsafe { CloseHandle(self.0) };
    }
}

/// Number, parent and file name of everything that runs.
pub fn running() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    // SAFETY: the struct says how large it is, as the function asks for.
    unsafe {
        let s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if s == INVALID_HANDLE_VALUE {
            return out;
        }
        let s = Owned(s);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(s.0, &mut e);
        while more != 0 {
            let name = text(&e.szExeFile);
            // One that is only just being made has no name yet. The next look has it.
            if !name.is_empty() {
                out.push((e.th32ProcessID, e.th32ParentProcessID, name));
            }
            more = Process32NextW(s.0, &mut e);
        }
    }
    out
}

/// "DOMAIN\name" for an account number, or the number as text.
///
/// # Safety
/// `sid` has to point to an account number that Windows has written.
pub(crate) unsafe fn account(sid: PSID) -> String {
    let (mut name, mut domain, mut n, mut d, mut kind) = ([0u16; 256], [0u16; 256], 256u32, 256u32, 0);
    // SAFETY: the buffers are as long as we say, and the caller vouches for the number.
    if unsafe { LookupAccountSidW(null(), sid, name.as_mut_ptr(), &mut n, domain.as_mut_ptr(), &mut d, &mut kind) } == 0 {
        return String::new();
    }
    let (name, domain) = (text(&name), text(&domain));
    if domain.is_empty() { name } else { format!("{domain}\\{name}") }
}

fn started_at(h: &Owned) -> Option<i64> {
    // SAFETY: four structs of our own.
    unsafe {
        let mut t: [FILETIME; 4] = std::mem::zeroed();
        let [a, b, c, d] = &mut t;
        (GetProcessTimes(h.0, a, b, c, d) != 0).then(|| sys::from_filetime((t[0].dwHighDateTime as i64) << 32 | t[0].dwLowDateTime as i64).max(0))
    }
}

fn command_line(h: &Owned) -> String {
    let mut b = vec![0u64; 8 * 1024 + 8];
    let mut n = 0u32;
    // SAFETY: the buffer is aligned and as long as we say. The text lies inside it.
    unsafe {
        if NtQueryInformationProcess(h.0, ProcessCommandLineInformation, b.as_mut_ptr().cast(), (b.len() * 8) as u32, &mut n) < 0 {
            return String::new();
        }
        let s = &*b.as_ptr().cast::<UNICODE_STRING>();
        let (from, to) = (b.as_ptr() as usize, b.as_ptr() as usize + b.len() * 8);
        let at = s.Buffer as usize;
        if at < from || at + s.Length as usize > to {
            return String::new();
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(s.Buffer, s.Length as usize / 2)).trim_end_matches('\0').trim_end().to_string()
    }
}

fn user(h: &Owned) -> String {
    // SAFETY: the buffer is aligned for TOKEN_USER and outlives the SID in it.
    unsafe {
        let mut t: HANDLE = null_mut();
        if OpenProcessToken(h.0, TOKEN_QUERY, &mut t) == 0 {
            return String::new();
        }
        let t = Owned(t);
        let (mut b, mut n) = ([0u64; 64], 0u32);
        if GetTokenInformation(t.0, TokenUser, b.as_mut_ptr().cast(), 512, &mut n) == 0 {
            return String::new();
        }
        account((*b.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// The name its maker gave a program, which stays when someone renames the file.
fn original_name(path: &str) -> String {
    let w = wide(path);
    // SAFETY: each size comes from the call before, and pointers lead into our buffer.
    unsafe {
        let n = GetFileVersionInfoSizeW(w.as_ptr(), null_mut());
        if n == 0 || n > 1 << 20 {
            return String::new();
        }
        let mut b = vec![0u8; n as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, n, b.as_mut_ptr().cast()) == 0 {
            return String::new();
        }
        let (mut p, mut len): (*mut core::ffi::c_void, u32) = (null_mut(), 0);
        if VerQueryValueW(b.as_ptr().cast(), wide("\\VarFileInfo\\Translation").as_ptr(), &mut p, &mut len) == 0 || len < 4 {
            return String::new();
        }
        let (lang, page) = (*p.cast::<u16>(), *p.cast::<u16>().add(1));
        if VerQueryValueW(b.as_ptr().cast(), wide(format!("\\StringFileInfo\\{lang:04x}{page:04x}\\OriginalFilename")).as_ptr(), &mut p, &mut len) == 0 || len == 0 {
            return String::new();
        }
        text(std::slice::from_raw_parts(p.cast::<u16>(), len as usize))
    }
}

#[derive(Default)]
pub struct Details {
    hashes: Hashes,
    /// By fingerprint, because another file can take the place of one.
    names: HashMap<String, String>,
}

impl Details {
    pub fn of(&mut self, pid: u32, ppid: u32, name: &str, deep: bool) -> Option<Program> {
        // SAFETY: the handle is checked and owned.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            // Protected, or already gone. The name is better than nothing.
            return Some(Program { pid, ppid, start: 0, image: name.into(), ..Default::default() });
        }
        let h = Owned(h);
        let (mut b, mut n) = (vec![0u16; 32_768], 32_768u32);
        // SAFETY: the buffer is as long as we say.
        let image = if unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) } != 0 { text(&b) } else { name.to_string() };
        let (sha256, original) = if deep && crate::sys::on_own_disk(Path::new(&image)) {
            if self.names.len() > 4096 {
                self.names.clear();
            }
            let hash = self.hashes.of(Path::new(&image));
            // Windows opens the file again for this, and waits when another program holds it back.
            let name = hash.as_ref().map(|h| self.names.entry(h.clone()).or_insert_with(|| original_name(&image)).clone()).unwrap_or_default();
            (hash, name)
        } else {
            (None, String::new())
        };
        Some(Program { pid, ppid, start: started_at(&h)?, cmdline: command_line(&h), user: user(&h), image, sha256, original, ..Default::default() })
    }
}

/// What is known about one process right now. `start` is 0 when Windows protects it.
pub fn look_at(pid: u32) -> Option<Program> {
    let (_, ppid, name) = running().into_iter().find(|p| p.0 == pid)?;
    Details::default().of(pid, ppid, &name, false)
}

pub struct Socket {
    pub protocol: &'static str,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    /// 2 = listening, 3 = connecting, 5 = connected
    pub state: u32,
    pub pid: u32,
}

fn table(get: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Vec<u32> {
    let mut n = 64 * 1024u32;
    for _ in 0..5 {
        let mut b = vec![0u32; n as usize / 4 + 1];
        match get(b.as_mut_ptr().cast(), &mut n) {
            0 => return b,
            // Too small. It says how much it needs, and more may appear meanwhile.
            122 => n += 16 * 1024,
            _ => break,
        }
    }
    vec![0]
}

/// All open TCP sockets, and UDP ports, with the programs that own them.
pub fn sockets(udp: bool) -> Vec<Socket> {
    let mut out = Vec::new();
    let port = |v: u32| u16::from_be(v as u16);
    let v4 = |v: u32| IpAddr::V4(Ipv4Addr::from(v.to_ne_bytes()));
    let v6 = |w: &[u32]| {
        let mut b = [0u8; 16];
        b.chunks_mut(4).zip(w).for_each(|(c, v)| c.copy_from_slice(&v.to_ne_bytes()));
        IpAddr::V6(Ipv6Addr::from(b)).to_canonical()
    };
    const FOUR: u32 = 2;
    const SIX: u32 = 23;
    // SAFETY: `table` passes a buffer and its size. Every row is a fixed number of u32.
    let tcp = |family| table(|b, n| unsafe { GetExtendedTcpTable(b, n, 0, family, TCP_TABLE_OWNER_PID_ALL, 0) });
    let t = tcp(FOUR);
    for r in t[1..].chunks_exact(6).take(t[0] as usize) {
        out.push(Socket { protocol: "tcp", state: r[0], local: (v4(r[1]), port(r[2])), remote: (v4(r[3]), port(r[4])), pid: r[5] });
    }
    let t = tcp(SIX);
    for r in t[1..].chunks_exact(14).take(t[0] as usize) {
        out.push(Socket { protocol: "tcp", local: (v6(&r[..4]), port(r[5])), remote: (v6(&r[6..10]), port(r[11])), state: r[12], pid: r[13] });
    }
    if udp {
        // SAFETY: as above.
        let open = |family| table(|b, n| unsafe { GetExtendedUdpTable(b, n, 0, family, UDP_TABLE_OWNER_PID, 0) });
        let t = open(FOUR);
        for r in t[1..].chunks_exact(3).take(t[0] as usize) {
            out.push(Socket { protocol: "udp", local: (v4(r[0]), port(r[1])), remote: (Ipv4Addr::UNSPECIFIED.into(), 0), state: 2, pid: r[2] });
        }
        let t = open(SIX);
        for r in t[1..].chunks_exact(7).take(t[0] as usize) {
            out.push(Socket { protocol: "udp", local: (v6(&r[..4]), port(r[5])), remote: (Ipv6Addr::UNSPECIFIED.into(), 0), state: 2, pid: r[6] });
        }
    }
    out
}

/// Whether Windows writes an entry for every program that starts. None = may not ask.
pub fn starts_are_audited() -> Option<bool> {
    // "Process Creation"
    let what = windows_sys::core::GUID::from_u128(0x0cce922b_69ae_11d9_bed3_505054503030);
    let mut p: *mut AUDIT_POLICY_INFORMATION = null_mut();
    // SAFETY: one GUID in, one struct out, which is freed after reading.
    unsafe {
        if !AuditQuerySystemPolicy(&what, 1, &mut p) || p.is_null() {
            return None;
        }
        let on = (*p).AuditingInformation & 1 != 0;
        AuditFree(p.cast());
        Some(on)
    }
}

/// Whether those entries also hold the commands. Somebody may switch off only that.
fn commands_are_audited() -> bool {
    super::facts::Key::open(windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit")
        .and_then(|k| k.get("ProcessCreationIncludeCmdLine_Enabled")).as_deref() == Some("1")
}

/// The system and administrators hold these rights, but have to switch each on before use.
pub fn allow(rights: &[&str]) {
    // SAFETY: the structs are ours, and the handle is closed by its owner.
    unsafe {
        let mut t: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut t) == 0 {
            return;
        }
        let t = Owned(t);
        for r in rights {
            let mut p: TOKEN_PRIVILEGES = std::mem::zeroed();
            p.PrivilegeCount = 1;
            p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if LookupPrivilegeValueW(null(), wide(r).as_ptr(), &mut p.Privileges[0].Luid) != 0 {
                AdjustTokenPrivileges(t.0, 0, &p, 0, null_mut(), null_mut());
            }
        }
    }
}

pub fn run(ctx: &Ctx) {
    // Needed to ask which events are recorded.
    allow(&["SeSecurityPrivilege"]);
    let mut look = Details::default();
    let mut programs = Programs::new(Box::new(move |pid| {
        let (_, ppid, name) = running().into_iter().find(|p| p.0 == pid)?;
        look.of(pid, ppid, &name, true)
    }));
    let mut d = Details::default();
    let mut alive: HashMap<u32, (u32, String)> = running().into_iter().map(|p| (p.0, (p.1, p.2))).collect();
    for (pid, (ppid, name)) in alive.iter().filter(|p| *p.0 != 0) {
        if let Some(p) = d.of(*pid, *ppid, name, false) {
            programs.known(p);
        }
    }
    programs.connect_parents();
    let sysmon = ctx.logs.iter().any(|l| l.contains("Sysmon")) && sys::registry(r"SYSTEM\CurrentControlSet\Services\SysmonDrv", "ImagePath").is_some();
    let security = ctx.logs.iter().any(|l| l.eq_ignore_ascii_case("Security"));
    let until = super::load::<i64>(&ctx.state_dir, super::SEEN_UNTIL).ok().flatten();
    if let Some(t) = until {
        if !ctx.feed.events(programs.since(t, 0), None, &ctx.stop) {
            return;
        }
    }

    let mut known: Option<HashSet<(IpAddr, u16, IpAddr, u16, u32)>> = None;
    let (mut minute, mut round) = (None::<Instant>, 0u32);
    while !ctx.stop.load(Ordering::Relaxed) {
        if minute.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            minute = Some(Instant::now());
            ctx.seen_until_now();
            programs.quiet_starts = !ctx.monitor.programs || sysmon || (security && starts_are_audited() == Some(true) && commands_are_audited());
            if programs.quiet_starts {
                ctx.status.clear("watch");
            } else {
                ctx.status.set("watch", "Programs that run for less than half a second can be missed. Run 'nabasiem-agent audit on' once as administrator, and collect the Security log, to see them all");
            }
        }
        let (now, mut out) = (sys::now_ms(), Vec::new());
        let mut new = Vec::new();
        let list = running();
        for (pid, ppid, name) in &list {
            // The same number with another name or parent is a new program.
            if *pid != 0 && alive.get(pid).is_none_or(|(p, n)| p != ppid || n != name) {
                if let Some(mut p) = d.of(*pid, *ppid, name, !programs.quiet_starts) {
                    if p.start == 0 {
                        p.start = now;
                    }
                    new.push(p);
                }
            }
        }
        let before = std::mem::replace(&mut alive, list.into_iter().map(|p| (p.0, (p.1, p.2))).collect());
        for (pid, was) in &before {
            if alive.get(pid) != Some(was) {
                programs.ended(*pid, now, None, &mut out);
            }
        }
        new.sort_by_key(|p| (p.start, p.pid));
        for p in new {
            // Windows does not clear the parent's number when the parent ends, so it may
            // belong to someone else by now. A parent is never younger than its child.
            let real = programs.get(p.ppid).is_none_or(|q| q.start <= p.start);
            let p = if real { p } else { Program { ppid: 0, ..p } };
            programs.started(p, now, &mut out);
        }
        if ctx.monitor.connections && round % 4 == 0 {
            let all: Vec<Socket> = sockets(false).into_iter().filter(|s| matches!(s.state, 2 | 3 | 5)).collect();
            let key = |s: &Socket| (s.local.0, s.local.1, s.remote.0, s.remote.1, s.pid);
            let listening: HashSet<u16> = all.iter().filter(|s| s.state == 2).map(|s| s.local.1).collect();
            if let Some(known) = &known {
                for s in all.iter().filter(|s| !known.contains(&key(s)) && s.pid != std::process::id()) {
                    let what = if s.state == 2 { Net::Listen } else if listening.contains(&s.local.1) { Net::Accept } else { Net::Connect { worked: s.state == 5 } };
                    programs.net(what, "tcp", s.pid, s.local, s.remote, now, &mut out);
                }
            }
            known = Some(all.iter().map(key).collect());
        }
        programs.tick(now, &mut out);
        if !ctx.feed.events(out, None, &ctx.stop) {
            return;
        }
        round = round.wrapping_add(1);
        ctx.nap(Duration::from_millis(500));
    }
    let mut out = Vec::new();
    programs.flush(sys::now_ms(), &mut out);
    ctx.feed.events(out, None, &ctx.stop);
    ctx.seen_until_now();
}
