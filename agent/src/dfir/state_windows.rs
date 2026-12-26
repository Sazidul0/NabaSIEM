//! What a Windows machine can tell about a break-in.
use super::{history, Look, Part, MAX_FILES};
use crate::feed::cut;
use crate::sys::{self, text, text_at, wide};
use crate::watch::facts::{self, expand, Key};
use crate::watch::windows::{allow, running, sockets, Details};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpNetTable, MIB_IPNETROW_LH};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32};
use windows_sys::Win32::System::Registry::{RegQueryValueExW, HKEY_LOCAL_MACHINE, RegOpenKeyExW, RegCloseKey, KEY_QUERY_VALUE, KEY_WOW64_64KEY};
use windows_sys::Win32::System::RemoteDesktop::*;

pub const ORDER: &[(&str, Part)] = &[
    ("processes", processes), ("connections", connections), ("neighbours", neighbours), ("sessions", sessions), ("name_cache", name_cache), ("temp_files", temp_files),
    ("autoruns", |_| Ok(Value::Object(facts::autoruns()))), ("users", |_| fact("users")), ("admins", |_| fact("admins")), ("ports", |_| fact("ports")), ("network", |_| fact("network")),
    ("history", typed), ("ran_before", ran_before), ("windows", windows), ("sign_ins", sign_ins), ("shares", shares), ("names", names), ("logs", logs), ("changed_files", changed_files),
];

fn fact(name: &str) -> Result<Value, String> {
    facts::one(name).map(Value::Object)
}

/// Runs a tool of Windows, for no longer than `secs`. Nothing from outside gets into its options.
fn tool(name: &str, args: &[&str], secs: u64) -> Result<Vec<u8>, String> {
    let path = PathBuf::from(expand(r"%SystemRoot%\System32")).join(name);
    let mut c = Command::new(&path).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).creation_flags(0x0800_0000).spawn().map_err(|e| format!("{name} did not start: {e}"))?;
    let mut out = c.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.by_ref().take(16 << 20).read_to_end(&mut b);
        b
    });
    let until = Instant::now() + Duration::from_secs(secs);
    while c.try_wait().map_err(|e| e.to_string())?.is_none() {
        if Instant::now() > until {
            let _ = c.kill();
            let _ = c.wait();
            return Err(format!("{name} took longer than {secs} s"));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    reader.join().map_err(|_| format!("{name} could not be read"))
}

fn processes(look: &mut Look) -> Result<Value, String> {
    allow(&["SeDebugPrivilege"]);
    let mut d = Details::default();
    let mut out = Vec::new();
    for (pid, ppid, name) in running().into_iter().filter(|p| p.0 != 0) {
        let late = look.late();
        let Some(p) = d.of(pid, ppid, &name, !late) else { continue };
        let mut v = json!({"pid": pid, "ppid": ppid, "start": p.start, "image": p.image, "cmdline": cut(&p.cmdline, 4000), "user": p.user});
        if p.start == 0 {
            v["protected"] = true.into();
        }
        if let Some(h) = p.sha256 {
            v["sha256"] = h.into();
        }
        if !p.original.is_empty() {
            v["original"] = p.original.into();
        }
        if sys::on_own_disk(Path::new(&p.image)) && sys::meta_at(Path::new(&p.image), false).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            v["deleted"] = true.into();
        }
        let odd = if late { vec![] } else { mapped(pid) };
        if !odd.is_empty() {
            v["mapped"] = odd.into();
        }
        out.push(v);
    }
    Ok(out.into())
}

/// Libraries that were loaded from where none belong.
fn mapped(pid: u32) -> Vec<String> {
    let odd = [expand(r"%SystemRoot%\Temp\"), expand(r"%SystemDrive%\Users\Public\"), expand(r"%SystemDrive%\PerfLogs\"), r"\appdata\local\temp\".into(), r"\appdata\roaming\".into()].map(|d| d.to_lowercase());
    let mut out = Vec::new();
    // SAFETY: the struct says how large it is, and the handle is closed once.
    unsafe {
        let s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if s == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: MODULEENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut more = Module32FirstW(s, &mut e);
        while more != 0 && out.len() < 20 {
            let path = text(&e.szExePath);
            let low = path.to_lowercase();
            if !low.ends_with(".exe") && odd.iter().any(|d| low.contains(d)) {
                out.push(path);
            }
            more = Module32NextW(s, &mut e);
        }
        CloseHandle(s);
    }
    out
}

fn connections(_: &mut Look) -> Result<Value, String> {
    const STATES: [&str; 13] = ["", "closed", "listening", "connecting", "answering", "connected", "closing", "closing", "closing", "closing", "closing", "closed", "closed"];
    let mut d = Details::default();
    let images: HashMap<u32, String> = running().into_iter().filter_map(|(pid, up, name)| Some((pid, d.of(pid, up, &name, false)?.image))).collect();
    Ok(sockets(true).into_iter().take(20_000).map(|s| json!({
        "protocol": s.protocol, "local": s.local.0, "local_port": s.local.1, "remote": s.remote.0, "remote_port": s.remote.1,
        "state": if s.protocol == "udp" { "" } else { STATES.get(s.state as usize).unwrap_or(&"") }, "pid": s.pid, "image": images.get(&s.pid)
    })).collect::<Vec<_>>().into())
}

fn neighbours(_: &mut Look) -> Result<Value, String> {
    let mut b = vec![0u32; 64 * 1024];
    let mut n = (b.len() * 4) as u32;
    // SAFETY: the buffer is aligned and as long as we say. A count comes first, then the rows.
    unsafe {
        if GetIpNetTable(b.as_mut_ptr().cast(), &mut n, 1) != 0 {
            return Ok(json!([]));
        }
        let rows = std::slice::from_raw_parts(b.as_ptr().add(1).cast::<MIB_IPNETROW_LH>(), (b[0] as usize).min((b.len() - 1) * 4 / size_of::<MIB_IPNETROW_LH>()));
        Ok(rows.iter().filter(|r| r.Anonymous.dwType != 2).map(|r| {
            let mac: Vec<String> = r.bPhysAddr[..(r.dwPhysAddrLen as usize).min(8)].iter().map(|b| format!("{b:02x}")).collect();
            json!({"ip": Ipv4Addr::from(r.dwAddr.to_ne_bytes()).to_string(), "mac": mac.join(":")})
        }).collect::<Vec<_>>().into())
    }
}

fn sessions(_: &mut Look) -> Result<Value, String> {
    let mut out = Vec::new();
    // SAFETY: Windows allocates the list and each text. All are freed once.
    unsafe {
        let (mut list, mut n): (*mut WTS_SESSION_INFOW, u32) = (null_mut(), 0);
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut n) == 0 {
            return Err(format!("the sessions cannot be listed: {}", std::io::Error::last_os_error()));
        }
        let ask = |id: u32, what: WTS_INFO_CLASS| {
            let (mut p, mut len) = (null_mut(), 0);
            if WTSQuerySessionInformationW(null_mut(), id, what, &mut p, &mut len) == 0 {
                return String::new();
            }
            let t = text_at(p);
            WTSFreeMemory(p.cast());
            t
        };
        for s in std::slice::from_raw_parts(list, n as usize) {
            let user = ask(s.SessionId, WTSUserName);
            if !user.is_empty() {
                out.push(json!({"session": s.SessionId, "user": format!("{}\\{user}", ask(s.SessionId, WTSDomainName)), "from": ask(s.SessionId, WTSClientName), "terminal": text_at(s.pWinStationName),
                    "state": match s.State { s if s == WTSActive => "active", s if s == WTSDisconnected => "disconnected", _ => "other" }}));
            }
        }
        WTSFreeMemory(list.cast());
    }
    Ok(out.into())
}

/// Names that programs looked up a short while ago.
fn name_cache(_: &mut Look) -> Result<Value, String> {
    let b = tool("ipconfig.exe", &["/displaydns"], 5)?;
    // The words around it are translated. A name stands alone above a line of dashes.
    let t = String::from_utf8_lossy(&b);
    let l: Vec<&str> = t.lines().map(str::trim).collect();
    let mut names: Vec<&str> = l.windows(2).filter(|w| w[1].len() > 10 && w[1].bytes().all(|c| c == b'-')).map(|w| w[0]).collect();
    names.sort_unstable();
    names.dedup();
    names.truncate(2000);
    Ok(names.into())
}

fn temp_files(look: &mut Look) -> Result<Value, String> {
    let mut roots: Vec<PathBuf> = [r"%SystemRoot%\Temp", r"%SystemDrive%\Users\Public", r"%SystemDrive%\PerfLogs", r"%SystemRoot%\Tasks", r"%SystemRoot%\Debug", r"%SystemDrive%\$Recycle.Bin"].iter().map(|p| expand(p).into()).collect();
    roots.extend(glob::glob_with(&expand(r"%SystemDrive%\Users\*\AppData\Local\Temp"), sys::MATCH).into_iter().flatten().flatten());
    let stop = Instant::now() + Duration::from_secs(8);
    let found = look.walk(roots, 5, MAX_FILES, stop, |_| false, |_, m| m.is_file || m.is_link);
    Ok(found.iter().map(|(p, m)| look.file(p, m)).collect::<Vec<_>>().into())
}

fn typed(look: &mut Look) -> Result<Value, String> {
    let home = [r"%SystemDrive%\Users\*", r"%SystemRoot%\System32\config\systemprofile", r"%SystemRoot%\ServiceProfiles\*"].map(expand);
    let all: Vec<String> = home.iter().map(|h| format!(r"{h}\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt")).collect();
    Ok(history(look, &all.iter().map(String::as_str).collect::<Vec<_>>()))
}

/// Traces of programs that ran and may be gone by now.
fn ran_before(_: &mut Look) -> Result<Value, String> {
    let mut prefetch: Vec<(i64, String)> = std::fs::read_dir(expand(r"%SystemRoot%\Prefetch")).into_iter().flatten().flatten().filter_map(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        Some((sys::meta_at(&e.path(), false).ok()?.changed, name.strip_suffix(".pf")?.to_string()))
    }).collect();
    prefetch.sort_unstable_by(|a, b| b.cmp(a));
    // Windows notes here when each program last ran, for each account.
    let mut bam = Vec::new();
    for root in [r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", r"SYSTEM\CurrentControlSet\Services\bam\UserSettings"] {
        for sid in Key::open(HKEY_LOCAL_MACHINE, root).map(|k| k.names()).unwrap_or_default() {
            let path = format!("{root}\\{sid}");
            for (name, _) in Key::open(HKEY_LOCAL_MACHINE, &path).map(|k| k.values()).unwrap_or_default().into_iter().filter(|v| v.0.contains('\\')) {
                bam.push(json!({"account": sid, "program": name, "last": time_in(&path, &name)}));
            }
        }
    }
    bam.sort_by_key(|b| std::cmp::Reverse(b["last"].as_i64()));
    bam.truncate(2000);
    Ok(json!({"prefetch": prefetch.into_iter().take(1100).map(|(t, n)| json!({"program": n, "last": t})).collect::<Vec<_>>(), "activity": bam}))
}
/// The time in the first eight bytes of a value.
fn time_in(path: &str, name: &str) -> i64 {
    let (mut h, mut b, mut n) = (null_mut(), [0u8; 256], 256u32);
    // SAFETY: the names end in zero, the buffer is as long as we say, and the key is closed once.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &mut h) != 0 {
            return 0;
        }
        let r = RegQueryValueExW(h, wide(name).as_ptr(), null_mut(), null_mut(), b.as_mut_ptr(), &mut n);
        RegCloseKey(h);
        if r != 0 || n < 8 { 0 } else { sys::from_filetime(i64::from_le_bytes(b[..8].try_into().expect("eight bytes"))) }
    }
}

/// Places of Windows that attackers use and that no ordinary list shows.
fn windows(look: &mut Look) -> Result<Value, String> {
    let mut defender = Map::new();
    for root in [r"SOFTWARE\Microsoft\Windows Defender", r"SOFTWARE\Policies\Microsoft\Windows Defender"] {
        for (key, name) in [("Paths", "ExclusionPath"), ("Extensions", "ExclusionExtension"), ("Processes", "ExclusionProcess"), ("IpAddresses", "ExclusionIpAddress")] {
            let all: Vec<Value> = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{root}\Exclusions\{key}")).map(|k| k.values()).unwrap_or_default().into_iter().map(|v| v.0.into()).collect();
            defender.entry(name).or_insert_with(|| json!([])).as_array_mut().expect("made as a list").extend(all);
        }
        for (key, names) in [("", &["DisableAntiSpyware", "DisableAntiVirus"][..]), (r"\Real-Time Protection", &["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning"][..])] {
            let k = Key::open(HKEY_LOCAL_MACHINE, &format!("{root}{key}"));
            for n in names {
                if let Some(v) = k.as_ref().and_then(|k| k.get(n)) {
                    let on = v != "0" || defender.get(*n).is_some_and(|x| x == true);
                    defender.insert(n.to_string(), on.into());
                }
            }
        }
    }
    let mut out = json!({"defender": defender});
    // The two lists that only Windows itself can read. The text is fixed.
    let script = "$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;\
        $w=@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer|%{@{name=[string]$_.Name;command=[string]($_.ExecutablePath+' '+$_.CommandLineTemplate).Trim()}})+\
        @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer|%{@{name=[string]$_.Name;command=[string]($_.ScriptFileName+' '+$_.ScriptText).Trim()}})+\
        @(Get-CimInstance -Namespace root/subscription -ClassName NTEventLogEventConsumer|%{@{name=[string]$_.Name;command='writes to the event log'}});\
        $b=@(Get-BitsTransfer -AllUsers|%{@{name=[string]$_.DisplayName;owner=[string]$_.OwnerAccount;files=@($_.FileList|%{[string]$_.RemoteName+' -> '+$_.LocalName})}});\
        ConvertTo-Json -Compress -Depth 5 @{w=$w;b=$b}";
    match tool(r"WindowsPowerShell\v1.0\powershell.exe", &["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", script], 20) {
        Ok(b) => {
            let v: Value = serde_json::from_slice(b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&b)).unwrap_or(Value::Null);
            if v.is_null() {
                look.short = Some("the WMI consumers and BITS jobs could not be read".into());
            }
            (out["wmi_consumers"], out["bits"]) = (v["w"].clone(), v["b"].clone());
        }
        Err(e) => look.short = Some(format!("the WMI consumers and BITS jobs are missing: {e}")),
    }
    Ok(out)
}

/// The last sign-ins from the Security log, also where nobody collects that log.
fn sign_ins(_: &mut Look) -> Result<Value, String> {
    let ask = "/q:*[System[(EventID=4624 or EventID=4625)] and EventData[Data[@Name='LogonType']!='5' and Data[@Name='LogonType']!='0']]";
    let b = tool("wevtutil.exe", &["qe", "Security", ask, "/c:300", "/rd:true", "/f:xml", "/uni:true"], 15)?;
    let wide: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let t = String::from_utf16_lossy(&wide);
    let doc = format!("<all>{}</all>", t.trim_start_matches('\u{feff}').replace('\0', ""));
    let doc = roxmltree::Document::parse(&doc).map_err(|e| format!("the sign-ins cannot be read: {e}"))?;
    Ok(doc.root_element().children().filter(|n| n.is_element()).map(|e| {
        let data = |k: &str| e.descendants().find(|d| d.attribute("Name") == Some(k)).and_then(|d| d.text()).unwrap_or("").to_string();
        let id = e.descendants().find(|d| d.tag_name().name() == "EventID").and_then(|d| d.text()).unwrap_or("");
        let time = e.descendants().find_map(|d| d.attribute("SystemTime")).unwrap_or("");
        json!({"time": time, "what": if id == "4624" { "signed in" } else { "tried to sign in" }, "user": format!("{}\\{}", data("TargetDomainName"), data("TargetUserName")), "from": data("IpAddress"), "type": data("LogonType"), "program": data("ProcessName")})
    }).collect::<Vec<_>>().into())
}

fn shares(_: &mut Look) -> Result<Value, String> {
    let k = Key::open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares");
    Ok(k.map(|k| k.values()).unwrap_or_default().into_iter().map(|(n, v)| (n, v.into())).collect::<Map<_, _>>().into())
}

fn names(_: &mut Look) -> Result<Value, String> {
    let hosts = sys::read_part(Path::new(&expand(r"%SystemRoot%\System32\drivers\etc\hosts")), 4 << 20);
    Ok(json!({"hosts": String::from_utf8_lossy(&hosts).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(500).map(|l| cut(l, 500).to_string()).collect::<Vec<_>>()}))
}

fn logs(look: &mut Look) -> Result<Value, String> {
    let stop = Instant::now() + Duration::from_secs(2);
    let found = look.walk(vec![expand(r"%SystemRoot%\System32\winevt\Logs").into()], 0, MAX_FILES, stop, |_| false, |_, m| m.is_file);
    Ok(found.iter().map(|(p, m)| json!({"path": p.to_string_lossy(), "size": m.len, "changed": m.changed})).collect::<Vec<_>>().into())
}

/// Programs, scripts and settings that changed since the incident began.
fn changed_files(look: &mut Look) -> Result<Value, String> {
    let roots = [r"%SystemDrive%\Users", r"%ProgramData%", r"%SystemRoot%\System32", r"%SystemRoot%\SysWOW64", r"%SystemDrive%\inetpub", r"%SystemDrive%\Program Files", r"%SystemDrive%\Program Files (x86)", r"%SystemRoot%"];
    let mut roots: Vec<PathBuf> = roots.iter().map(|p| expand(p).into()).collect();
    roots.push(expand(r"%SystemDrive%\").into());
    let busy = |p: &Path| {
        let l = p.to_string_lossy().to_lowercase();
        [r"\winsxs", r"\softwaredistribution", r"\system32\config", r"\system32\winevt", r"\driverstore", r"\catroot", r"\catroot2", r"\servicing", r"\assembly", r"\installer", r"\nabasiem-agent", r"\package cache", r"\inetcache", r"\windows defender",
            r"\system32\logfiles", r"\system32\sru", r"\node_modules", r"\.git", r"\windowsapps", r"\windows", r"\users", r"\programdata", r"\program files", r"\program files (x86)", r"\inetpub", r"\system volume information"].iter().any(|d| l.ends_with(d))
    };
    let since = look.since;
    look.at_most(18);
    let stop = Instant::now() + Duration::from_secs(10);
    let mut twice = std::collections::HashSet::new();
    let telling = |p: &Path| p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).is_some_and(|e| {
        ["exe", "dll", "sys", "scr", "com", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "msi", "aspx", "ashx", "asp", "php", "jsp", "config", "zip", "7z", "rar", "iso", "xll", "docm", "xlsm"].contains(&e.as_str())
    });
    let mut found = look.walk(roots, 10, 200_000, stop, busy, |p, m| m.touched >= since && (m.is_file || m.is_link) && twice.insert(p.to_path_buf()));
    found.sort_by_key(|(p, m)| (!telling(p), std::cmp::Reverse(m.touched)));
    if found.len() > MAX_FILES {
        look.short.get_or_insert(format!("{} files changed. The {MAX_FILES} most telling ones are listed", found.len()));
        found.truncate(MAX_FILES);
    }
    Ok(found.iter().map(|(p, m)| look.file(p, m)).collect::<Vec<_>>().into())
}
