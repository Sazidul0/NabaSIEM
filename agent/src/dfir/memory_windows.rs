//! The memory of Windows programs, read with the calls that debuggers use.
use super::*;
use crate::dfir::deep::Deep;
use crate::sys::text;
use crate::watch::windows::{allow, look_at, running, Owned};
use anyhow::{ensure, Context, Result};
use std::collections::HashMap;
use std::ptr::null_mut;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, NtQueryInformationThread, ProcessBasicInformation, ThreadQuerySetWin32StartAddress};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32};
use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE};
use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{OpenProcess, OpenThread, PROCESS_BASIC_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, THREAD_QUERY_INFORMATION};

#[derive(Clone, Copy, Debug)]
struct Area {
    at: u64,
    size: u64,
    base: u64,
    protect: u32,
    kind: u32,
}
impl Area {
    fn runs(&self) -> bool {
        self.protect & 0xf0 != 0
    }
    /// Not reserved as a trap, and not without any rights.
    fn readable(&self) -> bool {
        self.protect & 0x100 == 0 && self.protect & 0xee != 0
    }
    fn rights(&self) -> &'static str {
        match self.protect & 0xff {
            0x02 => "r--",
            0x04 | 0x08 => "rw-",
            0x10 => "--x",
            0x20 => "r-x",
            0x40 | 0x80 => "rwx",
            _ => "---",
        }
    }
}

fn open(pid: u32) -> Option<Owned> {
    // SAFETY: the handle is checked and owned.
    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    (!h.is_null()).then(|| Owned(h))
}

fn areas(h: &Owned) -> Vec<Area> {
    let (mut out, mut at) = (Vec::new(), 0u64);
    // SAFETY: the struct is ours, and Windows says how much of it was filled.
    unsafe {
        let mut m: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        while VirtualQueryEx(h.0, at as *const _, &mut m, size_of::<MEMORY_BASIC_INFORMATION>()) != 0 {
            if m.State == MEM_COMMIT {
                out.push(Area { at: m.BaseAddress as u64, size: m.RegionSize as u64, base: m.AllocationBase as u64, protect: m.Protect, kind: m.Type });
            }
            at = match (m.BaseAddress as u64).checked_add(m.RegionSize as u64) {
                Some(next) if next > at => next,
                _ => break,
            };
            if out.len() > 500_000 {
                break;
            }
        }
    }
    out
}

/// Reads until the first page that is not there.
fn read(h: &Owned, at: u64, b: &mut [u8]) -> usize {
    let (mut n, mut step) = (0, 64 * PAGE);
    while n < b.len() {
        let want = step.min(b.len() - n);
        let mut got = 0usize;
        // SAFETY: the buffer has room for that many bytes.
        let ok = unsafe { ReadProcessMemory(h.0, (at + n as u64) as *const _, b[n..].as_mut_ptr().cast(), want, &mut got) } != 0;
        if ok && got > 0 {
            n += got;
        } else if step > PAGE {
            step = PAGE;
        } else {
            break;
        }
    }
    n
}

fn file_at(h: &Owned, at: u64) -> String {
    let mut b = [0u16; 1024];
    // SAFETY: the buffer is as long as we say.
    let n = unsafe { K32GetMappedFileNameW(h.0, at as *const _, b.as_mut_ptr(), b.len() as u32) };
    if n == 0 { String::new() } else { text(&b) }
}

/// Where each thread of each program began.
fn threads() -> HashMap<u32, Vec<u32>> {
    let mut out: HashMap<u32, Vec<u32>> = HashMap::new();
    // SAFETY: the struct says how large it is, as the function asks for.
    unsafe {
        let s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if s == INVALID_HANDLE_VALUE {
            return out;
        }
        let s = Owned(s);
        let mut e: THREADENTRY32 = std::mem::zeroed();
        e.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(s.0, &mut e);
        while more != 0 {
            out.entry(e.th32OwnerProcessID).or_default().push(e.th32ThreadID);
            more = Thread32Next(s.0, &mut e);
        }
    }
    out
}
fn began_at(thread: u32) -> Option<u64> {
    // SAFETY: the handle is checked and owned, and one address comes back.
    unsafe {
        let h = OpenThread(THREAD_QUERY_INFORMATION, 0, thread);
        if h.is_null() {
            return None;
        }
        let h = Owned(h);
        let mut at = 0u64;
        (NtQueryInformationThread(h.0, ThreadQuerySetWin32StartAddress, (&mut at as *mut u64).cast(), 8, null_mut()) == 0 && at != 0).then_some(at)
    }
}

/// Where the program itself should lie, as the program sees it.
fn main_image(h: &Owned) -> Option<u64> {
    let mut b = [0u8; 8];
    // SAFETY: the struct is ours and as long as we say.
    let peb = unsafe {
        let mut p: PROCESS_BASIC_INFORMATION = std::mem::zeroed();
        if NtQueryInformationProcess(h.0, ProcessBasicInformation, (&mut p as *mut PROCESS_BASIC_INFORMATION).cast(), size_of::<PROCESS_BASIC_INFORMATION>() as u32, null_mut()) != 0 {
            return None;
        }
        p.PebBaseAddress as u64
    };
    (read(h, peb + 0x10, &mut b) == 8).then(|| u64::from_le_bytes(b))
}
fn name_of(path: &str) -> String {
    path.rsplit('\\').next().unwrap_or("").to_lowercase()
}

pub fn look(deep: &mut Deep) -> std::result::Result<(), String> {
    allow(&["SeDebugPrivilege"]);
    let (me, threads) = (std::process::id(), threads());
    let (mut read_none, mut seen) = (0, 0);
    for (pid, _, name) in running() {
        if deep.late() {
            break;
        }
        // Reading the program that checks passwords is what thieves do. It is left alone.
        // Any program can call itself that. Only the real one lies where users cannot write.
        let real = || look_at(pid).is_none_or(|p| !p.image.contains('\\') || crate::sys::out_of_reach(std::path::Path::new(&p.image)));
        if pid <= 4 || pid == me || (named_like_a_keeper(&name) && real()) {
            continue;
        }
        let Some(h) = open(pid) else {
            read_none += 1;
            continue;
        };
        seen += 1;
        let all = areas(&h);
        let odd: Vec<Area> = all.iter().filter(|a| a.runs() && a.kind != MEM_IMAGE).copied().collect();
        let image_of = |at: u64| all.iter().find(|a| at >= a.at && at < a.at + a.size).map(|a| a.kind);
        // Threads that began outside every program file, even when that place no longer looks runnable.
        let strays: Vec<u64> = threads.get(&pid).into_iter().flatten().take(2000).filter_map(|t| began_at(*t)).filter(|at| image_of(*at).is_some_and(|k| k != MEM_IMAGE)).collect();
        let main = main_image(&h).and_then(|at| {
            let kind = image_of(at)?;
            let file = file_at(&h, at);
            if kind != MEM_IMAGE {
                Some(json!({"at": format!("{at:x}"), "is": "no file"}))
            } else {
                // Only the names are compared, because the two paths are written differently.
                (!file.is_empty() && !name.is_empty() && name_of(&file) != name.to_lowercase()).then(|| json!({"at": format!("{at:x}"), "is": file}))
            }
        });
        if odd.is_empty() && strays.is_empty() && main.is_none() {
            continue;
        }
        let Some(p) = look_at(pid) else { continue };
        let mut bases: Vec<u64> = all.iter().filter(|a| a.kind == MEM_IMAGE).map(|a| a.base).collect();
        bases.dedup();
        let files: Vec<String> = bases.iter().take(1000).map(|b| name_of(&file_at(&h, *b))).collect();
        let maker = code_maker(&format!("{} {}", p.image, files.join(" ")));
        // A name proves nothing about a program that its user can replace.
        let own = maker.is_some_and(|m| m.1) && !crate::sys::out_of_reach(std::path::Path::new(&p.image));
        let mut found = Vec::new();
        for a in odd {
            if found.len() >= 24 {
                break;
            }
            let mut b = vec![0u8; MAX_READ.min(a.size as usize)];
            let n = read(&h, a.at, &mut b);
            let Some(mut v) = describe(a.at, a.size, a.rights(), &b[..n]) else { continue };
            let began = strays.iter().filter(|s| **s >= a.at && **s < a.at + a.size).count();
            if began > 0 {
                v["threads"] = began.into();
            }
            if maker.is_some_and(|m| m.1) && !own && !(v["program"].is_u64() || v["words"].is_array() || began > 0) {
                continue;
            }
            let file = if a.kind == MEM_PRIVATE { String::new() } else { file_at(&h, a.at) };
            if !file.is_empty() {
                v["from"] = file.into();
            }
            deep.scan_memory(&mut v, &b[..n]);
            found.push(v);
        }
        if found.is_empty() && strays.is_empty() && main.is_none() {
            continue;
        }
        let mut v = json!({"pid": pid, "start": p.start, "image": p.image, "user": p.user, "cmdline": crate::feed::cut(&p.cmdline, 500), "code": found});
        if !strays.is_empty() {
            v["stray_threads"] = strays.iter().take(10).map(|s| format!("{s:x}")).collect::<Vec<_>>().into();
        }
        if let Some(m) = main {
            v["main"] = m;
        }
        if let Some(m) = maker {
            v["maker"] = m.0.into();
            v["maker_own"] = own.into();
        }
        if !deep.row(v) {
            break;
        }
    }
    if read_none > 0 {
        deep.incomplete(format!("Windows protects the memory of {read_none} of {} programs", read_none + seen));
    }
    Ok(())
}

/// Copies what the program itself wrote: its data, and code that no file holds.
pub fn copy(pid: u32, start: i64, max: u64, out: &mut dyn Write) -> Result<Value> {
    allow(&["SeDebugPrivilege"]);
    let p = look_at(pid).context("that program has ended")?;
    ensure!((p.start - start).abs() < 2000, "that program has ended. Its number now belongs to {}", p.image);
    ensure!(!keeps_secrets(&p.image), "{} holds passwords or keys, so its memory is never copied", p.image);
    let h = open(pid).context("Windows protects the memory of that program")?;
    let all = areas(&h);
    let own: Vec<(Piece, bool)> = all.iter().filter(|a| a.kind == MEM_PRIVATE && a.readable()).map(|a| {
        let r = a.rights();
        (Piece { at: a.at, size: a.size, rights: 4 | if r.contains('w') { 2 } else { 0 } | a.runs() as u32 }, a.runs())
    }).collect();
    let whole: u64 = own.iter().map(|p| p.0.size).sum();
    let pieces = choose(own, max);
    ensure!(!pieces.is_empty(), "no memory of {} can be read", p.image);
    let size: u64 = pieces.iter().map(|p| p.size).sum();
    let mut bases: Vec<u64> = all.iter().filter(|a| a.kind == MEM_IMAGE).map(|a| a.base).collect();
    bases.dedup();
    let about = json!({"pid": pid, "start": p.start, "image": p.image, "cmdline": p.cmdline, "user": p.user, "system": "windows", "of": whole, "copied": size,
        "files": bases.iter().take(500).map(|b| json!([format!("{b:x}"), file_at(&h, *b)])).collect::<Vec<_>>()});
    let lost = core(out, &about, &pieces, &mut |at, b| read(&h, at, b))?;
    Ok(json!({"image": p.image, "copied": size - lost, "of": whole}))
}
