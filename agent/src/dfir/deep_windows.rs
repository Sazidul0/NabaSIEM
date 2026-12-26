//! What Windows still knows about the past.
use super::{small_file, walk, Deep, Part};
use crate::dfir::{memory, traces};
use crate::feed::cut;
use crate::sys::{self, text, wide, Meta};
use crate::watch::facts::{expand, Key};
use crate::watch::hash;
use crate::watch::windows::{allow, look_at, running};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Storage::FileSystem::{RtlDecompressBufferEx, RtlGetCompressionWorkSpaceSize};
use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_JOURNAL_NOT_ACTIVE, ERROR_SUCCESS, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FileIdType, OpenFileById, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_RETRIEVAL_POINTERS, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, NTFS_FILE_RECORD_INPUT_BUFFER, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegGetValueW, RegLoadAppKeyW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, RRF_RT_REG_BINARY};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// What disappears first comes first.
pub const ORDER: &[Part] = &[
    ("memory", 120, memory::look), ("ran", 45, ran), ("changes", 60, changes), ("downloads", 20, downloads), ("remote", 5, remote), ("dates", 20, dates), ("logs", 90, logs),
];

const TELLING: &[&str] = &["exe", "dll", "sys", "scr", "com", "cpl", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "msi", "aspx", "ashx", "asp", "php", "jsp", "zip", "7z", "rar", "iso", "img", "vhd", "xll", "docm", "xlsm", "dmp", "pf", "evtx", "kdbx"];
fn telling(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, e)| TELLING.contains(&e.to_ascii_lowercase().as_str()))
}
/// Folders in which Windows and installers work all day.
fn busy(path: &str) -> bool {
    let l = path.to_lowercase();
    [r"\windows\winsxs", r"\windows\softwaredistribution", r"\windows\servicing", r"\windows\assembly", r"\windows\installer", r"\windows\cbstemp", r"\windows\system32\driverstore", r"\windows\system32\catroot", r"\programdata\microsoft\windows defender", r"\programdata\package cache",
        r"\windowsapps\", r"\node_modules\", r"\.git\", r"\$windows.~bt", r"\programdata\nabasiem-agent", r"\windows\system32\winevt"].iter().any(|d| l.contains(d))
}
/// What tells a place where people and attackers put programs from one where installers do.
fn odd_place(path: &str) -> bool {
    let l = path.to_lowercase();
    [r"\users\", r"\programdata\", r"\temp\", r"\perflogs\", r"\$recycle.bin\", r"\inetpub\", r"\windows\debug\", r"\windows\tasks\"].iter().any(|d| l.contains(d)) || l.matches('\\').count() <= 2
}

/// A value as it is stored.
fn bytes(root: HKEY, path: &str, name: &str) -> Vec<u8> {
    let (p, n, mut len) = (wide(path), wide(name), 0u32);
    // SAFETY: the texts end in zero. The first call only asks for the size, and the buffer has it.
    unsafe {
        if RegGetValueW(root, p.as_ptr(), n.as_ptr(), RRF_RT_REG_BINARY, null_mut(), null_mut(), &mut len) != ERROR_SUCCESS || len > 32 << 20 {
            return vec![];
        }
        let mut b = vec![0u8; len as usize];
        if RegGetValueW(root, p.as_ptr(), n.as_ptr(), RRF_RT_REG_BINARY, null_mut(), b.as_mut_ptr().cast(), &mut len) != ERROR_SUCCESS {
            return vec![];
        }
        b.truncate(len as usize);
        b
    }
}
/// All binary values of a key.
fn all_bytes(root: HKEY, path: &str) -> Vec<(String, Vec<u8>)> {
    let (mut h, mut out) = (null_mut(), Vec::new());
    // SAFETY: the buffers are as long as we say, and the key is closed once.
    unsafe {
        if RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) != ERROR_SUCCESS {
            return out;
        }
        for i in 0..5_000 {
            let (mut name, mut n, mut data, mut len) = ([0u16; 1024], 1024u32, [0u8; 4096], 4096u32);
            match RegEnumValueW(h, i, name.as_mut_ptr(), &mut n, null(), null_mut(), data.as_mut_ptr(), &mut len) {
                ERROR_SUCCESS => out.push((text(&name), data[..len as usize].to_vec())),
                // Too large to be one of those that matter here.
                windows_sys::Win32::Foundation::ERROR_MORE_DATA => {}
                _ => break,
            }
        }
        RegCloseKey(h);
    }
    out
}

// ---- What ran

fn unpack(b: Vec<u8>) -> Option<Vec<u8>> {
    let Some((size, packed)) = traces::packed_prefetch(&b) else { return Some(b) };
    const XPRESS_HUFFMAN: u16 = 4;
    let (mut a, mut c, mut done, mut out) = (0u32, 0u32, 0u32, vec![0u8; size]);
    // SAFETY: Windows checks the packed bytes, and never writes more than the size we give.
    let r = unsafe {
        if RtlGetCompressionWorkSpaceSize(XPRESS_HUFFMAN, &mut a, &mut c) != 0 {
            return None;
        }
        let mut work = vec![0u64; a.max(c) as usize / 8 + 1];
        RtlDecompressBufferEx(XPRESS_HUFFMAN, out.as_mut_ptr(), size as u32, packed.as_ptr(), packed.len() as u32, &mut done, work.as_mut_ptr().cast())
    };
    out.truncate(done as usize);
    (r == 0).then_some(out)
}

/// Programs that ran or were there, also those that are gone. Each source knows
/// something else, so each row names its own.
fn ran(deep: &mut Deep) -> Result<(), String> {
    let mut prefetch = 0;
    for e in std::fs::read_dir(expand(r"%SystemRoot%\Prefetch")).into_iter().flatten().flatten() {
        if deep.late() {
            break;
        }
        if e.path().extension().is_none_or(|x| !x.eq_ignore_ascii_case("pf")) {
            continue;
        }
        let Some(p) = small_file(&e.path()).and_then(unpack).and_then(|b| traces::prefetch(&b)) else { continue };
        prefetch += 1;
        let last = p.times.iter().max().copied().unwrap_or(0);
        if last < deep.since {
            continue;
        }
        let mut v = json!({"source": "prefetch", "program": if p.path.is_empty() { &p.program } else { &p.path }, "runs": p.runs, "last": last, "times": p.times});
        // What a program loads from an odd place says more than the hundreds of others.
        let loaded: Vec<&String> = p.files.iter().filter(|f| **f != p.path && telling(f) && odd_place(f) && !busy(f)).take(20).collect();
        if !loaded.is_empty() {
            v["loaded"] = json!(loaded);
        }
        if !deep.row(v) {
            break;
        }
    }
    if prefetch == 0 {
        deep.incomplete("Windows keeps no prefetch files here, as is usual on a server".into());
    }
    for root in [HKEY_USERS] {
        for sid in Key::open(root, "").map(|k| k.names()).unwrap_or_default().into_iter().filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes")) {
            let base = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            for id in Key::open(root, &base).map(|k| k.names()).unwrap_or_default() {
                for (name, b) in all_bytes(root, &format!(r"{base}\{id}\Count")) {
                    if let Some((program, runs, last)) = traces::userassist(&name, &b).filter(|u| u.2 >= deep.since) {
                        deep.row(json!({"source": "userassist", "program": program, "runs": runs, "last": last, "account": sid}));
                    }
                }
            }
        }
    }
    for (path, changed) in traces::shimcache(&bytes(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache", "AppCompatCache")) {
        // Shows that a file was there. Only odd places are worth a line.
        if odd_place(&path) && telling(&path) && !busy(&path) {
            deep.row(json!({"source": "shimcache", "program": path, "file_changed": changed, "gone": gone(&path)}));
        }
    }
    if let Err(e) = amcache(deep) {
        deep.incomplete(format!("the list of installed programs (Amcache) cannot be read: {e}"));
    }
    Ok(())
}

/// Unknown for a file on another machine, because asking would sign in there.
fn gone(p: &str) -> Option<bool> {
    sys::on_own_disk(Path::new(p)).then(|| !Path::new(p).exists())
}

/// A folder for copies that have to be files. Gone when this ends.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> std::io::Result<Self> {
        let d = std::env::temp_dir().join(format!("nabasiem-{}", sys::random_hex()?));
        sys::private_dir(&d)?;
        Ok(Self(d))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn control(h: HANDLE, code: u32, input: &[u8], out: &mut [u8]) -> Result<usize, u32> {
    let mut n = 0u32;
    // SAFETY: both buffers are as long as we say.
    let ok = unsafe { DeviceIoControl(h, code, input.as_ptr().cast(), input.len() as u32, out.as_mut_ptr().cast(), out.len() as u32, &mut n, null_mut()) };
    if ok != 0 { Ok(n as usize) } else { Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32) }
}
/// A plain struct as bytes.
fn raw<T: Copy>(t: &T) -> &[u8] {
    // SAFETY: only used for structs of whole numbers without gaps.
    unsafe { std::slice::from_raw_parts((t as *const T).cast(), size_of::<T>()) }
}
fn disk() -> std::io::Result<File> {
    #[allow(clippy::disallowed_methods, reason = "this is the disk itself, and no file on it")]
    File::open(format!(r"\\.\{}", expand("%SystemDrive%")))
}

/// Copies a file that Windows keeps locked, by reading its clusters from the disk.
fn copy_locked(from: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::copy(from, to).is_ok() {
        return Ok(());
    }
    let f = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(from)?;
    let size = sys::meta(&f)?.len;
    let bad = |t: &str| std::io::Error::other(t.to_string());
    if size > 512 << 20 {
        return Err(bad("the file is too large"));
    }
    let mut disk = disk()?;
    // The first sector of an NTFS disk says how large a cluster is.
    let mut boot = [0u8; 512];
    disk.read_exact(&mut boot)?;
    let per = boot[13] as i8;
    let cluster = u16::from_le_bytes([boot[11], boot[12]]) as u64 * if per < 0 { 1u64 << (-(per as i32)).min(31) } else { per as u64 };
    if &boot[3..7] != b"NTFS" || cluster == 0 || cluster > 2 << 20 {
        return Err(bad("the disk is not NTFS"));
    }
    let mut map = vec![0u8; 1 << 20];
    let n = control(f.as_raw_handle() as HANDLE, FSCTL_GET_RETRIEVAL_POINTERS, &0i64.to_le_bytes(), &mut map).map_err(|c| std::io::Error::from_raw_os_error(c as i32))?;
    let word = |i: usize| map.get(i..i + 8).map_or(0, |b| i64::from_le_bytes(b.try_into().expect("eight bytes")));
    let count = (word(0) & 0xffff_ffff) as usize;
    let (mut out, mut at, mut left) = (sys::private_file().create(true).truncate(true).open(to)?, word(8), size);
    for i in 0..count.min(n.saturating_sub(16) / 16) {
        let (next, place) = (word(16 + i * 16), word(24 + i * 16));
        let mut run = (next - at).max(0) as u64 * cluster;
        at = next;
        if place >= 0 {
            disk.seek(SeekFrom::Start(place as u64 * cluster))?;
        }
        let mut b = vec![0u8; cluster.max(64 * 1024) as usize];
        while run > 0 && left > 0 {
            let n = b.len().min(run as usize);
            if place >= 0 {
                disk.read_exact(&mut b[..n])?;
            } else {
                b[..n].fill(0);
            }
            let keep = n.min(left as usize);
            out.write_all(&b[..keep])?;
            run -= n as u64;
            left -= keep as u64;
        }
    }
    if left == 0 { Ok(()) } else { Err(bad("its place on the disk is not known in full")) }
}

/// Files that Windows took note of, with the fingerprint they had then.
fn amcache(deep: &mut Deep) -> Result<(), String> {
    let scratch = Scratch::new().map_err(|e| e.to_string())?;
    let folder = PathBuf::from(expand(r"%SystemRoot%\AppCompat\Programs"));
    for ext in ["", ".LOG1", ".LOG2"] {
        let name = format!("Amcache.hve{ext}");
        let r = copy_locked(&folder.join(&name), &scratch.0.join(&name));
        if ext.is_empty() {
            r.map_err(|e| e.to_string())?;
        }
    }
    let mut root: HKEY = null_mut();
    // SAFETY: the path ends in zero. The copy is ours alone, and the key is closed once.
    let r = unsafe { RegLoadAppKeyW(wide(scratch.0.join("Amcache.hve")).as_ptr(), &mut root, KEY_READ, 0, 0) };
    if r != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(r as i32).to_string());
    }
    struct Hive(HKEY);
    impl Drop for Hive {
        fn drop(&mut self) {
            // SAFETY: closed once, which also lets go of the file.
            unsafe { RegCloseKey(self.0) };
        }
    }
    let root = Hive(root);
    for (key, path, hash) in [(r"Root\InventoryApplicationFile", "LowerCaseLongPath", "FileId"), (r"Root\InventoryDriverBinary", "DriverName", "DriverId")] {
        for n in Key::open(root.0, key).map(|k| k.names()).unwrap_or_default() {
            if deep.late() {
                return Ok(());
            }
            let full = format!(r"{key}\{n}");
            let seen = written(root.0, &full);
            let Some(k) = Key::open(root.0, &full).filter(|_| seen >= deep.since) else { continue };
            let v: HashMap<String, String> = k.values().into_iter().collect();
            let get = |n: &str| v.get(n).cloned().unwrap_or_default();
            let p = get(path);
            let driver = path == "DriverName";
            // Whatever came with Windows or an installer has a publisher and a usual place.
            if p.is_empty() || (driver && get("DriverSigned") == "1") || (!driver && !odd_place(&p)) || busy(&p) {
                continue;
            }
            let sha1 = get(hash).strip_prefix("0000").unwrap_or("").to_string();
            deep.row(json!({"source": "amcache", "program": p, "sha1": sha1, "seen": seen, "publisher": get("Publisher"), "product": get("ProductName"), "size": get("Size"), "gone": gone(&p), "driver": driver}));
        }
    }
    Ok(())
}
/// When a key was last changed, in ms.
fn written(root: HKEY, path: &str) -> i64 {
    let (mut h, mut t) = (null_mut(), FILETIME::default());
    // SAFETY: only the time is asked for, and the key is closed once.
    unsafe {
        if RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ, &mut h) != ERROR_SUCCESS {
            return 0;
        }
        let r = RegQueryInfoKeyW(h, null_mut(), null_mut(), null(), null_mut(), null_mut(), null_mut(), null_mut(), null_mut(), null_mut(), null_mut(), &mut t);
        RegCloseKey(h);
        if r == ERROR_SUCCESS { sys::from_filetime((t.dwHighDateTime as i64) << 32 | t.dwLowDateTime as i64) } else { 0 }
    }
}

// ---- What was changed

/// The path of a folder by its number. Empty when it is gone.
fn folder(disk: &File, id: u64) -> String {
    let d = FILE_ID_DESCRIPTOR { dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32, Type: FileIdType, Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id as i64 } };
    // SAFETY: the struct says how large it is. The handle is checked and handed to one owner.
    let f = unsafe {
        let h = OpenFileById(disk.as_raw_handle() as HANDLE, &d, FILE_READ_ATTRIBUTES, 7, null(), FILE_FLAG_BACKUP_SEMANTICS);
        if h == INVALID_HANDLE_VALUE {
            return String::new();
        }
        <File as std::os::windows::io::FromRawHandle>::from_raw_handle(h as _)
    };
    sys::real_path(&f, Path::new("")).map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string()).unwrap_or_default()
}

/// The journal in which NTFS notes every change, also of files that are gone.
fn changes(deep: &mut Deep) -> Result<(), String> {
    allow(&["SeManageVolumePrivilege", "SeBackupPrivilege"]);
    let say = |c: u32| std::io::Error::from_raw_os_error(c as i32).to_string();
    let disk = disk().map_err(|e| format!("the disk cannot be read: {e}"))?;
    let h = disk.as_raw_handle() as HANDLE;
    let mut head = [0u8; size_of::<USN_JOURNAL_DATA_V0>()];
    match control(h, FSCTL_QUERY_USN_JOURNAL, &[], &mut head) {
        Err(ERROR_JOURNAL_NOT_ACTIVE) => return Err("Windows does not keep a journal of changes on this disk".into()),
        Err(c) => return Err(say(c)),
        Ok(_) => {}
    }
    let word = |i: usize| i64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().expect("eight bytes"));
    let (id, mut next, end) = (word(0) as u64, word(1), word(2));
    let mut buffer = vec![0u8; 1 << 20];
    let (mut found, mut oldest): (HashMap<(u64, String), (i64, i64, u32)>, i64) = (HashMap::new(), i64::MAX);
    while next < end && !deep.late() {
        // Only the last entry for each time a file was open, which sums up the others.
        let ask = READ_USN_JOURNAL_DATA_V0 { StartUsn: next, ReasonMask: traces::CREATED | traces::DELETED | traces::NAMED | traces::DATES, ReturnOnlyOnClose: 1, Timeout: 0, BytesToWaitFor: 0, UsnJournalID: id };
        let n = match control(h, FSCTL_READ_USN_JOURNAL, raw(&ask), &mut buffer) {
            Ok(n) => n,
            Err(ERROR_HANDLE_EOF) => break,
            Err(c) => return Err(say(c)),
        };
        let (then, list) = traces::usn(&buffer[..n]);
        for c in list {
            oldest = oldest.min(c.time);
            if c.time >= deep.since && telling(&c.name) && found.len() < 200_000 {
                let e = found.entry((c.parent, c.name)).or_insert((c.time, c.time, 0));
                (e.1, e.2) = (c.time, e.2 | c.reason);
            }
        }
        if then <= next {
            break;
        }
        next = then;
    }
    if oldest != i64::MAX && oldest > deep.since {
        deep.incomplete(format!("the journal of changes only goes back to {}", &sys::utc(oldest.max(0) as u64 * 1000)[..16]));
    }
    let mut all: Vec<_> = found.into_iter().collect();
    all.sort_by_key(|x| std::cmp::Reverse(x.1 .1));
    let mut folders: HashMap<u64, String> = HashMap::new();
    for ((parent, name), (first, last, reason)) in all {
        if deep.late() {
            break;
        }
        let dir = folders.entry(parent).or_insert_with(|| folder(&disk, parent)).clone();
        let path = if dir.is_empty() { format!(r"?\{name}") } else { format!(r"{}\{name}", dir.trim_end_matches('\\')) };
        let what: Vec<&str> = [(traces::CREATED, "created"), (traces::NAMED, "renamed"), (traces::DATES, "dates or rights set"), (traces::DELETED, "deleted")].iter().filter(|w| reason & w.0 != 0).map(|w| w.1).collect();
        // Dates of files in system folders are set all the time by updates.
        if busy(&path) || (reason & (traces::CREATED | traces::DELETED | traces::NAMED) == 0 && !odd_place(&path)) {
            continue;
        }
        if reason & traces::DELETED == 0 && odd_place(&path) {
            deep.odd.insert(path.clone().into());
        }
        if !deep.row(json!({"path": path, "what": what, "first": first, "last": last})) {
            break;
        }
    }
    Ok(())
}

fn homes(parts: &[&str]) -> Vec<PathBuf> {
    glob::glob_with(&expand(r"%SystemDrive%\Users\*"), sys::MATCH).into_iter().flatten().flatten().filter(|p| !p.ends_with("Public") && !p.ends_with("All Users") && !p.ends_with("Default User"))
        .flat_map(|h| parts.iter().map(move |p| h.join(p))).chain([expand(r"%SystemDrive%\Users\Public").into(), expand(r"%SystemRoot%\Temp").into(), expand(r"%SystemDrive%\ProgramData").into()]).collect()
}
fn recent(deep: &mut Deep, depth: usize) -> Vec<(PathBuf, Meta)> {
    let since = deep.since;
    walk(deep, homes(&["Downloads", "Desktop", "Documents", r"AppData\Local\Temp", r"AppData\Roaming"]), depth, 60_000, |p, m| m.is_file && m.touched >= since && telling(&p.to_string_lossy()) && !busy(&p.to_string_lossy()))
}

/// Where files came from, as browsers and mail programs note it.
fn downloads(deep: &mut Deep) -> Result<(), String> {
    for (p, m) in recent(deep, 4) {
        let mut mark = p.clone().into_os_string();
        mark.push(":Zone.Identifier");
        let mut t = String::new();
        if sys::open_log(Path::new(&mark), false).and_then(|f| f.take(4096).read_to_string(&mut t)).is_err() {
            continue;
        }
        let Some(from) = traces::zone(&t) else { continue };
        let sha = sys::open_log(&p, false).ok().and_then(hash::digest);
        deep.odd.insert(p.clone());
        if !deep.row(json!({"path": p.to_string_lossy(), "from": cut(&from, 500), "touched": m.touched, "size": m.len, "sha256": sha})) {
            break;
        }
    }
    Ok(())
}

/// Machines that people of this one signed in to by remote desktop.
fn remote(deep: &mut Deep) -> Result<(), String> {
    for sid in Key::open(HKEY_USERS, "").map(|k| k.names()).unwrap_or_default() {
        let base = format!(r"{sid}\Software\Microsoft\Terminal Server Client\Servers");
        for to in Key::open(HKEY_USERS, &base).map(|k| k.names()).unwrap_or_default() {
            let path = format!(r"{base}\{to}");
            let last = written(HKEY_USERS, &path);
            if last >= deep.since {
                deep.row(json!({"account": sid, "to": to, "user": Key::open(HKEY_USERS, &path).and_then(|k| k.get("UsernameHint")), "last": last}));
            }
        }
    }
    Ok(())
}

/// Files whose date of creation was set to an earlier one. NTFS keeps a second date
/// that ordinary programs cannot set.
fn dates(deep: &mut Deep) -> Result<(), String> {
    let disk = disk().map_err(|e| format!("the disk cannot be read: {e}"))?;
    let mut files: HashSet<PathBuf> = deep.odd.iter().filter(|p| odd_place(&p.to_string_lossy())).cloned().collect();
    files.extend(recent(deep, 3).into_iter().map(|x| x.0));
    let mut record = vec![0u8; 16 * 1024];
    for p in files {
        if deep.late() {
            break;
        }
        let Ok(m) = sys::meta_at(&p, false) else { continue };
        let ask = NTFS_FILE_RECORD_INPUT_BUFFER { FileReferenceNumber: (m.id.1 & 0xffff_ffff_ffff) as i64 };
        let Ok(n) = control(disk.as_raw_handle() as HANDLE, FSCTL_GET_NTFS_FILE_RECORD, raw(&ask), &mut record) else { continue };
        // A number and a length come first. Windows gives the next lower record when this one is free.
        if n < 12 || i64::from_le_bytes(record[..8].try_into().expect("eight bytes")) & 0xffff_ffff_ffff != ask.FileReferenceNumber {
            continue;
        }
        if let Some((shown, real)) = traces::born_twice(&record[12..n]).filter(|(s, r)| s + 86_400_000 < *r && *r >= deep.since) {
            if !deep.row(json!({"path": p.to_string_lossy(), "shown": shown, "real": real, "sha256": sys::open_log(&p, false).ok().and_then(hash::digest)})) {
                break;
            }
        }
    }
    Ok(())
}

// ---- Logs from before the server had them

const LOGS: &[(&str, &str)] = &[
    // The most telling and rarest first, because the number of lines is limited.
    ("Security", "(EventID=1102 or EventID=4697 or EventID=4698 or EventID=4702 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4728 or EventID=4732 or EventID=4738 or EventID=4740 or EventID=4756)"),
    ("System", "(EventID=104 or EventID=7045)"),
    ("Microsoft-Windows-Windows Defender/Operational", "(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012)"),
    ("Microsoft-Windows-PowerShell/Operational", "(EventID=4104) and (Level=3)"),
    ("Microsoft-Windows-WMI-Activity/Operational", "(EventID=5861)"),
    ("Microsoft-Windows-TaskScheduler/Operational", "(EventID=106 or EventID=140 or EventID=141)"),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "(EventID=21 or EventID=25)"),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "(EventID=1149)"),
    ("Microsoft-Windows-Bits-Client/Operational", "(EventID=59)"),
    ("Security", "(EventID=4688 or EventID=4648)"),
    ("Security", "(EventID=4624 or EventID=4625)"),
];

fn logs(deep: &mut Deep) -> Result<(), String> {
    if deep.logs_until <= deep.since {
        return Ok(());
    }
    let time = |ms: i64| format!("{}Z", &sys::utc(ms.max(0) as u64 * 1000)[..23]);
    let between = format!("TimeCreated[@SystemTime>='{}' and @SystemTime<'{}']", time(deep.since), time(deep.logs_until));
    for (name, which) in LOGS {
        // Sign-ins of services fill the log and say nothing.
        let more = if which.contains("4624") { " and EventData[Data[@Name='LogonType']!='5' and Data[@Name='LogonType']!='0']" } else { "" };
        let ask = format!("*[System[{which} and {between}]{more}]");
        let mut left = 12_000;
        let mut going = true;
        let r = crate::eventlog_windows::past(name, &ask, &mut |xml| {
            left -= 1;
            going = !deep.late() && crate::eventlog::to_json(&xml).is_none_or(|v| deep.row(json!({"source": name, "line": cut(&v.to_string(), 16_000)})));
            going && left > 0
        });
        match r {
            Ok(()) | Err(crate::eventlog::Fail::Missing) => {}
            Err(e) => deep.incomplete(format!("the event log {name} cannot be read: {e:?}")),
        }
        if left == 0 {
            deep.incomplete(format!("only the newest 12000 of some entries in {name} are listed"));
        }
        if !going {
            break;
        }
    }
    Ok(())
}

/// Programs that run, and what recently appeared where strangers may write.
pub fn worth_scanning(since: i64) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = running().into_iter().filter_map(|p| look_at(p.0)).map(|p| PathBuf::from(p.image)).filter(|i| sys::on_own_disk(i)).collect();
    let mut todo: Vec<(PathBuf, usize)> = homes(&["Downloads", "Desktop", "Documents", r"AppData\Local\Temp", r"AppData\Roaming"]).into_iter().chain([expand(r"%SystemDrive%\inetpub").into(), expand(r"%SystemDrive%\PerfLogs").into()]).map(|d| (d, 0)).collect();
    let mut seen = 0;
    while let Some((dir, deep)) = todo.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            let Ok(m) = sys::meta_at(&p, false) else { continue };
            seen += 1;
            if seen > 60_000 || out.len() > 6_000 {
                return out;
            }
            if m.is_file && m.touched >= since && m.len < 32 << 20 && !busy(&p.to_string_lossy()) {
                out.push(p);
            } else if !m.is_link && !m.is_file && deep < 4 && !busy(&format!("{}\\", p.display())) {
                todo.push((p, deep + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_and_names_are_told_apart() {
        assert!(telling("a.EXE") && !telling("a.txt") && !telling("exe"));
        assert!(odd_place(r"C:\Users\Public\a.exe") && odd_place(r"C:\a.exe") && !odd_place(r"C:\Windows\System32\cmd.exe"));
        assert!(busy(r"C:\Windows\WinSxS\x\a.dll") && !busy(r"C:\Windows\Temp\a.dll"));
    }

    #[test]
    fn a_locked_file_is_copied_from_the_disk() {
        // Needs an administrator, and says nothing without one.
        if disk().and_then(|mut d| d.read_exact(&mut [0; 512])).is_err() {
            return;
        }
        let s = Scratch::new().unwrap();
        copy_locked(Path::new(&expand(r"%SystemRoot%\AppCompat\Programs\Amcache.hve")), &s.0.join("a")).unwrap();
        assert!(std::fs::read(s.0.join("a")).unwrap().starts_with(b"regf"));
        let dir = s.0.clone();
        drop(s);
        assert!(!dir.exists());
    }
}
