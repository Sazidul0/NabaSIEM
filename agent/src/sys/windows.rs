use super::Meta;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    NtCreateFile, FILE_COMPLETE_IF_OPLOCKED, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, RtlNtStatusToDosError, HANDLE, OBJ_CASE_INSENSITIVE, STATUS_OPLOCK_BREAK_IN_PROGRESS, UNICODE_STRING};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, TokenUser, WinAnonymousSid, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinBuiltinGuestsSid,
    WinBuiltinUsersSid, WinInteractiveSid, WinLocalSystemSid, WinWorldSid, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, EqualSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FileBasicInfo, FileStandardInfo, GetDiskFreeSpaceExW, GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetLongPathNameW, MoveFileExW,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, SYNCHRONIZE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsFullyQualified, ComputerNameNetBIOS, ComputerNamePhysicalDnsHostname, GetComputerNameExW, GetTickCount64};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::Time::{GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION};

pub const CONFIG: &str = r"C:\ProgramData\NabaSIEM-Agent\agent.yml";
pub const TOKEN: &str = r"C:\ProgramData\NabaSIEM-Agent\token";
pub const STATE: &str = r"C:\ProgramData\NabaSIEM-Agent\state";
pub const LOGS: &[&str] = &[r"C:\inetpub\logs", r"C:\Windows\System32\LogFiles"];
pub const RESPOND: &str = r"C:\ProgramData\NabaSIEM-Agent\respond";

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
/// Text up to the first zero.
pub fn text(w: &[u16]) -> String {
    String::from_utf16_lossy(&w[..w.iter().position(|c| *c == 0).unwrap_or(w.len())])
}
/// # Safety
/// `p` must be null or point to text that ends in zero.
pub unsafe fn text_at(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let n = (0..32_768).take_while(|i| *p.add(*i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
fn check_code(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

/// Seconds east of UTC, right now.
pub fn utc_offset() -> i32 {
    // SAFETY: the function fills a struct we own.
    unsafe {
        let mut z: DYNAMIC_TIME_ZONE_INFORMATION = std::mem::zeroed();
        let extra = match GetDynamicTimeZoneInformation(&mut z) {
            1 => z.StandardBias,
            2 => z.DaylightBias,
            _ => 0,
        };
        -(z.Bias + extra) * 60
    }
}

/// Names this start of the machine by its time.
pub fn boot() -> String {
    (super::now_ms() - up_ms()).to_string()
}
/// How long this machine runs, in ms. No clock setting changes it.
pub fn up_ms() -> i64 {
    // SAFETY: has no conditions.
    unsafe { GetTickCount64() as i64 }
}
/// The time shifts a little whenever the clock is set.
pub fn same_boot(a: &str, b: &str) -> bool {
    matches!((a.parse::<i64>(), b.parse::<i64>()), (Ok(a), Ok(b)) if (a - b).abs() < 120_000)
}

/// Space that this account may still use on the disk holding `dir`.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    let mut free = 0u64;
    // SAFETY: the path ends in zero and the number is ours.
    unsafe { (GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut free, null_mut(), null_mut()) != 0).then_some(free) }
}

/// The full name, because that is how the machine signs its own event log.
pub fn hostname() -> String {
    [ComputerNameDnsFullyQualified, ComputerNamePhysicalDnsHostname].into_iter().map(name_by).find(|n| !n.is_empty()).unwrap_or_default()
}
/// The name that stands before the machine's own accounts. It ends after 15 characters.
pub fn short_name() -> String {
    name_by(ComputerNameNetBIOS)
}
fn name_by(kind: i32) -> String {
    let (mut b, mut n) = ([0u16; 512], 512u32);
    // SAFETY: the buffer is as long as we say.
    if unsafe { GetComputerNameExW(kind, b.as_mut_ptr(), &mut n) } == 0 { String::new() } else { text(&b) }
}

/// A text value below HKEY_LOCAL_MACHINE.
pub fn registry(key: &str, name: &str) -> Option<String> {
    let mut b = vec![0u16; 1024];
    let mut n = 2048u32;
    // SAFETY: the buffer is as long as we say.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ, null_mut(), b.as_mut_ptr().cast(), &mut n) };
    (r == 0).then(|| text(&b))
}

/// Lets everything else on the machine go first, for this thread.
pub fn step_back() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
    // SAFETY: plain numbers. It lowers processor, disk and memory priority. Nothing is lost when it fails.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
}

/// A number from the registry.
pub fn registry_number(key: &str, name: &str) -> Option<u32> {
    let (mut v, mut n) = (0u32, 4u32);
    // SAFETY: the buffer is as long as we say.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD, null_mut(), (&raw mut v).cast(), &mut n) };
    (r == 0).then_some(v)
}

/// Name and version for programs, such as "windows 10.0.20348.2700". The last number goes up with each update.
pub fn distribution() -> String {
    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = registry(KEY, "CurrentBuild").unwrap_or_default();
    let first = match registry_number(KEY, "CurrentMajorVersionNumber") {
        Some(major) => format!("{major}.{}", registry_number(KEY, "CurrentMinorVersionNumber").unwrap_or(0)),
        // Before Windows 10.
        None => registry(KEY, "CurrentVersion").unwrap_or_default(),
    };
    format!("windows {first}.{build}.{}", registry_number(KEY, "UBR").unwrap_or(0))
}

pub fn os_name() -> String {
    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut name = registry(KEY, "ProductName").unwrap_or("Windows".into());
    let build = registry(KEY, "CurrentBuild").unwrap_or_default();
    // Windows 11 still calls itself 10 here.
    if build.parse::<u32>().is_ok_and(|b| b >= 22_000) {
        name = name.replace("Windows 10", "Windows 11");
    }
    [name, registry(KEY, "DisplayVersion").unwrap_or_default(), if build.is_empty() { build } else { format!("build {build}") }]
        .into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Windows counts tenths of microseconds since 1601.
pub fn from_filetime(t: i64) -> i64 {
    t / 10_000 - 11_644_473_600_000
}

pub fn meta(f: &File) -> io::Result<Meta> {
    // SAFETY: the handle is open, and each struct has the size we pass.
    unsafe {
        let h = f.as_raw_handle() as HANDLE;
        let (mut i, mut b, mut s): (BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_STANDARD_INFO) = std::mem::zeroed();
        check(GetFileInformationByHandle(h, &mut i))?;
        check(GetFileInformationByHandleEx(h, FileBasicInfo, (&raw mut b).cast(), size_of::<FILE_BASIC_INFO>() as u32))?;
        check(GetFileInformationByHandleEx(h, FileStandardInfo, (&raw mut s).cast(), size_of::<FILE_STANDARD_INFO>() as u32))?;
        let link = i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        Ok(Meta {
            id: (i.dwVolumeSerialNumber as u64, (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64),
            len: s.EndOfFile as u64,
            changed: from_filetime(b.LastWriteTime),
            // Not every file system records this one.
            touched: from_filetime(if b.ChangeTime > 0 { b.ChangeTime } else { b.LastWriteTime }),
            born: None,
            is_file: i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 && !link,
            is_link: link,
            gone: s.NumberOfLinks == 0 || s.DeletePending,
            mode: 0,
            owner: (0, 0),
        })
    }
}

fn link_flag(follow: bool) -> u32 {
    if follow { 0 } else { FILE_FLAG_OPEN_REPARSE_POINT }
}
pub fn meta_at(path: &Path, follow: bool) -> io::Result<Meta> {
    crate::status::alive();
    // No rights are asked for, so this works even while a program locks the file.
    meta(&OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | link_flag(follow)).open(path)?)
}
/// Others may keep writing, renaming and deleting the file meanwhile.
pub fn open_log(path: &Path, follow: bool) -> io::Result<File> {
    crate::status::alive();
    open_now(path, FILE_GENERIC_READ, ALL_MAY, FILE_NON_DIRECTORY_FILE | if follow { 0 } else { FILE_OPEN_REPARSE_POINT })
}
/// Reads the text of an ordinary file, up to `max`. Follows no link in the last place.
pub fn try_text(p: impl AsRef<Path>, max: u64) -> io::Result<String> {
    let f = open_log(p.as_ref(), false)?;
    if !meta(&f)?.is_file {
        return Err(io::Error::other("not an ordinary file"));
    }
    let mut b = Vec::new();
    io::Read::take(f, max).read_to_end(&mut b)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}
const ALL_MAY: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Holds a folder or link, so that nobody can rename or delete it meanwhile.
pub fn hold(path: &Path, rights: u32, follow: bool) -> io::Result<File> {
    open_now(path, rights | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_FOR_BACKUP_INTENT | if follow { 0 } else { FILE_OPEN_REPARSE_POINT })
}
/// To delete exactly this file or link.
pub fn open_to_delete(path: &Path) -> io::Result<File> {
    const DELETE: u32 = 0x1_0000;
    const READ_ATTRIBUTES: u32 = 0x80;
    open_now(path, DELETE | READ_ATTRIBUTES | SYNCHRONIZE, ALL_MAY, FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT)
}

/// The same path in the way the kernel writes it.
fn for_kernel(full: &[u16]) -> Vec<u16> {
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    for (from, to) in [(r"\\?\UNC\", r"\??\UNC\"), (r"\\?\", r"\??\"), (r"\\.\", r"\??\"), (r"\\", r"\??\UNC\"), ("", r"\??\")] {
        if let Some(rest) = full.strip_prefix(&w(from)[..]) {
            return [&w(to)[..], rest].concat();
        }
    }
    unreachable!("the last one fits everything")
}

/// Opens a file without ever waiting for another program. Any program can ask Windows to
/// hold up whoever opens one of its files until it agrees, and then never agree. The usual
/// way to open a file would hang there for good, and the agent with it.
fn open_now(path: &Path, rights: u32, share: u32, options: u32) -> io::Result<File> {
    let mut name = for_kernel(&std::path::absolute(path)?.as_os_str().encode_wide().collect::<Vec<_>>());
    let bytes = u16::try_from(name.len() * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_mut_ptr() };
    let what = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: null_mut(), ObjectName: &name, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: null(), SecurityQualityOfService: null() };
    // Honest programs agree within a moment.
    for wait in [20, 100, 300, 600, 0] {
        let (mut h, mut said): (HANDLE, IO_STATUS_BLOCK) = (null_mut(), Default::default());
        // SAFETY: the name and all structs live until the call returns. The handle has one owner from then on.
        let f = unsafe {
            let r = NtCreateFile(&mut h, rights, &what, &mut said, null(), 0, share, FILE_OPEN,
                options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED, null(), 0);
            if r < 0 {
                return Err(io::Error::from_raw_os_error(RtlNtStatusToDosError(r) as i32));
            }
            let f = File::from_raw_handle(h.cast());
            if r != STATUS_OPLOCK_BREAK_IN_PROGRESS {
                return Ok(f);
            }
            f
        };
        // Reading through this one would wait, too.
        drop(f);
        std::thread::sleep(std::time::Duration::from_millis(wait));
    }
    Err(io::Error::new(io::ErrorKind::WouldBlock, "another program holds this file back"))
}

/// The path of the file that was really opened.
pub fn real_path(f: &File, _asked: &Path) -> io::Result<PathBuf> {
    let mut b = vec![0u16; 1024];
    loop {
        // SAFETY: the buffer is as long as we say.
        let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle() as HANDLE, b.as_mut_ptr(), b.len() as u32, 0) } as usize;
        match n {
            0 => return Err(io::Error::last_os_error()),
            n if n < b.len() => return Ok(std::ffi::OsString::from_wide(&b[..n]).into()),
            n => b.resize(n + 1, 0),
        }
    }
}

pub fn read_at(f: &File, buf: &mut [u8], at: u64) -> io::Result<usize> {
    f.seek_read(buf, at)
}
/// Holes are read like everything else here.
pub fn next_data(_: &File, from: u64) -> Option<u64> {
    Some(from)
}

/// Frees memory that Windows allocated for us.
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only built from pointers that Windows says to release this way.
        unsafe { LocalFree(self.0) };
    }
}

/// Runs `f` with the account this program runs as.
fn with_own_sid<T>(f: impl FnOnce(PSID) -> T) -> io::Result<T> {
    // SAFETY: the buffer is aligned for TOKEN_USER and lives as long as the SID in it is used.
    unsafe {
        let mut token: HANDLE = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let (mut b, mut n) = ([0u64; 64], 0u32);
        let r = check(GetTokenInformation(token, TokenUser, b.as_mut_ptr().cast(), 512, &mut n));
        CloseHandle(token);
        r?;
        Ok(f((*b.as_ptr().cast::<TOKEN_USER>()).User.Sid))
    }
}

/// Makes a folder that only the system, administrators and this account can open.
/// Any user may create folders below ProgramData. One that was put there in
/// advance would still belong to that user, so it is refused.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let me = with_own_sid(|sid| {
        let mut p = null_mut();
        // SAFETY: the SID is valid, and the text is freed after copying.
        unsafe {
            check(ConvertSidToStringSidW(sid, &mut p))?;
            let _free = Local(p.cast());
            Ok::<_, io::Error>(text_at(p))
        }
    })??;
    let sddl = wide(format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"));
    let name = wide(dir);
    // SAFETY: every pointer comes from the call before it and is freed at the end.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()))?;
        let _free = Local(sd);
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        if CreateDirectoryW(name.as_ptr(), &sa) != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        let m = meta_at(dir, false).map_err(|_| e)?;
        if m.is_file || m.is_link {
            return Err(io::Error::other(format!("{} is not an ordinary folder", dir.display())));
        }
        let (mut owner, mut old): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        check_code(GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut old))?;
        let _free_old = Local(old);
        let trusted = IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 || with_own_sid(|me| EqualSid(me, owner) != 0)?;
        if !trusted {
            return Err(io::Error::other(format!("{} belongs to another account. Look at what is in it and remove it", dir.display())));
        }
        let (mut dacl, mut present, mut by_default): (*mut ACL, i32, i32) = (null_mut(), 0, 0);
        check(GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut by_default))?;
        check_code(SetNamedSecurityInfoW(name.as_ptr() as *mut u16, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, null_mut(), null_mut(), dacl, null()))
    }
}

/// For files inside a private folder, which pass on their rights.
pub fn private_file() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true);
    o
}

/// Gives a finished file its name and waits until the disk has recorded it.
pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    // SAFETY: both paths end in zero.
    check(unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) })
}

/// SYSTEM, administrators, TrustedInstaller, and "whoever creates it", which stands for one of them.
const OF_SYSTEM: [&str; 4] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-3-0"];

/// Whether an account that is not part of the system owns this or holds one of these rights.
fn others_may(path: &Path, rights: u32) -> io::Result<bool> {
    // SAFETY: owner and list belong to `sd`, which is freed at the end.
    unsafe {
        let trusted = |sid: PSID| {
            let mut p = null_mut();
            if ConvertSidToStringSidW(sid, &mut p) == 0 {
                return false;
            }
            let _free = Local(p.cast());
            OF_SYSTEM.contains(&text_at(p).as_str())
        };
        let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut(), null_mut());
        check_code(GetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut sd))?;
        let _free = Local(sd);
        // No list at all means that everyone may do everything.
        if dacl.is_null() || !trusted(owner) {
            return Ok(true);
        }
        for i in 0..(*dacl).AceCount as u32 {
            let mut p = null_mut();
            if GetAce(dacl, i, &mut p) == 0 {
                return Ok(true);
            }
            let ace = &*p.cast::<ACCESS_ALLOWED_ACE>();
            // Kind 1 denies. The flag 8 stands for: only for what is made inside.
            let counts = ace.Header.AceType != 1 && ace.Header.AceFlags & 8 == 0 && ace.Mask & rights != 0;
            if counts && (ace.Header.AceType != 0 || !trusted((&raw const ace.SidStart) as PSID)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether only administrators can change this file or put another one in its place.
pub fn out_of_reach(p: &Path) -> bool {
    // To delete, to change the rights or the owner, and all of it at once.
    const TAKE: u32 = 0x100D_0000;
    // To write, or to delete or add something in a folder. A library next to a program is loaded by it.
    let ways = [TAKE | 0x4000_0006, TAKE | 0x4000_0042];
    on_own_disk(p) && p.ancestors().enumerate().all(|(i, d)| others_may(d, *ways.get(i).unwrap_or(&(TAKE | 0x40))).is_ok_and(|yes| !yes))
}

/// Whether a path is on a disk of this machine. Looking at any other would sign in to
/// a server that an attacker chose.
pub fn on_own_disk(p: &Path) -> bool {
    let Some(Component::Prefix(x)) = p.components().next() else { return false };
    let (Prefix::Disk(d) | Prefix::VerbatimDisk(d)) = x.kind() else { return false };
    const REMOTE: u32 = 4;
    // SAFETY: the text ends in zero. 0 and 1 mean that there is no such disk.
    !matches!(unsafe { GetDriveTypeW(wide(format!("{}:\\", d as char)).as_ptr()) }, 0 | 1 | REMOTE)
}

/// The same path with the full names of all folders. Windows also knows many by a short one, such
/// as RUNNER~1. Links stay in it.
fn long(p: &Path) -> PathBuf {
    let (from, mut b) = (wide(p), vec![0u16; 32_768]);
    // SAFETY: the text ends in zero, and the buffer is as long as we say.
    let n = unsafe { GetLongPathNameW(from.as_ptr(), b.as_mut_ptr(), b.len() as u32) } as usize;
    if n == 0 || n >= b.len() { p.into() } else { std::ffi::OsString::from_wide(&b[..n]).into() }
}

/// The beginning of a file that may lie in a user's folder. Links are not followed.
pub fn read_part(p: &Path, max: u64) -> Vec<u8> {
    let read = || -> io::Result<Vec<u8>> {
        // Asked first. Only opening a file on another machine already signs in there.
        if !on_own_disk(p) {
            return Err(io::Error::other("not on a disk of this machine"));
        }
        let f = open_log(p, false)?;
        let plain = |p: &Path| p.to_string_lossy().to_lowercase().trim_start_matches(r"\\?\").to_string();
        if !meta(&f)?.is_file || plain(&real_path(&f, p)?) != plain(&long(p)) {
            return Err(io::Error::other("not an ordinary file"));
        }
        let mut b = Vec::new();
        f.take(max).read_to_end(&mut b)?;
        Ok(b)
    };
    read().unwrap_or_default()
}

/// Who else can read a file that must stay secret, and how to fix it.
pub fn exposed(path: &Path) -> io::Result<Option<String>> {
    // SAFETY: the list belongs to `sd`, which is freed after the loop.
    unsafe {
        let (mut dacl, mut sd): (*mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        check_code(GetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd))?;
        let _free = Local(sd);
        // No list at all means that everyone may do everything.
        let mut open = dacl.is_null();
        for i in 0..if open { 0 } else { (*dacl).AceCount as u32 } {
            let mut p = null_mut();
            if GetAce(dacl, i, &mut p) == 0 {
                continue;
            }
            let ace = &*p.cast::<ACCESS_ALLOWED_ACE>();
            const GENERIC: u32 = 0x9000_0000;
            let grants = ace.Header.AceType == 0 && ace.Header.AceFlags & 8 == 0 && ace.Mask & (FILE_READ_DATA | GENERIC) != 0;
            let sid = (&raw const ace.SidStart) as PSID;
            open |= grants && [WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid, WinInteractiveSid, WinBuiltinGuestsSid, WinAnonymousSid].iter().any(|k| IsWellKnownSid(sid, *k) != 0);
        }
        let p = path.display();
        Ok(open.then(|| format!("every user of this machine can read the token. Run: icacls \"{p}\" /inheritance:r /grant *S-1-5-18:F *S-1-5-32-544:F")))
    }
}
