use super::Meta;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

pub const CONFIG: &str = "/etc/nabasiem-agent/agent.yml";
pub const TOKEN: &str = "/etc/nabasiem-agent/token";
pub const STATE: &str = "/var/lib/nabasiem-agent";
pub const LOGS: &[&str] = &["/var/log"];
/// Apart from the state of the part that watches, which runs with fewer rights.
pub const RESPOND: &str = "/var/lib/nabasiem-respond";

/// Seconds east of UTC, right now.
pub fn utc_offset() -> i32 {
    // SAFETY: localtime_r only writes to the struct we own.
    unsafe {
        let mut out: libc::tm = std::mem::zeroed();
        // The type of the number differs between C libraries, so it is left open here.
        if libc::localtime_r(&((super::now_ms() / 1000) as _), &mut out).is_null() { 0 } else { out.tm_gmtoff as i32 }
    }
}

/// Names this start of the machine.
pub fn boot() -> String {
    read_text("/proc/sys/kernel/random/boot_id", 4096).trim().to_string()
}
pub fn same_boot(a: &str, b: &str) -> bool {
    a == b
}
/// How long this machine runs, in ms, with the time it was asleep. No clock setting changes it.
pub fn up_ms() -> i64 {
    // SAFETY: clock_gettime only writes to the struct we own.
    unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t);
        t.tv_sec * 1000 + t.tv_nsec / 1_000_000
    }
}

/// Space that this account may still use on the disk holding `dir`.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    let p = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: the path ends in zero and the struct is ours.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(p.as_ptr(), &mut s) == 0).then(|| s.f_bavail * s.f_frsize)
    }
}

pub fn hostname() -> String {
    read_text("/proc/sys/kernel/hostname", 4096).trim().to_string()
}

/// Lets everything else on the machine go first, for this thread and what it starts.
pub fn step_back() {
    #[cfg(target_os = "linux")]
    // SAFETY: plain numbers. On Linux both calls mean the calling thread. Nothing is lost when they fail.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        // Class 3: use the disk only when nobody else does.
        libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
    }
}

pub fn os_name() -> String {
    let text = read_text("/etc/os-release", 64 << 10);
    let name = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux");
    name.trim_matches('"').to_string()
}

fn convert(m: &Metadata) -> Meta {
    Meta {
        id: (m.dev(), m.ino()),
        len: m.len(),
        changed: m.mtime() * 1000 + m.mtime_nsec() / 1_000_000,
        touched: m.ctime() * 1000 + m.ctime_nsec() / 1_000_000,
        born: m.created().ok().and_then(|t| Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as i64)),
        is_file: m.is_file(),
        is_link: m.is_symlink(),
        gone: m.nlink() == 0,
        mode: m.mode() & 0o7777,
        owner: (m.uid(), m.gid()),
    }
}
pub fn meta(f: &File) -> io::Result<Meta> {
    Ok(convert(&f.metadata()?))
}
pub fn meta_at(path: &Path, follow: bool) -> io::Result<Meta> {
    crate::status::alive();
    answers(path)?;
    Ok(convert(&if follow { fs::metadata(path)? } else { fs::symlink_metadata(path)? }))
}

/// File systems that are a program of some user. Such a program can let every question
/// about its files wait for ever, or give each time another answer.
fn made_by_users(mounts: &str) -> Vec<PathBuf> {
    mounts.lines().filter_map(|l| {
        let (place, kind) = l.split_once(" - ")?;
        let mut k = kind.split(' ');
        let fuse = k.next().is_some_and(|k| k == "fuse" || k.starts_with("fuse."));
        // Root's own, such as a pool of disks, are as good as any other.
        let by_user = k.nth(1)?.split(',').any(|o| o.strip_prefix("user_id=").is_some_and(|u| u != "0"));
        let path = place.split(' ').nth(4)?.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
        (fuse && by_user).then(|| path.into())
    }).collect()
}

/// Whether a file can be read without waiting for a program that some user wrote.
pub fn on_own_disk(p: &Path) -> bool {
    static KNOWN: Mutex<Option<(File, Vec<PathBuf>)>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if known.is_none() {
        *known = open_now(Path::new("/proc/self/mountinfo"), false).ok().map(|f| (f, vec![]));
        if let Some((f, of_users)) = known.as_mut() {
            // Asked once, so that from here on only news are told.
            let _ = mounted_since(f);
            *of_users = made_by_users(&all_of(f));
        }
    } else if let Some((f, of_users)) = known.as_mut().filter(|k| mounted_since(&k.0)) {
        *of_users = made_by_users(&all_of(f));
    }
    !known.as_ref().is_some_and(|k| k.1.iter().any(|m| p.starts_with(m)))
}
/// Whether something was mounted or taken away since the last question. Costs next to nothing.
fn mounted_since(f: &File) -> bool {
    let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
    // SAFETY: one valid entry, and no waiting.
    unsafe { libc::poll(&mut p, 1, 0) > 0 && p.revents & (libc::POLLPRI | libc::POLLERR) != 0 }
}
fn all_of(f: &mut File) -> String {
    let mut b = Vec::new();
    let _ = f.seek(SeekFrom::Start(0)).and_then(|_| f.take(16 << 20).read_to_end(&mut b));
    String::from_utf8_lossy(&b).into_owned()
}

/// Refuses what may never answer. Whoever waits for such a disk cannot even be killed. Links
/// below /proc lead to files of other programs without naming the place, so they are looked up.
fn answers(p: &Path) -> io::Result<()> {
    answers_if(p, &on_own_disk)
}
fn answers_if(p: &Path, on_own_disk: &dyn Fn(&Path) -> bool) -> io::Result<()> {
    let mut parts = p.components();
    parts.next();
    let of = parts.next().filter(|c| c.as_os_str() == "proc").and_then(|_| parts.next()).map(|c| Path::new("/proc").join(c));
    let to = match (&of, parts.next().and_then(|c| c.as_os_str().to_str())) {
        (Some(_), Some("root")) => Some(Path::new("/").join(parts.as_path())),
        (Some(_), Some("exe" | "fd" | "map_files" | "cwd")) => {
            let to = fs::read_link(p)?;
            Some(to.to_str().and_then(|t| t.strip_suffix(" (deleted)")).map_or(to.clone(), PathBuf::from))
        }
        _ => None,
    };
    let well = match (to, of) {
        (Some(to), Some(of)) => {
            let same = fs::read_link(of.join("ns/mnt")).ok() == fs::read_link("/proc/self/ns/mnt").ok();
            // Inside a container the same path is another place.
            if same { on_own_disk(&to) } else { !made_by_users(&all_of(&mut open_now(&of.join("mountinfo"), false)?)).iter().any(|m| to.starts_with(m)) }
        }
        _ => on_own_disk(p),
    };
    if well { Ok(()) } else { Err(io::Error::other("it lies on a disk that is really a program of some user")) }
}

/// Opens without ever blocking on a pipe or device that took a log file's name.
pub fn open_log(path: &Path, follow: bool) -> io::Result<File> {
    crate::status::alive();
    answers(path)?;
    // Who holds a lease on a file is asked to give it up, and has a moment to do so.
    for _ in 0..5 {
        match open_now(path, follow) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
            r => return r,
        }
    }
    open_now(path, follow)
}
fn open_now(path: &Path, follow: bool) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | if follow { 0 } else { libc::O_NOFOLLOW }).open(path)
}

/// Reads the beginning of something, such as a file in /proc whose size a program can choose.
pub fn head(p: impl AsRef<Path>, max: u64) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    open_log(p.as_ref(), true)?.take(max).read_to_end(&mut b)?;
    Ok(b)
}

/// Where a path leads when only links that belong to root are followed. A link that a
/// user made is an error, because it could make us read or change what they may not.
pub fn resolve(p: &Path) -> io::Result<PathBuf> {
    let (mut at, mut links) = (PathBuf::from("/"), 0);
    let mut todo: Vec<std::ffi::OsString> = p.components().rev().filter(|c| !matches!(c, Component::RootDir | Component::CurDir)).map(|c| c.as_os_str().into()).collect();
    while let Some(c) = todo.pop() {
        if c == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&c);
        // Held open, so that owner and target are those of the same link.
        let f = OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(&next)?;
        let m = f.metadata()?;
        if !m.is_symlink() {
            at = next;
            continue;
        }
        links += 1;
        if m.uid() != 0 || links > 40 {
            return Err(io::Error::other(format!("{} is a link that somebody made", next.display())));
        }
        let mut b = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: the buffer is as long as we say. An empty name means the link itself.
        let n = unsafe { libc::readlinkat(f.as_raw_fd(), c"".as_ptr(), b.as_mut_ptr().cast(), b.len()) };
        if n <= 0 {
            return Err(io::Error::last_os_error());
        }
        let to = PathBuf::from(std::ffi::OsStr::from_bytes(&b[..n as usize]));
        if to.is_absolute() {
            at = "/".into();
        }
        todo.extend(to.components().rev().filter(|c| !matches!(c, Component::RootDir | Component::CurDir)).map(|c| c.as_os_str().to_os_string()));
    }
    Ok(at)
}

/// The numbers of all disks in this list that are really a program. Whoever waits for one that
/// never answers cannot even be killed.
pub fn disks_that_are_programs(mounts: &str) -> std::collections::HashSet<String> {
    let fuse = |l: &&str| l.split_once(" - ").and_then(|k| k.1.split(' ').next()).is_some_and(|k| k == "fuse" || k == "fuseblk" || k.starts_with("fuse."));
    mounts.lines().filter(fuse).filter_map(|l| l.split(' ').nth(2)).map(String::from).collect()
}

/// Reads a text that may lie in a user's folder. Never waits for a pipe or a device that
/// took its name, never follows a link that a user made, and stops at `max`.
pub fn read_text(p: impl AsRef<Path>, max: u64) -> String {
    try_text(p, max).unwrap_or_default()
}
/// The same, for those who have to say that something could not be read.
pub fn try_text(p: impl AsRef<Path>, max: u64) -> io::Result<String> {
    let p = p.as_ref();
    let read = || -> io::Result<Vec<u8>> {
        // The kernel makes these files itself, with links that only it can explain.
        if p.starts_with("/proc") || p.starts_with("/sys") {
            return head(p, 64 << 20);
        }
        if !on_own_disk(p) {
            return Err(io::Error::other("it lies on a file system that a user made"));
        }
        let want = resolve(p)?;
        let f = open_log(&want, false)?;
        if !f.metadata()?.is_file() || real_path(&f, &want)? != want {
            return Err(io::Error::other("not an ordinary file"));
        }
        let mut b = Vec::new();
        f.take(max).read_to_end(&mut b)?;
        Ok(b)
    };
    read().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Whether only root can change this file or put another one in its place.
pub fn out_of_reach(p: &Path) -> bool {
    let safe = |p: &Path| p.ancestors().all(|d| fs::metadata(d).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o002 == 0 && (m.mode() & 0o020 == 0 || nobody_in(m.gid()))));
    safe(p) && fs::canonicalize(p).is_ok_and(|p| safe(&p))
}

/// Whether no account besides root belongs to a group. On Debian the group "staff" may
/// write to /usr/local, which only matters if someone is in it.
fn nobody_in(gid: u32) -> bool {
    let (groups, users) = (read_text("/etc/group", 64 << 20), read_text("/etc/passwd", 64 << 20));
    let field = |l: &str, n: usize| l.split(':').nth(n).unwrap_or("").to_string();
    let id = gid.to_string();
    let Some(g) = groups.lines().find(|l| field(l, 2) == id) else { return gid == 0 };
    field(g, 3).split(',').all(|m| m.is_empty() || m == "root") && !users.lines().any(|l| field(l, 3) == id && field(l, 2) != "0")
}

/// The path of the file that was really opened.
pub fn real_path(f: &File, asked: &Path) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).or_else(|_| fs::canonicalize(asked))
}

pub fn read_at(f: &File, buf: &mut [u8], at: u64) -> io::Result<usize> {
    f.read_at(buf, at)
}

/// Where a file goes on after a hole that begins at `from`. None when nothing follows.
/// Where the disk does not know about holes, the answer is `from`.
pub fn next_data(f: &File, from: u64) -> Option<u64> {
    // SAFETY: only moves the place of our own file, which nothing here goes by.
    let to = unsafe { libc::lseek(f.as_raw_fd(), from as _, libc::SEEK_DATA) };
    if to >= 0 {
        return Some((to as u64).max(from));
    }
    (io::Error::last_os_error().raw_os_error() != Some(libc::ENXIO)).then_some(from)
}

/// Creates a folder that only this account can use, or makes an existing one so.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, PermissionsExt::from_mode(0o700))
}

/// For files inside a private folder.
pub fn private_file() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).mode(0o600);
    o
}

/// Gives a finished file its name so that a power cut leaves either both or neither.
pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    open_log(to.parent().unwrap_or(Path::new("/")), true)?.sync_all()
}

/// Who else can read a file that must stay secret, and how to fix it.
pub fn exposed(path: &Path) -> io::Result<Option<String>> {
    let open = fs::metadata(path)?.permissions().mode() & 0o007 != 0;
    Ok(open.then(|| format!("every user of this machine can read the token. Run: chmod 640 {}", path.display())))
}

#[cfg(test)]
#[test]
fn a_users_link_pipe_or_endless_file_is_not_read() {
    let d = tempfile::tempdir().unwrap();
    let at = |n: &str| d.path().join(n);
    fs::write(at("plain"), "hello").unwrap();
    fs::create_dir(at("own")).unwrap();
    fs::write(at("own/key"), "secret").unwrap();
    std::os::unix::fs::symlink(at("plain"), at("link")).unwrap();
    std::os::unix::fs::symlink(at("own"), at("folder")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", at("zero")).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(at("pipe")).status().unwrap().success());
    assert_eq!((read_text(at("plain"), 99), read_text(at("plain"), 2), read_text(at("own/key"), 99)), ("hello".into(), "he".into(), "secret".into()));
    // Links by root count as part of the system. The tests may run as root, too.
    // SAFETY: has no conditions.
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!((read_text(at("link"), 99), read_text(at("folder/key"), 99), read_text(at("zero"), 99)), Default::default());
    }
    assert_eq!((read_text(at("pipe"), 99), read_text(at("own"), 99), read_text(at("none"), 99)), Default::default());
    assert_eq!(resolve(Path::new("/etc/../proc/./self/../version")).unwrap(), Path::new("/proc/version"));
    assert_eq!(resolve(Path::new("/bin/sh")).unwrap(), fs::canonicalize("/bin/sh").unwrap());
    assert!(!read_text("/etc/os-release", 9999).is_empty() && !read_text("/proc/self/status", 9).is_empty());
    assert!(out_of_reach(Path::new("/usr/bin/env")) && !out_of_reach(&at("plain")));
}

#[cfg(test)]
#[test]
fn file_systems_of_users_are_known() {
    let text = "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n50 36 0:44 / /home/eve/my\\040disk rw,nosuid - fuse.sshfs eve@x:/ rw,user_id=1000,group_id=1000,allow_other\n51 36 0:45 / /srv/pool rw - fuse.mergerfs a:b rw,user_id=0,group_id=0\n52 36 0:46 / /mnt/usb rw - fuseblk /dev/sdb1 rw,user_id=1000\n";
    assert_eq!(made_by_users(text), [PathBuf::from("/home/eve/my disk")]);
    assert!(on_own_disk(Path::new("/etc/passwd")));
    assert_eq!(disks_that_are_programs(text), ["0:44", "0:45", "0:46"].map(String::from).into());
    // Links of other programs, a pipe among them, and a file that is gone.
    let d = tempfile::tempdir().unwrap();
    let f = File::create(d.path().join("x")).unwrap();
    fs::remove_file(d.path().join("x")).unwrap();
    for ok in [format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()), "/proc/self/exe".into(), "/proc/self/root/etc/passwd".into(), "/proc/uptime".into(), "/etc/passwd".into()] {
        assert!(answers(Path::new(&ok)).is_ok() && open_log(Path::new(&ok), true).is_ok(), "{ok}");
    }
    let f = File::open("/etc/passwd").unwrap();
    for (no, bad) in [("/etc/passwd".into(), "/etc"), ("/proc/self/root/etc/passwd".into(), "/etc"), (format!("/proc/self/fd/{}", f.as_raw_fd()), "/etc"), (format!("/proc/{}/exe", std::process::id()), "/")] {
        assert!(answers_if(Path::new(&no), &|p| !p.starts_with(bad)).is_err(), "{no}");
    }
}

#[cfg(test)]
#[test]
fn a_lease_does_not_hide_a_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("authorized_keys");
    fs::write(&p, "ssh-ed25519 AAAA eve").unwrap();
    let f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
    // SAFETY: the descriptor is open. The signal that a lease is wanted back is not to end the tests.
    unsafe {
        libc::signal(libc::SIGIO, libc::SIG_IGN);
        assert_eq!(libc::fcntl(f.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK), 0);
    }
    assert!(try_text(&p, 99).is_err(), "it cannot be read, and that has to be known");
    drop(f);
    assert_eq!(try_text(&p, 99).unwrap(), "ssh-ed25519 AAAA eve");
}

#[cfg(test)]
#[test]
fn agrees_with_the_date_command() {
    let date = |a: &[&str]| String::from_utf8(std::process::Command::new("date").args(a).output().unwrap().stdout).unwrap().trim().to_string();
    let z: i32 = date(&["+%z"]).parse().unwrap();
    assert_eq!(utc_offset(), z / 100 * 3600 + z % 100 * 60);
    assert_eq!(super::utc(951_782_400_000_007), format!("{}.000007Z", date(&["-u", "-d", "@951782400", "+%Y-%m-%dT%H:%M:%S"])));
}
