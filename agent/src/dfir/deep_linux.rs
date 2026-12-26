//! What Linux still knows about the past.
use super::{small_file, walk, Deep, Part};
use crate::dfir::memory;
use crate::feed::cut;
use crate::sys::{self, Meta};
use crate::watch::hash;
use crate::watch::linux::{boot_ms, owners, read_program, running, Users};
use md5::{Digest, Md5};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What disappears first comes first.
pub const ORDER: &[Part] = &[("memory", 120, memory::look), ("open_deleted", 20, open_deleted), ("sniffers", 10, sniffers), ("startup", 15, startup), ("packages", 120, packages), ("logs", 60, logs)];

fn read(p: impl AsRef<Path>) -> String {
    sys::read_text(p, 8 << 20)
}
fn kind(head: &[u8]) -> &'static str {
    match head {
        [0x7f, b'E', b'L', b'F', ..] => "program",
        [b'#', b'!', ..] => "script",
        _ => "",
    }
}
fn head(f: &File) -> [u8; 4] {
    let mut b = [0; 4];
    let _ = sys::read_at(f, &mut b, 0);
    b
}
/// The details of a file by which people judge it.
fn about(p: &Path, m: &Meta) -> Value {
    let mut v = json!({"path": p.to_string_lossy(), "size": m.len, "changed": m.changed, "touched": m.touched, "mode": format!("{:04o}", m.mode), "owner": [m.owner.0, m.owner.1]});
    if let Some(b) = m.born {
        v["born"] = b.into();
        // Copying with 'cp -p' does this as well, so it only adds to other signs.
        if m.changed + 86_400_000 < b {
            v["dated_back"] = true.into();
        }
    }
    if let Some(h) = sys::open_log(p, false).ok().and_then(hash::digest) {
        v["sha256"] = h.into();
    }
    v
}

/// Programs, scripts and logs that someone deleted while a program still uses them.
fn open_deleted(deep: &mut Deep) -> Result<(), String> {
    let (boot, mut users, mut seen) = (boot_ms(), Users::default(), HashSet::new());
    for pid in running() {
        if deep.late() {
            break;
        }
        for e in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            let Ok(to) = fs::read_link(e.path()) else { continue };
            let to = to.to_string_lossy().into_owned();
            let Some(name) = to.strip_suffix(" (deleted)").filter(|n| n.starts_with('/')) else { continue };
            let Ok(m) = sys::meta_at(&e.path(), true) else { continue };
            if !m.is_file || m.len == 0 || !seen.insert(m.id) {
                continue;
            }
            let Ok(f) = sys::open_log(&e.path(), true) else { continue };
            let what = match kind(&head(&f)) {
                "" if name.starts_with("/var/log/") => "log",
                "" => continue,
                k => k,
            };
            let p = read_program(pid, &mut users, boot, None);
            let v = json!({"pid": pid, "start": p.as_ref().map(|p| p.start), "image": p.map(|p| p.image), "path": name, "size": m.len, "changed": m.changed, "kind": what, "sha256": hash::digest(f)});
            if !deep.row(v) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Programs that listen to traffic without an open port, and code inside the kernel.
/// Which program holds each small program inside the kernel, by its number there.
fn kernel_holders() -> HashMap<u32, u32> {
    let mut held = HashMap::new();
    for pid in running() {
        for e in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            if !fs::read_link(e.path()).is_ok_and(|l| l.to_string_lossy().starts_with("anon_inode:bpf")) {
                continue;
            }
            // A program and the link that keeps it in its place both name its number.
            let about = read(format!("/proc/{pid}/fdinfo/{}", e.file_name().to_string_lossy()));
            if let Some(id) = about.lines().find_map(|l| l.strip_prefix("prog_id:")?.trim().parse().ok()) {
                held.entry(id).or_insert(pid);
            }
        }
    }
    held
}

fn sniffers(deep: &mut Deep) -> Result<(), String> {
    let mut found: Vec<(&str, u64, String)> = Vec::new();
    for l in read("/proc/net/packet").lines().skip(1) {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let (Some(p), Some(i)) = (w.get(3), w.last().and_then(|i| i.parse().ok())) {
            found.push(("packets", i, p.to_string()));
        }
    }
    for t in ["raw", "raw6"] {
        for l in read(format!("/proc/net/{t}")).lines().skip(1) {
            let w: Vec<&str> = l.split_whitespace().collect();
            if let (Some(p), Some(i)) = (w.get(1).and_then(|a| a.rsplit(':').next()), w.get(9).and_then(|i| i.parse().ok())) {
                found.push(("raw", i, u16::from_str_radix(p, 16).map_or(String::new(), |p| p.to_string())));
            }
        }
    }
    let who = owners(&found.iter().map(|f| f.1).collect());
    let (boot, mut users) = (boot_ms(), Users::default());
    for (what, inode, protocol) in found {
        let p = who.get(&inode).and_then(|p| read_program(*p, &mut users, boot, None));
        if !deep.row(json!({"what": what, "protocol": protocol, "pid": p.as_ref().map(|p| p.pid), "start": p.as_ref().map(|p| p.start), "image": p.map(|p| p.image)})) {
            return Ok(());
        }
    }
    let held = kernel_holders();
    let file = |pid: &str| sys::meta_at(Path::new(&format!("/proc/{pid}/exe")), true).ok().map(|m| m.id);
    let ours = file("self");
    for p in aya::programs::loaded_programs() {
        let p = match p {
            Ok(p) => p,
            Err(e) => {
                deep.incomplete(format!("the programs inside the kernel cannot be listed: {e}"));
                break;
            }
        };
        let since = p.loaded_at().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64);
        let kind = format!("{:?}", p.program_type()).trim_start_matches("BPF_PROG_TYPE_").to_lowercase();
        let mut v = json!({"what": "bpf", "id": p.id(), "name": p.name_as_str(), "kind": kind, "since": since, "user": p.created_by_uid()});
        if let Some(h) = held.get(&p.id()).and_then(|p| read_program(*p, &mut users, boot, None)) {
            (v["pid"], v["start"], v["own"]) = (h.pid.into(), h.start.into(), (ours.is_some() && file(&h.pid.to_string()) == ours).into());
            v["image"] = h.image.into();
        }
        if !deep.row(v) {
            break;
        }
    }
    Ok(())
}

/// Places that start programs and that the watch list does not cover, because
/// software changes some of them all the time.
fn startup(deep: &mut Deep) -> Result<(), String> {
    const ALL: &[(&str, &str, &[&str])] = &[
        ("sign-in modules", "/etc/pam.d/*", &["pam_exec", "pam_script", "pam_python", " /tmp/", " /home/", " /var/", " /dev/"]),
        ("package manager", "/etc/apt/apt.conf.d/*", &["Invoke", "Pre-Install-Pkgs"]),
        ("package manager", "/etc/dnf/plugins/*.conf", &["enabled"]),
        ("network change", "/etc/NetworkManager/dispatcher.d/**/*", &[]),
        ("network change", "/etc/network/if-*.d/*", &[]),
        ("network change", "/etc/dhcp/dhclient-*-hooks.d/*", &[]),
        ("start of the machine", "/etc/systemd/system-generators/*", &[]),
        ("start of the machine", "/usr/local/lib/systemd/system-generators/*", &[]),
        ("ssh sign-in", "/etc/ssh/sshrc", &[]),
        ("ssh sign-in", "/root/.ssh/rc", &[]),
        ("ssh sign-in", "/home/*/.ssh/rc", &[]),
        ("ssh sign-in", "/etc/ssh/sshd_config.d/*", &["AuthorizedKeysCommand", "ForceCommand"]),
        ("ssh sign-in", "/etc/ssh/sshd_config", &["AuthorizedKeysCommand", "ForceCommand"]),
        ("planned once", "/var/spool/at/[!.]*", &[]),
        ("planned once", "/var/spool/cron/atjobs/[!.]*", &[]),
        ("rights without a password", "/etc/sudoers.d/*", &["NOPASSWD"]),
        ("rights without a password", "/etc/sudoers", &["NOPASSWD"]),
        ("shell start", "/etc/bash.bashrc", SHELL), ("shell start", "/etc/bashrc", SHELL), ("shell start", "/etc/profile", SHELL), ("shell start", "/etc/zsh/*", SHELL),
        ("shell start", "/root/.*rc", SHELL), ("shell start", "/root/.*profile", SHELL), ("shell start", "/home/*/.*rc", SHELL), ("shell start", "/home/*/.*profile", SHELL), ("shell start", "/home/*/.bash_log*", SHELL),
        ("file kinds", "/etc/binfmt.d/*", &[]),
        ("libraries", "/etc/ld.so.conf.d/*", &["/tmp", "/home", "/var", "/dev"]),
    ];
    const SHELL: &[&str] = &["/dev/tcp", "nc ", "ncat", "curl ", "wget ", "base64", "python", "perl ", "eval ", "LD_PRELOAD", "nohup", "/tmp/", "/dev/shm", "alias sudo", "alias su", "alias ssh", "PROMPT_COMMAND", "trap "];
    let mut found = Vec::new();
    for (place, pattern, words) in ALL {
        for p in glob::glob(pattern).into_iter().flatten().flatten() {
            let Ok(m) = sys::meta_at(&p, false) else { continue };
            if !m.is_file || deep.late() {
                continue;
            }
            let text = small_file(&p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let lines: Vec<String> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//") && (words.is_empty() || words.iter().any(|w| l.contains(w)))).take(12).map(|l| cut(l, 300).to_string()).collect();
            if !lines.is_empty() {
                found.push((*place, p, m, lines));
            }
        }
    }
    let owners = packages_of(&found.iter().map(|f| f.1.clone()).collect::<Vec<_>>());
    for (place, p, m, lines) in found {
        let package = owners.get(&p);
        // Untouched since its package put it there, so there is nothing to tell.
        if package.is_some() && m.touched < deep.since {
            continue;
        }
        let mut v = about(&p, &m);
        (v["place"], v["lines"], v["package"]) = (place.into(), lines.into(), package.cloned().into());
        if !deep.row(v) {
            break;
        }
    }
    Ok(())
}

/// Which package brought each of these files. One question for all is much faster.
pub fn packages_of(files: &[PathBuf]) -> HashMap<PathBuf, String> {
    let Some(dpkg) = Some("/usr/bin/dpkg").filter(|p| Path::new(p).is_file() && !files.is_empty()) else {
        return files.iter().filter_map(|p| Some((p.clone(), crate::respond::package_of(p)?))).collect();
    };
    // Older packages name /bin where the file now lies in /usr/bin.
    let old = files.iter().filter_map(|p| p.strip_prefix("/usr").ok()).filter(|p| ["bin", "sbin", "lib", "lib64"].iter().any(|d| p.starts_with(d))).map(|p| Path::new("/").join(p));
    let Ok(o) = sys::output(Command::new(dpkg).arg("-S").args(files).args(old).env("LC_ALL", "C"), "") else { return HashMap::new() };
    let named: HashMap<PathBuf, String> = String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.starts_with("diversion")).filter_map(|l| l.rsplit_once(": ").map(|(k, p)| (PathBuf::from(p), format!("the package {k}")))).collect();
    files.iter().filter_map(|p| {
        let k = named.get(p).or_else(|| named.get(&Path::new("/").join(p.strip_prefix("/usr").ok()?)))?;
        Some((p.clone(), k.clone()))
    }).collect()
}

// ---- Installed software

struct Installed {
    path: String,
    digest: String,
    package: String,
    /// When it was installed, in ms. 0 = not known.
    at: i64,
}

/// Checked in any case, because these are replaced most often.
const FAVOURITES: &[&str] = &["sshd", "ssh", "login", "su", "sudo", "passwd", "bash", "sh", "dash", "ls", "ps", "top", "ss", "netstat", "lsof", "find", "crond", "cron", "systemd", "pam_unix.so", "libc.so.6", "libkeyutils.so.1", "ld-linux-x86-64.so.2", "curl", "wget", "agetty", "sftp-server", "sshd-session", "sshd-auth", "unix_chkpwd", "rsyslogd", "auditd", "journalctl", "dpkg", "rpm"];
const FOLDERS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/local/", "/opt/"];

/// Where a file named by a package lies today. Older packages name /bin.
fn today(p: &str, merged: bool) -> String {
    let p = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    if merged && ["/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| p.starts_with(d)) { format!("/usr{p}") } else { p }
}
fn base64_hex(s: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut n, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes().filter_map(|c| A.iter().position(|a| *a == c)) {
        n = n << 6 | c as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    hex::encode(out)
}

fn dpkg(take: &mut dyn FnMut(Installed)) -> bool {
    let mut moved: HashMap<String, (String, String)> = HashMap::new();
    let diversions = read("/var/lib/dpkg/diversions");
    let l: Vec<&str> = diversions.lines().collect();
    l.chunks_exact(3).for_each(|d| drop(moved.insert(d[0].into(), (d[1].into(), d[2].into()))));
    let mut any = false;
    for f in glob::glob("/var/lib/dpkg/info/*.md5sums").into_iter().flatten().flatten() {
        any = true;
        let package = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let at = sys::meta_at(&f.with_extension("list"), true).map_or(0, |m| m.touched);
        for l in read(&f).lines() {
            let Some((digest, path)) = l.split_once(char::is_whitespace) else { continue };
            let path = format!("/{}", path.trim_start().trim_start_matches('*'));
            let path = match moved.get(&path) {
                Some((to, by)) if by.split(':').next() != package.split(':').next() => to.clone(),
                _ => path,
            };
            take(Installed { path, digest: digest.into(), package: package.clone(), at });
        }
    }
    any
}
/// One file of an RPM package. Bit 1 of the checks says if its contents are meant to stay
/// as they are. Lists that a system builds anew, such as gconv-modules.cache, lack it.
fn rpm_file(l: &str) -> Option<Installed> {
    let w: Vec<&str> = l.splitn(5, '\t').collect();
    let [at, package, checks, digest, path] = w[..] else { return None };
    let stays = checks.parse::<i64>().map_or(true, |c| c & 1 == 1);
    Some(Installed { path: path.into(), digest: if stays { digest.into() } else { String::new() }, package: package.into(), at: at.parse::<i64>().unwrap_or(0) * 1000 })
}
fn rpm(take: &mut dyn FnMut(Installed)) -> bool {
    let Some(tool) = ["/usr/bin/rpm", "/bin/rpm"].iter().find(|p| Path::new(p).is_file()) else { return false };
    let Ok(mut c) = Command::new(tool).args(["-qa", "--qf", "[%{=INSTALLTIME}\t%{=NAME}\t%{FILEVERIFYFLAGS}\t%{FILEDIGESTS}\t%{FILENAMES}\n]"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else { return false };
    let mut any = false;
    for l in BufReader::new(c.stdout.take().expect("piped")).split(b'\n').map_while(Result::ok) {
        if let Some(i) = rpm_file(&String::from_utf8_lossy(&l)) {
            any = true;
            take(i);
        }
    }
    let _ = c.wait();
    any
}
fn apk(db: &str, take: &mut dyn FnMut(Installed)) -> bool {
    let (mut package, mut dir, mut file) = (String::new(), String::new(), None);
    for l in db.lines().chain([""]) {
        let (k, v) = l.split_once(':').unwrap_or((l, ""));
        if k != "Z" && k != "a" {
            if let Some(path) = file.take() {
                take(Installed { path, digest: String::new(), package: package.clone(), at: 0 });
            }
        }
        match k {
            "P" => package = v.into(),
            "F" => dir = v.into(),
            "R" => file = Some(format!("/{dir}/{v}")),
            "Z" => {
                if let Some(path) = file.take() {
                    take(Installed { path, digest: v.strip_prefix("Q1").map(base64_hex).unwrap_or_default(), package: package.clone(), at: 0 });
                }
            }
            _ => {}
        }
    }
    !package.is_empty()
}

fn digest(f: File, like: &str) -> Option<String> {
    fn of<D: Digest>(mut f: impl Read) -> Option<String> {
        let (mut h, mut b) = (D::new(), vec![0; 128 * 1024]);
        loop {
            match f.read(&mut b).ok()? {
                0 => return Some(hex::encode(h.finalize())),
                n => h.update(&b[..n]),
            }
        }
    }
    let f = f.take(256 << 20);
    match like.len() {
        32 => of::<Md5>(f),
        40 => of::<sha1::Sha1>(f),
        64 => of::<sha2::Sha256>(f),
        96 => of::<sha2::Sha384>(f),
        128 => of::<sha2::Sha512>(f),
        _ => None,
    }
}

/// Compares programs with what their packages installed, and finds programs in system
/// folders that no package brought. The time of the last change to a file cannot be
/// set back by ordinary means, so files older than their package need no reading.
fn packages(deep: &mut Deep) -> Result<(), String> {
    let merged = fs::symlink_metadata("/bin").is_ok_and(|m| m.is_symlink());
    let number = |p: &str| {
        let mut h = DefaultHasher::new();
        p.hash(&mut h);
        h.finish()
    };
    let (mut owned, mut check) = (HashSet::new(), Vec::new());
    let mut take = |mut i: Installed| {
        i.path = today(&i.path, merged);
        if !FOLDERS.iter().any(|d| i.path.starts_with(d)) {
            return;
        }
        owned.insert(number(&i.path));
        if i.digest.is_empty() || i.path.ends_with(".pyc") {
            return;
        }
        let Ok(m) = sys::meta_at(Path::new(&i.path), false) else { return };
        let favourite = i.path.rsplit('/').next().is_some_and(|n| FAVOURITES.contains(&n));
        if m.is_file && (favourite || i.at == 0 || m.touched > i.at + 900_000) {
            check.push((!favourite, std::cmp::Reverse(m.touched), i));
        }
    };
    let alpine = ["/lib/apk/db/installed", "/usr/lib/apk/db/installed"].iter().map(read).find(|t| !t.is_empty()).unwrap_or_default();
    // A machine can have the tool of another system without using it.
    if !(dpkg(&mut take) || rpm(&mut take) || apk(&alpine, &mut take)) {
        return Err("this system has no list of installed files that the agent understands".into());
    }
    check.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let all = check.len();
    for (n, (_, _, i)) in check.into_iter().enumerate() {
        if deep.late() {
            deep.short = Some(format!("{n} of {all} files were compared with their package before the time was up"));
            break;
        }
        let p = Path::new(&i.path);
        let Ok(f) = sys::open_log(p, false) else { continue };
        let (Ok(m), k) = (sys::meta(&f), kind(&head(&f))) else { continue };
        if digest(f, &i.digest).is_none_or(|d| d == i.digest) {
            continue;
        }
        let mut v = about(p, &m);
        (v["what"], v["package"], v["kind"], v["installed"]) = ("altered".into(), i.package.into(), k.into(), i.at.into());
        deep.odd.insert(p.into());
        if !deep.row(v) {
            return Ok(());
        }
    }
    deep.at_least(20);
    let mut places: Vec<PathBuf> = ["/usr/bin", "/usr/sbin", "/usr/lib/systemd/system-generators", "/usr/lib/systemd/system-sleep"].iter().map(PathBuf::from).collect();
    places.extend(["/usr/lib/*/security", "/usr/lib/security", "/usr/lib64/security", "/usr/lib/modules/*/extra", "/usr/lib/modules/*/updates", "/usr/lib/modules/*/kernel/drivers"].iter().flat_map(|p| glob::glob(p).into_iter().flatten().flatten()));
    let since = deep.since;
    let found = walk(deep, places, 6, 200_000, |p, m| m.is_file && !owned.contains(&number(&p.to_string_lossy())));
    // Where an administrator puts own programs, only recent ones are news.
    let own = walk(deep, vec!["/usr/local/bin".into(), "/usr/local/sbin".into(), "/usr/local/lib".into(), "/opt".into()], 5, 100_000, |p, m| m.is_file && m.touched >= since && !owned.contains(&number(&p.to_string_lossy())));
    for (what, (p, m)) in found.into_iter().map(|f| ("unowned", f)).chain(own.into_iter().map(|f| ("own", f))) {
        let k = sys::open_log(&p, false).map_or("", |f| kind(&head(&f)));
        let module = p.to_string_lossy().contains(".ko");
        if (k.is_empty() || (what == "own" && m.mode & 0o111 == 0)) && !module {
            continue;
        }
        if deep.late() {
            break;
        }
        let mut v = about(&p, &m);
        (v["what"], v["kind"]) = (what.into(), if module { "kernel module" } else { k }.into());
        deep.odd.insert(p);
        if !deep.row(v) {
            break;
        }
    }
    Ok(())
}

// ---- Logs from before the server had them

fn logs(deep: &mut Deep) -> Result<(), String> {
    if deep.logs_until <= deep.since {
        return Ok(());
    }
    let mut first = i64::MAX;
    let (since, until) = (deep.since, deep.logs_until);
    let journal = ["/usr/bin/journalctl", "/bin/journalctl"].iter().map(Path::new).find(|p| p.is_file());
    if let Some(program) = journal {
        crate::journal::past(program, since, until, &mut |line, ms| {
            first = first.min(ms);
            !deep.late() && deep.row(json!({"source": "journal", "line": cut(&line, 4000)}))
        })?;
    }
    if first < since + 86_400_000 {
        return Ok(());
    }
    // The journal is gone or short. Old files say more, the newest of them first.
    let mut files: Vec<(i64, PathBuf)> = ["/var/log/auth.log*", "/var/log/secure*", "/var/log/messages*"].iter().flat_map(|p| glob::glob(p).into_iter().flatten().flatten())
        .filter_map(|p| Some((sys::meta_at(&p, false).ok().filter(|m| m.is_file)?.changed, p))).filter(|f| f.0 >= since).collect();
    files.sort_by(|a, b| b.cmp(a));
    for (_, p) in files {
        let Ok(f) = sys::open_log(&p, false) else { continue };
        let packed = p.extension().is_some_and(|e| e == "gz");
        let mut child = None;
        let text: Box<dyn Read> = if packed {
            let Ok(mut c) = Command::new("gzip").arg("-dc").env("PATH", "/usr/bin:/bin").stdin(Stdio::from(f)).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else { continue };
            let o = c.stdout.take().expect("piped");
            child = Some(c);
            Box::new(o)
        } else {
            Box::new(f)
        };
        let source = p.to_string_lossy().into_owned();
        let general = source.contains("/messages");
        let mut full = false;
        for l in BufReader::new(text.take(1 << 30)).split(b'\n').map_while(Result::ok) {
            let l = String::from_utf8_lossy(&l);
            // The general log is mostly about other things.
            if l.trim().is_empty() || (general && !["sshd", "sudo", "su[", "su:", "useradd", "usermod", "groupadd", "passwd", "CRON", "crond"].iter().any(|w| l.contains(w))) {
                continue;
            }
            if deep.late() || !deep.row(json!({"source": source, "line": cut(&l, 4000)})) {
                full = true;
                break;
            }
        }
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if full {
            break;
        }
    }
    Ok(())
}

/// Programs that run, and what recently appeared where strangers may write.
pub fn worth_scanning(since: i64) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = running().into_iter().filter_map(|p| fs::read_link(format!("/proc/{p}/exe")).ok()).collect();
    let mut todo: Vec<(PathBuf, usize)> = ["/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv", "/root", "/home", "/usr/local"].iter().map(|d| (d.into(), 0)).collect();
    let mut seen = 0;
    while let Some((dir, deep)) = todo.pop() {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            let Ok(m) = sys::meta_at(&p, false) else { continue };
            seen += 1;
            if seen > 100_000 || out.len() > 6_000 {
                return out;
            }
            if m.is_file && m.touched >= since && m.len < 32 << 20 {
                out.push(p);
            } else if !m.is_link && !m.is_file && deep < 5 && !p.ends_with(".cache") && !p.ends_with("node_modules") && !p.ends_with(".git") && e.file_type().is_ok_and(|t| t.is_dir()) {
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
    fn package_lists_are_understood() {
        assert_eq!((today("usr/bin/ls", true), today("/bin/ls", true), today("bin/ls", false)), ("/usr/bin/ls".into(), "/usr/bin/ls".into(), "/bin/ls".into()));
        assert_eq!(base64_hex("2jmj7l5rSw0yVb/vlWAYkK/YBwk="), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        let mut got = Vec::new();
        assert!(apk("P:busybox\nV:1\nF:bin\nR:busybox\na:0:0:755\nZ:Q12jmj7l5rSw0yVb/vlWAYkK/YBwk=\nR:plain\nF:etc\nR:x\n\nP:b\nF:sbin\nR:c\nZ:Q1AAAA\n", &mut |i| got.push((i.path, i.digest.len(), i.package))));
        assert_eq!(got, [("/bin/busybox".to_string(), 40, "busybox".to_string()), ("/bin/plain".into(), 0, "busybox".into()), ("/etc/x".into(), 0, "busybox".into()), ("/sbin/c".into(), 6, "b".into())]);
        // 4294967260 and -36 are the same checks, as newer and older versions of rpm write them.
        for (checks, kept) in [("4294967295", 4), ("-1", 4), ("4294967260", 0), ("-36", 0), ("?", 4)] {
            let i = rpm_file(&format!("1700000000\tglibc\t{checks}\tabcd\t/usr/lib64/a\tb")).unwrap();
            assert_eq!((i.digest.len(), i.path.as_str(), i.at), (kept, "/usr/lib64/a\tb", 1_700_000_000_000), "{checks}");
        }
        let t = tempfile::NamedTempFile::new().unwrap();
        for (len, first) in [(32, "d41d"), (40, "da39"), (64, "e3b0")] {
            assert!(digest(t.reopen().unwrap(), &"0".repeat(len)).unwrap().starts_with(first));
        }
    }
}
