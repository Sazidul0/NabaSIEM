//! The memory of Linux programs, read through /proc.
use super::*;
use crate::dfir::deep::Deep;
use crate::sys;
use crate::watch::linux::{boot_ms, read_program, running, Users, PATIENCE};
use anyhow::{ensure, Context, Result};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Default)]
struct Area {
    at: u64,
    end: u64,
    rights: String,
    offset: u64,
    /// Number of the disk that its file is on.
    disk: String,
    path: String,
    /// Bytes that are no longer the same as in the file.
    own: u64,
}
impl Area {
    fn runs(&self) -> bool {
        self.rights.contains('x')
    }
    fn of_file(&self) -> bool {
        self.path.starts_with('/') && !self.path.starts_with("/memfd:") && !self.path.ends_with(" (deleted)")
    }
    fn bits(&self) -> u32 {
        [('r', 4), ('w', 2), ('x', 1)].iter().filter(|(c, _)| self.rights.contains(*c)).map(|x| x.1).sum()
    }
}

const MAX_AREAS: usize = 200_000;

fn memory_of(pid: u32) -> String {
    format!("the memory of process {pid}")
}
fn areas(pid: u32) -> Vec<Area> {
    // A program can have a million areas. That list is read piece by piece, and has an end.
    let open = move |name: &str| sys::open_log(Path::new(&format!("/proc/{pid}/{name}")), false);
    sys::within(Duration::from_secs(60), &memory_of(pid), move || Ok(parse(BufReader::new(open("smaps").or_else(|_| open("maps"))?.take(256 << 20))))).unwrap_or_default()
}
/// What can be read safely, and what lies on a disk that may never answer.
fn apart(pid: u32, all: Vec<Area>) -> (Vec<Area>, Vec<Area>) {
    let mut programs = HashSet::new();
    for who in ["self".to_string(), pid.to_string()] {
        // Here the kernel writes "0:87", and in the list of areas "00:57".
        programs.extend(sys::disks_that_are_programs(&sys::read_text(format!("/proc/{who}/mountinfo"), 16 << 20)).iter().filter_map(|d| {
            let (a, b) = d.split_once(':')?;
            Some(format!("{:02x}:{:02x}", a.parse::<u32>().ok()?, b.parse::<u32>().ok()?).trim_start_matches('0').to_string())
        }));
    }
    all.into_iter().partition(|a| !programs.contains(&a.disk))
}
fn parse(mut text: impl BufRead) -> Vec<Area> {
    let mut out: Vec<Area> = Vec::new();
    let mut b = Vec::new();
    while out.len() < MAX_AREAS && text.read_until(b'\n', &mut b).is_ok_and(|n| n > 0) {
        let line = String::from_utf8_lossy(&b).trim_end_matches('\n').to_string();
        b.clear();
        let l = line.as_str();
        let mut w = l.split_ascii_whitespace();
        let first = w.next().unwrap_or("");
        if let Some((a, b)) = first.split_once('-') {
            if let (Ok(at), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
                let rights = w.next().unwrap_or("").to_string();
                let offset = w.next().and_then(|o| u64::from_str_radix(o, 16).ok()).unwrap_or(0);
                let disk = w.next().unwrap_or("").trim_start_matches('0').to_string();
                // The number of the file, then the path, which can hold spaces.
                let path = w.next().and_then(|_| w.next()).and_then(|p| l.find(p).map(|_| l.splitn(6, ' ').nth(5).unwrap_or("").trim_start())).unwrap_or("").to_string();
                out.push(Area { at, end, rights, offset, disk, path, own: 0 });
                continue;
            }
        }
        if first == "Anonymous:" {
            if let Some(a) = out.last_mut() {
                a.own = w.next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024;
            }
        }
    }
    out
}

/// Reads until the first page that is not there.
fn read(pid: u32, mem: &File, at: u64, b: &mut [u8]) -> usize {
    let mut n = 0;
    while n < b.len() {
        let end = b.len().min(n + 64 * PAGE);
        let Ok(m) = mem.try_clone() else { break };
        let (from, len) = (at + n as u64, end - n);
        match sys::within(PATIENCE, &memory_of(pid), move || {
            let mut v = vec![0; len];
            let k = m.read_at(&mut v, from)?;
            v.truncate(k);
            Ok(v)
        }) {
            Ok(v) if !v.is_empty() => {
                b[n..n + v.len()].copy_from_slice(&v);
                n += v.len();
            }
            _ => break,
        }
    }
    n
}

/// Where running code differs from the file it came from.
fn altered(pid: u32, mem: &File, a: &Area) -> Option<Value> {
    if !crate::sys::on_own_disk(std::path::Path::new(&a.path)) {
        return None;
    }
    // This link leads to the very file, also inside a container.
    let f = sys::open_log(Path::new(&format!("/proc/{pid}/map_files/{:x}-{:x}", a.at, a.end)), true).or_else(|_| sys::open_log(Path::new(&format!("/proc/{pid}/root{}", a.path)), true)).ok()?;
    let len = (a.end - a.at).min(64 << 20) as usize;
    let (mut x, mut y) = (vec![0u8; 256 * 1024], vec![0u8; 256 * 1024]);
    let (mut i, mut bytes, mut places, mut first) = (0, 0u64, 0u64, None);
    while i < len {
        let n = x.len().min(len - i);
        let n = read(pid, mem, a.at + i as u64, &mut x[..n]);
        let m = f.read_at(&mut y[..n], a.offset + i as u64).unwrap_or(0);
        if m == 0 {
            break;
        }
        if x[..m] != y[..m] {
            let mut before = false;
            for j in 0..m {
                let differs = x[j] != y[j];
                bytes += differs as u64;
                places += (differs && !before) as u64;
                before = differs;
                if differs && first.is_none() {
                    let to = (j + 16).min(m);
                    first = Some(json!({"at": format!("{:x}", a.at + (i + j) as u64), "is": hex::encode(&x[j..to]), "was": hex::encode(&y[j..to])}));
                }
            }
        }
        i += m;
    }
    first.map(|f| json!({"file": a.path, "bytes": bytes, "places": places, "first": f}))
}

pub fn look(deep: &mut Deep) -> std::result::Result<(), String> {
    let (boot, mut users, me) = (boot_ms(), Users::default(), std::process::id());
    let (mut read_none, mut seen) = (0, 0);
    for pid in running() {
        if deep.late() {
            break;
        }
        if pid == me || fs::read_link(format!("/proc/{pid}/exe")).is_err() {
            continue;
        }
        let (all, away) = apart(pid, areas(pid));
        if away.iter().any(Area::runs) {
            deep.incomplete(format!("process {pid} runs code from {}, a disk that is really a program of some user. It was not read, because it may never answer. Look at it by hand", crate::feed::cut(&away[0].path, 300)));
        }
        let odd: Vec<&Area> = all.iter().filter(|a| a.runs() && !a.path.starts_with("[v") && !a.path.starts_with("[uprobes") && (!a.of_file() || a.own > 0)).collect();
        if odd.is_empty() {
            continue;
        }
        let (Ok(mem), Some(p)) = (sys::open_log(Path::new(&format!("/proc/{pid}/mem")), false), read_program(pid, &mut users, boot, None)) else {
            read_none += 1;
            continue;
        };
        seen += 1;
        let mut files: Vec<&str> = all.iter().filter(|a| a.runs()).map(|a| a.path.as_str()).collect();
        files.push(&p.image);
        files.dedup();
        let maker = code_maker(&files.join(" "));
        // A name proves nothing about a file that its user can replace.
        let own = maker.is_some_and(|m| m.1 && !files.iter().any(|f| code_maker(f).is_some_and(|x| x.0 == m.0) && crate::sys::out_of_reach(std::path::Path::new(f))));
        let (mut found, mut changed) = (Vec::new(), Vec::new());
        for a in odd {
            if found.len() + changed.len() >= 24 {
                break;
            }
            if a.of_file() {
                changed.extend(altered(pid, &mem, a));
                continue;
            }
            let mut b = vec![0u8; MAX_READ.min((a.end - a.at) as usize)];
            let n = read(pid, &mem, a.at, &mut b);
            let Some(mut v) = describe(a.at, a.end - a.at, &a.rights, &b[..n]) else { continue };
            if a.path == "[stack]" {
                v.as_object_mut().expect("made as one").remove("words");
            }
            let telling = v["program"].is_u64() || v["words"].is_array();
            if maker.is_some_and(|m| m.1) && !own && !telling && !a.path.starts_with('/') {
                continue;
            }
            if !a.path.is_empty() {
                v["from"] = a.path.clone().into();
            }
            deep.scan_memory(&mut v, &b[..n]);
            found.push(v);
        }
        if !found.is_empty() || !changed.is_empty() {
            let mut v = json!({"pid": pid, "start": p.start, "image": p.image, "user": p.user, "cmdline": crate::feed::cut(&p.cmdline, 500), "code": found, "altered": changed});
            if let Some(m) = maker {
                v["maker"] = m.0.into();
                v["maker_own"] = own.into();
            }
            if !deep.row(v) {
                break;
            }
        }
    }
    if read_none > 0 {
        deep.incomplete(format!("the memory of {read_none} of {} programs may not be read", read_none + seen));
    }
    Ok(())
}

/// Copies what the program itself wrote: its data, and code that no file holds.
pub fn copy(pid: u32, start: i64, max: u64, out: &mut dyn Write) -> Result<Value> {
    let p = read_program(pid, &mut Users::default(), boot_ms(), None).context("that program has ended")?;
    ensure!((p.start - start).abs() < 2000, "that program has ended. Its number now belongs to {}", p.image);
    ensure!(!keeps_secrets(&p.image), "{} holds passwords or keys, so its memory is never copied", p.image);
    let mem = sys::open_log(Path::new(&format!("/proc/{pid}/mem")), false).context("the memory may not be read")?;
    let (all, _) = apart(pid, areas(pid));
    let own: Vec<(Piece, bool)> = all.iter().filter(|a| a.rights.starts_with('r') && !a.path.starts_with("[v") && (!a.of_file() || a.rights.contains('w') || a.own > 0) && !a.path.starts_with("/dev/"))
        .map(|a| (Piece { at: a.at, size: a.end - a.at, rights: a.bits() }, a.runs())).collect();
    let whole: u64 = own.iter().map(|p| p.0.size).sum();
    let pieces = choose(own, max);
    ensure!(!pieces.is_empty(), "no memory of {} can be read", p.image);
    let size: u64 = pieces.iter().map(|p| p.size).sum();
    let about = json!({"pid": pid, "start": p.start, "image": p.image, "cmdline": p.cmdline, "user": p.user, "system": "linux", "of": whole, "copied": size,
        "files": all.iter().filter(|a| a.runs() && a.of_file()).take(500).map(|a| json!([format!("{:x}", a.at), a.path])).collect::<Vec<_>>()});
    let lost = core(out, &about, &pieces, &mut |at, b| read(pid, &mem, at, b))?;
    Ok(json!({"image": p.image, "copied": size - lost, "of": whole}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn areas_are_read_with_spaces_in_names() {
        let a = parse(&b"55d0-55e0 r-xp 00001000 08:01 42                         /opt/my app/run it\nRss:  4 kB\nAnonymous:             8 kB\nVmFlags: rd ex\n7f00-7f10 rwxp 00000000 00:00 0 \n7ffd-7ffe r-xp 00000000 00:00 0                          [vdso]\n"[..]);
        assert_eq!(a.iter().map(|a| (a.at, a.offset, a.path.as_str(), a.own, a.bits())).collect::<Vec<_>>(), [(0x55d0, 0x1000, "/opt/my app/run it", 8192, 5), (0x7f00, 0, "", 0, 7), (0x7ffd, 0, "[vdso]", 0, 5)]);
        assert_eq!((a[0].disk.as_str(), a[1].disk.as_str()), ("8:01", ":00"));
        assert!(a[0].of_file() && !a[1].of_file() && !a[2].of_file());
    }
}
