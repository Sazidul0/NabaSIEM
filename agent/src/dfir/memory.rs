//! Looks for foreign code in the memory of programs, without copying the memory.
//!
//! A full copy of a server's memory takes many gigabytes and minutes in which it keeps
//! changing. The code of an intruder has to be runnable, though, and runnable memory
//! nearly always comes from a file. So only what does not is read: a few megabytes.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

#[cfg(target_os = "linux")]
#[path = "memory_linux.rs"]
mod host;
#[cfg(windows)]
#[path = "memory_windows.rs"]
mod host;
pub use host::{copy, look};

/// Of one place. Enough for any implant, and little beside a full copy.
pub const MAX_READ: usize = 8 << 20;
const PAGE: usize = 4096;

/// Programs that hold passwords and keys. Their memory never leaves the machine. Only what
/// an administrator installed counts, because an intruder can choose any name.
const KEEPERS: &[&str] = &["lsass.exe", "lsaiso.exe", "ssh-agent", "gpg-agent", "gnome-keyring-daemon", "kwalletd", "kwalletd5", "kwalletd6", "keepassxc", "keepass.exe", "1password", "bitwarden", "vault", "sssd", "nabasiem-agent", "nabasiem-agent.exe"];
pub fn keeps_secrets(image: &str) -> bool {
    named_like_a_keeper(image) && crate::sys::out_of_reach(std::path::Path::new(image))
}
pub fn named_like_a_keeper(image: &str) -> bool {
    let name = image.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase();
    KEEPERS.contains(&name.as_str())
}

/// What makes a program write code while it runs, which is no attack.
/// The second value: it is a whole engine, so such code says nothing by itself.
pub fn code_maker(files: &str) -> Option<(&'static str, bool)> {
    const ENGINES: &[&str] = &["libjvm", "jvm.dll", "libnode", "/node", "node.exe", "libv8", "v8.dll", "coreclr", "clrjit", "clr.dll", "mscorwks", "mozjs", "libxul", "xul.dll", "javascriptcore", "libmono", "luajit", "pypy", "chrome", "chromium", "electron", "/code", "llvmjit", "opcache", "qemu-", "beam.smp", "firefox", "msedge", "webview2", "wine", "erlang", "julia", "libruby"];
    let l = files.to_lowercase();
    ENGINES.iter().find(|n| l.contains(**n)).map(|n| (*n, true)).or_else(|| ["libpcre", "libffi", "libllvm"].iter().find(|n| l.contains(**n)).map(|n| (*n, false)))
}

/// Where in these bytes a program begins, if one does.
pub fn program_in(b: &[u8]) -> Option<usize> {
    (0..b.len()).step_by(PAGE).find(|i| {
        let r = &b[*i..];
        r.starts_with(b"\x7fELF") || (r.starts_with(b"MZ") && r.get(0x3c..0x40).is_some_and(|p| {
            let at = u32::from_le_bytes(p.try_into().expect("four bytes")) as usize;
            at < 4096 && r.get(at..at + 4) == Some(b"PE\0\0")
        }))
    })
}

/// Words in code that has no file, which say what it is for. The most telling ones first:
/// ordinary software names web pages too, but rarely an address without a name or a port.
pub fn telling_words(b: &[u8]) -> Vec<String> {
    const WORDS: &[&str] = &["/bin/sh", "/bin/bash", "/dev/tcp", "cmd.exe", "powershell", "loadlibrary", "getprocaddress", "virtualalloc", "createremotethread", "writeprocessmemory", "winexec", "shellexecute", "ws2_32", "wininet", "winhttp", "internetopen", "reflectiveloader", "beacon", "meterpreter", "mimikatz", "sekurlsa", "authorized_keys", "/etc/shadow", "user-agent"];
    // Any few letters can follow by chance, so it has to look like an address.
    let address = |l: &str| ["http://", "https://"].iter().any(|h| l.split_once(h).is_some_and(|(_, r)| {
        let host = r.split(['/', ':', '?']).next().unwrap_or("");
        r.starts_with('%') || (host.len() > 3 && host.trim_matches('.').contains('.') && host.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'))
    }));
    let rank = |l: &str| {
        let bare = l.split_once("://").is_some_and(|(_, r)| {
            let to = r.split(['/', '?', ' ']).next().unwrap_or("");
            to.starts_with('%') || to.contains(':') || to.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        });
        if bare { 0 } else { 1 + u8::from(address(l)) }
    };
    let mut out: Vec<(u8, String)> = Vec::new();
    let mut take = |s: &[u8]| {
        let t = String::from_utf8_lossy(&s[..s.len().min(160)]).into_owned();
        let l = t.to_lowercase();
        if out.len() < 300 && (WORDS.iter().any(|w| l.contains(w)) || address(&l)) && !out.iter().any(|o| o.1 == t) {
            out.push((rank(&l), t));
        }
    };
    let plain = |c: &u8| (0x20..0x7f).contains(c);
    b.split(|c| !plain(c)).filter(|s| s.len() >= 6).for_each(&mut take);
    // The same in the wide letters of Windows.
    for shift in [0, 1] {
        let mut word = Vec::new();
        for c in b.get(shift..).unwrap_or(&[]).chunks_exact(2) {
            if c[1] == 0 && plain(&c[0]) {
                word.push(c[0]);
            } else {
                if word.len() >= 6 {
                    take(&word);
                }
                word.clear();
            }
        }
    }
    out.sort_by_key(|o| o.0);
    out.into_iter().take(8).map(|o| o.1).collect()
}

/// What is known about a place without a file. None when it holds only zeros.
pub fn describe(at: u64, size: u64, rights: &str, b: &[u8]) -> Option<Value> {
    if b.iter().all(|x| *x == 0) {
        return None;
    }
    let first = b.iter().position(|x| *x != 0).unwrap_or(0) / 16 * 16;
    let mut v = json!({"at": format!("{at:x}"), "size": size, "rights": rights, "head": hex::encode(&b[first..(first + 24).min(b.len())]), "sha256": hex::encode(Sha256::digest(b)), "used": b.iter().filter(|x| **x != 0).count()});
    if let Some(i) = program_in(b) {
        v["program"] = i.into();
    }
    let words = telling_words(b);
    if !words.is_empty() {
        v["words"] = words.into();
    }
    Some(v)
}

/// A piece of memory: where it was, how long, and its rights (4 read, 2 write, 1 run).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Piece {
    pub at: u64,
    pub size: u64,
    pub rights: u32,
}

/// Writes pieces of memory as an ELF core file. Debuggers and disassemblers (gdb,
/// Ghidra, radare2, IDA) open it with every piece at its true address, also when it
/// comes from Windows. What cannot be read any more is filled with zeros.
pub fn core(out: &mut dyn Write, about: &Value, pieces: &[Piece], read: &mut dyn FnMut(u64, &mut [u8]) -> usize) -> io::Result<u64> {
    let mut note = Vec::new();
    let text = about.to_string();
    for n in [11u32, text.len() as u32, 1] {
        note.extend(n.to_le_bytes());
    }
    note.extend(b"NabaSIEM\0\0");
    note.extend(text.as_bytes());
    note.resize(note.len().div_ceil(4) * 4, 0);
    let heads = pieces.len() + 1;
    let start = 64 + 56 * heads;
    let data = (start + note.len()).div_ceil(PAGE) * PAGE;
    let mut h = Vec::with_capacity(data);
    h.extend(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    h.extend(4u16.to_le_bytes());
    h.extend(if cfg!(target_arch = "aarch64") { 183u16 } else { 62 }.to_le_bytes());
    h.extend(1u32.to_le_bytes());
    for x in [0u64, 64, 0] {
        h.extend(x.to_le_bytes());
    }
    h.extend(0u32.to_le_bytes());
    for x in [64u16, 56, heads as u16, 0, 0, 0] {
        h.extend(x.to_le_bytes());
    }
    let mut head = |kind: u32, rights: u32, from: u64, at: u64, size: u64, align: u64| {
        h.extend(kind.to_le_bytes());
        h.extend(rights.to_le_bytes());
        for x in [from, at, 0, size, size, align] {
            h.extend(x.to_le_bytes());
        }
    };
    head(4, 4, start as u64, 0, note.len() as u64, 4);
    let mut from = data as u64;
    for p in pieces {
        head(1, p.rights, from, p.at, p.size, PAGE as u64);
        from += p.size;
    }
    h.extend(note);
    h.resize(data, 0);
    out.write_all(&h)?;
    let (mut b, mut lost) = (vec![0u8; 256 * 1024], 0);
    for p in pieces {
        let mut i = 0;
        while i < p.size {
            let n = b.len().min((p.size - i) as usize);
            let got = read(p.at + i, &mut b[..n]).min(n);
            b[got..n].fill(0);
            lost += (n - got) as u64;
            out.write_all(&b[..n])?;
            i += n as u64;
        }
    }
    Ok(lost)
}

/// Chooses what to copy: code without a file first, then the rest from small to large.
pub fn choose(mut all: Vec<(Piece, bool)>, max: u64) -> Vec<Piece> {
    all.sort_by_key(|(p, odd)| (!odd, p.size));
    let mut room = max;
    let mut out: Vec<Piece> = all.into_iter().take(60_000).filter(|(p, _)| {
        let fits = p.size <= room;
        room -= if fits { p.size } else { 0 };
        fits
    }).map(|x| x.0).collect();
    out.sort_by_key(|p| p.at);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_and_words_are_found_in_plain_memory() {
        let mut b = vec![0x90u8; 3 * PAGE];
        assert_eq!((program_in(&b), telling_words(&b).len()), (None, 0));
        b[2 * PAGE..2 * PAGE + 4].copy_from_slice(b"\x7fELF");
        b[100..110].copy_from_slice(b"\0/bin/sh\0\0");
        let w: Vec<u8> = "ws2_32.dll".encode_utf16().flat_map(u16::to_le_bytes).collect();
        b[201] = 0;
        b[301..301 + w.len()].copy_from_slice(&w);
        assert_eq!(program_in(&b), Some(2 * PAGE));
        assert_eq!(telling_words(&b), ["/bin/sh", "ws2_32.dll"]);
        assert_eq!(telling_words(b"\0http://nH3\0GET http://%s:%d/x\0see https://evil.example/a?b\0http://203.0.113.9\0"), ["GET http://%s:%d/x", "http://203.0.113.9", "see https://evil.example/a?b"]);
        let many = (0..20).map(|i| format!("\0https://www.gnu.org/{i}")).collect::<String>().into_bytes();
        assert_eq!(telling_words(&[&many[..], b"\0/bin/sh -i\0http://203.0.113.9:4444/gate"].concat())[..2], ["http://203.0.113.9:4444/gate", "/bin/sh -i"], "what matters is not crowded out");
        let v = describe(0x7f00_0000, b.len() as u64, "rwx", &b).unwrap();
        assert_eq!((&v["at"], &v["program"], v["head"].as_str().unwrap().len()), (&json!("7f000000"), &json!(2 * PAGE), 48));
        assert!(describe(0, 4096, "rwx", &[0; 4096]).is_none());
        // Two letters alone make no program.
        let mut m = vec![0u8; PAGE];
        m[..2].copy_from_slice(b"MZ");
        assert_eq!(program_in(&m), None);
        m[0x3c] = 0x80;
        m[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(program_in(&m), Some(0));
    }

    #[test]
    fn a_core_file_holds_each_piece_at_its_address() {
        let pieces = [Piece { at: 0x1000, size: 4096, rights: 5 }, Piece { at: 0x7f00_0000_0000, size: 8192, rights: 7 }];
        let mut out = Vec::new();
        let lost = core(&mut out, &json!({"pid": 7}), &pieces, &mut |at, b| {
            b.fill((at >> 12) as u8 | 1);
            if at == 0x1000 { b.len() } else { 4096 }
        }).unwrap();
        assert_eq!((lost, out.len()), (4096, 4096 + 4096 + 8192));
        let word = |i: usize| u64::from_le_bytes(out[i..i + 8].try_into().unwrap());
        assert_eq!((&out[..4], out[16], out[56]), (&b"\x7fELF"[..], 4, 3));
        assert_eq!((word(64 + 56 + 8), word(64 + 56 + 16), word(64 + 112 + 8), word(64 + 112 + 16)), (4096, 0x1000, 8192, 0x7f00_0000_0000));
        assert_eq!((out[4096], out[8192], out[12288]), (1, 1, 0));
    }

    #[test]
    fn odd_code_is_copied_first_and_the_limit_holds() {
        let p = |at, size| Piece { at, size, rights: 6 };
        let got = choose(vec![(p(1, 100), false), (p(2, 50), false), (p(3, 70), true), (p(4, 60), false)], 180);
        assert_eq!(got.iter().map(|p| p.at).collect::<Vec<_>>(), [2, 3, 4]);
    }

    #[test]
    fn memory_with_passwords_stays_here() {
        assert!(named_like_a_keeper(r"C:\Windows\System32\LSASS.exe") && named_like_a_keeper("/usr/bin/ssh-agent") && !named_like_a_keeper("/usr/sbin/nginx"));
        assert!(!keeps_secrets("/tmp/vault"), "a name is no protection");
        assert_eq!((code_maker("/usr/lib/jvm/libjvm.so"), code_maker("/usr/sbin/sshd /lib/libpcre2-8.so.0"), code_maker("/usr/sbin/x /lib/libc.so.6")), (Some(("libjvm", true)), Some(("libpcre", false)), None));
    }
}
