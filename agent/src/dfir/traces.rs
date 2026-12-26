//! Reads the records in which systems note what ran and what was changed. These come
//! from a machine that an attacker may control, so every offset is checked: damaged
//! or forged data gives fewer answers, never a crash. Plain code without calls to
//! the system, and therefore tested everywhere.

fn at<const N: usize>(b: &[u8], i: usize) -> Option<[u8; N]> {
    b.get(i..i.checked_add(N)?)?.try_into().ok()
}
fn u16_at(b: &[u8], i: usize) -> Option<usize> {
    at(b, i).map(|x| u16::from_le_bytes(x) as usize)
}
fn u32_at(b: &[u8], i: usize) -> Option<usize> {
    at(b, i).map(|x| u32::from_le_bytes(x) as usize)
}
/// A Windows time in ms since 1970. 0 = none.
fn time_at(b: &[u8], i: usize) -> Option<i64> {
    let t = i64::from_le_bytes(at(b, i)?);
    Some(if t <= 0 { 0 } else { (t / 10_000).saturating_sub(11_644_473_600_000).max(0) })
}
fn wide(b: &[u8]) -> String {
    String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

/// What Windows notes about a program to start it faster the next time.
#[derive(Debug, Default, PartialEq)]
pub struct Prefetch {
    pub program: String,
    /// The whole path, without the disk.
    pub path: String,
    pub runs: usize,
    /// The last starts, newest first.
    pub times: Vec<i64>,
    /// Everything it loaded.
    pub files: Vec<String>,
}
pub fn prefetch(b: &[u8]) -> Option<Prefetch> {
    if b.get(4..8)? != b"SCCA" {
        return None;
    }
    let (runs, times) = match (u32_at(b, 0)?, u32_at(b, 0x54)?) {
        (17, _) => (0x90, 0x78..0x80),
        (23, _) => (0x98, 0x80..0x88),
        (26, _) | (30, 0x130) => (0xd0, 0x80..0xc0),
        (30 | 31, _) => (0xc8, 0x80..0xc0),
        _ => return None,
    };
    let program = wide(b.get(0x10..0x4c)?).split('\0').next()?.to_string();
    let (from, len) = (u32_at(b, 0x64)?, u32_at(b, 0x68)?);
    // \VOLUME{01d9...-1234abcd}\WINDOWS\SYSTEM32\CMD.EXE
    let files: Vec<String> = wide(b.get(from..from.checked_add(len)?)?).split('\0').filter(|f| !f.is_empty()).take(4000)
        .map(|f| f.strip_prefix("\\VOLUME{").and_then(|r| r.split_once('}')).map_or(f, |r| r.1).to_string()).collect();
    let own = format!("\\{}", program.to_uppercase());
    // The name is cut at 29 characters.
    let path = files.iter().find(|f| f.to_uppercase().ends_with(&own) || (program.chars().count() >= 29 && f.to_uppercase().contains(&own))).cloned().unwrap_or_default();
    Some(Prefetch { runs: u32_at(b, runs)?, times: times.step_by(8).filter_map(|i| time_at(b, i)).filter(|t| *t > 0).collect(), program, path, files })
}
/// The unpacked size of a packed one, which starts with "MAM".
pub fn packed_prefetch(b: &[u8]) -> Option<(usize, &[u8])> {
    (b.get(..3)? == b"MAM").then(|| Some((u32_at(b, 4).filter(|n| *n <= 16 << 20)?, b.get(8..)?)))?
}

/// Programs that Windows checked for compatibility, newest first, with the last change
/// of the file. Shows that a file was there, not that it ran.
pub fn shimcache(b: &[u8]) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    let Some(mut i) = u32_at(b, 0) else { return out };
    while out.len() < 4000 && b.get(i..).is_some_and(|r| r.starts_with(b"10ts")) {
        let mut one = || {
            let len = u16_at(b, i + 12)?;
            let path = wide(b.get(i + 14..i + 14 + len)?);
            out.push((path.strip_prefix(r"\??\").unwrap_or(&path).to_string(), time_at(b, i + 14 + len)?));
            i.checked_add(12)?.checked_add(u32_at(b, i + 8)?)
        };
        match one() {
            Some(next) => i = next,
            None => break,
        }
    }
    out
}

/// A program that someone started from the desktop: its name, how often, and when last.
pub fn userassist(name: &str, b: &[u8]) -> Option<(String, usize, i64)> {
    let plain: String = name.chars().map(|c| match c {
        'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
        'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
        c => c,
    }).collect();
    if plain.starts_with("UEME_") || b.len() < 68 {
        return None;
    }
    const PLACES: [(&str, &str); 5] = [("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", r"C:\Windows\System32"), ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", r"C:\Windows\SysWOW64"), ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", r"C:\Windows"),
        ("{6D809377-6AF0-444B-8957-A3773F02200E}", r"C:\Program Files"), ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", r"C:\Program Files (x86)")];
    let plain = PLACES.iter().find_map(|(id, p)| plain.strip_prefix(id).map(|r| format!("{p}{r}"))).unwrap_or(plain);
    Some((plain, u32_at(b, 4)?, time_at(b, 60)?))
}

/// An entry of the journal in which NTFS notes every change to a file.
#[derive(Debug, PartialEq)]
pub struct Change {
    pub file: u64,
    pub parent: u64,
    pub time: i64,
    pub reason: u32,
    pub name: String,
}
pub const CREATED: u32 = 0x100;
pub const DELETED: u32 = 0x200;
pub const NAMED: u32 = 0x2000;
pub const DATES: u32 = 0x8000;
/// `b` begins with the place to go on from, as Windows hands it over.
pub fn usn(b: &[u8]) -> (i64, Vec<Change>) {
    let (mut out, mut i) = (Vec::new(), 8);
    while let Some(len) = u32_at(b, i).filter(|l| *l >= 60) {
        let one = || {
            let r = b.get(i..i.checked_add(len)?)?;
            // Other versions carry longer file numbers and are only made on request.
            (u16_at(r, 4)? == 2).then_some(())?;
            let (n, from) = (u16_at(r, 56)?, u16_at(r, 58)?);
            Some(Change { file: u64::from_le_bytes(at(r, 8)?), parent: u64::from_le_bytes(at(r, 16)?), time: time_at(r, 32)?, reason: u32::from_le_bytes(at(r, 40)?), name: wide(r.get(from..from + n)?) })
        };
        out.extend(one());
        i += len;
    }
    (at(b, 0).map_or(0, i64::from_le_bytes), out)
}

/// When a file was made, by both places in which NTFS notes it. Ordinary programs can
/// set the first. Only Windows itself writes the second.
pub fn born_twice(record: &[u8]) -> Option<(i64, i64)> {
    if !record.starts_with(b"FILE") {
        return None;
    }
    let (mut i, mut shown, mut real) = (u16_at(record, 0x14)?, None, None);
    for _ in 0..64 {
        let (kind, len) = (u32_at(record, i)?, u32_at(record, i + 4).unwrap_or(0));
        if kind == 0xffff_ffff || len < 24 {
            break;
        }
        if record.get(i + 8) == Some(&0) {
            let body = i + u16_at(record, i + 0x14)?;
            match kind {
                0x10 => shown = time_at(record, body),
                // A second name in the old short form can follow. The first is as good.
                0x30 if real.is_none() => real = time_at(record, body + 8),
                _ => {}
            }
        }
        i = i.checked_add(len)?;
    }
    Some((shown?, real?))
}

/// Address of a download, from the mark that browsers put on files.
pub fn zone(text: &str) -> Option<String> {
    let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k)).filter(|v| !v.is_empty() && !v.starts_with("about:")).map(String::from);
    get("HostUrl=").or_else(|| get("ReferrerUrl="))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn ft(ms: i64) -> [u8; 8] {
        ((ms + 11_644_473_600_000) * 10_000).to_le_bytes()
    }
    fn put(b: &mut [u8], i: usize, x: &[u8]) {
        b[i..i + x.len()].copy_from_slice(x);
    }

    fn a_prefetch() -> Vec<u8> {
        let names = w("\\VOLUME{01d9-aa}\\WINDOWS\\SYSTEM32\\NTDLL.DLL\0\\VOLUME{01d9-aa}\\USERS\\PUBLIC\\EVIL.EXE\0");
        let mut b = vec![0; 0x200];
        put(&mut b, 0, &30u32.to_le_bytes());
        put(&mut b, 4, b"SCCA");
        put(&mut b, 0x10, &w("EVIL.EXE"));
        put(&mut b, 0x54, &0x128u32.to_le_bytes());
        put(&mut b, 0x64, &0x200u32.to_le_bytes());
        put(&mut b, 0x68, &(names.len() as u32).to_le_bytes());
        put(&mut b, 0x80, &ft(1_700_000_001_000));
        put(&mut b, 0x88, &ft(1_700_000_000_000));
        put(&mut b, 0xc8, &7u32.to_le_bytes());
        b.extend(names);
        b
    }
    fn a_shimcache() -> Vec<u8> {
        let mut b = vec![0; 0x34];
        put(&mut b, 0, &0x34u32.to_le_bytes());
        for (p, t) in [(r"C:\Users\Public\a.exe", 1_700_000_000_000), (r"\??\C:\Windows\b.exe", 5_000)] {
            let p = w(p);
            b.extend(b"10ts\0\0\0\0");
            b.extend((2 + p.len() as u32 + 8 + 4).to_le_bytes());
            b.extend((p.len() as u16).to_le_bytes());
            b.extend(&p);
            b.extend(ft(t));
            b.extend([0; 4]);
        }
        b
    }
    fn a_journal() -> Vec<u8> {
        let mut b = 99i64.to_le_bytes().to_vec();
        for (name, why) in [("a.exe", CREATED), ("long name.ps1", DELETED)] {
            let n = w(name);
            let mut r = vec![0; 60];
            put(&mut r, 0, &((60 + n.len() + 7) as u32 / 8 * 8).to_le_bytes());
            put(&mut r, 4, &2u16.to_le_bytes());
            put(&mut r, 8, &7u64.to_le_bytes());
            put(&mut r, 16, &5u64.to_le_bytes());
            put(&mut r, 32, &ft(1_000));
            put(&mut r, 40, &why.to_le_bytes());
            put(&mut r, 56, &(n.len() as u16).to_le_bytes());
            put(&mut r, 58, &60u16.to_le_bytes());
            r.extend(&n);
            r.resize(r.len().div_ceil(8) * 8, 0);
            b.extend(r);
        }
        b
    }
    fn a_record() -> Vec<u8> {
        let mut b = vec![0; 1024];
        put(&mut b, 0, b"FILE");
        put(&mut b, 0x14, &56u16.to_le_bytes());
        for (i, kind, body) in [(56usize, 0x10u32, 0usize), (56 + 96, 0x30, 8)] {
            put(&mut b, i, &kind.to_le_bytes());
            put(&mut b, i + 4, &96u32.to_le_bytes());
            put(&mut b, i + 0x14, &24u16.to_le_bytes());
            put(&mut b, i + 24 + body, &ft(if kind == 0x10 { 1_000_000 } else { 1_700_000_000_000 }));
        }
        put(&mut b, 56 + 192, &[0xff; 4]);
        b
    }

    #[test]
    fn windows_records_are_understood() {
        let p = prefetch(&a_prefetch()).unwrap();
        assert_eq!((p.program.as_str(), p.path.as_str(), p.runs), ("EVIL.EXE", r"\USERS\PUBLIC\EVIL.EXE", 7));
        assert_eq!((p.times, p.files.len()), (vec![1_700_000_001_000, 1_700_000_000_000], 2));
        assert_eq!(shimcache(&a_shimcache()), [(r"C:\Users\Public\a.exe".to_string(), 1_700_000_000_000), (r"C:\Windows\b.exe".into(), 5_000)]);
        let mut u = vec![0; 72];
        put(&mut u, 4, &3u32.to_le_bytes());
        put(&mut u, 60, &ft(9_000));
        assert_eq!(userassist("{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\pzq.rkr", &u), Some((r"C:\Windows\System32\cmd.exe".into(), 3, 9_000)));
        assert_eq!(userassist("HRZR_PGYFRFFVBA", &u), None);
        let (next, c) = usn(&a_journal());
        assert_eq!((next, c.len(), c[1].name.as_str(), c[1].reason, c[1].time, c[1].parent), (99, 2, "long name.ps1", DELETED, 1_000, 5));
        assert_eq!(born_twice(&a_record()), Some((1_000_000, 1_700_000_000_000)));
        assert_eq!(zone("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=http://a/\r\nHostUrl=http://a/x.exe\r\n").as_deref(), Some("http://a/x.exe"));
        assert_eq!(zone("[ZoneTransfer]\nZoneId=3\nHostUrl=about:internet\n"), None);
    }

    /// Whoever controls a machine can write anything into these records.
    #[test]
    fn damaged_records_do_no_harm() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for good in [a_prefetch(), a_shimcache(), a_journal(), a_record()] {
            for round in 0..20_000 {
                let mut b = good.clone();
                for _ in 0..=round % 6 {
                    let i = next() as usize % b.len();
                    b[i] = match next() % 3 { 0 => 0xff, 1 => 0, _ => next() as u8 };
                }
                b.truncate(b.len() - if round % 3 == 0 { next() as usize % b.len() } else { 0 });
                drop((prefetch(&b), packed_prefetch(&b), shimcache(&b), usn(&b), born_twice(&b), userassist("n", &b)));
            }
        }
    }
}
