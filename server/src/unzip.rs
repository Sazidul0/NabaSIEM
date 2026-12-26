//! Reads the files of a large ZIP archive one after the other, without unpacking it to disk.
//! The archives come from outside, so nothing in them is believed.
use anyhow::{ensure, Context, Result};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

/// Of one file inside.
const MAX_FILE: u64 = 64 << 20;
const MAX_FILES: u64 = 2_000_000;

/// Calls `f` with the name and contents of each file that `wanted` accepts.
pub fn each(path: &Path, wanted: impl Fn(&str) -> bool, mut f: impl FnMut(&str, &[u8]) -> Result<()>) -> Result<()> {
    let mut z = File::open(path)?;
    let len = z.metadata()?.len();
    // The list of contents stands at the end, behind it at most 64 kB of remarks.
    let tail = len.min(66_000);
    let mut end = vec![0; tail as usize];
    z.seek(SeekFrom::Start(len - tail))?;
    z.read_exact(&mut end)?;
    let at = end.windows(4).rposition(|w| w == b"PK\x05\x06").filter(|a| a + 22 <= end.len()).context("this is not a ZIP archive, or it is cut off")?;
    let (n16, n32) = (|o: usize| u64::from(u16::from_le_bytes([end[at + o], end[at + o + 1]])), |o: usize| u64::from(u32::from_le_bytes(end[at + o..at + o + 4].try_into().unwrap_or_default())));
    let (mut count, mut size, mut start) = (n16(10), n32(12), n32(16));
    if count == 0xffff || start == 0xffff_ffff {
        // The larger form, for more than 65,535 files. Its place stands 20 bytes before.
        let l = at.checked_sub(20).map(|a| &end[a..at]).filter(|l| l.starts_with(b"PK\x06\x07")).context("the list of contents is damaged")?;
        z.seek(SeekFrom::Start(u64::from_le_bytes(l[8..16].try_into()?)))?;
        let mut h = [0u8; 56];
        z.read_exact(&mut h)?;
        ensure!(h.starts_with(b"PK\x06\x06"), "the list of contents is damaged");
        let n = |o: usize| u64::from_le_bytes(h[o..o + 8].try_into().unwrap_or_default());
        (count, size, start) = (n(32), n(40), n(48));
    }
    ensure!(count <= MAX_FILES && start.checked_add(size).is_some_and(|e| e <= len), "the list of contents is damaged");
    let mut list = BufReader::new(File::open(path)?);
    list.seek(SeekFrom::Start(start))?;
    let (mut z, mut out) = (BufReader::new(z), Vec::new());
    for _ in 0..count {
        let mut h = [0u8; 46];
        list.read_exact(&mut h)?;
        ensure!(h.starts_with(b"PK\x01\x02"), "the list of contents is damaged");
        let (n16, n32) = (|o: usize| u16::from_le_bytes([h[o], h[o + 1]]), |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap_or_default()));
        let mut name = vec![0; n16(28).into()];
        list.read_exact(&mut name)?;
        let mut more = vec![0; n16(30).into()];
        list.read_exact(&mut more)?;
        list.seek_relative(n16(32).into())?;
        let name = String::from_utf8_lossy(&name).into_owned();
        if !wanted(&name) {
            continue;
        }
        let (method, packed, mut at) = (n16(10), u64::from(n32(20)), u64::from(n32(42)));
        if at == 0xffff_ffff {
            // The place is in an extra field. Sizes stand before it only when they are as large.
            let skip = [n32(24), n32(20)].iter().filter(|n| **n == u32::MAX).count() * 8;
            let wide = extra(&more, 1).and_then(|e| e.get(skip..skip + 8)).context("a file is in no place")?;
            at = u64::from_le_bytes(wide.try_into()?);
        }
        z.seek(SeekFrom::Start(at))?;
        let mut l = [0u8; 30];
        z.read_exact(&mut l)?;
        ensure!(l.starts_with(b"PK\x03\x04"), "{name:?} is not where it should be");
        z.seek_relative(i64::from(u16::from_le_bytes([l[26], l[27]])) + i64::from(u16::from_le_bytes([l[28], l[29]])))?;
        out.clear();
        let raw = z.by_ref().take(packed);
        match method {
            0 => raw.take(MAX_FILE + 1).read_to_end(&mut out)?,
            8 => flate2::bufread::DeflateDecoder::new(BufReader::new(raw)).take(MAX_FILE + 1).read_to_end(&mut out)?,
            _ => anyhow::bail!("{name:?} is packed in an unknown way"),
        };
        ensure!(out.len() as u64 <= MAX_FILE, "{name:?} is too large");
        ensure!(crc32fast::hash(&out) == n32(16), "{name:?} is damaged");
        f(&name, &out)?;
    }
    Ok(())
}

fn extra(mut e: &[u8], want: u16) -> Option<&[u8]> {
    while e.len() >= 4 {
        let (id, n) = (u16::from_le_bytes([e[0], e[1]]), usize::from(u16::from_le_bytes([e[2], e[3]])));
        let body = e.get(4..4 + n)?;
        if id == want {
            return Some(body);
        }
        e = &e[4 + n..];
    }
    None
}

/// A simple archive for tests.
#[cfg(test)]
pub fn stored(files: &[(&str, &str)]) -> Vec<u8> {
    let (mut out, mut list) = (Vec::new(), Vec::new());
    for (name, text) in files {
        let mut both = vec![10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        both.extend(crc32fast::hash(text.as_bytes()).to_le_bytes());
        both.extend([(text.len() as u32).to_le_bytes(), (text.len() as u32).to_le_bytes()].concat());
        both.extend([(name.len() as u16).to_le_bytes(), [0, 0]].concat());
        list.extend([b"PK\x01\x02\x14\0", both.as_slice(), &[0; 10], &(out.len() as u32).to_le_bytes(), name.as_bytes()].concat());
        out.extend([b"PK\x03\x04", both.as_slice(), name.as_bytes(), text.as_bytes()].concat());
    }
    let (at, n) = (out.len() as u32, (files.len() as u16).to_le_bytes());
    out.extend([list.as_slice(), b"PK\x05\x06\0\0\0\0", &n, &n, &(list.len() as u32).to_le_bytes(), &at.to_le_bytes(), &[0, 0]].concat());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archives_of_other_programs_are_read_and_damaged_ones_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.zip");
        // The second has more files than the old form can count.
        for (many, method) in [(3, "ZIP_DEFLATED"), (70_000, "ZIP_STORED")] {
            let made = std::process::Command::new("python3").args(["-I", "-c", &format!("import sys,zipfile\nz=zipfile.ZipFile(sys.argv[1],'w',zipfile.{method})\nfor i in range({many}): z.writestr(f'{{i}}.json','x'*(i%9))\nz.close()")]).arg(&p).status();
            if !made.is_ok_and(|s| s.success()) {
                return;
            }
            let mut n = 0;
            each(&p, |name| name != "1.json", |name, b| {
                let i: usize = name.trim_end_matches(".json").parse()?;
                ensure!(b.len() == i % 9, "{name}");
                n += 1;
                Ok(())
            }).unwrap();
            assert_eq!(n, many - 1);
        }
        let all = std::fs::read(&p).unwrap();
        for bad in [&all[..all.len() / 2], b"PK", b""] {
            std::fs::write(&p, bad).unwrap();
            assert!(each(&p, |_| true, |_, _| Ok(())).is_err());
        }
        let mut b = all;
        b[36] ^= 1;
        std::fs::write(&p, b).unwrap();
        assert!(each(&p, |_| true, |_, _| Ok(())).is_err(), "changed contents do not fit the checksum");
    }
}
