//! Files that only the holder of a key can read, for backups on disks that others look after.
//!
//! A file begins with a mark and 32 random bytes. From these, the key and the name of the
//! file comes a key for this file alone (HKDF-SHA256). The contents follow in pieces of
//! 1 MiB, each encrypted with AES-256-GCM. Its number and whether it is the last one belong
//! to it, so pieces cannot be left out, swapped or added, and no file can stand in for another.
use anyhow::{anyhow, ensure, Context, Result};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

const MARK: &[u8; 8] = b"NBSEAL1\n";
const PIECE: usize = 1 << 20;
const TAG: usize = 16;
const HEAD: u64 = 8 + 32;

/// Never shown, not even by mistake.
pub struct Key([u8; 32]);

impl Key {
    pub fn read(path: &Path) -> Result<Self> {
        let t = std::fs::read_to_string(path).with_context(|| format!("reading the key for backups {}", path.display()))?;
        let b = hex::decode(t.trim()).ok().and_then(|b| b.try_into().ok()).with_context(|| format!("{} must hold 64 hex digits. Make one with: nabasiem backup-key FILE", path.display()))?;
        ensure!(b != [0; 32], "{} holds no key", path.display());
        Ok(Self(b))
    }
    fn of(&self, salt: &[u8], name: &str) -> Result<LessSafeKey> {
        let prk = Salt::new(HKDF_SHA256, salt).extract(&self.0);
        let info = [b"nabasiem backup ".as_slice(), name.as_bytes()];
        let okm = prk.expand(&info, &AES_256_GCM).map_err(|_| anyhow!("no key for '{name}'"))?;
        Ok(LessSafeKey::new(UnboundKey::from(okm)))
    }
    pub fn writer(&self, mut to: File, name: &str) -> Result<Writer> {
        let salt: [u8; 32] = rand::random();
        to.write_all(MARK)?;
        to.write_all(&salt)?;
        Ok(Writer { key: self.of(&salt, name)?, to, piece: Vec::with_capacity(PIECE + TAG), n: 0 })
    }
    pub fn reader<R: Read>(&self, mut from: R, name: &str) -> Result<Reader<R>> {
        let mut head = [0; HEAD as usize];
        from.read_exact(&mut head).ok().filter(|()| head[..8] == MARK[..]).with_context(|| format!("{name} is not encrypted, or damaged"))?;
        Ok(Reader { key: self.of(&head[8..], name)?, from, next: vec![], piece: vec![], at: 0, n: 0, end: false, name: name.into() })
    }
}
/// How long a file gets.
pub fn length(plain: u64) -> u64 {
    HEAD + plain + TAG as u64 * plain.div_ceil(PIECE as u64).max(1)
}
fn nonce(n: u32, last: bool) -> Nonce {
    let mut b = [0; NONCE_LEN];
    b[..4].copy_from_slice(&n.to_be_bytes());
    b[NONCE_LEN - 1] = last.into();
    Nonce::assume_unique_for_key(b)
}

pub struct Writer {
    key: LessSafeKey,
    to: File,
    piece: Vec<u8>,
    n: u32,
}
impl Writer {
    fn put(&mut self, last: bool) -> io::Result<()> {
        self.key.seal_in_place_append_tag(nonce(self.n, last), Aad::empty(), &mut self.piece).map_err(|_| io::Error::other("encrypting failed"))?;
        self.to.write_all(&self.piece)?;
        self.piece.clear();
        self.n = self.n.checked_add(1).ok_or_else(|| io::Error::other("the file is too long"))?;
        Ok(())
    }
    /// Without this the file has no end and cannot be read.
    pub fn finish(mut self) -> io::Result<File> {
        self.put(true)?;
        Ok(self.to)
    }
}
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // Only once more is there, because the last piece is a special one.
        if self.piece.len() == PIECE && !b.is_empty() {
            self.put(false)?;
        }
        let n = b.len().min(PIECE - self.piece.len());
        self.piece.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Reader<R> {
    key: LessSafeKey,
    from: R,
    /// Read ahead, to know whether a piece is the last one.
    next: Vec<u8>,
    piece: Vec<u8>,
    at: usize,
    n: u32,
    end: bool,
    name: String,
}
impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.piece.len() {
            if self.end {
                return Ok(0);
            }
            let whole = PIECE + TAG;
            let mut piece = std::mem::take(&mut self.next);
            (&mut self.from).take((whole + 1 - piece.len()) as u64).read_to_end(&mut piece)?;
            if piece.len() > whole {
                self.next = piece.split_off(whole);
            }
            self.end = self.next.is_empty();
            let n = self.key.open_in_place(nonce(self.n, self.end), Aad::empty(), &mut piece)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{} is damaged, or encrypted with another key", self.name)))?.len();
            piece.truncate(n);
            (self.piece, self.at, self.n) = (piece, 0, self.n.wrapping_add(1));
        }
        let n = out.len().min(self.piece.len() - self.at);
        out[..n].copy_from_slice(&self.piece[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_sealed_opens_only_whole_with_the_same_key_and_name() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        let key = Key([7; 32]);
        let open = |k: &Key, name: &str, b: &[u8]| -> Result<Vec<u8>> {
            let mut out = vec![];
            k.reader(b, name)?.read_to_end(&mut out)?;
            Ok(out)
        };
        for size in [0, 1, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE, 2 * PIECE + 5] {
            let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut w = key.writer(File::create(&f).unwrap(), "a").unwrap();
            // In odd portions.
            plain.chunks(300_007).for_each(|c| w.write_all(c).unwrap());
            w.finish().unwrap();
            let b = std::fs::read(&f).unwrap();
            assert_eq!(b.len() as u64, length(size as u64));
            assert!(open(&key, "a", &b).unwrap() == plain, "{size}");
            assert!(open(&key, "b", &b).is_err() && open(&Key([8; 32]), "a", &b).is_err());
            // Cut off, also where a piece ends, made longer, or changed anywhere.
            for cut in [b.len() - 1, 40, 39, 0, (40 + PIECE + TAG).min(b.len() - 1)] {
                assert!(open(&key, "a", &b[..cut]).is_err(), "{size} cut at {cut}");
            }
            assert!(open(&key, "a", &[&b[..], &[0]].concat()).is_err());
            for at in [0, 9, 41, b.len() - 1] {
                let mut bad = b.clone();
                bad[at] ^= 1;
                assert!(open(&key, "a", &bad).is_err(), "{size} changed at {at}");
            }
            if size == 2 * PIECE + 5 {
                let (one, two) = (40 + PIECE + TAG, 40 + 2 * (PIECE + TAG));
                assert!(open(&key, "a", &[&b[..40], &b[one..two], &b[40..one], &b[two..]].concat()).is_err(), "swapped");
                assert!(open(&key, "a", &[&b[..one], &b[two..]].concat()).is_err(), "one left out");
            }
        }
    }
}
