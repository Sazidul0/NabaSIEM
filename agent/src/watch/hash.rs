use crate::sys;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

/// Larger files get no fingerprint.
const MAX: u64 = 256 << 20;
/// Whoever starts one large program after the other must not keep the agent from watching.
const PER_MINUTE: u64 = 1 << 30;

type Key = ((u64, u64), u64, i64, i64);

/// Fingerprints of programs. Each file is read once until it changes.
#[derive(Default)]
pub struct Hashes {
    known: HashMap<Key, Option<String>>,
    /// Since when, and how much was read.
    spent: Option<(Instant, u64)>,
}

impl Hashes {
    pub fn of(&mut self, path: &Path) -> Option<String> {
        let f = sys::open_log(path, true).ok()?;
        let m = sys::meta(&f).ok()?;
        if !m.is_file || m.len > MAX {
            return None;
        }
        let key = (m.id, m.len, m.changed, m.touched);
        if self.known.len() > 8192 {
            self.known.clear();
        }
        if let Some(h) = self.known.get(&key) {
            return h.clone();
        }
        let (since, read) = self.spent.filter(|s| s.0.elapsed() < Duration::from_secs(60)).unwrap_or((Instant::now(), 0));
        if read + m.len > PER_MINUTE {
            return None;
        }
        self.spent = Some((since, read + m.len));
        let h = digest(f);
        self.known.insert(key, h.clone());
        h
    }
}

pub fn digest(f: std::fs::File) -> Option<String> {
    let (mut h, mut b, mut r) = (Sha256::new(), vec![0; 128 * 1024], f.take(MAX));
    loop {
        crate::status::alive();
        match r.read(&mut b) {
            Ok(0) => return Some(hex::encode(h.finalize())),
            Ok(n) => h.update(&b[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}
