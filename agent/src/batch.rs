use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// Longest line the server keeps.
pub const MAX_LINE: usize = 256 * 1024;
const MAX_BYTES: usize = 2 << 20;
const MAX_LINES: usize = 20_000;
const MAX_WAIT: Duration = Duration::from_secs(1);
/// Path shown for events the agent reports about itself.
pub const SELF: &str = "nabasiem-agent";

#[derive(Serialize, Deserialize)]
pub struct Group {
    pub path: String,
    pub lines: Vec<String>,
}
#[derive(Serialize, Deserialize)]
pub struct Body {
    pub host: String,
    pub utc_offset: i32,
    pub groups: Vec<Group>,
}
impl Body {
    pub fn pack(&self) -> Result<Vec<u8>> {
        Ok(zstd::bulk::compress(&serde_json::to_vec(self)?, 3)?)
    }
    pub fn unpack(data: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(&zstd::stream::decode_all(data)?)?)
    }
    pub fn lines(&self) -> usize {
        self.groups.iter().map(|g| g.lines.len()).sum()
    }
    /// Two halves in the same order, or None for a single line.
    pub fn split(self) -> Option<(Self, Self)> {
        let n = self.lines();
        if n < 2 {
            return None;
        }
        let (mut a, mut b, mut left) = (vec![], vec![], n / 2);
        for mut g in self.groups {
            let second = g.lines.split_off(g.lines.len().min(left));
            left -= g.lines.len();
            if !second.is_empty() {
                b.push(Group { path: g.path.clone(), lines: second });
            }
            if !g.lines.is_empty() {
                a.push(g);
            }
        }
        let half = |groups| Self { host: self.host.clone(), utc_offset: self.utc_offset, groups };
        Some((half(a), half(b)))
    }
}

/// Lines collected but not yet saved.
#[derive(Default)]
pub struct Batch {
    groups: Vec<Group>,
    lines: usize,
    bytes: usize,
    since: Option<Instant>,
    pub clipped: u64,
}

impl Batch {
    /// Takes a raw line. Zero bytes go: they come from holes in a file, or from
    /// UTF-16, where dropping them leaves plain readable text.
    pub fn add(&mut self, path: &str, line: &[u8]) {
        let line = if line.len() > MAX_LINE {
            self.clipped += 1;
            &line[..MAX_LINE]
        } else {
            line
        };
        let mut s = String::from_utf8_lossy(line).into_owned();
        if s.contains('\0') {
            s.retain(|c| c != '\0');
        }
        s.truncate(s.trim_end().len());
        if s.trim_start().is_empty() {
            return;
        }
        self.lines += 1;
        self.bytes += s.len();
        self.since.get_or_insert_with(Instant::now);
        match self.groups.last_mut() {
            Some(g) if g.path == path => g.lines.push(s),
            _ => self.groups.push(Group { path: path.into(), lines: vec![s] }),
        }
    }

    /// An event about the agent's own surroundings, for the server's rules to judge.
    pub fn note(&mut self, kind: &str, path: &str, message: String) {
        let v = serde_json::json!({"nabasiem_agent": kind, "path": path, "message": message});
        self.add(SELF, v.to_string().as_bytes());
    }

    pub fn is_empty(&self) -> bool {
        self.lines == 0
    }
    pub fn full(&self) -> bool {
        self.lines >= MAX_LINES || self.bytes >= MAX_BYTES
    }
    pub fn due(&self) -> bool {
        self.full() || self.since.is_some_and(|t| t.elapsed() >= MAX_WAIT)
    }
    pub fn body(&mut self, host: &str, utc_offset: i32) -> (Body, usize) {
        let groups = std::mem::take(&mut self.groups);
        let lines = self.lines;
        (self.lines, self.bytes, self.since) = (0, 0, None);
        (Body { host: host.into(), utc_offset, groups }, lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting_keeps_every_line_in_order() {
        let mut b = Batch::default();
        for i in 0..7 {
            b.add(if i < 3 { "a" } else { "b" }, format!("l{i}").as_bytes());
        }
        fn flat(b: Body, out: &mut Vec<String>) {
            if b.lines() == 1 {
                return out.extend(b.groups.into_iter().flat_map(|g| g.lines.into_iter().map(move |l| format!("{}:{l}", g.path))));
            }
            let (x, y) = b.split().unwrap();
            flat(x, out);
            flat(y, out);
        }
        let mut out = vec![];
        flat(b.body("h", 0).0, &mut out);
        assert_eq!(out, ["a:l0", "a:l1", "a:l2", "b:l3", "b:l4", "b:l5", "b:l6"]);
    }

    #[test]
    fn odd_bytes_become_readable_text() {
        let mut b = Batch::default();
        b.add("p", b"\0\0\0after a hole\r");
        b.add("p", &"héllo\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        b.add("p", b"bad \xff byte");
        b.add("p", b"  \0 ");
        let lines = b.body("h", 0).0.groups.remove(0).lines;
        assert_eq!(lines, ["after a hole", "h\u{fffd}llo", "bad \u{fffd} byte"]);
    }
}
