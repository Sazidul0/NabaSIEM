//! Decides quickly whether a block of lines can contain a word. This makes every
//! word in every log searchable for about one byte per distinct word and block,
//! where a full index would be larger than the logs themselves.
//!
//! The filter may say "maybe" for a word that is absent, never "no" for one that
//! is present. That holds because storing and searching cut text the same way.
use crate::model::Event;
use serde_json::Value;
use std::collections::HashSet;

const PROBES: u64 = 5;
/// Past this many words the filter would be larger than it is useful. An empty
/// filter means "always look".
const MAX_WORDS: usize = 200_000;

pub fn hash(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
    }
    // The last bytes need mixing, or similar words land close together.
    h ^= h >> 32;
    h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ (h >> 29)
}

fn joins(c: char) -> bool {
    c == '.' || c == '-'
}
pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Cuts text into words. Runs joined by dots or dashes, such as addresses, host
/// and file names, also count as a whole.
pub fn words(text: &str, f: &mut dyn FnMut(&str)) {
    for run in text.split(|c: char| !in_word(c) && !joins(c)) {
        let run = run.trim_matches(joins);
        if run.is_empty() {
            continue;
        }
        if run.contains(joins) {
            f(run);
        }
        run.split(joins).filter(|w| !w.is_empty()).for_each(&mut *f);
    }
}

#[derive(Default)]
pub struct Builder {
    seen: HashSet<u64>,
    lower: String,
}

impl Builder {
    pub fn text(&mut self, s: &str) {
        self.lower.clear();
        if s.is_ascii() {
            self.lower.push_str(s);
            self.lower.make_ascii_lowercase();
        } else {
            self.lower = s.to_lowercase();
        }
        let seen = &mut self.seen;
        words(&self.lower, &mut |w| {
            seen.insert(hash(w));
        });
    }
    fn value(&mut self, v: &Value) {
        match v {
            Value::String(s) => self.text(s),
            Value::Number(n) => self.text(&n.to_string()),
            Value::Bool(b) => self.text(if *b { "true" } else { "false" }),
            Value::Array(a) => a.iter().for_each(|v| self.value(v)),
            Value::Object(m) => m.values().for_each(|v| self.value(v)),
            Value::Null => {}
        }
    }
    pub fn senders(&mut self, all: &crate::store::Senders) {
        all.names().for_each(|n| self.text(n));
    }
    /// Adds everything a search may look at. Must cover what `search` compares.
    pub fn event(&mut self, e: &Event) {
        e.fields.values().for_each(|v| self.value(v));
        self.text(&e.source);
        for t in [&e.product, &e.service, &e.category, &e.activity, &e.outcome, &e.host, &e.user, &e.src_ip, &e.dst_ip, &e.process, &e.cmdline, &e.domain, &e.hash, &e.message]
            .into_iter()
            .flatten()
        {
            self.text(t);
        }
        if let Some(f) = &e.finding {
            self.text(&f.title);
        }
        if let Some(o) = &e.origin {
            self.text(&o.host);
            self.text(&o.path);
        }
    }

    pub fn finish(self) -> Vec<u8> {
        if self.seen.len() > MAX_WORDS {
            return vec![];
        }
        let mut bits = vec![0u8; self.seen.len().max(8)];
        let n = bits.len() as u64 * 8;
        for h in self.seen {
            for at in places(h, n) {
                bits[(at / 8) as usize] |= 1 << (at % 8);
            }
        }
        bits
    }
}

fn places(h: u64, n: u64) -> impl Iterator<Item = u64> {
    let step = (h >> 33) | 1;
    (0..PROBES).map(move |i| h.wrapping_add(i.wrapping_mul(step)) % n)
}

/// False only when the block surely lacks the word.
pub fn may_contain(filter: &[u8], word: u64) -> bool {
    let n = filter.len() as u64 * 8;
    n == 0 || places(word, n).all(|at| filter[(at / 8) as usize] & (1 << (at % 8)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_keep_addresses_and_names_whole() {
        let mut out = vec![];
        words("from 10.0.0.5: C:\\win-dir\\a_b.exe.", &mut |w| out.push(w.to_string()));
        assert_eq!(out, ["from", "10.0.0.5", "10", "0", "0", "5", "C", "win-dir", "win", "dir", "a_b.exe", "a_b", "exe"]);
    }

    #[test]
    fn nothing_present_is_ever_missed_and_little_is_guessed() {
        let mut b = Builder::default();
        (0..5000).for_each(|i| b.text(&format!("Word{i} 10.1.{}.{}", i / 250, i % 250)));
        let f = b.finish();
        assert!((0..5000).all(|i| may_contain(&f, hash(&format!("word{i}"))) && may_contain(&f, hash(&format!("10.1.{}.{}", i / 250, i % 250)))));
        let wrong = (0..20_000).filter(|i| may_contain(&f, hash(&format!("absent{i}")))).count();
        assert!(wrong < 800, "{wrong} of 20000 absent words passed");
        assert!(may_contain(&[], hash("anything")));
    }
}
