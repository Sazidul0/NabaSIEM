//! How everything that watches the machine hands its findings to the collector.
use crate::batch::SELF;
use crate::sys;
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

pub type Done = Box<dyn FnOnce() + Send>;

pub struct Item {
    /// Where the lines come from, as the server will show it.
    pub path: String,
    pub lines: Vec<String>,
    /// Windows event log: its name, and the place after these lines.
    pub place: Option<(String, String)>,
    /// Runs once the lines are safely on disk. Watchers that compare with an
    /// earlier picture save the new picture here, so a crash repeats a finding
    /// and never drops one.
    pub done: Option<Done>,
}

#[derive(Clone)]
pub struct Feed {
    tx: SyncSender<Item>,
}

impl Feed {
    pub fn new(room: usize) -> (Self, std::sync::mpsc::Receiver<Item>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(room);
        (Self { tx }, rx)
    }
    /// Waits while the collector is busy. False when the agent is stopping.
    pub fn send(&self, mut item: Item, stop: &AtomicBool) -> bool {
        loop {
            match self.tx.try_send(item) {
                Ok(()) => return true,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    if stop.load(Ordering::Relaxed) {
                        return false;
                    }
                    item = back;
                    // The collector is what waits, and it has a pulse of its own.
                    crate::status::alive();
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
    pub fn events(&self, lines: Vec<String>, done: Option<Done>, stop: &AtomicBool) -> bool {
        if lines.is_empty() && done.is_none() {
            return true;
        }
        self.send(Item { path: SELF.into(), lines, place: None, done }, stop)
    }
}

/// Something seen on this machine. The names follow public Sigma rules.
pub struct Event(Map<String, Value>);

impl Event {
    pub fn new(kind: &str, ms: i64) -> Self {
        let mut m = Map::new();
        m.insert("nabasiem_event".into(), kind.into());
        m.insert("os".into(), std::env::consts::OS.into());
        m.insert("Time".into(), sys::utc(ms.max(0) as u64 * 1000).into());
        Self(m)
    }
    /// Leaves out what is empty or unknown.
    pub fn with(mut self, name: &str, v: impl Into<Value>) -> Self {
        let v = v.into();
        if !v.is_null() && v.as_str() != Some("") {
            self.0.insert(name.into(), v);
        }
        self
    }
    pub fn line(self) -> String {
        Value::Object(self.0).to_string()
    }
}

/// Shortens text to at most `max` bytes, at a character boundary.
pub fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}
