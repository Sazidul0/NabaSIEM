//! Who is calling. Runs before anything else in a request is read.
use crate::model::sha256_hex;
use crate::store::Identity;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A revoked token stops working within this time.
const CACHE: Duration = Duration::from_secs(10);
const WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILURES: u32 = 10;
const MAX_TRACKED: usize = 10_000;
/// Limits audit entries for failed sign-ins, so a flood cannot fill the log.
const MAX_REPORTS: u32 = 10;
/// The same for each person, for refusals and opened evidence.
const MAX_NOTES: u32 = 30;

#[derive(Default)]
pub struct Auth {
    known: Mutex<HashMap<String, (Identity, Instant)>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    reports: Mutex<Option<(u32, Instant)>>,
    /// Entries in the audit log about what one person tried or looked at.
    notes: Mutex<HashMap<String, (u32, Instant)>>,
}

pub fn hash(token: &str) -> String {
    sha256_hex(&[token])
}

impl Auth {
    pub fn cached(&self, hash: &str) -> Option<Identity> {
        self.cached_for(hash, CACHE)
    }
    /// For a copy of the database, which may itself be some seconds behind.
    pub fn cached_shortly(&self, hash: &str) -> Option<Identity> {
        self.cached_for(hash, CACHE / 2)
    }
    fn cached_for(&self, hash: &str, long: Duration) -> Option<Identity> {
        let m = self.known.lock().unwrap();
        let (who, at) = m.get(hash)?;
        (at.elapsed() < long && who.expires > crate::model::now_ms()).then(|| who.clone())
    }

    pub fn remember(&self, hash: &str, who: &Identity) {
        let mut m = self.known.lock().unwrap();
        if m.len() >= MAX_TRACKED {
            m.retain(|_, v| v.1.elapsed() < CACHE);
        }
        if m.len() < MAX_TRACKED {
            m.insert(hash.into(), (who.clone(), Instant::now()));
        }
    }

    /// After signing out, at once.
    pub fn forget(&self, hash: &str) {
        self.known.lock().unwrap_or_else(|p| p.into_inner()).remove(hash);
    }

    /// Counts a failed sign-in from this address. Valid tokens are never refused
    /// because of someone else's failures: senders often share an address, and an
    /// attacker behind it could otherwise silence their logs.
    pub fn failed(&self, ip: IpAddr) -> Failure {
        let n = {
            let mut m = self.failures.lock().unwrap();
            if m.len() >= MAX_TRACKED {
                m.retain(|_, v| v.1.elapsed() < WINDOW);
            }
            if m.len() >= MAX_TRACKED && !m.contains_key(&ip) {
                return Failure { report: false, slow_down: true, many: false };
            }
            let e = m.entry(ip).or_insert((0, Instant::now()));
            if e.1.elapsed() >= WINDOW {
                *e = (0, Instant::now());
            }
            e.0 = e.0.saturating_add(1);
            e.0
        };
        let notable = n == 1 || n == MAX_FAILURES;
        let mut r = self.reports.lock().unwrap();
        let (sent, at) = r.filter(|(_, at)| at.elapsed() < WINDOW).unwrap_or((0, Instant::now()));
        let report = notable && sent < MAX_REPORTS;
        *r = Some((sent + report as u32, at));
        Failure { report, slow_down: n > MAX_FAILURES, many: n == MAX_FAILURES }
    }

    /// Whether one more entry about this person goes into the audit log. `Some(true)` = the
    /// last one for now.
    pub fn note(&self, who: &Identity) -> Option<bool> {
        let mut m = self.notes.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() >= MAX_TRACKED {
            m.retain(|_, v| v.1.elapsed() < WINDOW);
        }
        let e = m.entry(format!("{}\0{}", who.tenant, who.name)).or_insert((0, Instant::now()));
        if e.1.elapsed() >= WINDOW {
            *e = (0, Instant::now());
        }
        e.0 = e.0.saturating_add(1);
        (e.0 <= MAX_NOTES).then_some(e.0 == MAX_NOTES)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Worth an audit entry. A flood gets only a few.
    pub report: bool,
    pub slow_down: bool,
    /// Often enough within a minute that somebody should hear of it. Said once.
    pub many: bool,
}

/// A network such as 10.0.0.0/8, or one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net(IpAddr, u8);

impl Net {
    pub fn parse(s: &str) -> Option<Self> {
        let (a, bits) = s.trim().split_once('/').map_or((s.trim(), None), |(a, b)| (a, Some(b)));
        let ip: IpAddr = a.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.map_or(Some(max), |b| b.parse().ok())?;
        (bits <= max).then_some(Self(ip, bits))
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.0, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => self.1 == 0 || (u32::from(n) ^ u32::from(i)) >> (32 - self.1 as u32) == 0,
            (IpAddr::V6(n), IpAddr::V6(i)) => self.1 == 0 || (u128::from(n) ^ u128::from(i)) >> (128 - self.1 as u32) == 0,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        let n = |s| Net::parse(s).unwrap();
        let ip = |s: &str| s.parse().unwrap();
        assert!(n("10.0.0.0/8").contains(ip("10.255.1.1")) && !n("10.0.0.0/8").contains(ip("11.0.0.1")));
        assert!(n("192.0.2.7").contains(ip("::ffff:192.0.2.7")) && !n("192.0.2.7").contains(ip("192.0.2.8")));
        assert!(n("fd00::/8").contains(ip("fd12::1")) && !n("fd00::/8").contains(ip("10.0.0.1")));
        assert!(n("0.0.0.0/0").contains(ip("8.8.8.8")));
        for bad in ["", "10.0.0.0/33", "x/8", "10.0.0.0/-1", "10.0.0"] {
            assert!(Net::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_flood_of_failures_is_noticed_but_does_not_fill_the_log() {
        let (a, x, y) = (Auth::default(), "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let all: Vec<Failure> = (0..50).map(|_| a.failed(x)).collect();
        assert_eq!(all.iter().filter(|f| f.report).count(), 2);
        assert!(!all[0].slow_down && all[49].slow_down && !a.failed(y).slow_down);
        let flood = (0..5000u32).filter(|i| a.failed(IpAddr::V4((0x0a000000 + i).into())).report).count();
        assert!(flood < 10, "{flood}");
        assert_eq!(all.iter().filter(|f| f.many).count(), 1);
        let who = Identity { tenant: "t".into(), name: "ana".into(), role: crate::store::Role::Analyst, expires: 0 };
        let notes: Vec<_> = (0..100).map(|_| a.note(&who)).collect();
        assert_eq!((notes.iter().flatten().count(), notes[29], notes[30]), (30, Some(true), None));
    }
}
