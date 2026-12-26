//! Finds the server again when it moved to a new address while this machine is cut off.
//! Without this, the order to connect the machine again could never arrive.
//!
//! A cut off machine has no name server, so for a few seconds the wall gets a hole:
//! first for one question to one name server that the machine is set up to use, from one
//! port that the agent holds, then for the agent's own connection to an address from the
//! answer. Whoever answers falsely wins nothing: the new address counts only after the
//! server there showed the certificate that the agent trusts anyway, and until then not
//! even the token is sent. So only a server with https is looked for, and only by its name.
use super::{host, Hole, Respond, State, Wall};
use crate::send::{Beat, Client};
use crate::status::say;
use crate::sys;
use anyhow::{Context, Result};
use serde_json::json;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Not heard for so long, the server may have moved.
const LOST: Duration = Duration::from_secs(600);
const MOST_WAIT: Duration = Duration::from_secs(3600);
/// All of one search. No order is carried out meanwhile.
const TIME: Duration = Duration::from_secs(60);
const ANSWER: Duration = Duration::from_secs(3);

pub struct Search {
    next: Instant,
    wait: Duration,
}
impl Search {
    pub fn new(reached: bool) -> Self {
        Self { next: Instant::now() + if reached { LOST } else { Duration::ZERO }, wait: LOST }
    }
    pub fn heard(&mut self) {
        *self = Self::new(true);
    }
    pub fn look(&mut self, r: &mut Respond) {
        if Instant::now() < self.next || r.wall().alone.is_none() {
            return;
        }
        match r.find_server() {
            Ok(true) => self.heard(),
            other => {
                if let Err(e) = other {
                    say(&format!("Looking for the server at a new address failed: {e:#}"));
                }
                self.next = Instant::now() + self.wait;
                self.wait = (self.wait * 2).min(MOST_WAIT);
            }
        }
    }
}

/// The name servers that this machine is set up to use, and the endings it adds to short
/// names. What runs on this machine and asks for others cannot ask anybody now.
fn name_servers() -> (Vec<IpAddr>, Vec<String>) {
    let (mut servers, mut ends) = (Vec::new(), Vec::new());
    for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf"] {
        for l in sys::read_text(f, 64 << 10).lines() {
            let mut w = l.split_whitespace();
            match w.next() {
                Some("nameserver") => servers.extend(w.next().and_then(|a| a.parse::<IpAddr>().ok()).filter(|a| !a.is_loopback() && !a.is_unspecified() && !servers.contains(a))),
                Some("search" | "domain") => ends.extend(w.map(|e| e.trim_matches('.').to_string()).filter(|e| !e.is_empty())),
                _ => {}
            }
        }
        if !servers.is_empty() {
            break;
        }
    }
    servers.truncate(3);
    ends.dedup();
    ends.truncate(3);
    (servers, ends)
}

/// What this machine itself has written down about a name.
fn in_hosts(text: &str, name: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|l| l.split('#').next()?.split_once(char::is_whitespace)).filter(|(_, names)| names.split_whitespace().any(|n| n.eq_ignore_ascii_case(name))).filter_map(|(a, _)| a.parse().ok()).collect()
}

/// Asks for the addresses of a name. 1 = version 4, 28 = version 6.
fn question(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for part in name.trim_end_matches('.').split('.') {
        q.push(u8::try_from(part.len()).ok().filter(|n| (1..=63).contains(n))?);
        q.extend(part.bytes());
    }
    q.push(0);
    q.extend([(kind >> 8) as u8, kind as u8, 0, 1]);
    (name.len() <= 253).then_some(q)
}
/// The addresses in an answer to that question. None if it is not one.
fn answer(id: u16, b: &[u8]) -> Option<Vec<IpAddr>> {
    let two = |at: usize| Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]));
    if two(0)? != id || b.get(2)? & 0x80 == 0 {
        return None;
    }
    // Names are a row of parts, or a place further up where the rest stands.
    let after_name = |mut at: usize| loop {
        match *b.get(at)? {
            0 => return Some(at + 1),
            n if n >= 0xc0 => return Some(at + 2),
            n => at += 1 + n as usize,
        }
    };
    let mut at = 12;
    for _ in 0..two(4)?.min(4) {
        at = after_name(at)? + 4;
    }
    let mut found = Vec::new();
    for _ in 0..two(6)?.min(50) {
        at = after_name(at)?;
        let (kind, len) = (two(at)?, two(at + 8)? as usize);
        let data = b.get(at + 10..at + 10 + len)?;
        match (kind, len) {
            (1, 4) => found.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (28, 16) => found.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?).to_canonical()),
            _ => {}
        }
        at += 10 + len;
    }
    Some(found)
}

impl Respond<'_> {
    /// Does something while the wall has a hole, and closes it whatever happens. If the agent
    /// ends in between, the next one makes the rules anew before anything else.
    fn through<T>(&mut self, hole: Hole, f: impl FnOnce(&Self) -> T) -> Result<T> {
        host::set_wall(&Wall { hole: Some(hole), ..self.wall() }).context("letting the agent through its own rules")?;
        let r = f(self);
        self.renew_wall();
        Ok(r)
    }
    /// Makes the rules anew, although they look untouched. What fails here is tried again soon.
    fn renew_wall(&self) {
        if let Err(e) = host::set_wall(&self.wall()) {
            self.status.set("wall", format!("The rules that cut this machine off could not be made anew: {e:#}"));
        }
    }

    fn ask(&mut self, server: IpAddr, name: &str) -> Result<Vec<IpAddr>> {
        let s = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
        let at = SocketAddr::new(server, 53);
        s.connect(at)?;
        self.through(Hole::Ask(at, s.local_addr()?.port()), |_| {
            let mut ids = [0; 4];
            getrandom::fill(&mut ids).map_err(std::io::Error::other)?;
            let ids = [u16::from_be_bytes([ids[0], ids[1]]), u16::from_be_bytes([ids[2], ids[3]])];
            for (id, kind) in ids.into_iter().zip([1, 28]) {
                s.send(&question(id, name, kind).context("the name of the server is not a usable one")?)?;
            }
            let (until, mut open, mut found, mut b) = (Instant::now() + ANSWER, ids.to_vec(), Vec::new(), [0; 4096]);
            while !open.is_empty() {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                s.set_read_timeout(Some(left))?;
                let Ok(n) = s.recv(&mut b) else { break };
                if let Some((i, a)) = open.iter().enumerate().find_map(|(i, id)| Some((i, answer(*id, &b[..n])?))) {
                    open.remove(i);
                    found.extend(a);
                }
            }
            Ok(found)
        })?
    }

    /// True when the server was found at a new address, which is open from now on.
    pub(super) fn find_server(&mut self) -> Result<bool> {
        let url: ureq::http::Uri = self.cfg.server.parse()?;
        let (Some(name), port) = (url.host(), url.port_u16().unwrap_or(443)) else { return Ok(false) };
        if url.scheme_str() != Some("https") || name.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
            return Ok(false);
        }
        let (servers, ends) = name_servers();
        let names = if name.contains('.') { vec![name.to_string()] } else { ends.iter().map(|e| format!("{name}.{e}")).chain([name.to_string()]).collect() };
        let (until, known) = (Instant::now() + TIME, self.client.addresses());
        say("The server does not answer, and this machine is cut off. Asking whether the server has a new address");
        let own = std::iter::once((None, &names[0])).filter(|_| !in_hosts(&sys::read_text("/etc/hosts", 8 << 20), name).is_empty());
        for (server, asked) in own.chain(servers.iter().flat_map(|s| names.iter().map(move |n| (Some(*s), n)))) {
            if Instant::now() > until {
                break;
            }
            let said = match server {
                Some(s) => self.ask(s, asked).unwrap_or_else(|e| {
                    say(&format!("The name server {s} could not be asked: {e:#}"));
                    Vec::new()
                }),
                None => in_hosts(&sys::read_text("/etc/hosts", 8 << 20), name),
            };
            let said: Vec<SocketAddr> = said.into_iter().take(4).map(|a| SocketAddr::new(a, port)).collect();
            for a in said.iter().filter(|a| !known.contains(a) && !a.ip().is_loopback() && !a.ip().is_unspecified() && !a.ip().is_multicast()) {
                let client = Client::only(self.cfg, *a)?;
                let r = self.through(Hole::Try(*a), |r| client.beat(&Beat { host: &r.cfg.host, version: env!("CARGO_PKG_VERSION"), now: sys::now_ms(), probe: true, ..Default::default() })).unwrap_or_else(|e| Err(format!("{e:#}")));
                match r {
                    Err(e) => say(&format!("{a} was named as the address of the server, but did not prove it: {e}")),
                    Ok(_) => {
                        self.client.moved(*a, &said);
                        let now = json!(self.client.addresses());
                        for e in self.book.values_mut().filter(|e| e.is("isolate_host") && matches!(e.state, State::Started | State::Done)) {
                            e.undo["server"] = now.clone();
                        }
                        self.keep_book();
                        self.renew_wall();
                        say(&format!("The server has a new address, {a}, and proved it with its certificate. The way there is open now"));
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_name_servers_are_read_with_care() {
        let q = question(7, "siem.example.org", 1).unwrap();
        assert_eq!(q[12..], *b"\x04siem\x07example\x03org\x00\x00\x01\x00\x01");
        assert!(question(7, "a..b", 1).is_none() && question(7, &"a".repeat(64), 1).is_none() && question(7, "", 1).is_none());
        let mut a = q.clone();
        (a[2], a[7]) = (0x81, 3);
        // Another name first, as when a service lies at a provider.
        a.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x04\x01x\xc0\x11");
        a.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x07");
        a.extend(b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07");
        let want: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        assert_eq!(answer(7, &a), Some(want));
        assert!(answer(8, &a).is_none() && answer(7, &q).is_none(), "of another question, and a question itself");
        // Cut off anywhere, and with every byte wrong once.
        for n in 0..a.len() {
            let _ = answer(7, &a[..n]);
            for v in [0, 0x3f, 0xc0, 0xff] {
                let mut b = a.clone();
                b[n] = v;
                let _ = answer(7, &b);
            }
        }
    }
}
