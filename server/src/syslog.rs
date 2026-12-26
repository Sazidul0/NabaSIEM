//! Receives syslog. It has no sign-in, so senders are limited by network. UDP
//! addresses can be forged; use TLS or an agent across networks you do not control.
use crate::auth::Net;
use crate::config::{Config, Tls};
use crate::model::now_ms;
use crate::parse::{plain, without_zone, wrap};
use crate::wal::{AppendError, Batch, Wal};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{server::WebPkiClientVerifier, RootCertStore, ServerConfig};

const MAX_LINE: u64 = 256 * 1024;
/// Text of one batch. Written as JSON it can grow sixfold, and the log takes 32 MB at once.
const MAX_BATCH: usize = 4 << 20;
/// Kilobytes that may wait in memory, however long the lines are. TCP and UDP have this
/// much each, because TCP can wait and would otherwise leave nothing to UDP.
const ROOM: usize = 16 << 10;
/// Of that, what one address may take up over TCP.
const ROOM_EACH: usize = ROOM / 4;
/// Connections in all.
const MOST: usize = 512;
/// A connection may be silent for as long as it likes, until someone else needs its place.
const IDLE: Duration = Duration::from_secs(60);
/// Connections of one sender. Nobody signs in here, so one of them must not use up all.
const EACH: usize = 32;
/// Time to agree on the encryption.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Who sent a line, the line, and its share of the room. The share is given back once the
/// line is on disk.
type Line = (IpAddr, String, [Option<OwnedSemaphorePermit>; 2]);
fn share(l: &str) -> u32 {
    (l.len() / 1024 + 1) as u32
}

struct Open {
    ip: IpAddr,
    /// When its last line came, in milliseconds since this program started to listen.
    last: Arc<AtomicU64>,
    task: AbortHandle,
}
#[derive(Default)]
struct Opens {
    all: HashMap<u64, Open>,
    /// Room of each address that has a connection.
    rooms: HashMap<IpAddr, Arc<Semaphore>>,
    count: u64,
}
impl Opens {
    /// Makes room for one more connection from this address. A device that lost power leaves
    /// its connection behind, and those must not use up all places for ever.
    fn place(&mut self, ip: IpAddr, now: u64) -> bool {
        let of_it = self.all.values().filter(|o| o.ip == ip).count();
        if of_it < EACH && self.all.len() < MOST {
            return true;
        }
        let idle = |o: &Open| now.saturating_sub(o.last.load(Ordering::Relaxed));
        let oldest = self.all.iter().filter(|(_, o)| of_it < EACH || o.ip == ip).max_by_key(|(_, o)| idle(o)).map(|(n, o)| (*n, idle(o)));
        match oldest {
            Some((n, ms)) if ms > IDLE.as_millis() as u64 => {
                self.close(n);
                true
            }
            _ => false,
        }
    }
    fn close(&mut self, n: u64) {
        if let Some(o) = self.all.remove(&n) {
            o.task.abort();
            if !self.all.values().any(|x| x.ip == o.ip) {
                self.rooms.remove(&o.ip);
            }
        }
    }
}

/// How an address that sends syslog appears as the origin of an event.
fn sender(ip: IpAddr) -> String {
    format!("syslog from {}", ip.to_canonical())
}

/// As many lines as fit into one batch. What did not fit any more stays in `next`.
async fn gather(rx: &mut Receiver<Line>, next: &mut Option<Line>) -> Option<Vec<Line>> {
    let mut at = match next.take() {
        Some(l) => Some(l),
        None => Some(rx.recv().await?),
    };
    let (mut all, mut size) = (Vec::new(), 0);
    while let Some(l) = at {
        size += l.1.len();
        if size > MAX_BATCH && !all.is_empty() {
            *next = Some(l);
            break;
        }
        all.push(l);
        at = if all.len() < 2_000 { rx.try_recv().ok() } else { None };
    }
    Some(all)
}

/// Reads one message. Senders separate messages with a line end, or put the length
/// in front of each ("83 <34>1 ..."), and nothing announces which (RFC 6587).
async fn message<R: AsyncBufRead + Unpin>(r: &mut R, out: &mut Vec<u8>) -> io::Result<usize> {
    out.clear();
    let mut used = 0;
    while out.len() < 7 {
        match r.fill_buf().await?.first().copied() {
            Some(b) if b.is_ascii_digit() => out.push(b),
            Some(b' ') if !out.is_empty() => {
                r.consume(1);
                used += 1;
                if r.fill_buf().await?.first() != Some(&b'<') {
                    out.push(b' ');
                    break;
                }
                let n: u64 = std::str::from_utf8(out).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                out.clear();
                used += (&mut *r).take(n.min(MAX_LINE)).read_to_end(out).await?;
                // The next message starts after the full length, so drop the rest.
                tokio::io::copy(&mut (&mut *r).take(n.saturating_sub(MAX_LINE)), &mut tokio::io::sink()).await?;
                return Ok(used);
            }
            _ => break,
        }
        r.consume(1);
        used += 1;
    }
    Ok(used + (&mut *r).take(MAX_LINE).read_until(b'\n', out).await?)
}

/// Certificates for syslog over TLS. New files are taken in without a restart.
struct Secure {
    live: RwLock<Arc<ServerConfig>>,
    files: Tls,
    client_ca: Option<PathBuf>,
}
fn certificates(f: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let all: Vec<_> = CertificateDer::pem_file_iter(f).and_then(Iterator::collect).with_context(|| format!("reading the certificates in {}", f.display()))?;
    anyhow::ensure!(!all.is_empty(), "{} holds no certificate in PEM format", f.display());
    Ok(all)
}
fn server_config(t: &Tls, client_ca: Option<&Path>) -> Result<Arc<ServerConfig>> {
    let key = PrivateKeyDer::from_pem_file(&t.key).with_context(|| format!("reading the key in {}", t.key.display()))?;
    let how = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let b = ServerConfig::builder_with_provider(how.clone()).with_safe_default_protocol_versions()?;
    let b = match client_ca {
        None => b.with_no_client_auth(),
        Some(f) => {
            let mut roots = RootCertStore::empty();
            for c in certificates(f)? {
                roots.add(c)?;
            }
            b.with_client_cert_verifier(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), how).build().context("the certificates of the senders")?)
        }
    };
    Ok(Arc::new(b.with_single_cert(certificates(&t.cert)?, key).context("the certificate and the key do not fit together")?))
}
impl Secure {
    fn open(files: Tls, client_ca: Option<PathBuf>) -> Result<Arc<Self>> {
        let me = Arc::new(Self { live: RwLock::new(server_config(&files, client_ca.as_deref())?), files, client_ca });
        let own = me.clone();
        tokio::spawn(async move {
            let mut seen = own.stamp();
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = own.stamp();
                if now == seen {
                    continue;
                }
                match server_config(&own.files, own.client_ca.as_deref()) {
                    Ok(c) => {
                        *own.live.write().unwrap_or_else(|p| p.into_inner()) = c;
                        seen = now;
                    }
                    Err(e) => eprintln!("new certificates for syslog cannot be used, the old ones stay: {e:#}"),
                }
            }
        });
        Ok(me)
    }
    fn stamp(&self) -> Vec<Option<SystemTime>> {
        [Some(&self.files.cert), Some(&self.files.key), self.client_ca.as_ref()].into_iter().map(|f| std::fs::metadata(f?).and_then(|m| m.modified()).ok()).collect()
    }
    fn acceptor(&self) -> TlsAcceptor {
        self.live.read().unwrap_or_else(|p| p.into_inner()).clone().into()
    }
}

/// What all connections share.
#[derive(Clone)]
struct Shared {
    tx: Sender<Line>,
    room: Arc<Semaphore>,
    opens: Arc<Mutex<Opens>>,
    left: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    began: Instant,
}

/// Where it listens.
pub struct Listening {
    /// TCP and UDP.
    pub plain: Option<SocketAddr>,
    pub tls: Option<SocketAddr>,
}

pub async fn listen(cfg: &Config, log: Wal) -> Result<Listening> {
    // Every line has a share of at least one, so neither side can fill this up alone.
    let (tx, rx) = tokio::sync::mpsc::channel::<Line>(2 * ROOM);
    let (quota, tenant) = (log.quota.clone(), cfg.syslog_tenant.clone());
    // Nobody signs in here, so each address counts as a sender.
    let left = move |ip: IpAddr| quota.left(&tenant, &sender(ip), now_ms());
    let all = Shared { tx, room: Arc::new(Semaphore::new(ROOM)), opens: Default::default(), left: Arc::new(left), began: Instant::now() };
    let mut nets = cfg.syslog_nets()?;
    let named = !nets.is_empty();
    if !named {
        nets = ["127.0.0.0/8", "::1"].iter().filter_map(|n| Net::parse(n)).collect();
    }
    let nets = Arc::new(nets);
    let mut out = Listening { plain: None, tls: None };
    if !cfg.syslog_listen.is_empty() {
        let tcp = TcpListener::bind(&cfg.syslog_listen).await.with_context(|| format!("syslog on {}", cfg.syslog_listen))?;
        let addr = tcp.local_addr()?;
        let udp = tokio::net::UdpSocket::bind(addr).await.with_context(|| format!("syslog on {addr}"))?;
        tokio::spawn(packets(udp, nets.clone(), all.clone()));
        tokio::spawn(connections(tcp, nets.clone(), None, all.clone()));
        out.plain = Some(addr);
    }
    if let Some(s) = cfg.syslog_tls.as_ref().filter(|s| !s.listen.is_empty()) {
        let tls = cfg.tls.clone().context("'syslog_tls' uses the certificate from 'tls', which is missing")?;
        let tcp = TcpListener::bind(&s.listen).await.with_context(|| format!("syslog on {}", s.listen))?;
        out.tls = Some(tcp.local_addr()?);
        // Whoever shows a certificate of ours needs no known address.
        let from = if named || s.client_ca.is_none() { nets } else { Arc::new(["0.0.0.0/0", "::/0"].iter().filter_map(|n| Net::parse(n)).collect()) };
        tokio::spawn(connections(tcp, from, Some(Secure::open(tls, s.client_ca.clone())?), all));
    }
    tokio::spawn(store(rx, cfg.syslog_tenant.clone(), log));
    Ok(out)
}

async fn packets(udp: tokio::net::UdpSocket, nets: Arc<Vec<Net>>, all: Shared) {
    // A share of its own, because TCP can wait and would otherwise leave nothing to UDP.
    let free = Arc::new(Semaphore::new(ROOM));
    let mut buf = vec![0u8; 65_536];
    let (mut lost, mut refused, mut told) = (0u64, 0u64, Instant::now());
    loop {
        // An error here is about one packet, never a reason to stop listening.
        let Ok((n, from)) = udp.recv_from(&mut buf).await else { continue };
        if !nets.iter().any(|a| a.contains(from.ip())) || !(all.left)(from.ip()) {
            refused += 1;
        } else {
            let l = String::from_utf8_lossy(&buf[..n]).into_owned();
            // UDP cannot be slowed down, so a full queue means a lost line.
            let sent = free.clone().try_acquire_many_owned(share(&l)).is_ok_and(|p| all.tx.try_send((from.ip(), l, [Some(p), None])).is_ok());
            lost += !sent as u64;
        }
        if lost + refused > 0 && told.elapsed() > Duration::from_secs(10) {
            eprintln!("syslog over UDP: {lost} messages lost to a full queue, {refused} refused, because of their address or the daily limit");
            (lost, refused, told) = (0, 0, Instant::now());
        }
    }
}

async fn connections(tcp: TcpListener, nets: Arc<Vec<Net>>, secure: Option<Arc<Secure>>, all: Shared) {
    let (mut refused, mut told) = (0u64, None::<Instant>);
    // Senders whose encryption or certificate did not do, told once an hour.
    let strangers: Arc<Mutex<HashMap<IpAddr, Instant>>> = Arc::default();
    loop {
        let Ok((sock, from)) = tcp.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !nets.iter().any(|a| a.contains(from.ip())) {
            continue;
        }
        let now = || all.began.elapsed().as_millis() as u64;
        let ip = from.ip().to_canonical();
        let mut o = all.opens.lock().unwrap();
        if !o.place(ip, now()) {
            refused += 1;
            if told.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                eprintln!("syslog over TCP: {refused} connections refused, the last from {ip}. One address may have {EACH} and all together {MOST}");
                (refused, told) = (0, Some(Instant::now()));
            }
            continue;
        }
        o.count += 1;
        let (n, last) = (o.count, Arc::new(AtomicU64::new(now())));
        let own = o.rooms.entry(ip).or_insert_with(|| Arc::new(Semaphore::new(ROOM_EACH))).clone();
        let (mine, seen, secure, strangers) = (all.clone(), last.clone(), secure.clone(), strangers.clone());
        let task = tokio::spawn(async move {
            match secure {
                None => read_all(sock, ip, &mine, &own, &seen).await,
                Some(s) => match tokio::time::timeout(HANDSHAKE, s.acceptor().accept(sock)).await {
                    Ok(Ok(sock)) => read_all(sock, ip, &mine, &own, &seen).await,
                    bad => {
                        let why = match bad { Ok(Err(e)) => e.to_string(), _ => "it took too long".into() };
                        let mut m = strangers.lock().unwrap();
                        m.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
                        if m.len() < 1000 && m.insert(ip, Instant::now()).is_none() {
                            eprintln!("syslog over TLS: no encryption could be agreed on with {ip}: {}", crate::respond::clean(&why, 200));
                        }
                    }
                },
            }
            mine.opens.lock().unwrap().close(n);
        });
        o.all.insert(n, Open { ip, last, task: task.abort_handle() });
    }
}

/// Everything that one connection sends.
async fn read_all(sock: impl AsyncRead + Unpin, ip: IpAddr, all: &Shared, own: &Arc<Semaphore>, seen: &AtomicU64) {
    let mut r = BufReader::new(sock);
    let mut line = Vec::new();
    while (all.left)(ip) && matches!(message(&mut r, &mut line).await, Ok(n) if n > 0) {
        seen.store(all.began.elapsed().as_millis() as u64, Ordering::Relaxed);
        let l = String::from_utf8_lossy(&line).into_owned();
        // Waiting here slows the sender down, and nothing is lost.
        let Ok(mine) = own.clone().acquire_many_owned(share(&l)).await else { break };
        let Ok(p) = all.room.clone().acquire_many_owned(share(&l)).await else { break };
        if all.tx.send((ip, l, [Some(p), Some(mine)])).await.is_err() {
            break;
        }
    }
}

/// Puts what came in into the log, many lines at once.
/// Classic syslog does not say its time zone, and most devices write their local time. How far
/// that is from UTC shows when the lines come. This is known only after some minutes, because
/// lines that were held back look the same at first: they come at once, whatever time they give.
#[derive(Default)]
struct Zones(HashMap<(IpAddr, String), Zone>);
#[derive(Default)]
struct Zone {
    /// Seconds to the east of UTC.
    offset: i32,
    /// What the last lines agree on, how many they are, and the time that the first of them gave.
    likely: (i32, u32, i64),
}
impl Zones {
    /// Machines that are remembered. Names are easy to make up.
    const MOST: usize = 10_000;
    const LINES: u32 = 5;
    const APART: i64 = 5 * 60_000;

    fn offset(&mut self, ip: IpAddr, line: &str, now: i64) -> i32 {
        const QUARTER: i64 = 15 * 60_000;
        let Some((said, host)) = without_zone(line, now) else { return 0 };
        let key = (ip, host.chars().take(64).collect());
        if self.0.len() >= Self::MOST && !self.0.contains_key(&key) {
            return 0;
        }
        let z = self.0.entry(key).or_default();
        let quarters = (said - now + QUARTER / 2).div_euclid(QUARTER);
        // Every zone is a multiple of 15 minutes. Clocks and networks are allowed two minutes.
        if (said - now - quarters * QUARTER).abs() > 120_000 || !(-12 * 4..=14 * 4).contains(&quarters) {
            z.likely.1 = 0;
            return z.offset;
        }
        let seen = (quarters * QUARTER / 1000) as i32;
        if z.likely.1 == 0 || z.likely.0 != seen {
            z.likely = (seen, 0, said);
        }
        z.likely.1 = z.likely.1.saturating_add(1);
        if z.offset != seen && z.likely.1 >= Self::LINES && said - z.likely.2 >= Self::APART {
            z.offset = seen;
            println!("syslog: {} at {ip} writes its local time, {:+} minutes from UTC. Its lines are read that way from now on", crate::respond::clean(host, 64), seen / 60);
        }
        z.offset
    }
}

async fn store(mut rx: Receiver<Line>, tenant: String, log: Wal) {
    let (mut next, mut zones) = (None, Zones::default());
    while let Some(got) = gather(&mut rx, &mut next).await {
        let (mut lines, mut shares, mut sent) = (Vec::new(), Vec::new(), HashMap::<IpAddr, usize>::new());
        for (ip, l, share) in got {
            let l = plain(&l);
            if !l.trim().is_empty() {
                *sent.entry(ip).or_default() += l.len();
                lines.push(wrap("", &sender(ip), zones.offset(ip, l, now_ms()), l));
                shares.push(share);
            }
        }
        if lines.is_empty() {
            continue;
        }
        let batch = Batch { tenant: tenant.clone(), batch_id: crate::api::random_id(), received: now_ms(), sender: "syslog".into(), lines };
        sent.into_iter().for_each(|(ip, n)| log.quota.add(&tenant, &sender(ip), n, now_ms()));
        while let Err(e) = log.append(&batch).await {
            match e {
                AppendError::Busy | AppendError::NoSpace => {}
                // Trying again would never help, and everything behind it would wait forever.
                AppendError::TooLarge => {
                    eprintln!("{} lines of syslog were dropped, because they are too large for one batch", batch.lines.len());
                    break;
                }
                AppendError::Failed(e) => eprintln!("syslog batch not saved, retrying: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_zone_of_a_device_shows_after_some_minutes() {
        let (ip, start) = ("10.0.0.9".parse().unwrap(), 1_797_933_600_000);
        let line = |host: &str, said: i64| format!("<34>{} {host} app: hi", chrono::DateTime::from_timestamp_millis(said).unwrap().format("%b %e %H:%M:%S"));
        let mut z = Zones::default();
        // Two devices behind one relay. Nepal is 5:45 ahead, the other one uses UTC.
        for i in 0..10 {
            let now = start + i * 60_000;
            let far = z.offset(ip, &line("fw", now + 20_700_000 - 3000), now);
            assert_eq!(far, if i < 5 { 0 } else { 20_700 }, "after {i} minutes");
            assert_eq!(z.offset(ip, &line("sw", now), now), 0);
        }
        // One late line changes nothing, and neither do many that were held back and come at once.
        let now = start + 3_600_000;
        assert_eq!(z.offset(ip, &line("fw", now + 20_700_000 - 7_200_000), now), 20_700);
        for i in 0..3000 {
            assert_eq!(z.offset(ip, &line("sw", now - 3_600_000 + i * 1000), now), 0);
            assert_eq!(z.offset(ip, &line("sw", now - 3_600_000), now), 0, "all from one second");
        }
        // Summer time ends.
        let later = (0..10).map(|i| now + i * 60_000).map(|now| z.offset(ip, &line("fw", now + 17_100_000), now)).last();
        assert_eq!(later, Some(17_100));
        assert_eq!(z.offset(ip, "<34>1 2026-12-22T10:00:00+03:00 h app - - - hi", now), 0);
        assert_eq!(z.offset(ip, "<34>Dec 2é 10:00:00 x", now), 0);
    }

    #[tokio::test]
    async fn both_ways_of_separating_messages_work() {
        let long = format!("<1>{}", "x".repeat(300_000));
        let input = format!("<34>1 one\n11 <34>1 two\nx11 <34>1 three2026-12-22T10:00:00Z h app: four\n{} {long}7 apples\n9 <34>1 end", long.len());
        let mut r = BufReader::new(input.as_bytes());
        let (mut got, mut line) = (Vec::new(), Vec::new());
        while message(&mut r, &mut line).await.unwrap() > 0 {
            got.push(String::from_utf8(line.clone()).unwrap());
        }
        let short: Vec<&str> = got.iter().map(|s| s.trim_end()).map(|s| &s[..s.len().min(40)]).collect();
        assert_eq!(short, ["<34>1 one", "<34>1 two\nx", "<34>1 three", "2026-12-22T10:00:00Z h app: four", &long[..40], "7 apples", "<34>1 end"]);
    }

    #[tokio::test]
    async fn a_forgotten_connection_makes_room_and_a_busy_one_does_not() {
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let mut o = Opens::default();
        let add = |o: &mut Opens, n: u64, ip, last| {
            let task = tokio::spawn(std::future::pending::<()>()).abort_handle();
            o.all.insert(n, Open { ip, last: Arc::new(AtomicU64::new(last)), task });
            o.rooms.entry(ip).or_insert_with(|| Arc::new(Semaphore::new(1)));
        };
        add(&mut o, 0, b, 0);
        for n in 1..=EACH as u64 {
            add(&mut o, n, a, 1_000 * n);
        }
        assert!(!o.place(a, 61_000), "all of them were used within the last minute");
        assert!(o.place(b, 61_000), "that is no trouble for others");
        assert!(o.place(a, 61_001) && !o.all.contains_key(&1) && o.all.contains_key(&0), "the longest silent one of its own goes");
        o.close(0);
        assert!(!o.rooms.contains_key(&b) && o.rooms.contains_key(&a));
    }
}
