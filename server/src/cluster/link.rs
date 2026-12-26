//! The lines between the nodes. Each node calls each other one and sends its letters there, so
//! there are two lines for each pair. Before anything is read, both sides have proved which key
//! they have, and only the keys in the settings count.
use super::core::{Id, Key, Msg};
use super::node::{clock, Event, Node};
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::body::Body;
use hyper::body::Incoming;
use hyper::client::conn::{http1::SendRequest, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::{verify_tls13_signature_with_raw_key, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const LOG: &[u8] = b"nabasiem-log/1";
/// For everything that may be large or read slowly, each on a line of its own.
const WEB: &[u8] = b"http/1.1";
/// For what senders ask, all on one line. Thousands of agents may wait at one node.
const MANY: &[u8] = b"h2";
/// So much of one request may be on its way, and so much of all together. That is more than `front`
/// ever keeps, so nobody holds up the others.
const WINDOWS: (u32, u32) = (1 << 20, 128 << 20);
/// As much as a request from outside may have in its headers.
const HEADERS: u32 = 512 << 10;
/// Whoever does not prove its key in this time is gone.
const GREET: Duration = Duration::from_secs(5);
/// A line that says nothing for this long is dead. Each side says something every few seconds.
const SILENT: Duration = Duration::from_secs(30);
const EVERY: Duration = Duration::from_secs(5);
/// So many may try to prove a key at once from the addresses of the nodes, and so many from
/// anywhere else. Strangers must not be able to keep the nodes apart.
const GREETING: usize = 32;
const MAX_HEAD: usize = 1 << 20;
const MAX_DATA: usize = 1 << 20;
/// What stands before the 32 bytes of an Ed25519 key (RFC 8410).
const SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// The secret of this node, made if there is none.
pub fn secret(path: &Path) -> Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(b) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(std::fs::metadata(path)?.permissions().mode() & 0o007 == 0, "{} can be read by every user on this machine. Run: chmod 640 {0}", path.display());
            }
            Ok(b)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let k = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).ok().context("no random numbers")?;
            super::disk::put(path, k.as_ref())?;
            Ok(k.as_ref().to_vec())
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}
pub fn public(secret: &[u8]) -> Result<Key> {
    let k = Ed25519KeyPair::from_pkcs8(secret).ok().context("this is no key of a node")?;
    Ok(Key(k.public_key().as_ref().try_into()?))
}
fn key_of(der: &[u8]) -> Option<Key> {
    der.strip_prefix(&SPKI)?.try_into().ok().map(Key)
}

/// Accepts these keys and nothing else. There are no names, no dates and no authorities.
#[derive(Debug)]
struct Pins {
    keys: Arc<RwLock<Vec<Key>>>,
    /// The only one that will do, when calling somebody.
    only: Option<Key>,
    algs: WebPkiSupportedAlgorithms,
}
impl Pins {
    fn check(&self, der: &CertificateDer<'_>, more: &[CertificateDer<'_>]) -> Result<(), Error> {
        let key = key_of(der).filter(|_| more.is_empty());
        let good = key.is_some_and(|k| self.only.is_none_or(|o| o == k) && self.keys.read().unwrap_or_else(|p| p.into_inner()).contains(&k));
        if good { Ok(()) } else { Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)) }
    }
    fn signed(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(m, &SubjectPublicKeyInfoDer::from(c.as_ref()), d, &self.algs)
    }
}
macro_rules! signatures {
    () => {
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.3 only".into()))
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            self.signed(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    };
}
impl ServerCertVerifier for Pins {
    fn verify_server_cert(&self, c: &CertificateDer<'_>, more: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        self.check(c, more).map(|_| ServerCertVerified::assertion())
    }
    signatures!();
}
impl ClientCertVerifier for Pins {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, c: &CertificateDer<'_>, more: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, Error> {
        self.check(c, more).map(|_| ClientCertVerified::assertion())
    }
    signatures!();
}

/// What each side says first.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hello {
    pub id: Id,
    pub cluster: Option<String>,
    /// The format of the database that this program writes.
    pub format: i64,
    pub program: String,
}
/// What the others should know every few seconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Info {
    /// The clock on the wall, in milliseconds.
    pub time: i64,
    pub format: i64,
    pub program: String,
    /// Fingerprints of the rules and the parsers.
    pub rules: String,
    pub parsers: String,
    /// How far the database is.
    pub applied: crate::wal::Pos,
}
#[derive(Debug, Serialize, Deserialize)]
enum Frame {
    Hello(Hello),
    Msg(Msg),
    Info(Info),
}

async fn write(w: &mut (impl AsyncWrite + Unpin), f: &Frame) -> Result<()> {
    let head = serde_json::to_vec(f)?;
    let data: &[u8] = if let Frame::Msg(Msg::More { data, .. }) = f { data } else { &[] };
    let mut b = Vec::with_capacity(8 + head.len());
    b.extend_from_slice(&(head.len() as u32).to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&head);
    w.write_all(&b).await?;
    Ok(w.write_all(data).await?)
}
async fn read(r: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
    let (head, long) = (r.read_u32_le().await? as usize, r.read_u32_le().await? as usize);
    ensure!(head <= MAX_HEAD && long <= MAX_DATA, "a letter is too long");
    let mut b = vec![0; head];
    r.read_exact(&mut b).await?;
    let mut f: Frame = serde_json::from_slice(&b)?;
    let mut rest = vec![0; long];
    r.read_exact(&mut rest).await?;
    if let Frame::Msg(Msg::More { data, .. }) = &mut f {
        *data = Arc::new(rest);
    }
    Ok(f)
}

/// What the lines need to know of this node.
pub struct Links {
    pub node: Arc<Node>,
    me: Key,
    addresses: HashMap<Key, (String, String)>,
    keys: Arc<RwLock<Vec<Key>>>,
    own: Arc<CertifiedKey>,
    server: tokio_rustls::TlsAcceptor,
    /// Lines for questions, open and without work.
    idle: Mutex<HashMap<Key, Vec<SendRequest<Body>>>>,
    /// The line for small ones to each node. Whoever finds none calls, and the others wait for that.
    many: HashMap<Key, tokio::sync::Mutex<Shared>>,
    pub info: Mutex<Info>,
    pub infos: Mutex<HashMap<Key, (u64, Info)>>,
    said: Mutex<HashMap<String, u64>>,
    /// Where the nodes were when somebody last looked.
    homes: Mutex<HashMap<Key, Vec<IpAddr>>>,
}

#[derive(Default)]
struct Shared {
    line: Option<http2::SendRequest<Body>>,
    /// When nobody answered the last time.
    failed: Option<u64>,
}
/// Why a question has no answer, and the question if it certainly did not arrive.
type Unanswered = (anyhow::Error, Option<hyper::Request<Body>>);

type Line = tokio_rustls::client::TlsStream<TcpStream>;

/// Answers the questions of other nodes.
pub type Answer = Arc<dyn Fn(Key, hyper::Request<Incoming>) -> std::pin::Pin<Box<dyn std::future::Future<Output = axum::response::Response> + Send>> + Send + Sync>;

impl Links {
    /// `nodes` are the names and addresses of all others.
    pub fn new(node: Arc<Node>, secret: &[u8], addresses: HashMap<Key, (String, String)>) -> Result<Arc<Self>> {
        let me = public(secret)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(secret.to_vec().into()))?;
        let own = Arc::new(CertifiedKey::new(vec![CertificateDer::from([&SPKI[..], &me.0].concat())], key));
        let keys = Arc::new(RwLock::new(addresses.keys().copied().collect()));
        let pins = Arc::new(Pins { keys: keys.clone(), only: None, algs: provider.signature_verification_algorithms });
        let mut server = ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(pins).with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(own.clone())));
        // With a ticket, somebody who was removed would come back without showing its key again.
        server.send_tls13_tickets = 0;
        server.alpn_protocols = vec![LOG.into(), WEB.into(), MANY.into()];
        Ok(Arc::new(Self {
            many: addresses.keys().map(|k| (*k, Default::default())).collect(), node, me, addresses, keys, own, server: Arc::new(server).into(), idle: Default::default(), info: Default::default(), infos: Default::default(), said: Default::default(), homes: Default::default(),
        }))
    }
    /// From now on only these others may come in. Lines that are open end within seconds.
    pub fn allow(&self, banned: &[Key]) {
        *self.keys.write().unwrap_or_else(|p| p.into_inner()) = self.addresses.keys().filter(|k| !banned.contains(k)).copied().collect();
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).retain(|k, _| !banned.contains(k));
    }
    pub fn banned(&self) -> Vec<Key> {
        self.addresses.keys().filter(|k| !self.allowed(**k)).copied().collect()
    }
    fn allowed(&self, k: Key) -> bool {
        self.keys.read().unwrap_or_else(|p| p.into_inner()).contains(&k)
    }
    fn name(&self, k: Key) -> &str {
        self.addresses.get(&k).map_or("?", |a| &a.0)
    }
    /// Says the same thing only once in ten minutes.
    fn say(&self, what: String) {
        let mut said = self.said.lock().unwrap_or_else(|p| p.into_inner());
        let now = clock();
        said.retain(|_, t| now - *t < 600_000);
        if said.len() < 100 && said.insert(what.clone(), now).is_none() {
            eprintln!("{what}");
        }
    }
    fn hello(&self) -> Hello {
        Hello { id: self.node.me.id, cluster: self.node.view.borrow().cluster.clone(), format: crate::store::VERSION, program: env!("CARGO_PKG_VERSION").into() }
    }
    fn greeted(&self, by: Key, h: &Hello) -> Result<()> {
        ensure!(h.id.key == by, "it says that it is somebody else");
        let mine = self.node.view.borrow().cluster.clone();
        match (&mine, &h.cluster) {
            (Some(a), Some(b)) if a != b => bail!("it belongs to another cluster. One of the two was begun on its own. If its data may go, stop it, delete its data folder except cluster/node.key, and start it again"),
            (None, Some(b)) => self.node.send(Event::Join(b.clone())),
            _ => {}
        }
        Ok(())
    }

    async fn dial(&self, to: Key, protocol: &[u8]) -> Result<Line> {
        let (_, address) = self.addresses.get(&to).context("nobody knows its address")?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let pins = Pins { keys: self.keys.clone(), only: Some(to), algs: provider.signature_verification_algorithms };
        let mut c = ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(Arc::new(pins)).with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(self.own.clone())));
        c.resumption = Resumption::disabled();
        c.alpn_protocols = vec![protocol.into()];
        let s = timeout(GREET, async {
            let all: Vec<_> = tokio::net::lookup_host(address).await?.collect();
            self.homes.lock().unwrap_or_else(|p| p.into_inner()).insert(to, all.iter().map(|a| a.ip().to_canonical()).collect());
            TcpStream::connect(&all[..]).await
        }).await.context("no answer")??;
        tune(&s)?;
        // The name means nothing here, but there has to be one.
        let s = timeout(GREET, tokio_rustls::TlsConnector::from(Arc::new(c)).connect(ServerName::try_from("node.invalid")?, s)).await.context("no answer")??;
        Ok(s)
    }

    /// Keeps a line open to this node, for all letters to it.
    async fn call(self: Arc<Self>, to: Key) {
        let mut pause = 50;
        loop {
            let began = clock();
            if self.allowed(to) {
                if let Err(e) = self.letters(to).await {
                    let refused = e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::ConnectionRefused));
                    if refused {
                        self.node.send(Event::Refused(to, began));
                    }
                    self.say(format!("No line to {} at present: {}", self.name(to), if refused { "no server runs there".into() } else { format!("{e:#}") }));
                }
            }
            pause = if clock() - began > 10_000 { 50 } else { (pause * 2).min(1000) };
            tokio::time::sleep(Duration::from_millis(pause + rand::random::<u64>() % 50)).await;
        }
    }
    async fn letters(&self, to: Key) -> Result<()> {
        let s = self.dial(to, LOG).await?;
        let (mut r, mut w) = tokio::io::split(s);
        write(&mut w, &Frame::Hello(self.hello())).await?;
        w.flush().await?;
        // Only its answer proves that the other side took this key.
        let Frame::Hello(h) = timeout(GREET, read(&mut r)).await.context("no answer")?? else { bail!("an answer that nobody understands") };
        self.greeted(to, &h)?;
        let serial = next();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        self.node.send(Event::Met(h.id, serial, tx));
        let writes = async {
            let mut tell = tokio::time::interval(EVERY);
            loop {
                let f = tokio::select! {
                    m = rx.recv() => {
                        let Some(mut m) = m else { return Ok(()) };
                        m.leaves(clock());
                        Frame::Msg(m)
                    }
                    _ = tell.tick() => {
                        ensure!(self.allowed(to), "it was removed");
                        Frame::Info(self.info.lock().unwrap_or_else(|p| p.into_inner()).clone())
                    }
                };
                timeout(SILENT, async {
                    write(&mut w, &f).await?;
                    // What waits already goes out together.
                    if rx.is_empty() { Ok(w.flush().await?) } else { anyhow::Ok(()) }
                }).await.context("it takes nothing any more")??;
            }
        };
        let mut one = [0];
        let r = tokio::select! {
            r = writes => r,
            // The other side never says anything more here. When this ends, the line is down.
            _ = r.read(&mut one) => Ok(()),
        };
        self.node.send(Event::Gone(h.id, serial));
        r
    }

    /// Takes the letters of a node.
    async fn listen(&self, from: Key, s: tokio_rustls::server::TlsStream<TcpStream>) -> Result<()> {
        let (r, mut w) = tokio::io::split(s);
        let mut r = tokio::io::BufReader::with_capacity(64 << 10, r);
        let Frame::Hello(h) = timeout(GREET, read(&mut r)).await.context("no greeting")?? else { bail!("no greeting") };
        write(&mut w, &Frame::Hello(self.hello())).await?;
        w.flush().await?;
        self.greeted(from, &h)?;
        let serial = next();
        self.node.send(Event::Called(h.id, serial));
        loop {
            let f = timeout(SILENT, read(&mut r)).await.context("it says nothing any more")??;
            ensure!(self.allowed(from), "it was removed");
            match f {
                Frame::Msg(m) => self.node.send(Event::Heard(h.id, serial, m)),
                Frame::Info(i) => drop(self.infos.lock().unwrap_or_else(|p| p.into_inner()).insert(from, (clock(), i))),
                Frame::Hello(_) => bail!("it greets twice"),
            }
        }
    }

    pub async fn run(self: Arc<Self>, listen: &str, answer: Answer) -> Result<()> {
        let l = TcpListener::bind(listen).await.with_context(|| format!("listening on {listen} for the other nodes"))?;
        for to in self.addresses.keys().filter(|k| **k != self.me) {
            tokio::spawn(self.clone().call(*to));
        }
        let greeting = [(); 2].map(|_| Arc::new(Semaphore::new(GREETING)));
        tokio::spawn(async move {
            loop {
                let (s, at) = match l.accept().await {
                    Ok(x) => x,
                    Err(e) => {
                        self.say(format!("The other nodes cannot connect: {e}"));
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let home = self.homes.lock().unwrap_or_else(|p| p.into_inner()).values().flatten().any(|h| *h == at.ip().to_canonical());
                // Too many at once. The nodes try again.
                let Ok(place) = greeting[home as usize].clone().try_acquire_owned() else { continue };
                let (me, answer) = (self.clone(), answer.clone());
                tokio::spawn(async move {
                    let _ = tune(&s);
                    let Ok(Ok(s)) = timeout(GREET, me.server.accept(s)).await else {
                        return me.say(format!("Somebody at {} wanted to be a node and had no valid key", at.ip()));
                    };
                    drop(place);
                    let c = s.get_ref().1;
                    let Some(from) = c.peer_certificates().and_then(|c| key_of(c.first()?)).filter(|k| me.allowed(*k)) else { return };
                    let many = c.alpn_protocol() == Some(MANY);
                    if c.alpn_protocol() == Some(LOG) {
                        if let Err(e) = me.listen(from, s).await {
                            if e.downcast_ref::<std::io::Error>().is_none() {
                                me.say(format!("The line from {} ended: {e:#}", me.name(from)));
                            }
                        }
                    } else {
                        let own = me.clone();
                        let ask = hyper::service::service_fn(move |r| {
                            let a = me.allowed(from).then(|| answer(from, r));
                            async move { if let Some(a) = a { Ok(a.await) } else { Err(std::io::Error::other("it was removed")) } }
                        });
                        if many {
                            // Agents may go away by the hundred, and strangers may send what nobody
                            // reads. This line must stay for the others.
                            let line = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).timer(TokioTimer::new()).initial_stream_window_size(WINDOWS.0).initial_connection_window_size(WINDOWS.1).max_header_list_size(HEADERS)
                                .max_concurrent_streams(1 << 20).max_pending_accept_reset_streams(1 << 20).max_local_error_reset_streams(None).keep_alive_interval(EVERY).keep_alive_timeout(SILENT).serve_connection(TokioIo::new(s), ask);
                            let removed = async { while own.allowed(from) { tokio::time::sleep(EVERY).await } };
                            tokio::select! { _ = line => {}, _ = removed => {} }
                            return;
                        }
                        let _ = hyper::server::conn::http1::Builder::new().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(120)).serve_connection(TokioIo::new(s), ask).await;
                    }
                });
            }
        });
        Ok(())
    }

    /// The line for small questions to this node, and whether it was there before.
    async fn shared(&self, to: Key) -> Result<(http2::SendRequest<Body>, bool)> {
        let asked = clock();
        let mut s = self.many.get(&to).context("nobody knows this node")?.lock().await;
        ensure!(self.allowed(to), "it was removed");
        if let Some(l) = s.line.as_ref().filter(|l| !l.is_closed()) {
            return Ok((l.clone(), true));
        }
        // Whoever waited for a call that failed does not have to make the same one.
        ensure!(s.failed.is_none_or(|t| t < asked), "no answer");
        let new = async {
            let line = TokioIo::new(self.dial(to, MANY).await?);
            Ok::<_, anyhow::Error>(http2::Builder::new(TokioExecutor::new()).timer(TokioTimer::new()).initial_stream_window_size(WINDOWS.0).initial_connection_window_size(WINDOWS.1).max_header_list_size(HEADERS)
                .max_local_error_reset_streams(None).keep_alive_interval(EVERY).keep_alive_timeout(SILENT).handshake(line).await?)
        };
        match new.await {
            Ok((l, line)) => {
                tokio::spawn(line);
                *s = Shared { line: Some(l.clone()), failed: None };
                Ok((l, false))
            }
            Err(e) => {
                *s = Shared { line: None, failed: Some(clock()) };
                Err(e)
            }
        }
    }
    /// Asks another node something small. The question comes back if none of it can have arrived.
    pub async fn ask_small(&self, to: Key, mut req: hyper::Request<Body>) -> Result<hyper::Response<Incoming>, Unanswered> {
        for last in [false, true] {
            let (mut line, used) = match self.shared(to).await {
                Ok(l) => l,
                Err(e) => return Err((e, Some(req))),
            };
            match line.try_send_request(req).await {
                Ok(r) => return Ok(r),
                Err(mut e) => match e.take_message() {
                    Some(r) if used && !last => req = r,
                    back => return Err((e.into_error().into(), back)),
                },
            }
        }
        unreachable!("the second time always returns")
    }

    /// Asks another node something. A line that was used before is used again. The question
    /// comes back if none of it can have arrived.
    pub async fn ask(&self, to: Key, mut req: hyper::Request<Body>) -> Result<hyper::Response<Incoming>, Unanswered> {
        loop {
            let old = {
                let mut all = self.idle.lock().unwrap_or_else(|p| p.into_inner());
                let mine = all.entry(to).or_default();
                mine.retain(|s| !s.is_closed());
                mine.iter().position(|s| s.is_ready()).map(|i| mine.swap_remove(i))
            };
            let used = old.is_some();
            let mut send = match old {
                Some(s) => s,
                None => {
                    let new = async {
                        ensure!(self.allowed(to), "it was removed");
                        Ok(hyper::client::conn::http1::handshake(TokioIo::new(self.dial(to, WEB).await?)).await?)
                    };
                    match new.await {
                        Ok((s, line)) => {
                            tokio::spawn(line);
                            s
                        }
                        Err(e) => return Err((e, Some(req))),
                    }
                }
            };
            match send.try_send_request(req).await {
                Ok(r) => {
                    let mut all = self.idle.lock().unwrap_or_else(|p| p.into_inner());
                    let mine = all.entry(to).or_default();
                    if mine.len() < 64 {
                        mine.push(send);
                    }
                    return Ok(r);
                }
                Err(mut e) => match e.take_message().filter(|_| used) {
                    // The other side had just closed it, and nothing was sent.
                    Some(r) => req = r,
                    None => return Err((e.into_error().into(), None)),
                },
            }
        }
    }
}

/// Small letters go at once, and a machine that is gone without a word is noticed within half a
/// minute, also by somebody who only waits for its answer.
fn tune(s: &TcpStream) -> Result<()> {
    use rustix::net::sockopt as opt;
    s.set_nodelay(true)?;
    opt::set_socket_keepalive(s, true)?;
    opt::set_tcp_keepidle(s, Duration::from_secs(10))?;
    opt::set_tcp_keepintvl(s, Duration::from_secs(5))?;
    opt::set_tcp_keepcnt(s, 4)?;
    #[cfg(target_os = "linux")]
    opt::set_tcp_user_timeout(s, SILENT.as_millis() as u32)?;
    Ok(())
}

fn next() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}
