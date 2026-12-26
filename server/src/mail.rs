//! Hands one plain text message to a mail server. Only what notifications need: no other
//! library, always encrypted, except towards a server inside the own network.
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(15);
/// The whole talk, however slowly the other side answers.
const ALL: Duration = Duration::from_secs(60);

pub struct Mail<'a> {
    /// Name and port. 465 is encrypted from the start, any other port after STARTTLS.
    pub server: &'a str,
    pub login: Option<(&'a str, &'a str)>,
    pub from: &'a str,
    pub to: &'a [String],
    pub subject: &'a str,
    pub text: &'a str,
    pub ca_file: Option<&'a Path>,
}

/// name@example.com, and nothing that could end a line or add a receiver.
pub fn is_address(s: &str) -> bool {
    let ok = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-=".contains(c));
    s.len() <= 254 && s.split_once('@').is_some_and(|(n, h)| ok(n) && ok(h))
}

trait Line: Read + Write {}
impl<T: Read + Write> Line for T {}

struct Talk {
    line: BufReader<Box<dyn Line>>,
    end: Instant,
}
impl Talk {
    /// The number of a reply and its text. One reply can have many lines.
    fn hear(&mut self) -> Result<(u16, String)> {
        let mut all = String::new();
        for _ in 0..100 {
            ensure!(Instant::now() < self.end, "the mail server is too slow");
            let mut l = Vec::new();
            (&mut self.line).take(2_000).read_until(b'\n', &mut l).context("the mail server does not answer")?;
            let l = String::from_utf8_lossy(&l).trim_end().to_string();
            let code = l.get(..3).and_then(|c| c.parse().ok()).context("the answer is not that of a mail server")?;
            all += l.get(4..).unwrap_or("");
            all.push('\n');
            if l.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, all));
            }
        }
        bail!("the answer of the mail server does not end")
    }
    fn say(&mut self, what: &str, want: u16) -> Result<String> {
        self.line.get_mut().write_all(format!("{what}\r\n").as_bytes())?;
        self.line.get_mut().flush()?;
        let (code, text) = self.hear()?;
        // The words sent are left out, because they may hold the password.
        ensure!(code / 100 == want / 100, "the mail server refused with {code} {}", text.lines().next().unwrap_or("").chars().filter(|c| !c.is_control()).take(200).collect::<String>());
        Ok(text)
    }
}

fn encrypted(ca_file: Option<&Path>, host: &str, s: TcpStream) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    match ca_file {
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(f) => {
            for c in CertificateDer::pem_file_iter(f).with_context(|| format!("reading {}", f.display()))? {
                roots.add(c?)?;
            }
            ensure!(!roots.is_empty(), "{} holds no certificate in PEM format", f.display());
        }
    }
    let how = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(how).with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).context("this is no name of a server")?;
    let mut tls = StreamOwned::new(ClientConnection::new(Arc::new(cfg), name)?, s);
    // Checks the certificate now, and not when the password is on its way.
    tls.conn.complete_io(&mut tls.sock).context("no encrypted connection to the mail server")?;
    Ok(tls)
}

/// A name often has an address of each kind, and the server need not listen on the first.
fn connect(all: impl Iterator<Item = SocketAddr>) -> Result<TcpStream> {
    let mut why = anyhow::anyhow!("the mail server has no address");
    for a in all.take(4) {
        match TcpStream::connect_timeout(&a, WAIT) {
            Ok(s) => return Ok(s),
            Err(e) => why = anyhow::Error::from(e).context("the mail server cannot be reached"),
        }
    }
    Err(why)
}

/// Gives back the addresses that the server did not want, if it took the others.
pub fn send(m: &Mail) -> Result<Vec<String>> {
    let (host, port) = m.server.rsplit_once(':').and_then(|(h, p)| Some((h.trim_matches(['[', ']']), p.parse::<u16>().ok()?))).context("the mail server needs a port, such as mail.example.com:587")?;
    ensure!(is_address(m.from) && !m.to.is_empty() && m.to.iter().all(|t| is_address(t)), "this is no e-mail address");
    let tcp = connect((host, port).to_socket_addrs().with_context(|| format!("looking up {host}"))?)?;
    let addr = tcp.peer_addr()?;
    tcp.set_read_timeout(Some(WAIT))?;
    tcp.set_write_timeout(Some(WAIT))?;
    let me = match tcp.local_addr()?.ip() { std::net::IpAddr::V4(a) => format!("[{a}]"), std::net::IpAddr::V6(a) => format!("[IPv6:{a}]") };
    let end = Instant::now() + ALL;
    let talk = |s: Box<dyn Line>| Talk { line: BufReader::new(s), end };

    let mut t = if port == 465 {
        let mut t = talk(Box::new(encrypted(m.ca_file, host, tcp)?));
        ensure!(t.hear()?.0 == 220, "the mail server does not take messages now");
        t
    } else {
        let mut t = talk(Box::new(tcp.try_clone()?));
        ensure!(t.hear()?.0 == 220, "the mail server does not take messages now");
        let can = t.say(&format!("EHLO {me}"), 250)?;
        if can.lines().any(|l| l.trim().eq_ignore_ascii_case("STARTTLS")) {
            t.say("STARTTLS", 220)?;
            // Whatever came before the encryption began could be from anybody.
            ensure!(t.line.buffer().is_empty(), "the mail server spoke before the connection was encrypted");
            talk(Box::new(encrypted(m.ca_file, host, tcp)?))
        } else {
            let inside = addr.ip().is_loopback() || !crate::model::is_external_ip(&addr.ip().to_string());
            ensure!(inside && m.login.is_none(), "the mail server offers no encryption, so nothing was sent");
            t
        }
    };
    let can = t.say(&format!("EHLO {me}"), 250)?;
    if let Some((user, password)) = m.login {
        let ways = can.lines().find_map(|l| l.trim().to_uppercase().strip_prefix("AUTH ").map(String::from)).context("the mail server takes no password")?;
        if ways.split(' ').any(|w| w == "PLAIN") {
            t.say(&format!("AUTH PLAIN {}", B64.encode(format!("\0{user}\0{password}"))), 235)?;
        } else {
            t.say("AUTH LOGIN", 334)?;
            t.say(&B64.encode(user), 334)?;
            t.say(&B64.encode(password), 235)?;
        }
    }
    t.say(&format!("MAIL FROM:<{}>", m.from), 250)?;
    // Somebody who left must not keep the others from hearing of it.
    let mut not = vec![];
    for to in m.to {
        if let Err(e) = t.say(&format!("RCPT TO:<{to}>"), 250) {
            ensure!(not.len() + 1 < m.to.len() && !format!("{e}").contains(" 421 "), e);
            not.push(to.clone());
        }
    }
    t.say("DATA", 354)?;
    let now = chrono::Utc::now();
    let subject: String = m.subject.chars().filter(|c| c.is_ascii() && !c.is_control()).take(200).collect();
    let body: Vec<String> = B64.encode(m.text.replace("\r\n", "\n").replace('\n', "\r\n")).as_bytes().chunks(76).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    let head = format!(
        "From: <{}>\r\nTo: {}\r\nSubject: {subject}\r\nDate: {}\r\nMessage-ID: <{:032x}@{}>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n",
        m.from, m.to.iter().map(|t| format!("<{t}>")).collect::<Vec<_>>().join(", "), now.to_rfc2822(), rand::random::<u128>(), m.from.split_once('@').map_or("", |x| x.1));
    t.say(&format!("{head}\r\n{}\r\n.", body.join("\r\n")), 250)?;
    // It was taken. Whether the other side says goodbye does not matter.
    let _ = t.say("QUIT", 221);
    Ok(not)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_listens_on_one_of_its_addresses_is_found() {
        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = here.local_addr().unwrap();
        // Nobody listens on the first, as with ::1 and 127.0.0.1 for the same name.
        let first = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, at.port()));
        assert_eq!(connect([first, at].into_iter()).unwrap().peer_addr().unwrap(), at);
        assert!(format!("{:#}", connect([first].into_iter()).unwrap_err()).contains("cannot be reached"));
        assert!(connect([].into_iter()).is_err());
    }
}
