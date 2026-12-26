//! Packs all that is known about an incident into one ZIP file for police, a lawyer or
//! another team. A signed list names the fingerprint of everything in it, so that
//! anyone can check it later without this server: `nabasiem verify <file>`.
//!
//! Also the way in for evidence that was collected without a server, by running the
//! agent from a stick: `nabasiem import <folder> …`.
use super::timeline;
use crate::investigate::Case;
use crate::model::now_ms;
use crate::{audit, store};
use anyhow::{ensure, Context, Result};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const README: &str = "This package was made by NabaSIEM.

manifest.json  names every file here with its size and SHA-256 fingerprint
manifest.sig   the signature of manifest.json (Ed25519, in hex)
report.md      what happened, what was done, and who decided it
timeline.jsonl everything in the order of time (can be opened with Timesketch)
timeline.csv   the same as a table
events.jsonl   the original log records behind the alerts
custody.jsonl  the entries of the audit log about this incident: who collected,
               looked at or exported which evidence, and when
evidence/      what was collected, packed with zstd (unpack: zstd -d FILE).
               The name of each file is the fingerprint of its unpacked contents

CAREFUL: evidence can be malware. Unpack it only on a machine meant for that.

To check that nothing was changed:
  nabasiem verify THIS_FILE [KEY]
KEY is what 'nabasiem key' prints on the server that made the package. Get it on
another way than the package itself.

To prove to others that it existed today, ask a time stamp service (RFC 3161):
  openssl ts -query -data manifest.json -sha256 -cert -out manifest.tsq
  curl -H 'Content-Type: application/timestamp-query' --data-binary @manifest.tsq URL > manifest.tsr
";

const KEY_FILE: &str = "signing.key";
/// Where a cluster keeps it. All nodes sign alike, or a package made after a change of the
/// leader would look like a forgery.
const KEY_SHARED: &str = "signing_key";

/// The key of this server. Made when it is first needed, and noted in the audit log.
pub fn key(c: &Connection, data_dir: &Path) -> Result<Ed25519KeyPair> {
    let (path, shared) = (data_dir.join(KEY_FILE), crate::cluster::clustered(data_dir));
    let there = if shared { store::meta_get(c, KEY_SHARED)?.map(hex::decode).transpose()? } else { path.exists().then(|| std::fs::read(&path)).transpose()? };
    let doc = match there {
        Some(d) => d,
        None => {
            let k = Ed25519KeyPair::generate().map_err(|_| anyhow::anyhow!("making a key"))?;
            let doc = k.to_pkcs8().map_err(|_| anyhow::anyhow!("writing the key"))?.as_ref().to_vec();
            if shared { store::meta_set(c, KEY_SHARED, &hex::encode(&doc))? } else { write_key(data_dir, &doc)? }
            audit::record(c, "-", "system", "signing_key.created", json!({"key": hex::encode(k.public_key())}))?;
            doc
        }
    };
    Ed25519KeyPair::from_pkcs8(&doc).map_err(|e| anyhow::anyhow!("the key that signs packages is not usable: {e}"))
}
fn write_key(data_dir: &Path, doc: &[u8]) -> Result<()> {
    let mut o = File::options();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.write(true).create_new(true).open(data_dir.join(KEY_FILE))?;
    store::hand_over(&f, data_dir)?;
    f.write_all(doc)?;
    Ok(f.sync_all()?)
}
/// When a cluster begins with this server, its key becomes the key of all nodes.
pub fn move_in(data_dir: &Path, c: &Connection) -> Result<()> {
    match std::fs::read(data_dir.join(KEY_FILE)) {
        Ok(doc) => store::meta_set(c, KEY_SHARED, &hex::encode(doc)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
/// And back, when a node goes on alone.
pub fn move_out(data_dir: &Path, c: &Connection) -> Result<()> {
    if let Some(doc) = store::meta_get(c, KEY_SHARED)? {
        if !data_dir.join(KEY_FILE).exists() {
            write_key(data_dir, &hex::decode(doc)?)?;
        }
        c.execute("DELETE FROM meta WHERE key=?1", [KEY_SHARED])?;
    }
    Ok(())
}

struct Item {
    name: String,
    crc: u32,
    packed: u32,
    size: u32,
    at: u32,
    deflated: bool,
}

impl Item {
    fn both(&self, mut h: Vec<u8>) -> Vec<u8> {
        h.extend(if self.deflated { [8, 0] } else { [0, 0] });
        h.extend(MOMENT);
        [self.crc, self.packed, self.size].iter().for_each(|n| h.extend(n.to_le_bytes()));
        h.extend((self.name.len() as u16).to_le_bytes());
        h
    }
    /// What stands in front of the contents.
    fn head(&self) -> Vec<u8> {
        let mut h = self.both(b"PK\x03\x04\x14\0\0\x08".to_vec());
        h.extend([0, 0]);
        h.extend(self.name.as_bytes());
        h
    }
    /// What stands in the list at the end.
    fn entry(&self) -> Vec<u8> {
        let mut h = self.both(b"PK\x01\x02\x14\x03\x14\0\0\x08".to_vec());
        h.extend([0; 8]);
        h.extend((0o100_600u32 << 16).to_le_bytes());
        h.extend(self.at.to_le_bytes());
        h.extend(self.name.as_bytes());
        h
    }
}

/// Writes the oldest and best understood form of ZIP. Up to 4 GB.
struct Zip {
    out: BufWriter<File>,
    items: Vec<Item>,
    list: Vec<Value>,
}
impl Zip {
    fn add(&mut self, name: &str, mut from: impl Read, deflate: bool) -> Result<()> {
        let too_large = || format!("{name} makes the package larger than 4 GB. Fetch large evidence one by one instead");
        let at = u32::try_from(self.out.stream_position()?).with_context(too_large)?;
        let mut i = Item { name: name.into(), crc: 0, packed: 0, size: 0, at, deflated: deflate };
        self.out.write_all(&i.head())?;
        let start = self.out.stream_position()?;
        let (mut crc, mut sha, mut size, mut b) = (crc32fast::Hasher::new(), Sha256::new(), 0u64, vec![0; 128 * 1024]);
        let mut pump = |to: &mut dyn Write| -> std::io::Result<()> {
            loop {
                let n = from.read(&mut b)?;
                if n == 0 {
                    return Ok(());
                }
                crc.update(&b[..n]);
                sha.update(&b[..n]);
                size += n as u64;
                to.write_all(&b[..n])?;
            }
        };
        if deflate {
            let mut z = flate2::write::DeflateEncoder::new(&mut self.out, flate2::Compression::default());
            pump(&mut z)?;
            z.finish()?;
        } else {
            pump(&mut self.out)?;
        }
        let end = self.out.stream_position()?;
        (i.crc, i.packed, i.size) = (crc.finalize(), u32::try_from(end - start).with_context(too_large)?, u32::try_from(size).with_context(too_large)?);
        self.out.seek(SeekFrom::Start(at.into()))?;
        self.out.write_all(&i.head())?;
        self.out.seek(SeekFrom::Start(end))?;
        self.list.push(json!({"path": name, "size": size, "sha256": hex::encode(sha.finalize())}));
        self.items.push(i);
        Ok(())
    }
    fn finish(mut self) -> Result<File> {
        let start = u32::try_from(self.out.stream_position()?).context("the package is larger than 4 GB")?;
        for i in &self.items {
            self.out.write_all(&i.entry())?;
        }
        let end = u32::try_from(self.out.stream_position()?).context("the package is larger than 4 GB")?;
        let n = (self.items.len() as u16).to_le_bytes();
        let mut h = b"PK\x05\x06\0\0\0\0".to_vec();
        h.extend(n);
        h.extend(n);
        h.extend((end - start).to_le_bytes());
        h.extend(start.to_le_bytes());
        h.extend([0, 0]);
        self.out.write_all(&h)?;
        let f = self.out.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        Ok(f)
    }
}
/// 1980-01-01. The real times are inside, where they are signed.
const MOMENT: [u8; 4] = [0, 0, 0x21, 0];

pub struct About<'a> {
    pub tenant: &'a str,
    pub incident: i64,
    pub by: &'a str,
    pub report: String,
    /// The incident as the console shows it.
    pub head: &'a Value,
    pub case: &'a Case,
}

/// Writes the package to `out`. The files under `shelf` are checked while they are copied.
pub fn make(c: &Connection, parsers: &crate::parse::Parsers, key: &Ed25519KeyPair, shelf: &Path, a: &About, out: File) -> Result<()> {
    let mut z = Zip { out: BufWriter::new(out), items: vec![], list: vec![] };
    z.add("README.txt", README.as_bytes(), true)?;
    z.add("report.md", a.report.as_bytes(), true)?;
    let line = timeline::build(c, parsers, shelf, a.tenant, a.incident, a.case, &Default::default())?;
    z.add("timeline.jsonl", timeline::jsonl(&line).as_bytes(), true)?;
    z.add("timeline.csv", timeline::csv(&line).as_bytes(), true)?;
    let events: String = a.head["events"].as_array().into_iter().flatten().map(|e| format!("{}\n", json!({"id": e["id"], "time": e["time"], "raw": e["raw"]}))).collect();
    z.add("events.jsonl", events.as_bytes(), true)?;
    let exhibits: Vec<(i64, String, String, String, String, i64, i64, String)> = c
        .prepare_cached("SELECT id,host,kind,name,sha256,size,received,agent FROM evidence_of WHERE incident_id=?1 AND tenant=?2 AND json_extract(summary,'$.removed') IS NULL ORDER BY id")?
        .query_map(params![a.incident, a.tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?
        .collect::<rusqlite::Result<_>>()?;
    z.add("custody.jsonl", custody(c, a.tenant, a.incident, &exhibits.iter().map(|x| x.0).collect::<Vec<_>>())?.as_bytes(), true)?;
    let (mut done, mut about, mut lost) = (std::collections::BTreeSet::new(), Vec::new(), std::collections::BTreeSet::new());
    for (id, host, kind, name, sha, size, received, agent) in &exhibits {
        let path = format!("evidence/{sha}.zst");
        let mut one = json!({"id": id, "host": host, "kind": kind, "name": name, "sha256": sha, "size": size, "received": received, "agent": agent, "file": path});
        if done.insert(sha.clone()) {
            let from = shelf.join(format!("{sha}.zst"));
            // Whatever is gone or was changed is not packed, and the signed list says so.
            match super::unpack(&from).and_then(unpacked) {
                Ok((own, _)) if &own == sha => z.add(&path, File::open(&from)?, false)?,
                r => {
                    eprintln!("evidence {id} is not in the package: {}", r.err().map_or("it is no longer what the agent sent".into(), |e| format!("{e:#}")));
                    lost.insert(sha.clone());
                }
            }
        }
        if lost.contains(sha) {
            one["file"] = Value::Null;
            one["missing"] = json!("it is gone or damaged on the server");
        }
        about.push(one);
    }
    let (n, last) = audit::head(c)?.unwrap_or_default();
    let manifest = json!({"format": "nabasiem evidence package 1", "tenant": a.tenant, "incident": a.incident, "title": a.head["title"], "made": now_ms(), "made_by": a.by, "version": env!("CARGO_PKG_VERSION"),
        "key": hex::encode(key.public_key()), "audit": {"entries": n, "last": last}, "evidence": about, "files": z.list});
    let manifest = serde_json::to_string_pretty(&manifest)?;
    z.add("manifest.json", manifest.as_bytes(), true)?;
    z.add("manifest.sig", hex::encode(key.sign(manifest.as_bytes())).as_bytes(), true)?;
    z.finish()?;
    Ok(())
}

/// The entries of the audit log about an incident and its evidence. Each carries the
/// hash of the one before it, so a changed entry shows.
fn custody(c: &Connection, tenant: &str, incident: i64, exhibits: &[i64]) -> Result<String> {
    let mut st = c.prepare_cached(
        "SELECT seq,time,tenant,actor,what,detail,prev,hash FROM audit WHERE tenant=?1 AND (json_extract(detail,'$.incident')=?2 OR json_extract(detail,'$.exhibit') IN (SELECT value FROM json_each(?3))) ORDER BY seq")?;
    let rows = st.query_map(params![tenant, incident, json!(exhibits).to_string()], |r| {
        Ok(json!({"seq": r.get::<_, i64>(0)?, "time": r.get::<_, i64>(1)?, "tenant": r.get::<_, String>(2)?, "actor": r.get::<_, String>(3)?, "what": r.get::<_, String>(4)?, "detail": r.get::<_, String>(5)?,
            "prev": r.get::<_, String>(6)?, "hash": r.get::<_, String>(7)?}))
    })?;
    rows.map(|r| Ok(format!("{}\n", r?))).collect()
}

/// Fingerprint and size.
fn unpacked(mut from: impl Read) -> Result<(String, u64)> {
    let (mut h, mut size, mut b) = (Sha256::new(), 0, vec![0; 128 * 1024]);
    loop {
        let n = from.read(&mut b)?;
        if n == 0 {
            return Ok((hex::encode(h.finalize()), size));
        }
        h.update(&b[..n]);
        size += n as u64;
    }
}

/// Reads a package that may come from anyone.
struct Package {
    f: File,
    items: Vec<Item>,
}
impl Package {
    fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let len = f.metadata()?.len();
        ensure!(len >= 22, "this is not a package");
        let mut e = [0; 22];
        f.seek(SeekFrom::End(-22))?;
        f.read_exact(&mut e)?;
        ensure!(e.starts_with(b"PK\x05\x06"), "this is not a complete package");
        let n4 = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let n2 = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as usize;
        let (n, size, start) = (n2(&e, 10), n4(&e, 12), n4(&e, 16));
        ensure!(u64::from(start) + u64::from(size) + 22 == len, "something was added to this package or cut from it");
        let mut d = vec![0; size as usize];
        f.seek(SeekFrom::Start(start.into()))?;
        f.read_exact(&mut d)?;
        let (mut items, mut i) = (Vec::new(), 0);
        for _ in 0..n {
            ensure!(d.len() >= i + 46 && d[i..].starts_with(b"PK\x01\x02"), "the list of files is damaged");
            let (name, more) = (n2(&d, i + 28), n2(&d, i + 30) + n2(&d, i + 32));
            let text = d.get(i + 46..i + 46 + name).context("the list of files is damaged")?;
            // Exactly as this program writes it, so that every other program sees the same files.
            let item = Item { name: String::from_utf8(text.to_vec()).context("a file has an unreadable name")?, crc: n4(&d, i + 16), packed: n4(&d, i + 20), size: n4(&d, i + 24), at: n4(&d, i + 42), deflated: n2(&d, i + 10) == 8 };
            let end = i + 46 + name;
            ensure!(more == 0 && d[i..end] == item.entry(), "the list of files was changed at {:?}", item.name);
            items.push(item);
            i = end;
        }
        ensure!(i == d.len() && e[..10] == *b"PK\x05\x06\0\0\0\0".iter().chain(&e[10..12]).copied().collect::<Vec<_>>() && e[20..22] == [0, 0], "the end of the package was changed");
        // No gaps either, where something could hide.
        let mut at = 0;
        for i in &items {
            let head = i.head();
            let mut own = vec![0; head.len()];
            f.seek(SeekFrom::Start(at))?;
            f.read_exact(&mut own)?;
            ensure!(u64::from(i.at) == at && own == head, "{:?} was changed or moved", i.name);
            at += head.len() as u64 + u64::from(i.packed);
        }
        ensure!(at == u64::from(start), "something was added to this package");
        Ok(Self { f, items })
    }
    fn read(&self, name: &str) -> Result<Box<dyn Read>> {
        let mut same = self.items.iter().filter(|i| i.name == name);
        let i = same.next().with_context(|| format!("{name} is missing"))?;
        // Two files of one name: other programs might show the one that was not checked.
        ensure!(same.next().is_none(), "{name} is there twice");
        let mut f = self.f.try_clone()?;
        f.seek(SeekFrom::Start(u64::from(i.at) + i.head().len() as u64))?;
        // The handles share one position, so each file is read into memory or to its end before the next.
        let raw = BufReader::new(f).take(i.packed.into());
        Ok(if i.deflated { Box::new(flate2::read::DeflateDecoder::new(raw).take(u64::from(i.size) + 1)) } else { Box::new(raw) })
    }
    fn text(&self, name: &str, most: u64) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        self.read(name)?.take(most + 1).read_to_end(&mut b)?;
        ensure!(b.len() as u64 <= most, "{name} is too large");
        Ok(b)
    }
}

/// Checks a package without a server. `key` is the one the reader trusts, in hex.
pub fn verify(path: &Path, key: Option<&str>) -> Result<String> {
    let p = Package::open(path).context("this is no evidence package, or it is damaged")?;
    let text = p.text("manifest.json", 8 << 20).context("the manifest is missing or damaged")?;
    let m = super::json(&text).context("the manifest is not readable")?;
    let own = m["key"].as_str().unwrap_or("").to_string();
    ensure!(own.len() == 64 && own.bytes().all(|b| b.is_ascii_hexdigit()), "the key is not readable");
    let sig = hex::decode(p.text("manifest.sig", 1024)?).context("the signature is not readable")?;
    if let Some(k) = key {
        ensure!(k.eq_ignore_ascii_case(&own), "the package was signed with another key: {own}");
    }
    UnparsedPublicKey::new(&ED25519, hex::decode(&own).context("the key is not readable")?).verify(&text, &sig).map_err(|_| anyhow::anyhow!("the signature is wrong: the manifest was changed"))?;
    let files = m["files"].as_array().context("the manifest names no files")?;
    ensure!(files.len() + 2 == p.items.len(), "the package holds {} files, but the manifest names {}", p.items.len() - 2, files.len());
    let mut bytes = 0;
    for f in files {
        let (name, sha) = (f["path"].as_str().unwrap_or(""), f["sha256"].as_str().unwrap_or(""));
        let (own, size) = unpacked(p.read(name)?).with_context(|| format!("{name} was changed or is damaged"))?;
        ensure!(own == sha && p.items.iter().any(|i| i.name == name && u64::from(i.size) == size), "{name} was changed");
        bytes += f["size"].as_u64().unwrap_or(0);
        if let Some(inner) = name.strip_prefix("evidence/").and_then(|n| n.strip_suffix(".zst")) {
            let mut z = zstd::stream::Decoder::new(p.read(name)?)?;
            z.window_log_max(24)?;
            ensure!(unpacked(z).with_context(|| format!("{name} cannot be unpacked"))?.0 == inner, "the contents of {name} do not match its name");
        }
    }
    for l in String::from_utf8_lossy(&p.text("custody.jsonl", 256 << 20)?).lines() {
        let e = super::json(l.as_bytes()).context("the record of custody is not readable")?;
        ensure!(audit::matches(&e), "entry {} of the record of custody was changed", e["seq"]);
    }
    let made = chrono::DateTime::from_timestamp_millis(m["made"].as_i64().unwrap_or(0)).unwrap_or_default().format("%Y-%m-%d %H:%M UTC");
    let evidence = m["evidence"].as_array().map_or(&[][..], |a| a);
    let gone = evidence.iter().filter(|e| !e["missing"].is_null()).count();
    let gone = if gone > 0 { format!(" {gone} more could not be packed, because the server did not have them whole.") } else { String::new() };
    Ok(format!("Nothing was changed: {} files, {:.1} MB, {} piece(s) of evidence.{gone}\nIncident {} ({}), packed on {made} by {}.\nSigned with the key {own}\n{}",
        files.len(), bytes as f64 / 1e6, evidence.iter().filter(|e| e["missing"].is_null()).count(), m["incident"], crate::brief::sanitize(m["title"].as_str().unwrap_or("")), crate::brief::sanitize(m["made_by"].as_str().unwrap_or("")),
        if key.is_some() { "That is the key you trust." } else { "Compare it with what 'nabasiem key' prints on the server. Without that, anyone could have made this package." }))
}

/// One piece of what `nabasiem-agent examine` left in a folder.
pub struct Found {
    kind: &'static str,
    sha: String,
    name: String,
    path: std::path::PathBuf,
    host: String,
    taken: i64,
    size: u64,
    read: super::Reading,
}

/// Reads such a folder, without the database. It may come from anywhere.
pub fn collected(parsers: &crate::parse::Parsers, rules: &Path, folder: &Path) -> Result<Vec<Found>> {
    let mut sums = String::new();
    File::open(folder.join("SHA256")).with_context(|| format!("{} holds no file called SHA256, so it is not a collection", folder.display()))?.take(64 << 10).read_to_string(&mut sums)?;
    let mut found = Vec::new();
    for l in sums.lines() {
        let Some((sha, name)) = l.split_once("  ") else { continue };
        let (sha, name) = (sha.trim().to_lowercase(), name.trim());
        let Some(kind) = ["snapshot", "examination"].into_iter().find(|k| name.starts_with(k)) else { continue };
        ensure!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) && !name.contains(['/', '\\']) && !name.contains(char::is_control) && found.len() < 10, "the file SHA256 is damaged");
        let path = folder.join(name);
        ensure!(std::fs::symlink_metadata(&path).with_context(|| format!("{name} is missing"))?.is_file(), "{name} is not a file");
        // The name is that of the packed file, the fingerprint that of its contents.
        let (own, size) = unpacked(super::unpack(&path)?.take(super::MAX_READ + 1))?;
        ensure!(size <= super::MAX_READ, "{name} is too large");
        ensure!(own == sha, "{name} does not match its fingerprint. It was changed after it was collected");
        let head = head(kind, &path)?;
        let host = crate::respond::clean(head["host"].as_str().unwrap_or(""), 255).to_lowercase();
        ensure!(!host.is_empty(), "{name} does not say which machine it is from");
        found.push(Found { kind, sha, name: name.into(), host, taken: head["taken"].as_i64().unwrap_or_else(now_ms), size, read: super::read(kind, &path, "", parsers, rules)?, path });
    }
    ensure!(!found.is_empty(), "the file SHA256 names nothing that can be imported");
    Ok(found)
}

/// Takes in what was collected. Without an incident, it makes one.
pub fn import(c: &Connection, shelf: &Path, found: &[Found], tenant: &str, incident: Option<i64>, by: &str) -> Result<(i64, Vec<String>)> {
    ensure!(store::tenant_id(c, tenant)?.is_some() || c.query_row("SELECT EXISTS(SELECT 1 FROM tokens WHERE tenant=?1)", [tenant], |r| r.get(0))?, "there is no tenant called '{tenant}'");
    let data_dir = shelf.parent().unwrap_or(shelf);
    std::fs::create_dir_all(shelf)?;
    #[cfg(unix)]
    store::hand_over(&File::open(shelf)?, data_dir)?;
    let (mut said, mut into) = (Vec::new(), incident);
    for Found { kind, sha, name, path, host, taken, size, read: r } in found {
        let id = match into {
            Some(id) => {
                ensure!(c.query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id=?1 AND tenant=?2 AND status='open')", params![id, tenant], |r| r.get::<_, bool>(0))?, "there is no open incident {id} in '{tenant}'");
                id
            }
            None => {
                let score = r.clues.iter().map(|c| c.level).max().map_or(0, |l| match l.as_str() { "critical" => 80, "high" => 60, "medium" => 30, _ => 10 });
                let now = now_ms();
                c.execute("INSERT INTO incidents(tenant,title,status,score,final_score,first_seen,last_seen,created,updated) VALUES(?1,?2,'open',?3,?3,?4,?4,?5,?5)", params![tenant, format!("Examination of {host}"), score, taken, now])?;
                let id = c.last_insert_rowid();
                audit::record(c, tenant, by, "incident.opened", json!({"incident": id, "reason": "imported a collection"}))?;
                into = Some(id);
                id
            }
        };
        c.execute("INSERT OR IGNORE INTO incident_entities VALUES(?1,?2,'host',?3,?4,1)", params![id, tenant, host, taken])?;
        if c.query_row("SELECT EXISTS(SELECT 1 FROM exhibits WHERE incident_id=?1 AND sha256=?2)", params![id, sha], |r| r.get::<_, bool>(0))? {
            said.push(format!("{name} was there already"));
            continue;
        }
        let to = shelf.join(format!("{sha}.zst"));
        let part = shelf.join(format!("{sha}.import"));
        std::fs::copy(path, &part)?;
        // It could have been replaced since it was read.
        ensure!(unpacked(super::unpack(&part)?.take(super::MAX_READ + 1))?.0 == *sha, "{name} was changed meanwhile");
        let f = File::open(&part)?;
        store::hand_over(&f, data_dir)?;
        f.sync_all()?;
        std::fs::rename(&part, &to)?;
        // Orders have numbers above zero. Whatever came without one gets a number below.
        let number: i64 = c.query_row("SELECT MIN(0,COALESCE(MIN(order_id),0))-1 FROM exhibits", [], |r| r.get(0))?;
        c.execute("INSERT INTO exhibits(tenant,incident_id,order_id,host,agent,kind,name,sha256,size,received,clues,alive,summary) VALUES(?1,?2,?3,?4,?5,?6,'',?7,?8,?9,?10,?11,?12)",
            params![tenant, id, number, host, format!("by hand: {by}"), kind, sha, *size as i64, now_ms(), serde_json::to_string(&r.clues)?, serde_json::to_string(&r.alive)?, r.summary.to_string()])?;
        audit::record(c, tenant, by, "evidence.imported", json!({"exhibit": c.last_insert_rowid(), "incident": id, "host": host, "kind": kind, "sha256": sha, "size": size, "taken": taken}))?;
        let bad = r.clues.iter().filter(|c| c.level >= crate::model::Level::High).count();
        said.push(format!("{name} from {host}: {} observation(s), {bad} of them serious", r.clues.len()));
    }
    Ok((into.context("nothing was imported")?, said))
}

/// Machine and time of a collection.
fn head(kind: &str, path: &Path) -> Result<Value> {
    let b = BufReader::new(super::unpack(path)?.take(super::MAX_READ));
    if kind == "snapshot" {
        return Ok(serde_json::from_reader(b)?);
    }
    let l = std::io::BufRead::lines(b).next().context("the examination is empty")??;
    Ok(serde_json::from_str(&l)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_package_is_noticed() {
        let d = tempfile::tempdir().unwrap();
        let c = store::open(d.path()).unwrap();
        let k = key(&c, d.path()).unwrap();
        assert_eq!(key(&c, d.path()).unwrap().public_key().as_ref(), k.public_key().as_ref());
        let shelf = d.path().join("evidence");
        std::fs::create_dir_all(&shelf).unwrap();
        let body = br#"{"system":"linux","host":"web01","parts":{},"since":0}"#;
        let sha = hex::encode(Sha256::digest(body));
        std::fs::write(shelf.join(format!("{sha}.zst")), zstd::encode_all(&body[..], 3).unwrap()).unwrap();
        c.execute("INSERT INTO exhibits(tenant,incident_id,order_id,host,agent,kind,name,sha256,size,received) VALUES('t',1,5,'web01','a','snapshot','',?1,?2,9)", params![sha, body.len() as i64]).unwrap();
        audit::record(&c, "t", "agent a", "evidence.stored", json!({"exhibit": 1, "incident": 1, "sha256": sha})).unwrap();
        audit::record(&c, "t", "x", "other", json!({"incident": 2})).unwrap();
        let parsers = crate::parse::Parsers::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../parsers")).unwrap();
        let file = d.path().join("p.zip");
        let about = About { tenant: "t", incident: 1, by: "ann", report: "# Report".into(), head: &json!({"title": "Break-in", "events": [{"id": "1-0", "raw": "x"}]}), case: &Case::default() };
        make(&c, &parsers, &k, &shelf, &about, File::create(&file).unwrap()).unwrap();
        let own = hex::encode(k.public_key());
        let said = verify(&file, Some(&own)).unwrap();
        assert!(said.contains("Nothing was changed") && said.contains("1 piece(s)"), "{said}");
        assert!(verify(&file, Some(&"0".repeat(64))).unwrap_err().to_string().contains("another key"));
        let good = std::fs::read(&file).unwrap();
        // Every single byte matters, also those that only other programs look at. The one
        // exception: a packed file ends within a byte, and the bits after that mean nothing.
        let ends: Vec<usize> = Package::open(&file).unwrap().items.iter().filter(|i| i.deflated).map(|i| i.at as usize + i.head().len() + i.packed as usize - 1).collect();
        for i in (0..good.len()).filter(|i| !ends.contains(i)) {
            let mut b = good.clone();
            b[i] ^= 1 << (i % 8);
            std::fs::write(&file, &b).unwrap();
            assert!(verify(&file, None).is_err(), "byte {i} of {} was changed and nobody noticed", good.len());
        }
        // Nor can a file be hidden in front, with all places in the list moved.
        let (end, extra) = (good.len() - 22, Item { name: "extra.txt".into(), crc: 0, packed: 4, size: 4, at: 0, deflated: false });
        let start = u32::from_le_bytes(good[end + 16..end + 20].try_into().unwrap()) as usize;
        let front = [extra.head(), b"evil".to_vec()].concat();
        let (mut list, mut i) = (good[start..end].to_vec(), 0);
        while i < list.len() {
            let at = u32::from_le_bytes(list[i + 42..i + 46].try_into().unwrap()) + front.len() as u32;
            list[i + 42..i + 46].copy_from_slice(&at.to_le_bytes());
            i += 46 + u16::from_le_bytes([list[i + 28], list[i + 29]]) as usize;
        }
        let mut tail = good[end..].to_vec();
        tail[16..20].copy_from_slice(&((start + front.len()) as u32).to_le_bytes());
        std::fs::write(&file, [&front[..], &good[..start], &list, &tail].concat()).unwrap();
        assert!(verify(&file, None).is_err(), "something is hidden in front");
        std::fs::write(&file, [&good[..], b"more"].concat()).unwrap();
        assert!(verify(&file, None).is_err());
        // A tool that everybody has can open it, too.
        std::fs::write(&file, &good).unwrap();
        if let Ok(o) = std::process::Command::new("python3").args(["-I", "-c", "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print(len(z.namelist()))"]).arg(&file).output() {
            assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "9", "{}", String::from_utf8_lossy(&o.stderr));
        }
    }
}
