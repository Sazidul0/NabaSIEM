//! The files that agents hand in. They are too large for the log, so they go from node to node
//! on their own. The database says which there have to be, and each is named by the fingerprint
//! of what is in it, so that nobody has to trust the node it comes from.
use super::core::Key;
use super::db::Pieces;
use super::Here;
use anyhow::{ensure, Context, Result};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub const FILE: &str = "/-/evidence/";
/// Unpacked. An agent may send no more than 1 GB, packed.
const MOST: u64 = 64 << 30;
/// Files without a row in the database are left alone for this long, because the row may still come.
const ORPHAN: Duration = Duration::from_secs(3600);

fn shelf(data: &Path) -> PathBuf {
    data.join("evidence")
}
/// The name comes from another node, and may lead nowhere else.
fn named(data: &Path, sha: &str) -> Option<PathBuf> {
    let good = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    good.then(|| shelf(data).join(format!("{sha}.zst")))
}

/// Sends a file of this node, as it lies on the shelf.
fn body(path: PathBuf) -> std::io::Result<Body> {
    let mut f = std::fs::File::open(path)?;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::task::spawn_blocking(move || loop {
        let mut b = vec![0; 256 << 10];
        let r = f.read(&mut b).map(|n| b.truncate(n)).map(|_| axum::body::Bytes::from(b));
        // At the end nothing more is sent, and after an error only that.
        let (end, bad) = (r.as_ref().is_ok_and(|b| b.is_empty()), r.is_err());
        if end || tx.blocking_send(r).is_err() || bad {
            break;
        }
    });
    Ok(Body::new(Pieces(rx)))
}

/// Takes a file in, and believes it only after reading it.
async fn take(data: &Path, sha: &str, mut from: Body) -> Result<()> {
    let to = named(data, sha).context("this is no name of a file")?;
    if to.exists() {
        return Ok(());
    }
    tokio::fs::create_dir_all(shelf(data)).await?;
    let new = Part(shelf(data).join(format!("{sha}-{:x}.part", rand::random::<u64>())));
    let mut f = tokio::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new.0).await?;
    while let Some(b) = tokio::time::timeout(Duration::from_secs(60), from.frame()).await? {
        if let Some(b) = b?.data_ref() {
            f.write_all(b).await?;
        }
    }
    f.sync_all().await?;
    drop(f);
    let (sha, data) = (sha.to_string(), data.to_path_buf());
    tokio::task::spawn_blocking(move || {
        let mut z = zstd::stream::Decoder::new(std::fs::File::open(&new.0)?)?.take(MOST);
        let (mut h, mut b) = (Sha256::new(), vec![0; 256 << 10]);
        loop {
            let n = z.read(&mut b)?;
            if n == 0 {
                break;
            }
            h.update(&b[..n]);
        }
        ensure!(hex::encode(h.finalize()) == sha, "what came is not what was asked for");
        std::fs::rename(&new.0, to)?;
        Ok(std::fs::File::open(shelf(&data))?.sync_all()?)
    })
    .await?
}
struct Part(PathBuf);
impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Answers another node that wants a file, or brings one.
pub async fn answer(here: &Here, req: axum::extract::Request) -> Response {
    let sha = req.uri().path().trim_start_matches(FILE).to_string();
    let Some(path) = named(&here.data, &sha) else { return StatusCode::BAD_REQUEST.into_response() };
    if req.method() == axum::http::Method::GET {
        return body(path).map_or(StatusCode::NOT_FOUND.into_response(), |b| b.into_response());
    }
    match take(&here.data, &sha, req.into_body()).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            eprintln!("A piece of evidence from another node was not taken: {e:#}");
            StatusCode::BAD_REQUEST.into_response()
        }
    }
}

impl Here {
    /// Nodes with a database, other than this one.
    fn shelves(&self) -> Vec<Key> {
        self.known.iter().filter(|(k, n)| **k != self.node.me.id.key && !n.1).map(|(k, _)| *k).collect()
    }
    async fn bring(&self, to: Key, sha: &str) -> Result<()> {
        let path = named(&self.data, sha).context("no name")?;
        let req = hyper::Request::put(format!("{FILE}{sha}")).header(hyper::header::HOST, "node").body(body(path)?)?;
        let r = self.links.ask(to, req).await.map_err(|e| e.0)?;
        ensure!(r.status().is_success(), "the answer was {}", r.status());
        Ok(())
    }
    async fn fetch(&self, from: Key, sha: &str) -> Result<()> {
        let req = hyper::Request::get(format!("{FILE}{sha}")).header(hyper::header::HOST, "node").body(Body::empty())?;
        let r = tokio::time::timeout(Duration::from_secs(60), self.links.ask(from, req)).await?.map_err(|e| e.0)?;
        ensure!(r.status().is_success(), "the answer was {}", r.status());
        take(&self.data, sha, Body::new(r.into_body())).await
    }

    /// Looks every few seconds for files that this node lacks, and for those that nobody needs.
    pub async fn keep_evidence(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if !self.readable.load(Ordering::Acquire) {
                continue;
            }
            let data = self.data.clone();
            let leads = self.node.view.borrow().leads;
            let lacks = tokio::task::spawn_blocking(move || lacking(&data, !leads)).await;
            let lacks = match lacks {
                Ok(Ok(l)) => l,
                Ok(Err(e)) => {
                    eprintln!("Looking for evidence that is missing here: {e:#}");
                    continue;
                }
                Err(_) => continue,
            };
            for sha in lacks {
                let leader = self.node.view.borrow().leader.map(|l| l.key);
                let mut from = self.shelves();
                from.sort_by_key(|k| Some(*k) != leader);
                for k in from {
                    if self.fetch(k, &sha).await.is_ok() {
                        break;
                    }
                }
            }
        }
    }
}

fn lacking(data: &Path, tidy: bool) -> Result<Vec<String>> {
    let c = crate::store::open_reader(data)?;
    let want: HashSet<String> = c.prepare("SELECT DISTINCT sha256 FROM exhibits WHERE json_extract(summary,'$.removed') IS NULL")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let mut have = HashSet::new();
    for e in std::fs::read_dir(shelf(data)).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(sha) = name.strip_suffix(".zst") else { continue };
        let old = || e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|t| t > ORPHAN));
        if tidy && !want.contains(sha) && old() {
            // The leader has deleted it.
            let _ = std::fs::remove_file(e.path());
        } else {
            have.insert(sha.to_string());
        }
    }
    Ok(want.into_iter().filter(|w| !have.contains(w) && named(data, w).is_some()).collect())
}

/// Before an agent hears that a file is safe, and deletes its own: it lies on a second node if
/// any can be reached. What cannot be brought now is fetched later.
pub async fn spread(sha: &str) {
    let Some(h) = super::here() else { return };
    let mut all = tokio::task::JoinSet::new();
    for k in h.shelves() {
        let (h, sha) = (h.clone(), sha.to_string());
        all.spawn(async move { tokio::time::timeout(Duration::from_secs(120), h.bring(k, &sha)).await.is_ok_and(|r| r.is_ok()) });
    }
    while let Some(r) = all.join_next().await {
        if r.unwrap_or(false) {
            // The others go on without anybody waiting for them.
            all.detach_all();
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_what_its_name_promises_is_taken_and_only_onto_the_shelf() {
        let d = tempfile::tempdir().unwrap();
        let sha = hex::encode(Sha256::digest(b"found on a machine"));
        let z = |b: &[u8]| Body::from(zstd::bulk::compress(b, 1).unwrap());
        assert!(take(d.path(), &sha, z(b"something else")).await.is_err());
        assert!(take(d.path(), &sha, Body::from("no zstd at all")).await.is_err());
        for bad in ["../../etc/passwd", "", &sha[1..], &sha.to_uppercase(), &format!("{}/", &sha[1..])] {
            assert!(take(d.path(), bad, z(b"found on a machine")).await.is_err(), "{bad}");
        }
        assert_eq!(std::fs::read_dir(shelf(d.path())).unwrap().count(), 0, "nothing stays behind");
        take(d.path(), &sha, z(b"found on a machine")).await.unwrap();
        let back = body(named(d.path(), &sha).unwrap()).unwrap().collect().await.unwrap().to_bytes();
        assert_eq!(zstd::bulk::decompress(&back, 100).unwrap(), b"found on a machine");
    }
}
