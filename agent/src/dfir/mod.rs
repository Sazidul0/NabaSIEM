//! The forensic module. It reads what happened on this machine and changes nothing.
//! Leave it out with `--no-default-features`: then none of this code is in the program.
//!
//! Three depths, so that nobody waits or sends more than the question needs:
//! - `state` takes a picture in seconds, before anything is changed,
//! - `deep` looks for traces of the past for some minutes, at the lowest priority,
//! - one file, or the memory of one program, when these point to it.
//!
//! Everything is read and understood here. Only what it says travels, not the disk.
pub mod deep;
pub mod memory;
pub mod state;
pub mod traces;
pub mod yara;

use crate::config::Config;
use crate::respond::{files, host, Order};
use crate::send::Client;
use crate::sys;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Orders that belong to this module.
pub const VERBS: &[&str] = &["collect_evidence", "examine_host", "collect_file", "collect_memory"];
/// These take minutes, so they run beside everything else.
pub fn is_long(verb: &str) -> bool {
    matches!(verb, "examine_host" | "collect_memory")
}

/// Packs what is written, and takes its fingerprint on the way.
struct Packed {
    z: zstd::stream::Encoder<'static, File>,
    hash: Sha256,
    size: u64,
}
impl Packed {
    fn create(f: File) -> io::Result<Self> {
        Ok(Self { z: zstd::stream::Encoder::new(f, 3)?, hash: Sha256::new(), size: 0 })
    }
    fn finish(self) -> io::Result<(String, u64)> {
        self.z.finish()?.sync_all()?;
        Ok((hex::encode(self.hash.finalize()), self.size))
    }
}
impl Write for Packed {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.z.write_all(b)?;
        self.hash.update(b);
        self.size += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.z.flush()
    }
}

/// What one order works with.
pub struct Work<'a> {
    pub cfg: &'a Config,
    pub client: &'a Client,
    pub order: &'a Order,
    pub stop: &'a AtomicBool,
}

impl Work<'_> {
    pub fn carry_out(&self) -> Result<String> {
        let packed = self.cfg.respond.dir.join(format!("{}.evidence", self.order.id));
        let r = match self.order.verb.as_str() {
            "collect_evidence" => self.state(&packed),
            "examine_host" => self.examine(&packed),
            "collect_file" => self.file(&packed),
            "collect_memory" => self.memory(&packed),
            v => bail!("'{v}' is not part of the forensic module"),
        };
        let _ = std::fs::remove_file(&packed);
        r
    }

    fn hand_in(&self, kind: &str, name: &str, (sha256, size): &(String, u64), packed: &Path) -> Result<()> {
        let x = crate::send::Exhibit { order: self.order.id, kind, name, sha256, size: *size };
        let mut r = Ok(());
        for wait in [2, 10, 0] {
            r = self.client.exhibit(&x, packed);
            if r.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(wait));
        }
        r
    }

    fn state(&self, packed: &Path) -> Result<String> {
        let found = state::collect(&self.cfg.host, self.order.args["since"].as_i64().unwrap_or(0));
        let text = serde_json::to_vec(&found)?;
        self.hand_in("snapshot", "", &files::pack_to(&mut &text[..], packed, u64::MAX)?, packed)?;
        let missing = found["missing"].as_array().map_or(0, Vec::len);
        Ok(format!("The state of the machine was recorded{}", if missing > 0 { format!(". {missing} part(s) could not be read in full") } else { String::new() }))
    }

    fn packer(&self, packed: &Path) -> Result<Packed> {
        sys::private_dir(&self.cfg.respond.dir)?;
        Ok(Packed::create(sys::private_file().create(true).truncate(true).open(packed)?)?)
    }

    fn examine(&self, packed: &Path) -> Result<String> {
        let ask = deep::Ask { yara: self.order.yara.clone(), ..serde_json::from_value(self.order.args.clone()).context("the order is not understood")? };
        let mut out = self.packer(packed)?;
        let done = deep::examine(&self.cfg.host, &ask, &mut out, self.stop)?;
        self.hand_in("examination", "", &out.finish()?, packed)?;
        Ok(format!("The machine was examined: {} finding(s){}", done.rows, if done.short > 0 { format!(". {} part(s) are not complete", done.short) } else { String::new() }))
    }

    fn file(&self, packed: &Path) -> Result<String> {
        let o = self.order;
        let (mut f, name) = match o.args["pid"].as_u64() {
            // The program of a running process, even if its file was deleted.
            Some(_) => host::program_file(o)?,
            None => {
                let p = Path::new(o.text("path"));
                (files::open(p)?, p.display().to_string())
            }
        };
        let size = f.metadata()?.len();
        ensure!(size <= self.cfg.respond.max_file_mb << 20, "{name} is larger than 'max_file_mb' allows");
        let of = files::pack_to(&mut f, packed, self.cfg.respond.max_file_mb << 20).with_context(|| format!("copying {name}"))?;
        self.hand_in("file", &name, &of, packed)?;
        Ok(format!("{name} was copied ({} bytes)", of.1))
    }

    fn memory(&self, packed: &Path) -> Result<String> {
        let (pid, start) = host::program(self.order)?;
        let max = self.cfg.respond.max_memory_mb << 20;
        // It is packed on the way, but nobody knows how well beforehand.
        ensure!(sys::free_bytes(self.cfg.respond.dir.parent().unwrap_or(Path::new("/"))).is_none_or(|f| f > max + (1 << 30)), "there is not enough free space on this machine");
        let mut out = self.packer(packed)?;
        let got = memory::copy(pid, start, max, &mut out)?;
        let image = got["image"].as_str().unwrap_or("").to_string();
        // It may have become another one just before.
        self.order.means(pid, &image, start)?;
        self.hand_in("memory", &format!("{image} ({pid})"), &out.finish()?, packed)?;
        Ok(format!("{} of {} MB of the memory of {image} were copied", got["copied"].as_u64().unwrap_or(0) >> 20, got["of"].as_u64().unwrap_or(0) >> 20))
    }
}

/// For a machine without a server, or one that must not talk to any: writes the state
/// of the machine and an examination into a folder. `import` on the server reads both.
pub fn by_hand(host: &str, dir: &Path, days: i64, yara: String, stop: &AtomicBool) -> Result<Vec<String>> {
    let since = sys::now_ms() - days.clamp(1, 3650) * 86_400_000;
    ensure!(!dir.exists(), "{} exists already. Name a new folder", dir.display());
    sys::private_dir(dir)?;
    let mut said = Vec::new();
    let mut keep = |name: &str, write: &mut dyn FnMut(&mut Packed) -> Result<()>| -> Result<()> {
        let mut out = Packed::create(sys::private_file().create_new(true).open(dir.join(name))?)?;
        write(&mut out)?;
        said.push(format!("{}  {name}", out.finish()?.0));
        Ok(())
    };
    keep("snapshot.json.zst", &mut |out| Ok(serde_json::to_writer(out, &state::collect(host, since))?))?;
    keep("examination.jsonl.zst", &mut |out| deep::examine(host, &deep::Ask { since, logs_until: 0, yara: yara.clone() }, out, stop).map(drop))?;
    std::fs::write(dir.join("SHA256"), said.join("\n") + "\n")?;
    Ok(said)
}
