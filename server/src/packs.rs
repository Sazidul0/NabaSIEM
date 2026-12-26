//! Collections of rules that others publish. They are not part of this program, because
//! their licences differ and nobody needs all of them. Each known version has a fingerprint
//! here, so that what arrives is what was tried.
use crate::detect::Detector;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Rules of others live here, below the folder with your own.
pub const DIR: &str = "packs";
const NOTE: &str = "ABOUT.txt";
const MOST_BYTES: u64 = 64 << 20;
const MOST_FILES: usize = 20_000;

pub struct Pack {
    pub name: &'static str,
    /// Packs with the same place replace each other, because one holds the other.
    place: &'static str,
    file: &'static str,
    sha256: &'static str,
    pub what: &'static str,
}
/// The release of SigmaHQ that was tried with this program.
const VERSION: &str = "r2026-07-01";
const LICENCE: &str = "Detection Rule License 1.1 (https://github.com/SigmaHQ/Detection-Rule-License). The author of a rule must stay visible wherever it matches. The console does that.";
pub const PACKS: &[Pack] = &[
    Pack { name: "sigma-core", place: "sigma", file: "sigma_core.zip", sha256: "45ccbd62cbf0d7ccca6f44eaa010f86bb24f082b5411c5e22c71907e7770ee46",
        what: "Public Sigma rules, only the serious and well tested ones. Few false alarms. Start with this" },
    Pack { name: "sigma-core+", place: "sigma", file: "sigma_core%2B.zip", sha256: "188b56f8f4bf69b26c0201b4f192edbe8fef165c38b7ff9a9eafc3fe4f5f72ae",
        what: "The same and those of medium weight. Needs some exceptions at first" },
    Pack { name: "sigma-all", place: "sigma", file: "sigma_all_rules.zip", sha256: "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085",
        what: "Also experimental rules and those of sigma-threats" },
    Pack { name: "sigma-threats", place: "sigma-threats", file: "sigma_emerging_threats_addon.zip", sha256: "3f38ea7c174c7ceffbbf48548d00fbf413bf1dda45b3896cfcd60b5ce4b38f0a",
        what: "Rules about single attackers, malicious programs and weaknesses of the last years" },
];

fn find(name: &str) -> Result<&'static Pack> {
    PACKS.iter().find(|p| p.name == name).with_context(|| format!("there is no pack '{name}'. Choose from: {}", PACKS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ")))
}
/// Name, version and number of rules of what is installed.
pub fn installed(rules: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(rules.join(DIR)).into_iter().flatten().filter_map(|e| std::fs::read_to_string(e.ok()?.path().join(NOTE)).ok())
        .filter_map(|t| { let mut l = t.lines(); Some((l.next()?.to_string(), l.next()?.to_string())) }).collect();
    out.sort();
    out
}

fn fetch(url: &str, ca: Option<&Path>) -> Result<Vec<u8>> {
    let mut res = crate::notify::client(ca, Duration::from_secs(180), 5)?.get(url).header("user-agent", "rule-packs").call().with_context(|| format!("fetching {url}"))?;
    let mut out = Vec::new();
    res.body_mut().as_reader().take(MOST_BYTES + 1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= MOST_BYTES, "the pack is too large");
    Ok(out)
}

/// The places of a name inside an archive, if it can be a rule. Whoever made the archive
/// does not decide where files go.
fn inside(name: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = name.split('/').collect();
    let good = |p: &&str| !p.is_empty() && !p.starts_with('.') && p.len() < 200 && p.chars().all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c));
    (parts.len() < 12 && parts.iter().all(good) && name.ends_with(".yml")).then(|| parts.iter().collect())
}

/// Installs a pack. `from` is a file, a version, or nothing for the version that was tried.
pub fn add(rules: &Path, name: &str, from: Option<&str>, ca: Option<&Path>) -> Result<String> {
    let p = find(name)?;
    let (data, version) = match from {
        Some(f) if Path::new(f).is_file() => {
            ensure!(std::fs::metadata(f)?.len() <= MOST_BYTES, "{f} is too large");
            (std::fs::read(f)?, format!("from the file {}", Path::new(f).file_name().unwrap_or_default().to_string_lossy()))
        }
        Some(v) if v.len() < 40 && v.starts_with('r') && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => (fetch(&url(p, v), ca)?, v.to_string()),
        Some(v) => bail!("'{v}' is neither a file nor a version such as {VERSION}"),
        None => (fetch(&url(p, VERSION), ca)?, VERSION.to_string()),
    };
    let sha = hex::encode(Sha256::digest(&data));
    let known = sha == p.sha256;
    ensure!(known || from.is_some(), "what arrived has the fingerprint {sha} and not {}. Nothing was installed", p.sha256);
    let mut said = install(rules, p, &data, &if known { VERSION.to_string() } else { version }, &sha)?;
    if !known {
        said += &format!("\nThis version was not tried with this program. Its fingerprint is sha256:{sha}. Compare it with the one on the page of the release.");
    }
    Ok(said)
}
fn url(p: &Pack, version: &str) -> String {
    format!("https://github.com/SigmaHQ/sigma/releases/download/{version}/{}", p.file)
}

fn install(rules: &Path, p: &Pack, data: &[u8], version: &str, sha: &str) -> Result<String> {
    let to = rules.join(DIR).join(p.place);
    let (n, skipped) = put(&to, |new| fill(new, p, data, version, sha))?;
    let more = if skipped.is_empty() { String::new() } else { format!(" {} rules use something this program does not know and are left out.", skipped.len()) };
    Ok(format!("Installed {} ({version}) with {n} rules in {}.{more} A running server uses them within half a minute.\nLicence: {LICENCE}", p.name, to.display()))
}
/// Fills a folder and only then puts it in the place of the old one. Folders with a dot are
/// not read, so a running server never sees half of it.
fn put<T>(to: &Path, fill: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let (base, name) = (to.parent().context("no folder")?, to.file_name().context("no name")?.to_string_lossy());
    let (new, old) = (base.join(format!(".{name}-new")), base.join(format!(".{name}-old")));
    std::fs::create_dir_all(base).with_context(|| format!("making {}", base.display()))?;
    clear(&new)?;
    clear(&old)?;
    std::fs::create_dir(&new)?;
    let done = match fill(&new) {
        Ok(d) => d,
        Err(e) => {
            clear(&new)?;
            return Err(e);
        }
    };
    if to.exists() {
        std::fs::rename(to, &old)?;
    }
    if let Err(e) = std::fs::rename(&new, to) {
        let _ = std::fs::rename(&old, to);
        return Err(e).context("putting the new folder in its place");
    }
    clear(&old)?;
    Ok(done)
}
fn clear(d: &Path) -> Result<()> {
    match std::fs::remove_dir_all(d) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("deleting {}", d.display())),
        _ => Ok(()),
    }
}

fn fill(new: &Path, p: &Pack, data: &[u8], version: &str, sha: &str) -> Result<(usize, Vec<String>)> {
    let zip = new.join(".pack.zip");
    std::fs::write(&zip, data)?;
    let mut files = 0;
    crate::unzip::each(&zip, |n| inside(n).is_some(), |n, text| {
        files += 1;
        ensure!(files <= MOST_FILES, "the pack holds too many files");
        let to = new.join(inside(n).context("checked before")?);
        std::fs::create_dir_all(to.parent().context("a file without a folder")?)?;
        Ok(std::fs::write(to, text)?)
    })?;
    std::fs::remove_file(&zip)?;
    std::fs::write(new.join(NOTE), format!("{}\n{version}\nsha256:{sha}\n{LICENCE}\n", p.name))?;
    let d = Detector::load(new).context("reading the rules of the pack")?;
    let (one, many) = d.counts();
    ensure!(one > 0, "the pack holds no rules");
    Ok((one + many, d.skipped))
}

pub fn remove(rules: &Path, name: &str) -> Result<()> {
    let to = rules.join(DIR).join(find(name)?.place);
    let is = std::fs::read_to_string(to.join(NOTE)).ok().and_then(|t| t.lines().next().map(String::from));
    ensure!(is.as_deref() == Some(name), "{name} is not installed");
    clear(&to)
}

/// Turns rules of Wazuh 4 into rules for this program. Returns what to tell.
pub fn from_wazuh(rules: &Path, from: &[PathBuf], level: u8) -> Result<String> {
    use std::fmt::Write as _;
    let mut book = crate::wazuh::Book::read(from)?;
    let done = book.convert(level);
    let mut said = String::new();
    for b in &book.broken {
        writeln!(said, "Not read: {b}")?;
    }
    if done.rules > 0 {
        let to = rules.join("wazuh");
        let skipped = put(&to, |new| {
            let mut taken = std::collections::HashSet::new();
            for (name, text) in &done.files {
                let mut name: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "_-".contains(c) { c } else { '_' }).collect();
                let head = "# Converted from rules for Wazuh 4. The licence of the original applies.\n# Every 'rules from-wazuh' makes this folder anew, so change the original and not this file.\n";
                while !taken.insert(name.to_lowercase()) {
                    name.push_str("_2");
                }
                std::fs::write(new.join(format!("{name}.yml")), format!("{head}{text}"))?;
            }
            Ok(Detector::load(new)?.skipped)
        })?;
        for s in &skipped {
            writeln!(said, "Not usable: {s}")?;
        }
        writeln!(said, "Converted {} rules into {}. A running server uses them within half a minute.", done.rules, to.display())?;
    } else {
        writeln!(said, "No rule was converted.")?;
    }
    if done.below > 0 {
        writeln!(said, "{} rules are below level {level} and were left out, because each match here makes an alert. Others that build on them were converted with their conditions.", done.below)?;
    }
    let mut why: Vec<_> = done.left_out.iter().collect();
    why.sort_by_key(|(_, r)| std::cmp::Reverse(r.len()));
    let missing: usize = why.iter().map(|(_, r)| r.len()).sum();
    if missing > 0 {
        writeln!(said, "{missing} rules could not be converted:")?;
        for (w, r) in why {
            writeln!(said, "  {:>5}  {w}: {}{}", r.len(), r.iter().take(6).cloned().collect::<Vec<_>>().join(", "), if r.len() > 6 { ", ..." } else { "" })?;
        }
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const RULE: &str = "title: Odd program\nid: 5f6d1f0e-7f0e-4a57-9d3f-0f4d3c1b2a10\nstatus: test\nlevel: high\nauthor: Someone\nlogsource:\n  category: process_creation\n  product: linux\ndetection:\n  selection:\n    Image|endswith: /odd\n  condition: selection\n";

    fn archive(files: &[(&str, &str)]) -> Vec<u8> {
        crate::unzip::stored(files)
    }
    fn dir() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let rules = d.path().join("rules");
        std::fs::create_dir(&rules).unwrap();
        (d, rules)
    }
    fn file(d: &tempfile::TempDir, data: &[u8]) -> String {
        let f = d.path().join("pack.zip");
        std::fs::File::create(&f).unwrap().write_all(data).unwrap();
        f.to_str().unwrap().into()
    }

    #[test]
    fn a_pack_is_installed_replaced_and_removed_as_a_whole() {
        let (d, rules) = dir();
        let first = file(&d, &archive(&[("rules/linux/one.yml", RULE), ("README.md", "not a rule"), ("rules/two.yml", &RULE.replace("2a10", "2a11"))]));
        let said = add(&rules, "sigma-core", Some(&first), None).unwrap();
        assert!(said.contains("with 2 rules") && said.contains("was not tried") && said.contains("sha256:") && said.contains("Detection Rule License"), "{said}");
        assert_eq!(installed(&rules), [("sigma-core".to_string(), "from the file pack.zip".to_string())]);
        assert_eq!(Detector::load(&rules).unwrap().counts().0, 2, "the server reads them with its own");
        // One that holds the other takes its place, so no rule is there twice.
        let second = file(&d, &archive(&[("rules/linux/one.yml", RULE)]));
        add(&rules, "sigma-all", Some(&second), None).unwrap();
        assert_eq!(installed(&rules).iter().map(|p| p.0.as_str()).collect::<Vec<_>>(), ["sigma-all"]);
        assert_eq!(Detector::load(&rules).unwrap().counts().0, 1);
        assert!(remove(&rules, "sigma-core").is_err(), "that one is no longer here");
        remove(&rules, "sigma-all").unwrap();
        assert!(installed(&rules).is_empty());
        assert!(add(&rules, "sigma-everything", None, None).unwrap_err().to_string().contains("sigma-core"));
        assert!(add(&rules, "sigma-core", Some("../../x"), None).is_err());
    }

    #[test]
    fn files_whose_names_become_the_same_do_not_replace_each_other() {
        let d = tempfile::tempdir().unwrap();
        let (from, rules) = (d.path().join("old"), d.path().join("rules"));
        std::fs::create_dir_all(&from).unwrap();
        for (n, f) in ["local.rules.xml", "local_rules.xml", "Local_Rules.xml"].iter().enumerate() {
            std::fs::write(from.join(f), format!("<group name=\"x,\"><rule id=\"{}\" level=\"9\"><match>word{n}</match><description>Rule {n}</description></rule></group>", 100_001 + n)).unwrap();
        }
        let said = from_wazuh(&rules, &[from], 1).unwrap();
        assert!(said.contains("Converted 3 rules"), "{said}");
        let all: String = std::fs::read_dir(rules.join("wazuh")).unwrap().map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap()).collect();
        assert!((0..3).all(|n| all.contains(&format!("Rule {n}"))), "{all}");
    }

    #[test]
    fn a_bad_pack_changes_nothing() {
        let (d, rules) = dir();
        add(&rules, "sigma-core", Some(&file(&d, &archive(&[("rules/one.yml", RULE)]))), None).unwrap();
        for bad in [archive(&[("rules/readme.txt", "x")]), b"no archive".to_vec(), vec![], archive(&[("../../../evil.yml", RULE), ("/etc/evil.yml", RULE), ("a/.hidden/evil.yml", RULE)])] {
            assert!(add(&rules, "sigma-core", Some(&file(&d, &bad)), None).is_err());
            assert_eq!(Detector::load(&rules).unwrap().counts().0, 1, "the old rules still work");
        }
        let names: Vec<_> = std::fs::read_dir(rules.join(DIR)).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["sigma"], "nothing half done is left");
        assert!(!d.path().join("evil.yml").exists());
    }
}
