//! Compares the settings of this machine with what is known to be safe. It only reads files
//! and the registry, starts no program and changes nothing. What is looked at is part of the
//! agent or written by an administrator of this machine, never sent by the server: whoever
//! takes over the server must not be able to ask what stands in a file.
use super::inventory::Part;
use crate::feed::cut;
use serde::Deserialize;
use serde_json::json;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
const OWN: &str = include_str!("../../../checks/linux.yml");
#[cfg(windows)]
const OWN: &str = include_str!("../../../checks/windows.yml");
/// Of what a check found, for the console.
const SAID: usize = 300;
/// One file and one kind of file. Settings are short.
const FILE: u64 = 1 << 20;

/// One thing or several.
#[derive(Deserialize, Clone, Debug)]
#[serde(untagged)]
// Only used by tests that Windows does not have, but both systems read the same form.
#[cfg_attr(windows, allow(dead_code))]
enum Some_ {
    One(String),
    More(Vec<String>),
}
impl Default for Some_ {
    fn default() -> Self {
        Self::More(vec![])
    }
}
#[cfg(target_os = "linux")]
impl Some_ {
    fn all(&self) -> Vec<&str> {
        match self {
            Self::One(s) => vec![s],
            Self::More(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
struct Test {
    sshd: String,
    sysctl: String,
    setting: String,
    files: Vec<String>,
    content: String,
    mode: Some_,
    widest: String,
    owner: String,
    file: Some_,
    there: Option<bool>,
    line: Vec<String>,
    mount: String,
    has: Vec<String>,
    active: Vec<String>,
    package: Vec<String>,
    account: String,
    registry: Vec<String>,
    name: String,
    policy: String,
    is: Vec<String>,
    least: Option<i64>,
    most: Option<i64>,
    lacks: Vec<String>,
    starts: String,
    unset: Option<String>,
    since: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    title: String,
    #[serde(default)]
    topic: String,
    level: String,
    #[serde(default)]
    why: String,
    fix: String,
    #[serde(default)]
    when: Vec<Test>,
    #[serde(default)]
    any: bool,
    test: Vec<Test>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[serde(default, rename = "topics")]
    _topics: serde::de::IgnoredAny,
    checks: Vec<Check>,
}

fn read_list(text: &str) -> Result<Vec<Check>, String> {
    let l: List = yaml_serde::from_str(text).map_err(|e| e.to_string())?;
    for c in &l.checks {
        if c.test.is_empty() || !["high", "medium", "low"].contains(&c.level.as_str()) || c.id.is_empty() || c.id.len() > 80 {
            return Err(format!("the check '{}' needs an id, a level (high, medium or low) and something to test", cut(&c.id, 80)));
        }
    }
    Ok(l.checks)
}
fn own() -> &'static [Check] {
    static ALL: OnceLock<Vec<Check>> = OnceLock::new();
    ALL.get_or_init(|| read_list(OWN).expect("our own checks are tested"))
}
/// Goes up, or at least changes, when the checks of this agent do.
pub fn form() -> u32 {
    static FORM: OnceLock<u32> = OnceLock::new();
    *FORM.get_or_init(|| OWN.bytes().fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b.into())))
}
/// Name and weight of one of our own checks.
pub fn about(id: &str) -> Option<(&'static str, &'static str)> {
    own().iter().find(|c| c.id == id).map(|c| (c.title.as_str(), c.level.as_str()))
}

#[derive(Debug, PartialEq)]
enum Got {
    Yes(String),
    No(String),
    Unknown(String),
}
use Got::*;

/// Runs all checks. `files` are lists that the administrator of this machine wrote.
pub fn look(files: &[String], packages: &Part, trouble: &mut Vec<String>) -> Part {
    let m = Machine::new(packages);
    let mut p: Part = own().iter().filter_map(|c| Some((c.id.clone(), m.run(c)?.into()))).collect();
    for f in files {
        let text = crate::sys::try_text(f, FILE).map_err(|e| e.to_string());
        match text.and_then(|t| read_list(&t)) {
            // The server has never heard of these, so everything about them goes along.
            Ok(l) => p.extend(l.iter().filter_map(|c| Some((c.id.clone(), json!({"result": m.run(c)?, "title": c.title, "level": c.level, "why": c.why, "fix": c.fix, "topic": c.topic}))))),
            Err(e) => trouble.push(format!("the checks in {f} cannot be used: {e}")),
        }
    }
    p
}

struct Machine {
    #[cfg_attr(windows, allow(dead_code))]
    packages: HashSet<String>,
    #[cfg(target_os = "linux")]
    sshd: Result<BTreeMap<String, String>, String>,
    #[cfg(windows)]
    build: u32,
}

impl Machine {
    /// "pass", "fail: what was found" or "unknown: why". None where the check does not apply.
    fn run(&self, c: &Check) -> Option<String> {
        if c.when.iter().any(|t| !matches!(self.test(t), Yes(_))) {
            return None;
        }
        let got: Vec<Got> = c.test.iter().map(|t| self.test(t)).collect();
        let no: Vec<&str> = got.iter().filter_map(|g| if let No(s) = g { Some(s.as_str()) } else { None }).collect();
        let unknown = got.iter().find_map(|g| if let Unknown(s) = g { Some(s) } else { None });
        let good = got.iter().any(|g| matches!(g, Yes(_)));
        let say = |s: &str| cut(&s.replace(char::is_control, " "), SAID).to_string();
        Some(match unknown {
            _ if c.any && good || no.is_empty() && unknown.is_none() => "pass".into(),
            Some(u) if c.any || no.is_empty() => format!("unknown: {}", say(u)),
            _ => format!("fail: {}", say(&no.join("; "))),
        })
    }

    fn test(&self, t: &Test) -> Got {
        #[cfg(target_os = "linux")]
        let got = self.linux(t);
        #[cfg(windows)]
        let got = self.windows(t);
        got.unwrap_or_else(|| Unknown("this agent cannot test that".into()))
    }

    /// Compares one value with what a check asks for.
    fn judge(&self, name: &str, value: Option<String>, t: &Test) -> Got {
        #[cfg(windows)]
        let unset = match t.since.as_slice() {
            [build, v] if build.parse::<u32>().is_ok_and(|b| self.build >= b) => Some(v),
            _ => t.unset.as_ref(),
        };
        #[cfg(not(windows))]
        let unset = t.unset.as_ref();
        let set = value.is_some();
        let Some(v) = value.or(unset.cloned()) else { return No(format!("{name} is not set")) };
        if v == "?" {
            return Unknown(format!("{name} is not set, and what that means depends on the edition"));
        }
        let number = v.trim().parse::<i64>().ok();
        let list = |v: &str| v.trim_start_matches(['+', '^']).split([',', ' ']).map(str::to_lowercase).collect::<Vec<_>>();
        let good = (t.is.is_empty() || t.is.iter().any(|i| i.eq_ignore_ascii_case(v.trim())))
            && t.least.is_none_or(|l| number.is_some_and(|n| n >= l))
            && t.most.is_none_or(|m| number.is_some_and(|n| n <= m))
            // A list that begins with a minus only takes something away.
            && (v.starts_with('-') || !list(&v).iter().any(|x| t.lacks.contains(x)))
            && v.starts_with(&t.starts);
        let text = format!("{name} is {}{}", if v.is_empty() { "empty" } else { cut(&v, 120) }, if set { "" } else { " unless it is set" });
        if good { Yes(text) } else { No(text) }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::sys;
    use crate::watch::facts::{find, read};
    use std::fs;

    fn there(t: &Test, found: Option<String>, what: &str) -> Got {
        match (found, t.there.unwrap_or(true)) {
            (Some(f), true) => Yes(f),
            (Some(f), false) => No(f),
            (None, true) => No(format!("there is no {what}")),
            (None, false) => Yes(String::new()),
        }
    }
    fn active(text: &str) -> impl Iterator<Item = &str> {
        text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
    }

    /// What sshd would read. The first value of a keyword counts, and what stands below
    /// 'Match' is only for some.
    fn sshd(file: &Path, deep: u32, out: &mut BTreeMap<String, String>) -> Result<(), String> {
        let text = sys::try_text(file, FILE).map_err(|e| format!("{} cannot be read: {e}", file.display()))?;
        let mut all = true;
        for l in active(&text) {
            let (k, v) = l.split_once([' ', '\t', '=']).unwrap_or((l, ""));
            let (k, v) = (k.to_lowercase(), v.trim_matches([' ', '\t', '=', '"']));
            match k.as_str() {
                "match" => all = v.eq_ignore_ascii_case("all"),
                _ if !all => {}
                "include" if deep < 5 => {
                    for p in v.split_whitespace() {
                        let p = if p.starts_with('/') { p.to_string() } else { format!("/etc/ssh/{p}") };
                        for f in find(&[&p]) {
                            sshd(&f, deep + 1, out)?;
                        }
                    }
                }
                _ => drop(out.entry(k).or_insert(v.to_string())),
            }
        }
        Ok(())
    }

    impl Machine {
        pub(super) fn new(packages: &Part) -> Self {
            let mut m = BTreeMap::new();
            // Some systems keep the settings of the maker apart from those of the owner.
            let file = ["/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config"].into_iter().find(|f| Path::new(f).exists()).unwrap_or("/etc/ssh/sshd_config");
            let sshd = sshd(Path::new(file), 0, &mut m).map(|_| m);
            let names = packages.keys().flat_map(|k| [k.split(':').next().unwrap_or(k), k.rsplit_once('.').map_or(k, |x| x.0)]).map(String::from).collect();
            Self { packages: names, sshd }
        }

        pub(super) fn linux(&self, t: &Test) -> Option<Got> {
            let files = || find(&t.files.iter().map(String::as_str).collect::<Vec<_>>());
            Some(if !t.sshd.is_empty() {
                match &self.sshd {
                    Ok(m) => self.judge(&t.sshd, m.get(&t.sshd).cloned(), t),
                    Err(e) => Unknown(e.clone()),
                }
            } else if !t.sysctl.is_empty() {
                let v = read(format!("/proc/sys/{}", t.sysctl.replace('.', "/")));
                self.judge(&t.sysctl, Some(v.trim().to_string()).filter(|v| !v.is_empty()), t)
            } else if !t.setting.is_empty() {
                let mut last = None;
                for f in files() {
                    for l in active(&read(&f)) {
                        let (k, v) = l.split_once(['=', ' ', '\t']).unwrap_or((l, ""));
                        if k.trim().eq_ignore_ascii_case(&t.setting) {
                            last = Some(v.trim_matches([' ', '\t', '=', '"', '\'']).to_string());
                        }
                    }
                }
                self.judge(&t.setting, last, t)
            } else if !t.content.is_empty() {
                let v = read(&t.content);
                self.judge(&t.content, v.lines().next().map(|l| l.trim().to_string()), t)
            } else if !t.mode.all().is_empty() {
                let widest = u32::from_str_radix(&t.widest, 8).ok()?;
                let bad: Vec<String> = find(&t.mode.all()).into_iter().filter_map(|p| {
                    let m = sys::meta_at(&p, true).ok()?;
                    let (wide, foreign) = (m.mode & 0o777 & !widest != 0, m.owner.0 != 0 && t.owner != "any");
                    let whose = if foreign { format!(" and belongs to account {}", m.owner.0) } else { String::new() };
                    (wide || foreign).then(|| format!("{} has {:03o}{whose}", p.display(), m.mode & 0o777))
                }).collect();
                if bad.is_empty() { Yes(String::new()) } else { No(format!("{}{}", bad[..bad.len().min(5)].join(", "), if bad.len() > 5 { format!(" and {} more", bad.len() - 5) } else { String::new() })) }
            } else if !t.file.all().is_empty() {
                there(t, find(&t.file.all()).first().map(|f| format!("{} is there", f.display())), &t.file.all().join(" or "))
            } else if !t.line.is_empty() {
                let words: Vec<_> = t.line.iter().map(|w| (w, glob::Pattern::new(w).ok().filter(|_| w.contains(['*', '['])))).collect();
                let hit = files().into_iter().find(|f| active(&read(f)).any(|l| words.iter().all(|(w, p)| match p {
                    Some(p) => l.split_whitespace().any(|x| p.matches(x)),
                    None => l.contains(w.as_str()),
                })));
                // Only where, because such a line may hold a secret.
                there(t, hit.map(|f| format!("{} has {}", f.display(), t.line.join(" "))), &format!("line with {}", t.line.join(" ")))
            } else if !t.mount.is_empty() {
                // This program may live in a view of its own, so the first one is asked.
                let all = read("/proc/1/mounts");
                if all.is_empty() {
                    return Some(Unknown("the list of disks cannot be read".into()));
                }
                match all.lines().rev().map(|l| l.split(' ').collect::<Vec<_>>()).find(|f| f.len() > 3 && f[1] == t.mount) {
                    None => No(format!("{} is not a disk of its own", t.mount)),
                    Some(f) => {
                        let lacks: Vec<&str> = t.has.iter().map(String::as_str).filter(|h| !f[3].split(',').any(|o| o == *h)).collect();
                        if lacks.is_empty() { Yes(String::new()) } else { No(format!("{} lacks {}", t.mount, lacks.join(" and "))) }
                    }
                }
            } else if !t.active.is_empty() {
                let (systemd, openrc) = (Path::new("/run/systemd/units"), Path::new("/run/openrc/started"));
                if !systemd.exists() && !openrc.exists() {
                    return Some(Unknown("neither systemd nor OpenRC runs here".into()));
                }
                let on = |u: &str| fs::symlink_metadata(systemd.join(format!("invocation:{u}"))).is_ok() || fs::symlink_metadata(openrc.join(u.trim_end_matches(".service"))).is_ok();
                there(t, t.active.iter().find(|u| on(u)).map(|u| format!("{u} runs")), &format!("running {}", t.active.join(" or ")))
            } else if !t.package.is_empty() {
                if self.packages.is_empty() {
                    return Some(Unknown("the list of software is missing".into()));
                }
                let has: Vec<&str> = t.package.iter().map(String::as_str).filter(|p| self.packages.contains(*p)).collect();
                there(t, (!has.is_empty()).then(|| format!("{} is installed", has.join(", "))), &t.package.join(" or "))
            } else if !t.account.is_empty() {
                accounts(&t.account, &read("/etc/passwd"), &read("/etc/shadow"))?
            } else {
                return None;
            })
        }
    }

    pub(super) fn accounts(ask: &str, passwd: &str, shadow: &str) -> Option<Got> {
        let split = |t: &str| t.lines().map(|l| l.split(':').map(String::from).collect::<Vec<_>>()).filter(|f| f.len() > 2).collect::<Vec<_>>();
        let (passwd, shadow) = (split(passwd), split(shadow));
        if passwd.is_empty() || ask != "only_root" && shadow.is_empty() {
            return Some(Unknown("the list of accounts cannot be read".into()));
        }
        let weak = |h: &str| h.starts_with("$1$") || h.starts_with('_') || h.len() == 13 && !h.contains(['$', '!', '*']);
        let (bad, what): (Vec<&str>, _) = match ask {
            "only_root" => (passwd.iter().filter(|f| f[2].trim_start_matches('0').is_empty() && f[0] != "root").map(|f| f[0].as_str()).collect(), "has the number 0"),
            // The first field may also stand open in the older file.
            "no_empty_password" => (shadow.iter().chain(&passwd).filter(|f| f[1].is_empty()).map(|f| f[0].as_str()).collect(), "has no password"),
            "no_weak_hash" => (shadow.iter().filter(|f| weak(&f[1])).map(|f| f[0].as_str()).collect(), "has a password stored in an old way"),
            _ => return None,
        };
        Some(if bad.is_empty() { Yes(String::new()) } else { No(format!("{} {what}", bad[..bad.len().min(10)].join(", "))) })
    }

    #[cfg(test)]
    pub(super) fn sshd_of(file: &Path) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        sshd(file, 0, &mut m).unwrap();
        m
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::watch::facts::Key;
    use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetUserModalsGet, USER_MODALS_INFO_0, USER_MODALS_INFO_3};
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    /// One rule for passwords of local accounts.
    fn policy(name: &str) -> Option<u32> {
        let mut b: *mut u8 = std::ptr::null_mut();
        // SAFETY: Windows hands out a struct of the kind that belongs to the number, and gets it back once.
        unsafe {
            let level = if name == "lockout_threshold" { 3 } else { 0 };
            if NetUserModalsGet(std::ptr::null(), level, &mut b) != 0 || b.is_null() {
                return None;
            }
            let v = match name {
                "lockout_threshold" => Some((*b.cast::<USER_MODALS_INFO_3>()).usrmod3_lockout_threshold),
                "min_password_length" => Some((*b.cast::<USER_MODALS_INFO_0>()).usrmod0_min_passwd_len),
                _ => None,
            };
            NetApiBufferFree(b.cast());
            v
        }
    }

    impl Machine {
        pub(super) fn new(_: &Part) -> Self {
            let build = crate::sys::registry(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild").and_then(|b| b.parse().ok()).unwrap_or(0);
            Self { packages: HashSet::new(), build }
        }
        pub(super) fn windows(&self, t: &Test) -> Option<Got> {
            if !t.policy.is_empty() {
                return Some(match policy(&t.policy) {
                    Some(v) => self.judge(&t.policy.replace('_', " "), Some(v.to_string()), t),
                    None => Unknown("Windows does not tell its rules for passwords".into()),
                });
            }
            if t.registry.is_empty() {
                return None;
            }
            let v = t.registry.iter().find_map(|k| Key::open(HKEY_LOCAL_MACHINE, k)?.get(&t.name));
            Some(self.judge(&t.name, v, t))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn machine(sshd: &[(&str, &str)], packages: &[&str]) -> Machine {
        Machine { packages: packages.iter().map(|p| p.to_string()).collect(), sshd: Ok(sshd.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()) }
    }
    fn run(m: &Machine, yaml: &str) -> String {
        let c = read_list(&format!("checks: [{{ id: x, title: x, level: low, fix: x, {yaml} }}]")).unwrap();
        m.run(&c[0]).unwrap_or("does not apply".into())
    }

    #[test]
    fn all_own_checks_can_be_read_and_run() {
        let mut trouble = vec![];
        let p = look(&[], &Part::new(), &mut trouble);
        assert!(trouble.is_empty() && p.len() > 20, "{p:?}");
        assert!(p.values().all(|v| ["pass", "fail: ", "unknown: "].iter().any(|s| v.as_str().unwrap().starts_with(s))), "{p:?}");
        assert!(!p.values().any(|v| v.as_str().unwrap().contains("cannot test that")), "{p:?}");
        let ids: HashSet<&str> = own().iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids.len(), own().len(), "every id is there once");
        // The other list can only be read here, not run.
        assert!(read_list(include_str!("../../../checks/windows.yml")).unwrap().len() > 25);
    }

    #[test]
    fn values_are_compared_the_way_a_check_says() {
        let m = machine(&[("permitrootlogin", "Yes"), ("ciphers", "+aes256-ctr,3des-cbc"), ("macs", "-hmac-md5"), ("maxauthtries", "3")], &["telnetd"]);
        for (yaml, want) in [
            (r#"test: [{ sshd: permitrootlogin, is: ["no"], unset: "no" }]"#, "fail: permitrootlogin is Yes"),
            (r#"test: [{ sshd: permitrootlogin, is: ["yes"] }]"#, "pass"),
            (r#"test: [{ sshd: x11forwarding, is: ["no"], unset: "yes" }]"#, "fail: x11forwarding is yes unless it is set"),
            (r#"test: [{ sshd: x11forwarding, is: ["no"] }]"#, "fail: x11forwarding is not set"),
            (r#"test: [{ sshd: ciphers, lacks: [3des-cbc] }]"#, "fail: ciphers is +aes256-ctr,3des-cbc"),
            (r#"test: [{ sshd: macs, lacks: [hmac-md5] }]"#, "pass"),
            (r#"test: [{ sshd: maxauthtries, most: 4 }]"#, "pass"),
            (r#"test: [{ sshd: permitrootlogin, most: 4 }]"#, "fail: permitrootlogin is Yes"),
            (r#"any: true, test: [{ sshd: maxauthtries, most: 1 }, { sshd: maxauthtries, least: 3 }]"#, "pass"),
            (r#"any: true, test: [{ sshd: maxauthtries, most: 1 }, { registry: [x], name: y }]"#, "unknown: this agent cannot test that"),
            (r#"test: [{ sshd: maxauthtries, most: 1 }, { registry: [x], name: y }]"#, "fail: maxauthtries is 3"),
            (r#"when: [{ file: /no/such/file }], test: [{ sshd: maxauthtries, most: 1 }]"#, "does not apply"),
            (r#"test: [{ package: [telnetd, rsh], there: false }]"#, "fail: telnetd is installed"),
            (r#"test: [{ package: [rsh], there: false }]"#, "pass"),
            (r#"test: [{ sysctl: kernel.no_such_thing, is: ["1"] }]"#, "fail: kernel.no_such_thing is not set"),
        ] {
            assert_eq!(run(&m, yaml), want, "{yaml}");
        }
        for bad in ["checks: [{ id: x, title: x, level: grave, fix: x, test: [{ sshd: a }] }]", "checks: [{ id: x, title: x, level: low, fix: x, test: [] }]", "checks: [{ id: x, title: x, level: low, fix: x, test: [{ command: rm }] }]", "x"] {
            assert!(read_list(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn files_are_looked_at_as_the_programs_do() {
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n).to_string_lossy().into_owned();
        std::fs::create_dir(at("more")).unwrap();
        for (f, t) in [("sshd_config", format!("# PermitRootLogin no\nInclude {}\nPermitRootLogin yes\nPasswordAuthentication=no\nMatch User bob\n  MaxAuthTries 9\n", at("more/*.conf"))), ("more/1.conf", "PermitRootLogin no\nMatch User x\nX11Forwarding yes\n".into()),
            ("login.defs", "UMASK 022\n#UMASK 077\nUMASK\t027\n".into()), ("sudoers", "# bob ALL=(ALL) NOPASSWD: ALL\nann ALL=(ALL) NOPASSWD: /bin/ls\n".into()), ("pam", "password requisite pam_pwquality.so retry=3 minlen=14\n".into())] {
            std::fs::write(at(f), t).unwrap();
        }
        let s = linux::sshd_of(Path::new(&at("sshd_config")));
        assert_eq!(s.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>(), ["passwordauthentication=no", "permitrootlogin=no"]);
        let m = machine(&[], &[]);
        assert_eq!(run(&m, &format!(r#"test: [{{ setting: umask, files: [{}], is: ["027"] }}]"#, at("login.defs"))), "pass");
        assert_eq!(run(&m, &format!(r#"test: [{{ line: ["NOPASSWD:", ann], files: [{}], there: false }}]"#, at("sud*"))), format!("fail: {} has NOPASSWD: ann", at("sudoers")));
        assert_eq!(run(&m, &format!(r#"test: [{{ line: [bob], files: [{}], there: false }}]"#, at("sudoers"))), "pass");
        assert_eq!(run(&m, &format!(r#"test: [{{ line: [pwquality, "minlen=1[2-9]*"], files: [{}] }}]"#, at("pam"))), "pass");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(at("pam"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(run(&m, &format!(r#"test: [{{ mode: {}, widest: "644", owner: any }}]"#, at("pam"))), format!("fail: {} has 666", at("pam")));
        assert_eq!(run(&m, r#"test: [{ mode: /etc/passwd, widest: "644" }]"#), "pass");

        // An administrator's own list goes along with its words.
        std::fs::write(at("own.yml"), "checks: [{ id: our-1, title: Ours, level: high, fix: do it, test: [{ file: /etc/passwd }] }]").unwrap();
        let mut trouble = vec![];
        let p = look(&[at("own.yml"), at("pam"), at("none")], &Part::new(), &mut trouble);
        assert_eq!((p["our-1"]["result"].as_str(), p["our-1"]["title"].as_str(), trouble.len()), (Some("pass"), Some("Ours"), 2), "{trouble:?}");
    }

    #[test]
    fn accounts_that_are_open_are_named() {
        let a = |ask: &str, p: &str, s: &str| linux::accounts(ask, p, s).unwrap();
        let (p, s) = ("root:x:0:0::/:\ntoor:x:00:0::/:\nann:x:1000:1000::/:\n", "root:$y$abc:1:\nann::1:\nbob:$1$x$y:1:\nold:abcdefghijklm:1:\noff:!:1:\nno:*:1:\n");
        assert_eq!(a("only_root", p, s), No("toor has the number 0".into()));
        assert_eq!(a("no_empty_password", p, s), No("ann has no password".into()));
        assert_eq!(a("no_weak_hash", p, s), No("bob, old has a password stored in an old way".into()));
        assert!(matches!(a("no_weak_hash", p, ""), Unknown(_)) && matches!(a("only_root", "root:x:0:0", ""), Yes(_)));
        assert!(linux::accounts("something", p, s).is_none());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn all_own_checks_can_be_read_and_run_on_windows() {
        let d = tempfile::tempdir().unwrap();
        let mine = d.path().join("mine.yml");
        std::fs::write(&mine, r"checks: [{ id: mine, title: t, level: low, fix: f, test: [{ registry: ['SOFTWARE\Microsoft\Windows NT\CurrentVersion'], name: CurrentBuild, least: 1 }] }]").unwrap();
        let mut trouble = vec![];
        let p = look(&[mine.to_string_lossy().into(), d.path().to_string_lossy().into()], &Part::new(), &mut trouble);
        assert_eq!(p["mine"]["result"], "pass", "{p:?}");
        assert!(trouble.len() == 1 && trouble[0].contains("cannot be used"), "a folder is not a list: {trouble:?}");
        assert!(p.len() > 20 && p.iter().filter(|(k, _)| *k != "mine").all(|(_, v)| ["pass", "fail: ", "unknown: "].iter().any(|s| v.as_str().unwrap().starts_with(s))), "{p:?}");
        assert!(!p.values().any(|v| v.to_string().contains("cannot test that")), "{p:?}");
    }
}
