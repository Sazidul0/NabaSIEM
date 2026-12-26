use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// OCSF class numbers used so far.
pub const CLASS_FILE: u32 = 1001;
pub const CLASS_PROCESS: u32 = 1007;
pub const CLASS_FINDING: u32 = 2004;
pub const CLASS_AUTH: u32 = 3002;
pub const CLASS_NETWORK: u32 = 4001;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Entity {
    /// host, user, ip, hash or domain
    pub kind: String,
    pub value: String,
}
impl Entity {
    pub fn new(kind: &str, value: &str) -> Self {
        Self { kind: kind.into(), value: value.trim().to_lowercase() }
    }
}

/// One normalised event. `fields` keeps the source's own names so public Sigma
/// rules still match, and `raw` keeps the original line.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub tenant: String,
    pub time: i64,
    pub received: i64,
    pub source: String,
    pub class_uid: u32,
    pub product: Option<String>,
    pub service: Option<String>,
    pub category: Option<String>,
    pub activity: Option<String>,
    pub outcome: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub process: Option<String>,
    pub cmdline: Option<String>,
    pub domain: Option<String>,
    pub hash: Option<String>,
    /// The process that acted, or for a program start, the new process.
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub message: Option<String>,
    pub finding: Option<Finding>,
    pub fields: Map<String, Value>,
    pub raw: String,
    /// Set for lines an agent collected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// The name of the token that handed the line in. Unlike everything above, the
    /// server knows this by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
}

/// The machine and file a line was read from, as the agent reported it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Origin {
    pub host: String,
    pub path: String,
    #[serde(skip)]
    pub utc_offset: i32,
}

/// A verdict another product already reached (Suricata, Defender, CrowdStrike...).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub level: Level,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Informational,
    Low,
    Medium,
    High,
    Critical,
}
impl Level {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Informational,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Informational => "informational",
        }
    }
}

/// Local accounts such as root exist on every machine, so they are tied to a host.
const GENERIC_USERS: &[&str] = &[
    "root", "administrator", "admin", "guest", "ubuntu", "debian", "ec2-user", "local service", "network service",
    "nt authority\\local service", "nt authority\\network service", "www-data", "nginx", "apache", "nobody", "daemon", "postgres",
    "mysql", "redis", "tomcat", "jenkins", "git", "backup", "messagebus", "sshd", "_apt",
];
/// These say nothing about who acted.
const IGNORED_USERS: &[&str] = &["", "-", "system", "nt authority\\system", "anonymous logon", "unknown", "n/a"];

pub fn user_entity(user: &str, host: Option<&str>) -> Option<Entity> {
    let u = user.trim().to_lowercase();
    (!IGNORED_USERS.contains(&u.as_str())).then(|| match host {
        Some(h) if GENERIC_USERS.contains(&u.as_str()) => Entity::new("user", &format!("{u}@{h}")),
        _ => Entity::new("user", &u),
    })
}

impl Event {
    /// Whether this event is the record of a process, not just something it did.
    pub fn starts_process(&self) -> bool {
        self.class_uid == CLASS_PROCESS && matches!(self.activity.as_deref(), Some("launch" | "seen"))
    }

    /// What was done, apart from numbers and names made up by a computer. Two alerts are only
    /// repeats when this is the same. Otherwise a nightly upload would hide a theft.
    pub fn deed(&self) -> String {
        let get = |k: &str| crate::parse::get_str(&self.fields, k).filter(|v| !v.is_empty());
        let what = self.cmdline.clone().filter(|c| !c.is_empty())
            .or_else(|| ["TargetFilename", "path", "ImagePath", "ScriptBlockText"].iter().find_map(|k| get(k)))
            .or_else(|| get("Name").map(|n| format!("{n} {}", get("Value").unwrap_or_default())))
            .or_else(|| self.message.clone()).unwrap_or_default();
        let all = format!("{}\n{what}", self.process.as_deref().unwrap_or(""));
        crate::brief::alike(all.char_indices().nth(8000).map_or(&all[..], |x| &all[..x.0]))
    }
    /// A failed sign-in names an account that someone typed in. That proves nothing about it.
    pub fn only_claims_user(&self) -> bool {
        self.class_uid == 3002 && (self.outcome.as_deref() == Some("failure") || matches!(self.activity.as_deref(), Some("invalid_user" | "offer_key")))
    }

    pub fn entities(&self) -> Vec<Entity> {
        let mut out = Vec::new();
        if let Some(h) = self.host.as_deref().filter(|h| !h.is_empty() && *h != "-") {
            out.push(Entity::new("host", h));
        }
        out.extend(self.user.as_deref().and_then(|u| user_entity(u, self.host.as_deref())));
        for ip in [&self.src_ip, &self.dst_ip].into_iter().flatten() {
            if let Ok(p) = ip.trim().parse::<std::net::IpAddr>() {
                if !p.is_loopback() && !p.is_unspecified() && !p.is_multicast() {
                    out.push(Entity::new("ip", &p.to_string()));
                }
            }
        }
        // Every machine runs the same system programs and holds the same system files.
        // Their hashes describe an event, but must not tie unrelated machines together.
        if let Some(h) = self.hash.as_ref().filter(|_| !matches!(self.class_uid, CLASS_PROCESS | CLASS_FILE)) {
            out.push(Entity::new("hash", h));
        }
        if let Some(d) = &self.domain {
            out.push(Entity::new("domain", d));
        }
        out.sort();
        out.dedup();
        out
    }
}

pub fn is_external_ip(value: &str) -> bool {
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => {
            let cgnat = v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]);
            !(v.is_private() || v.is_loopback() || v.is_link_local() || cgnat)
        }
        Ok(std::net::IpAddr::V6(v)) => {
            let first = v.segments()[0];
            !(v.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// Whether a program lies where only an administrator can put one. Anybody can give a
/// program the name of a well-known one.
pub fn installed(image: &str) -> bool {
    let p = image.trim_end_matches(" (deleted)").to_lowercase();
    if p.contains("/../") || p.contains("\\..\\") {
        return false;
    }
    if p.starts_with('/') {
        return ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/", "/usr/libexec/", "/snap/snapd/"].iter().any(|f| p.starts_with(f));
    }
    let p = p.replace('\\', "/");
    // Some folders inside System32 can be written to by everyone.
    p.strip_prefix("c:/windows/system32/").is_some_and(|r| !r.contains('/') || ["wbem/", "windowspowershell/v1.0/", "openssh/", "dism/"].iter().any(|f| r.strip_prefix(f).is_some_and(|r| !r.contains('/'))))
        || p.starts_with("c:/windows/winsxs/") || p.starts_with("c:/windows/servicing/")
}

impl Event {
    /// Whether its program gave itself its own view of the disk. Its path proves nothing then.
    pub fn own_view(&self) -> bool {
        self.fields.get("OtherView").is_some_and(|v| v != false)
    }
}

/// Where a command leads, by the addresses in it: "address" for a bare number outside,
/// "name" for a name outside, "inside" when all of them are inside.
pub fn leads(cmd: &str) -> Option<&'static str> {
    let host_of = |s: &str| -> String {
        let s = s.split(['/', '?', '#']).next().unwrap_or("");
        let s = s.rsplit_once('@').map_or(s, |x| x.1);
        match s.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or("").to_lowercase(),
            None => s.split(':').next().unwrap_or("").to_lowercase(),
        }
    };
    let kind = |h: &str| {
        if h.parse::<std::net::IpAddr>().is_ok() {
            if is_external_ip(h) { "address" } else { "inside" }
        } else if h.starts_with(|c: char| c.is_ascii_digit()) && h.chars().all(|c| c.is_ascii_hexdigit() || c == 'x' || c == '.') && !h.ends_with(|c: char| c.is_ascii_alphabetic() && !c.is_ascii_hexdigit()) {
            // 2130706433 and 0x7f.1 are addresses, too, written so that nobody sees which.
            "address"
        } else if !h.contains('.') || [".local", ".localdomain", ".internal", ".intranet", ".lan", ".corp", ".home.arpa"].iter().any(|e| h.ends_with(e)) {
            "inside"
        } else {
            "name"
        }
    };
    let (mut all, mut before) = (vec![], "");
    for word in cmd.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '(' | ')' | '`' | ';' | '|' | '<' | '>')).filter(|w| !w.is_empty()).take(2000) {
        let names_file = matches!(before, "-o" | "--output" | "-K" | "--config" | "-E" | "--cert" | "--key" | "--cacert" | "-i" | "-F" | "--upload-file" | "-O") || before.ends_with("-T");
        before = word;
        if let Some((_, rest)) = word.split_once("://") {
            all.push(kind(&host_of(rest)));
        } else if let Some((_, rest)) = word.split_once('@').filter(|(user, rest)| !user.is_empty() && !user.contains(['=', '/']) && !rest.is_empty()) {
            all.push(kind(&host_of(rest)));
        } else if !names_file && !word.starts_with(['-', '/', '.', '@']) && !word.contains(['=', '\\', '@', '%', '$', '*']) {
            // A bare name with a dot can also be a file. Only what can be an address counts.
            let h = host_of(word);
            let end = h.rsplit('.').next().unwrap_or("");
            if h.contains('.') && (h.parse::<std::net::IpAddr>().is_ok() || (word.len() > h.len() && end.len() > 1 && end.chars().all(|c| c.is_ascii_alphabetic()))) {
                all.push(kind(&h));
            }
        }
    }
    ["address", "name", "inside"].into_iter().find(|k| all.contains(k))
}

pub fn sha256_hex(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        // Length prefixes stop two different splits from hashing the same.
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    hex::encode(h.finalize())
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
