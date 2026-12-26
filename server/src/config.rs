use crate::model::Entity;
use crate::auth::Net;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    /// Address for syslog over TCP and UDP. Empty string turns it off.
    pub syslog_listen: String,
    /// Tenant that receives syslog, which carries no credentials of its own.
    pub syslog_tenant: String,
    /// Networks allowed to send syslog, such as 10.0.0.0/8. Required when syslog
    /// listens on anything but this machine.
    pub syslog_allow: Vec<String>,
    /// Encrypted syslog on a port of its own, with the certificate from `tls`.
    pub syslog_tls: Option<SyslogTls>,
    /// Certificate and key files in PEM format. Required for remote access.
    pub tls: Option<Tls>,
    /// Allow remote access without encryption. Tokens and logs can then be read
    /// by anyone on the path. Only for use behind a TLS proxy.
    pub allow_insecure_http: bool,
    pub data_dir: PathBuf,
    /// Warn when an agent has given no sign of life for this long. At least 60.
    pub agent_silent_secs: i64,
    /// A file with settings that groups of agents share. Empty = none.
    pub agent_settings: PathBuf,
    /// Warn when somebody who used to send events, by syslog or with a token of its own, has
    /// sent nothing for this long. 0 = never.
    pub sender_silent_hours: i64,
    /// Events older than this are deleted. Evidence behind alerts is kept. 0 = keep all.
    pub retention_days: i64,
    /// Nothing more is taken in when less than this is free on the disk of the data folder,
    /// so that approvals keep working. Agents keep their events meanwhile. 0 = no limit.
    pub min_free_mb: u64,
    /// When the disk comes close to that, events older than this many days are deleted
    /// early. Evidence behind alerts is kept. 0 = never, and the server stops taking in events.
    pub full_disk_keep_days: i64,
    /// How much one token, or one address that sends syslog, may hand in per day. Whoever
    /// reaches it raises an alert and has to wait until midnight UTC. 0 = no limit.
    pub max_sender_gb_per_day: u64,
    /// Threads for parsing and rules. 0 picks half the cores, at most 4.
    pub workers: usize,
    pub rules_dir: PathBuf,
    pub parsers_dir: PathBuf,
    pub correlation: Correlation,
    pub triage: Triage,
    pub policy: Policy,
    pub notify: Notify,
    pub vulnerabilities: Vulnerabilities,
    pub threats: Threats,
    pub reputation: Reputation,
    pub backup: Backup,
    /// Cloud services whose logs are fetched.
    pub sources: Vec<Source>,
    pub sign_in: SignIn,
    pub reach: Reach,
    pub dfir: Dfir,
    pub cluster: Cluster,
}

/// Several servers that hold the same data. One leads, and another takes over when it fails.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cluster {
    /// Address for the other nodes. Nobody else can do anything there.
    pub listen: String,
    /// All nodes, this one included. The same list on each of them.
    pub nodes: Vec<Node>,
    /// The secret of this node. Without it, one is made in the data folder.
    pub key_file: Option<PathBuf>,
    /// Without a word from the leader for this long, the others choose a new one.
    pub timeout_ms: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub name: String,
    pub address: String,
    pub key: String,
    /// It votes and keeps the newest events, but has no database and never leads. A small
    /// machine is enough, so that two servers can stand in for each other.
    #[serde(default)]
    pub witness: bool,
}
impl Default for Cluster {
    fn default() -> Self {
        Self { listen: String::new(), nodes: vec![], key_file: None, timeout_ms: 2000 }
    }
}
impl Cluster {
    pub fn on(&self) -> bool {
        !self.nodes.is_empty()
    }
    fn check(&self) -> Result<()> {
        if !self.on() {
            return Ok(());
        }
        let twice = |of: fn(&Node) -> &str| (1..self.nodes.len()).find(|i| self.nodes[..*i].iter().any(|n| of(n) == of(&self.nodes[*i]))).map(|i| of(&self.nodes[i]).to_string());
        if let Some(t) = twice(|n| &n.name).or(twice(|n| &n.key)).or(twice(|n| &n.address)) {
            bail!("'{t}' stands twice in 'cluster.nodes'");
        }
        if self.nodes.iter().all(|n| n.witness) {
            bail!("'cluster.nodes' has only witnesses, and nobody who could serve");
        }
        if self.listen.parse::<SocketAddr>().is_err() {
            bail!("'cluster.listen' must be an address with a port, such as 0.0.0.0:7444");
        }
        if !(500..=60_000).contains(&self.timeout_ms) {
            bail!("'cluster.timeout_ms' must be from 500 to 60000");
        }
        for n in &self.nodes {
            n.key.parse::<crate::cluster::core::Key>().with_context(|| format!("the key of '{}' in 'cluster.nodes'", n.name))?;
            if n.address.rsplit_once(':').is_none_or(|(h, p)| h.is_empty() || p.parse::<u16>().is_err()) {
                bail!("the address of '{}' in 'cluster.nodes' needs a port, such as siem2.example.com:7444", n.name);
            }
        }
        Ok(())
    }
}

/// Who else carries out approved measures, beyond the agents.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Reach {
    /// Offer a list of blocked addresses and names that firewalls and name servers fetch.
    pub block_list: bool,
    /// Your own automation, called with a signature.
    pub hooks: Vec<Hook>,
    pub ca_file: Option<PathBuf>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub name: String,
    pub url: String,
    /// The secret for the signature.
    pub key_file: PathBuf,
    /// The measures it takes over.
    pub does: Vec<String>,
    #[serde(default = "usual_tenant")]
    pub tenant: String,
}

/// How people get into the console. Machines always use tokens.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignIn {
    /// false = people can only come through `oidc`.
    pub tokens: bool,
    /// optional: everybody may add codes from a phone app to their token. required: everybody must.
    pub second_factor: String,
    /// After this time people sign in again.
    pub session_hours: i64,
    pub oidc: Option<Oidc>,
}
impl Default for SignIn {
    fn default() -> Self {
        Self { tokens: true, second_factor: "optional".into(), session_hours: 12, oidc: None }
    }
}
impl SignIn {
    fn check(&self) -> Result<()> {
        if !["optional", "required"].contains(&self.second_factor.as_str()) {
            bail!("'sign_in.second_factor' must be optional or required");
        }
        let Some(o) = &self.oidc else {
            if !self.tokens {
                bail!("'sign_in.tokens: false' without 'oidc' would lock everybody out");
            }
            return Ok(());
        };
        let good = |u: &str| u.starts_with("https://") || u.starts_with("http://") && crate::model::leads(u) == Some("inside");
        if !good(&o.issuer) || !good(&o.url) {
            bail!("'issuer' and 'url' in 'sign_in.oidc' must start with https://");
        }
        if o.client_id.is_empty() || o.client_secret_file.as_os_str().is_empty() || o.roles.is_empty() {
            bail!("'sign_in.oidc' needs client_id, client_secret_file and roles");
        }
        if let Some(r) = o.roles.iter().find(|r| !["analyst", "approver"].contains(&r.role.as_str()) || r.group.is_empty() || r.tenant.is_empty()) {
            bail!("the group '{}' in 'sign_in.oidc' needs a role (analyst or approver) and a tenant", r.group);
        }
        Ok(())
    }
}
/// The sign-in of a company, such as Entra ID, Okta, Google, Keycloak or Authentik.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// Address of this console as people reach it. The way back is this and /auth/back.
    pub url: String,
    pub scopes: String,
    /// What to call people here. It stands in the audit log, so nobody may choose it freely.
    pub name_claim: String,
    pub groups_claim: String,
    pub roles: Vec<OidcRole>,
    /// Refuse whoever signed in there without a second factor. Not every product says so.
    pub require_mfa: bool,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
}
impl Oidc {
    pub fn back(&self) -> String {
        format!("{}/auth/back", self.url.trim_end_matches('/'))
    }
}
impl Default for Oidc {
    fn default() -> Self {
        Self {
            issuer: String::new(), client_id: String::new(), client_secret_file: PathBuf::new(), url: String::new(), scopes: "openid email profile".into(), name_claim: "email".into(),
            groups_claim: "groups".into(), roles: vec![], require_mfa: false, ca_file: None,
        }
    }
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRole {
    pub group: String,
    pub role: String,
    #[serde(default = "usual_tenant")]
    pub tenant: String,
}
fn usual_tenant() -> String {
    "default".into()
}

/// Lists of addresses, domains and files that attackers use.
/// Copies of all data, made while the server runs.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Backup {
    /// Where to put them. Empty = none are made.
    pub dir: PathBuf,
    pub every_hours: i64,
    pub keep: usize,
    /// Also the evidence that was collected.
    pub evidence: bool,
    /// Backups are encrypted with the key in this file. None = they are not.
    pub key_file: Option<PathBuf>,
}
impl Default for Backup {
    fn default() -> Self {
        Self { dir: PathBuf::new(), every_hours: 24, keep: 7, evidence: true, key_file: None }
    }
}

/// A cloud service whose log is fetched.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Source {
    pub name: String,
    /// okta, github, entra, m365, gcp or aws.
    pub kind: String,
    pub tenant: String,
    /// GitHub: orgs/NAME or enterprises/NAME. Microsoft: the ID of the directory. Google:
    /// projects/NAME or organizations/NUMBER. Amazon: the bucket that CloudTrail writes to.
    pub account: String,
    /// Where to ask, when it is not the usual place.
    pub url: String,
    pub login_url: String,
    pub client_id: String,
    /// The token, client secret, JSON key or pair of keys.
    pub key_file: Option<PathBuf>,
    pub region: String,
    pub prefix: String,
    pub every_minutes: i64,
    /// How far back to begin.
    pub first_hours: i64,
    pub ca_file: Option<PathBuf>,
}
impl Default for Source {
    fn default() -> Self {
        let no = String::new;
        Self { name: no(), kind: no(), tenant: "default".into(), account: no(), url: no(), login_url: no(), client_id: no(), key_file: None, region: no(), prefix: no(), every_minutes: 5, first_hours: 24, ca_file: None }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Threats {
    pub lists: Vec<ThreatList>,
    /// Addresses, networks, domains and fingerprints that never raise an alert here.
    pub ignore: Vec<String>,
    pub every_hours: i64,
    /// How far back stored events are compared when a list has something new. 0 = not at all.
    pub look_back_days: i64,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
}
impl Default for Threats {
    fn default() -> Self {
        Self { lists: vec![], ignore: vec![], every_hours: 6, look_back_days: 30, ca_file: None }
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThreatList {
    pub name: String,
    /// A web address or the full path of a file. {key} in it stands for what is in `key_file`.
    pub from: String,
    /// How serious an alert from this list is.
    pub level: String,
    /// Which column of a CSV file to take, counted from 1. 0 = the first that can be meant.
    pub column: usize,
    /// A file with the key that the maker of the list wants, and the header to send it in.
    pub key_file: Option<PathBuf>,
    pub key_header: Option<String>,
}
impl Default for ThreatList {
    fn default() -> Self {
        Self { name: String::new(), from: String::new(), level: "high".into(), column: 0, key_file: None, key_header: None }
    }
}

/// Asks others about the files and addresses of an incident.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Reputation {
    pub ask: Vec<ReputationService>,
    /// Only for incidents from this score on.
    pub min_score: i64,
    /// An answer is good for this long.
    pub keep_days: i64,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
}
impl Default for Reputation {
    fn default() -> Self {
        Self { ask: vec![], min_score: 40, keep_days: 7, ca_file: None }
    }
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReputationService {
    pub name: String,
    /// virustotal, abuseipdb, misp or hashlookup
    pub kind: String,
    /// Of a MISP server. The others are known.
    pub url: String,
    pub key_file: Option<PathBuf>,
    /// Most questions, instead of what an account without a contract may ask.
    pub per_day: Option<i64>,
    pub per_minute: Option<usize>,
}

/// Compares installed software with public lists of known weaknesses.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Vulnerabilities {
    pub enabled: bool,
    /// Read the lists from this folder instead of fetching them, for a server without a way
    /// out. 'nabasiem lists' fills it. Empty = fetch from osv.dev, cisa.gov and microsoft.com.
    pub dir: PathBuf,
    pub every_hours: i64,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
}
impl Default for Vulnerabilities {
    fn default() -> Self {
        Self { enabled: true, dir: PathBuf::new(), every_hours: 24, ca_file: None }
    }
}

/// Who is told when something needs a person.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Notify {
    /// Web address that takes messages, such as an incoming webhook of Slack, Mattermost,
    /// Teams or Discord. Empty = nobody is told.
    pub url: String,
    /// Incidents from this score on. Silent agents and problems of the server are always told.
    pub min_score: i64,
    /// Also when a measure waits for approval.
    pub approvals: bool,
    /// Put the names of machines and accounts into messages. They then leave your network
    /// when the address is outside.
    pub names: bool,
    /// Address of the console as people reach it, for links in the messages.
    pub console: String,
    /// Certificates to trust, in PEM format, instead of the public ones.
    pub ca_file: Option<PathBuf>,
    /// More places that are told: mail, on-call services and ticket systems.
    pub also: Vec<Receiver>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Receiver {
    /// Any name. What it was told is kept under it.
    pub name: String,
    /// webhook, email, pagerduty, jira or thehive
    pub kind: String,
    /// Incidents from this score on. Without it, `notify.min_score` counts.
    pub min_score: Option<i64>,
    pub url: String,
    /// The password, key or token. For a webhook, the whole address.
    pub key_file: Option<PathBuf>,
    /// Who signs in, for mail and Jira Cloud.
    pub user: String,
    /// Jira: where the tickets go, and as what.
    pub project: String,
    pub issue_type: String,
    /// Mail: name and port of the server, and the addresses.
    pub server: String,
    pub from: String,
    pub to: Vec<String>,
}
/// Encrypted, or inside the own network.
pub(crate) fn safe(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://") && crate::model::leads(url) == Some("inside")
}
impl Receiver {
    fn check(&self, before: &[Receiver]) -> Result<()> {
        let n = &self.name;
        if n.is_empty() || before.iter().any(|r| &r.name == n) {
            bail!("every entry of 'notify.also' needs a name of its own");
        }
        let need = |ok: bool, what: &str| if ok { Ok(()) } else { Err(anyhow::anyhow!("'{n}' in 'notify.also' needs {what}")) };
        let key = self.key_file.is_some();
        match self.kind.as_str() {
            "webhook" => need(key || !self.url.is_empty(), "a 'url', or a 'key_file' that holds it")?,
            "email" => {
                need(self.server.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()), "a 'server' with its port, such as mail.example.com:587")?;
                need(crate::mail::is_address(&self.from) && !self.to.is_empty() && self.to.iter().all(|t| crate::mail::is_address(t)), "'from' and 'to' with e-mail addresses")?;
                need(self.user.is_empty() != key, "both 'user' and 'key_file', or neither")?;
            }
            "pagerduty" => need(key, "a 'key_file'")?,
            "thehive" => need(key && !self.url.is_empty(), "a 'url' and a 'key_file'")?,
            "jira" => need(key && !self.url.is_empty() && !self.project.is_empty(), "a 'url', a 'project' and a 'key_file'")?,
            k => bail!("'{n}' in 'notify.also' has the unknown kind '{k}'. Use webhook, email, pagerduty, jira or thehive"),
        }
        need(self.url.is_empty() || safe(&self.url), "an address that starts with https://. Only one inside your own network may use http://")
    }
}
impl Notify {
    /// Whether anybody is told.
    pub fn on(&self) -> bool {
        !self.url.is_empty() || !self.also.is_empty()
    }
    fn check(&self) -> Result<()> {
        if !self.url.is_empty() && !safe(&self.url) {
            bail!("'notify.url' must start with https://. Only an address inside your own network may use http://");
        }
        for (i, r) in self.also.iter().enumerate() {
            r.check(&self.also[..i])?;
        }
        if !self.console.is_empty() && !self.console.starts_with("https://") && !self.console.starts_with("http://") {
            bail!("'notify.console' must start with https://");
        }
        Ok(())
    }
}
impl Default for Notify {
    fn default() -> Self {
        Self { url: String::new(), min_score: 70, approvals: true, names: false, console: String::new(), ca_file: None, also: vec![] }
    }
}

/// Digital forensics: pictures and deep examinations of machines, files, memory.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dfir {
    /// Off = no agent is ever asked to record, examine or copy anything.
    pub enabled: bool,
    /// Examine the machines of an incident in depth by itself once it scores this high.
    /// Takes minutes at the lowest priority there. 0 = only when a person asks.
    pub examine_score: i64,
    /// How many days before the first alert an examination looks back.
    pub days_back: i64,
    /// A folder with YARA rules (*.yar) that examinations look for. Needs agents that were
    /// built with this. Empty = none.
    pub yara_dir: PathBuf,
    /// No more evidence is taken in once this much is kept.
    pub max_total_gb: u64,
    /// The same for each tenant. 0 = half of all if there are several.
    pub max_tenant_gb: u64,
    /// Evidence is deleted this long after its incident was closed. Its fingerprint and
    /// what was read from it stay. 0 = keep.
    pub keep_days: i64,
}
impl Dfir {
    pub fn on(&self) -> bool {
        cfg!(feature = "dfir") && self.enabled
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogTls {
    pub listen: String,
    /// Senders need a certificate signed by one of these. Then their address does not matter.
    pub client_ca: Option<PathBuf>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Correlation {
    /// Repeats of one alert inside this window become a counter, not new alerts.
    pub dedupe_secs: i64,
    /// Shared infrastructure (NAT egress, domain controllers, scanners, service
    /// accounts). These describe an incident but never join two incidents.
    pub shared_entities: Vec<Entity>,
    /// An entity seen with more than this many distinct peers stops linking.
    pub degree_limit: usize,
    /// An incident never grows past this many entities by merging.
    pub max_entities: usize,
    /// A rule that fires on more than this many alerts a day cannot bridge incidents.
    pub noisy_rule_per_day: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// No model at all. Recommendations come from fixed rules.
    Rules,
    /// A model served on your own network (llama.cpp, vLLM, Ollama).
    Local,
    /// Claude, over the internet. Names of machines, accounts and addresses are replaced first.
    Claude,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Triage {
    pub mode: Mode,
    /// Wait this long before the final score, so later alerts are counted.
    pub settle_secs: i64,
    /// Incidents scoring below this never reach a model.
    pub min_score: i64,
    pub max_brief_tokens: usize,
    pub max_output_tokens: u32,
    /// Per tenant, per UTC day. When spent, triage falls back to fixed rules.
    pub daily_token_budget: i64,
    pub local_url: String,
    pub local_model: String,
    /// A file with the key, if the model server wants one.
    pub local_key_file: Option<PathBuf>,
    pub claude_url: String,
    /// Which one, for example claude-opus-5-6.
    pub claude_model: String,
    pub claude_key_file: Option<PathBuf>,
    pub timeout_secs: u64,
    /// From this score on, the model also explains the incident and weighs the steps
    /// of the response plan, without being asked. 0 = only when a person asks.
    pub study_score: i64,
    pub max_study_tokens: usize,
    /// How many questions the model may pick from a list that code has made, before it
    /// explains an incident. Each answer costs up to 350 tokens. 0 = none: a model of four
    /// billion parameters did no better with two of them, and once lost sight of a theft.
    pub lookups: usize,
    /// When people closed exactly the same as harmless this many times, and never as an attack,
    /// no model is asked about it again. The incident stays open for people. 0 = always ask.
    pub same_before: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Assets that must never be contained from this product.
    pub protected: Vec<Entity>,
    /// An unanswered request expires after this and is NOT run.
    pub approval_ttl_secs: i64,
    /// How many machines, accounts and addresses approved measures may touch within an hour.
    /// More steps on the same machine are free, so one incident can be cleaned up, but a
    /// stolen approver token cannot switch off the whole company.
    pub max_affected_per_hour: usize,
    /// Require two different people for high-impact actions.
    pub two_person_high: bool,
    /// An agent that does not fetch an approved measure within this time never carries it out.
    pub order_ttl_secs: i64,
    /// Record the state of a machine by itself once an incident scores this high.
    /// It changes nothing there. 0 = only when a person asks.
    pub auto_evidence_score: i64,
    /// From this score on, only an approver can close an incident as harmless. 0 = every analyst can.
    pub approver_closes_score: i64,
    /// Whether and how far back evidence may be collected. Set through `dfir`.
    #[serde(skip)]
    pub dfir: Dfir,
    /// Set through `reach`.
    #[serde(skip)]
    pub reach: Reach,
    /// Set through `correlation`. Nobody else is asked to block them.
    #[serde(skip)]
    pub shared_entities: Vec<Entity>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7443".into(),
            syslog_listen: "127.0.0.1:5514".into(),
            syslog_tenant: "default".into(),
            syslog_allow: vec![],
            syslog_tls: None,
            tls: None,
            allow_insecure_http: false,
            data_dir: "data".into(),
            agent_silent_secs: 300,
            agent_settings: PathBuf::new(),
            sender_silent_hours: 24,
            retention_days: 365,
            min_free_mb: 1024,
            full_disk_keep_days: 90,
            max_sender_gb_per_day: 20,
            workers: 0,
            rules_dir: "rules".into(),
            parsers_dir: "parsers".into(),
            correlation: Default::default(),
            triage: Default::default(),
            policy: Default::default(),
            notify: Default::default(),
            vulnerabilities: Default::default(),
            threats: Default::default(),
            reputation: Default::default(),
            sources: vec![],
            backup: Backup::default(),
            sign_in: Default::default(),
            reach: Default::default(),
            dfir: Default::default(),
            cluster: Default::default(),
        }
    }
}
impl Default for Dfir {
    fn default() -> Self {
        Self { enabled: true, examine_score: 0, days_back: 30, yara_dir: PathBuf::new(), max_total_gb: 50, max_tenant_gb: 0, keep_days: 0 }
    }
}
impl Default for Correlation {
    fn default() -> Self {
        Self { dedupe_secs: 900, shared_entities: vec![], degree_limit: 15, max_entities: 60, noisy_rule_per_day: 200 }
    }
}
impl Triage {
    fn check(&self) -> Result<()> {
        match self.mode {
            Mode::Claude if self.claude_model.is_empty() || self.claude_key_file.is_none() => bail!("'triage.mode: claude' needs claude_model and claude_key_file"),
            Mode::Claude if !safe(&self.claude_url) => bail!("'triage.claude_url' must start with https://"),
            Mode::Local if !safe(&self.local_url) => bail!("'triage.local_url' must start with https://. Only an address inside your own network may use http://"),
            _ => Ok(()),
        }
    }
}
impl Default for Triage {
    fn default() -> Self {
        Self {
            mode: Mode::Rules,
            settle_secs: 1800,
            min_score: 40,
            max_brief_tokens: 1500,
            max_output_tokens: 800,
            daily_token_budget: 200_000,
            local_url: "http://127.0.0.1:8081/v1/chat/completions".into(),
            local_model: "local".into(),
            local_key_file: None,
            claude_url: "https://api.anthropic.com/v1/messages".into(),
            claude_model: String::new(),
            claude_key_file: None,
            timeout_secs: 300,
            study_score: 70,
            max_study_tokens: 3000,
            lookups: 0,
            same_before: 2,
        }
    }
}
impl Default for Policy {
    fn default() -> Self {
        Self { protected: vec![], approval_ttl_secs: 1800, max_affected_per_hour: 20, two_person_high: false, order_ttl_secs: 3600, auto_evidence_score: 50, approver_closes_score: 90, dfir: Default::default(), reach: Default::default(), shared_entities: vec![] }
    }
}

fn loopback(addr: &str) -> Result<bool> {
    Ok(addr.to_socket_addrs().with_context(|| format!("'{addr}' is not an address and port"))?.all(|a| a.ip().is_loopback()))
}

impl Config {
    pub fn worker_count(&self) -> usize {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        if self.workers > 0 { self.workers.min(64) } else { (cores / 2).clamp(1, 4) }
    }

    /// Refuses to start in a state that would expose tokens or accept forged logs.
    pub fn check_exposure(&self) -> Result<()> {
        self.notify.check()?;
        self.sign_in.check()?;
        self.reach.check()?;
        crate::threats::check(&self.threats.lists, &self.threats.ignore)?;
        self.triage.check()?;
        crate::reputation::check(&self.reputation.ask)?;
        crate::sources::check(&self.sources)?;
        self.cluster.check()?;
        if !self.backup.dir.as_os_str().is_empty() && !self.backup.dir.is_absolute() {
            bail!("'backup.dir' must be a full path");
        }
        if !loopback(&self.listen)? && self.tls.is_none() && !self.allow_insecure_http {
            bail!(
                "'listen: {}' is reachable from other machines but has no encryption. Set 'tls', or set \
                 'allow_insecure_http: true' if a TLS proxy sits in front",
                self.listen
            );
        }
        if let Some(s) = self.syslog_tls.as_ref().filter(|s| !s.listen.is_empty()) {
            if self.tls.is_none() {
                bail!("'syslog_tls' uses the certificate from 'tls', which is missing");
            }
            if !loopback(&s.listen)? && self.syslog_allow.is_empty() && s.client_ca.is_none() {
                bail!("syslog has no sign-in. List the networks that may send it in 'syslog_allow', or ask senders for a certificate with 'syslog_tls.client_ca'");
            }
        }
        if self.syslog_listen.is_empty() {
            return self.syslog_nets().map(|_| ());
        }
        if !loopback(&self.syslog_listen)? && self.syslog_allow.is_empty() {
            bail!("syslog has no sign-in. List the networks that may send it in 'syslog_allow', such as [10.0.0.0/8]");
        }
        self.syslog_nets().map(|_| ())
    }

    pub fn syslog_nets(&self) -> Result<Vec<Net>> {
        self.syslog_allow.iter().map(|s| Net::parse(s).with_context(|| format!("'{s}' in syslog_allow is not a network"))).collect()
    }

    /// The policy decides with these, too.
    pub fn settle(&mut self) {
        (self.policy.dfir, self.policy.reach, self.policy.shared_entities) = (self.dfir.clone(), self.reach.clone(), self.correlation.shared_entities.clone());
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut c: Self = yaml_serde::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        c.settle();
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// People copy this file and trust what it says.
    #[test]
    fn the_example_shows_every_setting_with_its_default() {
        let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../nabasiem.example.yml"));
        assert_eq!(format!("{:#?}", Config::load(path).unwrap()), format!("{:#?}", Config::default()));
        let text = std::fs::read_to_string(path).unwrap();
        let named = |k: &str| text.lines().any(|l| l.trim_start_matches(['#', ' ']).starts_with(&format!("{k}:")));
        let all = format!("{:#?}", Config::default());
        for k in all.lines().filter_map(|l| l.trim().split_once(": ")).map(|(k, _)| k) {
            assert!(named(k), "{k} is missing in the example");
        }
    }
}
