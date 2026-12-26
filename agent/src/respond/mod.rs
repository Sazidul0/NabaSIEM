//! Carries out what people approved in the console: contain an attack, clean up after
//! it, and undo any of that. Collecting evidence is in the module `dfir`.
//!
//! The list of measures is fixed, and each checks its target again here. Nothing
//! the server sends is ever run as a command. Whoever takes over the server can
//! therefore disturb a machine within `respond.allow`, but not run code on it.
//!
//! Every measure is written down before it begins, with what is needed to undo it.
//! After a power cut the agent finishes what it started.
pub(crate) mod files;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub(crate) mod host;
#[cfg(target_os = "linux")]
mod lookup;
#[cfg(windows)]
#[path = "windows.rs"]
pub(crate) mod host;

use crate::config::Config;
use crate::send::{Beat, Client};
use crate::status::{say, Status};
use crate::sys;
use crate::watch::{load, pack, write};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The installed software a file is part of.
#[cfg(target_os = "linux")]
pub fn package_of(p: &Path) -> Option<String> {
    host::belongs_to(p)
}

/// Those of these files that are part of installed software.
#[cfg(target_os = "linux")]
pub fn packages_of(files: &[PathBuf]) -> std::collections::HashSet<PathBuf> {
    host::brought(files)
}

/// Forensic orders, which an agent without that module does not take.
pub const FORENSIC: [&str; 4] = ["collect_evidence", "examine_host", "collect_file", "collect_memory"];
pub const VERBS: [&str; 10] = ["collect_evidence", "examine_host", "collect_file", "collect_memory", "stop_process", "block_ip", "isolate_host", "disable_user", "quarantine_file", "disable_autorun"];

const BOOK: &str = "measures";
/// Room on the disk that is given up when there is no other. A measure that cannot be written
/// down is not begun, and a full disk is just what an attacker can make.
const RESERVE: &str = "reserve";
const RESERVED: usize = 4 << 20;
const CLOCKS: &str = "clock";
/// Finished measures that are remembered, so that a repeated order does nothing.
const REMEMBER: usize = 1000;
/// The longest that any forensic work may take. Each part has shorter limits of its own.
#[cfg(feature = "dfir")]
const LONGEST: Duration = Duration::from_secs(2 * 3600);
/// Whatever the server says, no more than this in one hour.
const PER_HOUR: usize = 60;
const LOOK: Duration = Duration::from_millis(200);
/// Other programs may empty the firewall, for example when it is restarted.
const CHECK_WALL: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Order {
    pub id: i64,
    pub host: String,
    pub verb: String,
    pub args: Value,
    /// Undone by itself after this time. 0 = stays until someone undoes it.
    pub minutes: i64,
    /// Time left to begin. Not a date, so the two clocks need not agree.
    pub valid_secs: i64,
    /// Rules for an examination. Large, so they are neither written down nor compared.
    #[serde(skip_serializing)]
    pub yara: String,
}
impl Order {
    pub(crate) fn text(&self, name: &str) -> &str {
        self.args[name].as_str().unwrap_or("")
    }
    /// Whether the program that has this number now is the one that a person said yes to.
    /// Numbers are used again, and a program can turn itself into another one.
    pub(crate) fn means(&self, pid: u32, image: &str, start: i64) -> Result<()> {
        let (seen, wanted) = (self.args["start"].as_i64().context("the order does not say when the process started")?, self.text("image"));
        ensure!(!wanted.is_empty(), "the order does not say which program it means");
        CLOCK.lock().unwrap_or_else(|p| p.into_inner()).was_there(pid, start, seen, sys::now_ms(), sys::up_ms())?;
        // Older agents named what lives in memory only without the slash.
        let plain = |s: &str| s.strip_prefix('/').filter(|s| s.starts_with("memfd:")).unwrap_or(s).to_string();
        let same = if cfg!(windows) { image.eq_ignore_ascii_case(wanted) } else { plain(image) == plain(wanted) };
        ensure!(same, "process {pid} now runs {image}, not {wanted}. Look at it again before you decide");
        Ok(())
    }
}

/// How the clock of this machine was set since it started. Linux knows the age of a program,
/// not its date. So its start looks like another moment once the clock was set.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Clock {
    /// Which start of the machine this is about.
    boot: String,
    /// The moment the machine started, by the clock as it is now.
    zero: i64,
    /// The same moment by earlier settings, and how long the machine ran when each ended.
    before: Vec<(i64, i64)>,
}
static CLOCK: Mutex<Clock> = Mutex::new(Clock { boot: String::new(), zero: 0, before: Vec::new() });
impl Clock {
    /// A smaller step is the clock being held in time, which happens all day.
    const STEP: i64 = 1000;
    /// Notes what the clock says after `up` ms. Returns by how much it was set.
    fn look(&mut self, boot: &str, now: i64, up: i64) -> Option<i64> {
        let zero = now - up;
        if self.boot != boot {
            *self = Self { boot: boot.into(), zero, before: Vec::new() };
            return None;
        }
        let by = zero - self.zero;
        if by.abs() < Self::STEP {
            return None;
        }
        self.before.push((self.zero, up));
        if self.before.len() > 50 {
            self.before.remove(0);
        }
        self.zero = zero;
        Some(by)
    }
    /// Whether a program that started at `start` was there when an event of `seen` was written.
    /// Then it is the same one, because no other can have had its number meanwhile.
    fn was_there(&self, pid: u32, start: i64, seen: i64, now: i64, up: i64) -> Result<()> {
        // On Windows the start is written down as a date, which no later setting changes.
        let before = if cfg!(windows) { &[][..] } else { &self.before };
        // The part that watches looks at the clock once a minute.
        if before.iter().any(|(zero, until)| seen - zero <= until + 120_000 && start - (now - up) <= seen - zero + 3000) {
            return Ok(());
        }
        ensure!(seen <= now + 60_000, "the order names a program that starts in the future");
        let set = if before.is_empty() { "" } else { ", or the clock of this machine was set meanwhile. Look at the machine again before you rely on that" };
        ensure!(start <= seen + 3000, "process {pid} has ended already{set}");
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Started,
    Done,
    Failed,
    Undone,
    /// Undone because its time was up.
    Ended,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub order: Order,
    pub state: State,
    pub text: String,
    /// When it was taken, in ms.
    pub at: i64,
    until: Option<i64>,
    /// What is needed to undo it.
    undo: Value,
    reported: bool,
    /// It passed every check and was begun. What was refused costs nothing.
    #[serde(default)]
    begun: bool,
    /// Starts of the agent that found it unfinished.
    #[serde(default)]
    tries: u8,
}
impl Entry {
    fn active(&self) -> bool {
        matches!(self.state, State::Started | State::Done)
    }
    fn is(&self, verb: &str) -> bool {
        self.order.verb == verb
    }
    fn only_reads(&self) -> bool {
        FORENSIC.contains(&self.order.verb.as_str())
    }
    /// Still changes how this machine behaves.
    pub fn lasting(&self) -> bool {
        self.active() && !self.is("undo") && !self.only_reads() && !self.is("stop_process")
    }
}

/// What must not get through. Worked out from the list of measures each time.
#[derive(Debug, Default, PartialEq)]
pub struct Wall {
    pub block: Vec<(i64, IpAddr)>,
    /// Only these may still be talked to.
    pub alone: Option<(i64, Vec<SocketAddr>)>,
    #[cfg(target_os = "linux")]
    pub hole: Option<Hole>,
}
/// A way out for a few seconds while a machine is cut off, see `lookup`.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hole {
    /// To one name server, from this one port of ours.
    Ask(SocketAddr, u16),
    /// To one address, for programs of root, which could change the rules anyway.
    Try(SocketAddr),
}
impl Wall {
    fn is_empty(&self) -> bool {
        self.block.is_empty() && self.alone.is_none()
    }
    fn of<'a>(book: impl Iterator<Item = &'a Entry> + Clone) -> Self {
        let all = |verb: &'static str| book.clone().filter(move |e| e.active() && e.is(verb));
        Wall {
            block: all("block_ip").filter_map(|e| Some((e.order.id, e.order.text("ip").parse().ok()?))).collect(),
            alone: all("isolate_host").next().map(|e| (e.order.id, serde_json::from_value(e.undo["server"].clone()).unwrap_or_default())),
            #[cfg(target_os = "linux")]
            hole: None,
        }
    }
}

/// Puts the rules back that Linux forgets when it restarts. Runs before the network is up, so
/// it asks nobody and needs no settings. True if there was something to put back.
#[cfg(target_os = "linux")]
pub fn wall_up(dir: &Path) -> Result<bool> {
    let w = Wall::of(load::<Vec<Entry>>(dir, BOOK).context("reading the list of measures")?.unwrap_or_default().iter());
    if !w.is_empty() {
        host::set_wall(&w)?;
    }
    Ok(!w.is_empty())
}

/// Keeps a second copy of the agent from acting at the same time.
fn lock(dir: &Path) -> Result<Option<File>> {
    sys::private_dir(dir).with_context(|| format!("preparing {}", dir.display()))?;
    let f = sys::private_file().create(true).truncate(false).open(dir.join("lock"))?;
    Ok(sys::take_lock(&f)?.then_some(f))
}

pub struct Respond<'a> {
    cfg: &'a Config,
    client: Arc<Client>,
    status: &'a Status,
    book: BTreeMap<i64, Entry>,
    /// Orders that take minutes wait here for their turn, so that nothing waits for them.
    #[cfg(feature = "dfir")]
    long: std::collections::VecDeque<Entry>,
    #[cfg(feature = "dfir")]
    running: Option<(Entry, std::thread::JoinHandle<Result<String>>, Instant)>,
    #[cfg(feature = "dfir")]
    left_behind: usize,
    #[cfg(feature = "dfir")]
    stop: Arc<AtomicBool>,
    /// When a measure with a time limit ends at the latest, whatever the clock says by then.
    latest: BTreeMap<i64, Instant>,
    boot: String,
    _lock: File,
}

impl<'a> Respond<'a> {
    fn open(cfg: &'a Config, status: &'a Status) -> Result<Self> {
        let dir = &cfg.respond.dir;
        let Some(lock) = lock(dir)? else { bail!("another copy of the agent already acts on this machine") };
        let list: Option<Vec<Entry>> = load(dir, BOOK).unwrap_or_else(|e| {
            status.set("measures", format!("The list of measures on this machine is damaged ({e:#}). What was done before has to be undone by hand"));
            let _ = std::fs::rename(dir.join(BOOK), dir.join("measures.damaged"));
            None
        });
        let book: BTreeMap<i64, Entry> = list.unwrap_or_default().into_iter().map(|e| (e.order.id, e)).collect();
        let latest = book.values().filter(|e| e.until.is_some()).map(|e| (e.order.id, after(e.order.minutes))).collect();
        let boot = sys::boot();
        if let Some(c) = load::<Clock>(dir, CLOCKS).ok().flatten().filter(|c| c.boot == boot) {
            *CLOCK.lock().unwrap_or_else(|p| p.into_inner()) = c;
        }
        keep_reserve(dir);
        Ok(Self { latest, boot, cfg, client: Arc::new(Client::with(cfg, dir)?), status, book, #[cfg(feature = "dfir")] long: Default::default(), #[cfg(feature = "dfir")] running: None, #[cfg(feature = "dfir")] left_behind: 0, #[cfg(feature = "dfir")] stop: Default::default(), _lock: lock })
    }

    fn save(&mut self) -> Result<()> {
        while self.book.len() > REMEMBER {
            let Some(id) = self.book.values().find(|e| !e.lasting() && e.reported).map(|e| e.order.id) else { break };
            self.book.remove(&id);
        }
        let list: Vec<&Entry> = self.book.values().collect();
        let (dir, all) = (&self.cfg.respond.dir, pack(&list)?);
        write(dir, BOOK, &all).or_else(|e| if std::fs::remove_file(dir.join(RESERVE)).is_ok() { write(dir, BOOK, &all) } else { Err(e) }).context("writing down what is about to be done")
    }

    fn wall(&self) -> Wall {
        Wall::of(self.book.values())
    }

    /// Checks everything and changes nothing. Returns what an undo will need.
    fn prepare(&self, o: &Order) -> Result<Value> {
        let max = self.cfg.respond.max_file_mb << 20;
        self.spare_the_agent(o)?;
        Ok(match o.verb.as_str() {
            "block_ip" => {
                let ip = o.text("ip").parse::<IpAddr>().context("that is not an address")?.to_canonical();
                ensure!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(), "{ip} is not an address of another machine");
                ensure!(!self.client.addresses().iter().any(|a| a.ip().to_canonical() == ip), "{ip} is the NabaSIEM server");
                ensure!(!host::own_addresses().contains(&ip), "{ip} belongs to this machine");
                host::wall_works()?;
                Value::Null
            }
            "isolate_host" => {
                let server = self.client.addresses();
                ensure!(!server.is_empty(), "the address of the server is not known yet");
                ensure!(!server.iter().any(|a| a.ip().is_loopback() || host::own_addresses().contains(&a.ip().to_canonical())),
                    "the NabaSIEM server runs on this machine. Cutting it off would blind every other agent");
                host::wall_works()?;
                json!({ "server": server })
            }
            "stop_process" => host::process(o).map(|p| json!({ "image": p }))?,
            "disable_user" => host::user(o.text("user"))?,
            "quarantine_file" => {
                let hash = Some(o.text("sha256")).filter(|h| !h.is_empty());
                files::spare(Path::new(o.text("path")), hash.is_some())?;
                serde_json::to_value(files::keep(&self.vault(o.id), Path::new(o.text("path")), hash, max, true)?)?
            }
            "disable_autorun" => host::autorun(&self.vault(o.id), o.text("name"), o.text("value"), o.text("was"), max)?,
            #[cfg(feature = "dfir")]
            v if FORENSIC.contains(&v) => Value::Null,
            v => bail!("this version of the agent does not know '{v}'"),
        })
    }

    /// Whoever takes over the console should not be able to blind it, not even by mistake.
    fn spare_the_agent(&self, o: &Order) -> Result<()> {
        let what = [o.text("path"), o.text("name")].join(" ").to_lowercase();
        let own = |p: &Path| p.parent().is_some_and(|d| d.components().count() > 1 && what.contains(&d.to_string_lossy().to_lowercase()));
        let c = self.cfg;
        ensure!(!what.contains("nabasiem-agent") && !what.contains("nabasiem-respond") && !what.contains("nabasiemagent") && !own(&c.respond.dir.join("x")) && !own(&c.state_dir.join("x")),
            "that belongs to the NabaSIEM agent. Remove the agent with its own command 'uninstall' instead");
        Ok(())
    }

    /// Does it. Safe to repeat, because a power cut can hide that it was done.
    fn execute(&self, o: &Order, undo: &Value) -> Result<String> {
        Ok(match o.verb.as_str() {
            "block_ip" => {
                host::set_wall(&self.wall())?;
                format!("Nothing gets to or from {} any more", o.text("ip"))
            }
            "isolate_host" => {
                host::set_wall(&self.wall())?;
                self.reaches_server().context("the server could no longer be reached, so the machine was connected again")?;
                "The machine can only talk to the NabaSIEM server".into()
            }
            "stop_process" => host::stop(o)?,
            "disable_user" => host::disable_user(o.text("user"))?,
            "quarantine_file" => {
                files::remove(&serde_json::from_value(undo.clone())?)?;
                format!("{} was taken out of use. A copy is kept on the machine", o.text("path"))
            }
            "disable_autorun" => host::disable_autorun(o.text("name"), undo)?,
            #[cfg(feature = "dfir")]
            v if FORENSIC.contains(&v) => crate::dfir::Work { cfg: self.cfg, client: &self.client, order: o, stop: &self.stop }.carry_out()?,
            v => bail!("this version of the agent does not know '{v}'"),
        })
    }

    fn reverse(&self, o: &Order, undo: &Value) -> Result<String> {
        Ok(match o.verb.as_str() {
            "block_ip" => {
                host::set_wall(&self.wall())?;
                format!("{} is no longer blocked", o.text("ip"))
            }
            "isolate_host" => {
                host::set_wall(&self.wall())?;
                "The machine is connected again".into()
            }
            "disable_user" => host::enable_user(o.text("user"), undo)?,
            "quarantine_file" => {
                files::restore(&self.vault(o.id), &serde_json::from_value(undo.clone())?)?;
                format!("{} is back in its place", o.text("path"))
            }
            "disable_autorun" => host::enable_autorun(&self.vault(o.id), o.text("name"), undo)?,
            v => bail!("'{v}' cannot be undone"),
        })
    }

    fn vault(&self, id: i64) -> PathBuf {
        self.cfg.respond.dir.join("vault").join(format!("{id}.zst"))
    }

    fn reaches_server(&self) -> Result<()> {
        let mut last = String::new();
        for _ in 0..3 {
            let probe = Beat { host: &self.cfg.host, version: env!("CARGO_PKG_VERSION"), now: sys::now_ms(), probe: true, ..Default::default() };
            match self.client.beat(&probe) {
                Ok(_) => return Ok(()),
                Err(e) => last = e,
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        bail!(last)
    }

    /// Starts the next long order and finishes the one that ended.
    #[cfg(feature = "dfir")]
    fn work_beside(&mut self) {
        if let Some((e, t, _)) = self.running.take_if(|r| r.1.is_finished()) {
            self.finish(e, t.join().unwrap_or_else(|_| Err(anyhow!("an error in the agent"))));
        }
        if let Some((e, ..)) = self.running.take_if(|r| r.2.elapsed() > LONGEST) {
            // It waits for something that never comes, such as a disk that somebody made. The
            // thread stays behind. The agent does not end because of it: such a thread cannot be
            // killed, and as long as it exists no new agent could take the place of this one.
            self.finish(e, Err(anyhow!("it did not come to an end within {} minutes", LONGEST.as_secs() / 60)));
            self.left_behind += 1;
        }
        if self.running.is_none() {
            if let Some(e) = self.long.pop_front() {
                if self.left_behind >= 3 {
                    return self.finish(e, Err(anyhow!("too much of the forensic work on this machine hangs, so no more is begun. Everything else still works. Restart the machine, or end the program that provides the disk")));
                }
                let (cfg, client, order, stop) = (self.cfg.clone(), self.client.clone(), e.order.clone(), self.stop.clone());
                self.running = Some((e, std::thread::spawn(move || crate::dfir::Work { cfg: &cfg, client: &client, order: &order, stop: &stop }.carry_out()), Instant::now()));
            }
        }
    }

    fn refuse(&self, o: &Order) -> Result<()> {
        // A machine with a new name still undoes what was done to it under the old one.
        let before = || o.verb == "undo" && o.args["order"].as_i64().and_then(|id| self.book.get(&id)).is_some_and(|e| e.order.host.eq_ignore_ascii_case(&o.host));
        ensure!(o.host.eq_ignore_ascii_case(&self.cfg.host) || before(), "this order is for {}", o.host);
        if o.verb == "undo" {
            return Ok(());
        }
        ensure!(self.cfg.respond.verbs().contains(&o.verb.as_str()), "'{}' is not switched on under 'respond' in the settings of this agent", o.verb);
        ensure!(o.valid_secs > 0, "the approval is too old");
        let hour = sys::now_ms() - 3_600_000;
        // Counted apart, so that many wishes for evidence cannot hold up a measure that protects.
        let reads = FORENSIC.contains(&o.verb.as_str());
        ensure!(self.book.values().filter(|e| e.begun && e.at > hour && !e.is("undo") && e.only_reads() == reads).count() < PER_HOUR, "this agent carried out {PER_HOUR} orders within an hour and takes no more for now");
        Ok(())
    }

    fn take(&mut self, o: Order) {
        if let Some(e) = self.book.get_mut(&o.id) {
            if (&e.order.verb, &e.order.args) != (&o.verb, &o.args) {
                return say(&format!("Order {} was something else before ({}). Nothing was done", o.id, e.order.verb));
            }
            // The server did not hear how it went.
            e.reported = false;
            return;
        }
        let id = o.id;
        let mut e = Entry { state: State::Started, text: String::new(), at: sys::now_ms(), until: None, undo: Value::Null, reported: false, begun: false, tries: 0, order: o };
        say(&format!("Order {id}: {} {}", e.order.verb, e.order.args));
        let ready = self.refuse(&e.order).and_then(|()| if e.is("undo") { Ok(Value::Null) } else { self.prepare(&e.order) });
        match ready {
            Err(why) => self.finish(e, Err(why)),
            Ok(undo) => {
                (e.undo, e.begun) = (undo, true);
                self.book.insert(id, e.clone());
                match self.save() {
                    Ok(()) => self.carry_out(e),
                    Err(why) => self.finish(e, Err(why)),
                }
            }
        }
    }

    fn carry_out(&mut self, mut e: Entry) {
        #[cfg(feature = "dfir")]
        if crate::dfir::is_long(&e.order.verb) {
            return self.long.push_back(e);
        }
        let r = if e.is("undo") {
            self.undo(e.order.args["order"].as_i64().unwrap_or(0), State::Undone)
        } else {
            self.execute(&e.order, &e.undo)
        };
        if r.is_ok() && e.order.minutes > 0 {
            e.until = Some(sys::now_ms() + e.order.minutes * 60_000);
            self.latest.insert(e.order.id, after(e.order.minutes));
        }
        self.finish(e, r);
    }

    fn finish(&mut self, mut e: Entry, r: Result<String>) {
        let id = e.order.id;
        let wall = e.is("block_ip") || e.is("isolate_host");
        let failed = r.is_err();
        (e.state, e.text) = match r {
            Ok(t) => (State::Done, t),
            Err(why) => (State::Failed, format!("{why:#}")),
        };
        say(&format!("Order {id}: {}", e.text));
        let began = self.book.insert(id, e).is_some();
        if failed && wall && began {
            // Without the failed one, the rest stays as it was.
            if let Err(e) = host::set_wall(&self.wall()) {
                say(&format!("Order {id}: the firewall could not be set back: {e:#}"));
            }
        }
        self.keep_book();
    }

    fn keep_book(&mut self) {
        match self.save() {
            Ok(()) => self.status.clear("book"),
            Err(e) => self.status.set("book", format!("{e:#}")),
        }
    }

    fn undo(&mut self, id: i64, to: State) -> Result<String> {
        let e = self.book.get_mut(&id).ok_or_else(|| anyhow!("this machine knows no measure number {id}"))?;
        if matches!(e.state, State::Undone | State::Ended) {
            return Ok("That was undone already".into());
        }
        ensure!(e.state == State::Done, "measure {id} did not take effect, so there is nothing to undo");
        ensure!(e.lasting(), "'{}' cannot be undone", e.order.verb);
        // First in the list, so that the firewall is worked out without it.
        e.state = to;
        let (order, undo) = (e.order.clone(), e.undo.clone());
        let r = self.reverse(&order, &undo);
        let e = self.book.get_mut(&id).expect("found above");
        match &r {
            Ok(t) => {
                (e.text, e.reported) = (t.clone(), false);
                self.latest.remove(&id);
            }
            Err(_) => e.state = State::Done,
        }
        self.keep_book();
        r
    }

    /// Takes a measure off the list that cannot be undone any more. Changes nothing else.
    fn forget(&mut self, id: i64) -> Result<String> {
        let copy = self.vault(id);
        let e = self.book.get_mut(&id).filter(|e| e.lasting()).ok_or_else(|| anyhow!("no measure number {id} is in force on this machine"))?;
        let mut t = format!("Taken off the list by somebody at the machine and NOT undone. What was done stays: {}", e.text);
        if e.is("block_ip") || e.is("isolate_host") {
            t += ". The rules of the firewall stay until the machine starts again or the next address is blocked";
        } else if copy.exists() {
            t += &format!(". The copy of what was there stays in {}, packed with zstd", copy.display());
        }
        (e.state, e.text, e.reported) = (State::Ended, t.clone(), false);
        say(&format!("Order {id}: {t}"));
        self.save()?;
        Ok(t)
    }

    /// After a start: finish what was begun, and put the firewall back, which
    /// Linux forgets when it restarts.
    fn resume(&mut self) {
        for mut e in self.book.values().filter(|e| e.state == State::Started).cloned().collect::<Vec<_>>() {
            // What it was to stop may be long gone, and evidence from now is not evidence from then.
            if e.is("stop_process") || e.only_reads() {
                self.finish(e, Err(anyhow!("the agent was interrupted while doing this. Ask again if it is still needed")));
            } else if e.tries >= 3 {
                self.finish(e, Err(anyhow!("the agent ended each time it tried this. Look at the machine")));
            } else {
                // Written down first. Something that ends the agent must not do so for ever.
                e.tries += 1;
                self.book.insert(e.order.id, e.clone());
                self.keep_book();
                self.carry_out(e);
            }
        }
        self.mend_wall(true);
    }

    fn mend_wall(&mut self, first: bool) {
        let w = self.wall();
        if w.is_empty() || host::wall_stands(&w) {
            return self.status.clear("wall");
        }
        match host::set_wall(&w) {
            Ok(()) if first => {}
            Ok(()) => say("Something removed the rules that block addresses. They were put back"),
            Err(e) => self.status.set("wall", format!("Addresses that should be blocked are not: {e:#}")),
        }
    }

    /// Notes when somebody set the clock.
    fn look_at_clock(&mut self) {
        let (now, up) = (sys::now_ms(), sys::up_ms());
        let mut clock = CLOCK.lock().unwrap_or_else(|p| p.into_inner());
        let new = clock.boot != self.boot;
        let by = clock.look(&self.boot, now, up);
        if new || by.is_some() {
            if let Err(e) = pack(&*clock).and_then(|b| write(&self.cfg.respond.dir, CLOCKS, &b)) {
                say(&format!("How the clock was set could not be written down: {e}"));
            }
        }
        drop(clock);
        if let Some(by) = by {
            say(&format!("The clock of this machine was set by {} s", by / 1000));
            self.clock_was_set(by, now - up - by, up);
        }
    }
    /// Moves what was dated by the old clock, which is only what happened since the machine
    /// started: at the moment `zero`, by that clock.
    fn clock_was_set(&mut self, by: i64, zero: i64, up: i64) {
        for e in self.book.values_mut().filter(|e| (zero..=zero + up).contains(&e.at)) {
            (e.at, e.until) = (e.at + by, e.until.map(|u| u + by));
        }
        self.keep_book();
    }

    fn end_old(&mut self) {
        self.look_at_clock();
        let now = sys::now_ms();
        let over = |e: &Entry| e.until.is_some_and(|u| u <= now) || e.until.is_some() && self.latest.get(&e.order.id).is_some_and(|l| *l <= Instant::now());
        let late: Vec<i64> = self.book.values().filter(|e| e.state == State::Done && over(e)).map(|e| e.order.id).collect();
        for id in late {
            // Try again in a while, not five times a second. Written down before it is tried,
            // because it could end the agent.
            self.book.get_mut(&id).expect("listed above").until = Some(now + 600_000);
            self.latest.insert(id, after(10));
            self.keep_book();
            match self.undo(id, State::Ended) {
                Ok(t) => say(&format!("Order {id}: its time is up. {t}")),
                Err(e) => {
                    self.status.set("undo", format!("Measure {id} should have ended, but could not be undone: {e:#}"));
                }
            }
        }
    }

    /// Someone at the machine asked to undo or forget things. See `by_hand`.
    fn requests(&mut self) {
        for f in std::fs::read_dir(&self.cfg.respond.dir).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let Some((what, id)) = name.split_once('.').and_then(|(w, n)| Some((w, n.parse().ok()?))).filter(|x| matches!(x.0, "undo" | "forget")) else { continue };
            let _ = std::fs::remove_file(f.path());
            if let Err(e) = if what == "undo" { self.undo(id, State::Undone) } else { self.forget(id) } {
                say(&format!("Order {id}: '{what}' failed: {e:#}"));
            }
        }
    }

    fn report(&self) -> (Value, Vec<(i64, State)>) {
        let news: Vec<&Entry> = self.book.values().filter(|e| !e.reported && e.state != State::Started).take(50).collect();
        let list: Vec<Value> = news.iter().map(|e| json!({"id": e.order.id, "state": e.state, "text": e.text})).collect();
        (json!({"host": self.cfg.host, "can": self.cfg.respond.verbs(), "problems": self.status.short(), "results": list}), news.iter().map(|e| (e.order.id, e.state)).collect())
    }
}

fn after(minutes: i64) -> Instant {
    // A year is as good as for ever, and no sum of this can be too large.
    Instant::now() + Duration::from_secs(minutes.clamp(0, 525_600) as u64 * 60)
}
/// Sets some room on the disk aside, unless it is nearly full already.
fn keep_reserve(dir: &Path) {
    if !dir.join(RESERVE).exists() && sys::free_bytes(dir).is_some_and(|f| f > 16 * RESERVED as u64) {
        // Something that no file system can store in less.
        let mut b = vec![0; RESERVED];
        if getrandom::fill(&mut b).is_ok() {
            let _ = write(dir, RESERVE, &b);
        }
    }
}

/// Asks the server on a thread of its own, because an answer can take half a minute.
fn asker(client: Arc<Client>, asks: Receiver<Value>, answers: std::sync::mpsc::Sender<std::result::Result<Value, String>>) {
    let mut hangs = 0;
    loop {
        match asks.recv_timeout(Duration::from_secs(60)) {
            Ok(a) => {
                hangs = 0;
                if answers.send(client.orders(&a)).is_err() {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
            // Seen twice, because a machine that was asleep looks the same for a moment.
            Err(RecvTimeoutError::Timeout) => {
                hangs = if crate::status::stuck(LONGEST_ORDER).iter().any(|p| p == PART) { hangs + 1 } else { 0 };
                if hangs >= 2 {
                    say("An order hangs. The agent ends, so that it is started again and takes others");
                    std::process::exit(70);
                }
            }
        }
    }
}
/// The name of the part that carries out orders, see `vital`.
pub const PART: &str = "takes orders";
/// Seconds. Forensic work does not count, because it has a thread of its own.
const LONGEST_ORDER: u64 = 1800;

/// Runs until told to stop.
pub fn run(cfg: &Config, stop: Arc<AtomicBool>) -> Result<()> {
    let status = Status::default();
    let mut r = Respond::open(cfg, &status)?;
    let me = std::env::current_exe()?;
    if let Some(p) = [&me, &cfg.token_file].into_iter().chain(&cfg.ca_file).find(|p| host::has_every_right() && !sys::out_of_reach(p)) {
        let text = format!("Somebody besides administrators can change {} or a folder above it, and so what this program does with all its rights. Install the agent again", p.display());
        say(&text);
        status.set("places", text);
    }
    say(&format!("Agent {} on {} may: {}", env!("CARGO_PKG_VERSION"), cfg.host, cfg.respond.verbs().join(", ")));
    // Before anything that can wait. The way to the server is open in it.
    r.mend_wall(true);
    let old: Vec<String> = r.book.values().filter(|e| e.lasting() && !e.order.host.eq_ignore_ascii_case(&cfg.host)).map(|e| format!("{} ({})", e.order.id, e.order.host)).collect();
    if !old.is_empty() {
        status.set("renamed", format!("This machine had another name when these measures were taken: {}. If the console cannot undo them, run 'nabasiem-agent undo NUMBER' at the machine", old.join(", ")));
    }
    // The address of the server has to be known before the machine is ever cut off.
    let reached = r.reaches_server().is_ok();
    r.resume();
    #[cfg(target_os = "linux")]
    let mut search = lookup::Search::new(reached);
    #[cfg(not(target_os = "linux"))]
    let _ = reached;
    let (ask, asks) = std::sync::mpsc::channel();
    let (answers, answer) = std::sync::mpsc::channel();
    let client = r.client.clone();
    // Not waited for at the end: it may be in the middle of a long call.
    std::thread::spawn(move || asker(client, asks, answers));
    let (mut told, mut fails, mut wall, mut next) = (None::<Vec<(i64, State)>>, 0u32, Instant::now(), Instant::now());
    while !stop.load(Ordering::Relaxed) {
        crate::status::alive();
        crate::status::look_after(&status);
        r.end_old();
        r.requests();
        #[cfg(feature = "dfir")]
        r.work_beside();
        if wall.elapsed() > CHECK_WALL {
            wall = Instant::now();
            r.mend_wall(false);
            keep_reserve(&cfg.respond.dir);
        }
        #[cfg(target_os = "linux")]
        search.look(&mut r);
        if told.is_none() && Instant::now() >= next {
            let (v, ids) = r.report();
            if ask.send(v).is_err() {
                bail!("the thread that talks to the server ended");
            }
            told = Some(ids);
        }
        match answer.recv_timeout(LOOK) {
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => bail!("the thread that talks to the server ended"),
            Ok(Ok(v)) => {
                fails = 0;
                #[cfg(target_os = "linux")]
                search.heard();
                status.clear("orders");
                let mut news = false;
                for (id, state) in told.take().unwrap_or_default() {
                    // It may have changed again since.
                    if let Some(e) = r.book.get_mut(&id).filter(|e| e.state == state) {
                        (e.reported, news) = (true, true);
                    }
                }
                if news {
                    r.keep_book();
                }
                let offered = v["orders"].as_array().map_or(&[][..], |a| a);
                if !offered.is_empty() && offered.iter().all(|o| o["id"].as_i64().and_then(|id| r.book.get(&id)).is_some_and(|e| e.state == State::Started)) {
                    // All of them are being worked on, and the server repeats them until it hears the result.
                    next = Instant::now() + Duration::from_secs(2);
                }
                for o in offered {
                    match serde_json::from_value(o.clone()) {
                        Ok(o) => r.take(o),
                        Err(e) => say(&format!("An order was not understood: {e}")),
                    }
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
            }
            Ok(Err(e)) => {
                told = None;
                fails += 1;
                status.set("orders", format!("Cannot ask the server for orders. {e}"));
                if cfg.token_replaced() {
                    say("The token was replaced. Starting anew to use it");
                    break;
                }
                next = Instant::now() + Duration::from_secs(1 << fails.min(6));
            }
        }
    }
    #[cfg(feature = "dfir")]
    r.stop.store(true, Ordering::Relaxed);
    Ok(())
}

/// For the person installing the agent. Changes nothing.
pub fn check(cfg: &Config, status: &Status) {
    let verbs = cfg.respond.verbs();
    if verbs.is_empty() {
        return println!("Does     nothing to this machine. 'respond' in the settings can change that");
    }
    println!("May do   {}, once approved in the console", verbs.join(", "));
    if verbs.contains(&"block_ip") || verbs.contains(&"isolate_host") {
        if let Err(e) = host::wall_works() {
            status.set("wall", format!("Addresses cannot be blocked: {e:#}"));
        }
    }
}

/// What was done to this machine and not undone, for the person sitting at it.
pub fn list(cfg: &Config) -> Result<Vec<Entry>> {
    list_in(&cfg.respond.dir)
}
pub fn list_in(dir: &Path) -> Result<Vec<Entry>> {
    Ok(load::<Vec<Entry>>(dir, BOOK)?.unwrap_or_default().into_iter().filter(Entry::lasting).collect())
}

/// Undoes one measure, or all of them, even when the server cannot be reached.
pub fn undo_here(cfg: &Config, which: Option<i64>) -> Result<Vec<String>> {
    by_hand(cfg, which, "undo", |r, id| r.undo(id, State::Undone))
}
/// Takes one measure off the list without undoing it, for one that cannot be undone any more.
pub fn forget_here(cfg: &Config, id: i64) -> Result<Vec<String>> {
    by_hand(cfg, Some(id), "forget", |r, id| r.forget(id))
}
/// For what only an administrator may ask for.
pub fn needs_every_right() -> Result<()> {
    ensure!(host::has_every_right(), "run this as {}", if cfg!(windows) { "administrator" } else { "root" });
    Ok(())
}
fn by_hand(cfg: &Config, which: Option<i64>, what: &str, act: impl Fn(&mut Respond, i64) -> Result<String>) -> Result<Vec<String>> {
    let ids: Vec<i64> = list(cfg)?.iter().map(|e| e.order.id).filter(|id| which.is_none_or(|w| w == *id)).collect();
    if let (Some(w), true) = (which, ids.is_empty()) {
        bail!("no measure number {w} is in force on this machine");
    }
    let status = Status::default();
    if lock(&cfg.respond.dir)?.is_some() {
        // The lock is free again here, so nobody else is acting.
        let mut r = Respond::open(cfg, &status)?;
        return ids.iter().rev().map(|id| act(&mut r, *id)).collect();
    }
    for id in ids.iter().rev() {
        drop(sys::private_file().create(true).truncate(true).open(cfg.respond.dir.join(format!("{what}.{id}")))?);
    }
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        std::thread::sleep(LOOK);
        let all: Vec<Entry> = load(&cfg.respond.dir, BOOK)?.unwrap_or_default();
        if !all.iter().any(|e| e.lasting() && ids.contains(&e.order.id)) {
            return Ok(all.into_iter().filter(|e| ids.contains(&e.order.id)).map(|e| e.text).collect());
        }
    }
    bail!("'{what}' did not work for all of them. The log of the agent says why")
}

#[cfg(test)]
mod tests;
