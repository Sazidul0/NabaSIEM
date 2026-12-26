use crate::batch::Batch;
use crate::config::Config;
use crate::eventlog::wanted;
use crate::feed::{Done, Feed, Item};
use crate::journal::{Journal, JournalPos};
use crate::send::{Beat, Client, Reply};
use crate::spool::{Positions, Spool};
use crate::status::{vital, Status};
use crate::sys;
use crate::tail::Files;
use crate::watch::{self, Ctx};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant};

const LOOK: Duration = Duration::from_millis(200);
const BEAT: Duration = Duration::from_secs(30);
/// Time to hand over what is left when the agent is told to stop.
const FAREWELL: Duration = Duration::from_secs(5);

/// Sleeps, but wakes up when the agent should stop.
fn nap(d: Duration, stop: &AtomicBool) {
    let until = Instant::now() + d;
    while !stop.load(Ordering::Relaxed) {
        crate::status::alive();
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// Runs until somebody asks it to stop, and starts anew when there are new shared settings.
pub fn keep(load: impl Fn() -> Result<Config>, asked: &AtomicBool) -> Result<()> {
    loop {
        let cfg = crate::central::merge(load()?);
        let (stop, id) = (Arc::new(AtomicBool::new(false)), cfg.central_id.clone());
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if asked.load(Ordering::Relaxed) {
                        stop.store(true, Ordering::Relaxed);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            let r = run(&cfg, stop.clone());
            done.store(true, Ordering::Relaxed);
            r
        })?;
        if asked.load(Ordering::Relaxed) || crate::central::merge(load()?).central_id == id {
            return Ok(());
        }
    }
}

/// Runs until told to stop.
pub fn run(cfg: &Config, stop: Arc<AtomicBool>) -> Result<()> {
    let client = Client::new(cfg)?;
    let status = Arc::new(Status::default());
    let (spool, saved, trouble) = Spool::open(&cfg.state_dir)?;
    if !trouble.is_empty() {
        status.set("state", trouble.join(". "));
    }
    if !cfg.central_trouble.is_empty() {
        status.set("central", cfg.central_trouble.clone());
    }
    let mut batch = Batch::default();
    let mut files = Files::new(cfg);
    files.restore(saved.as_ref(), cfg.read_existing, &mut batch, &status);
    let first = saved.is_none();
    // Switched off and on again, the journal continues from now, not from back then.
    let (journal_place, mut event_logs) = saved.map(|s| (s.journal, s.event_logs)).unwrap_or_default();
    event_logs.retain(|k, _| cfg.event_logs.iter().any(|l| wanted(l).0 == k));
    let mut place = journal_place.filter(|_| cfg.journal);
    if place.is_none() && cfg.journal && !(first && cfg.read_existing) {
        place = Some(JournalPos { cursor: String::new(), time_us: sys::now_ms() as u64 * 1000 });
    }
    // Save where reading starts. Otherwise a restart before the first line would
    // look like a first start and skip what was written in between.
    spool.push(None, 0, &Positions { looked: files.looked, files: files.positions(), journal: place.clone(), event_logs: event_logs.clone(), boot: sys::boot(), patterns: cfg.scope() }).context("saving the start position")?;
    let journal = cfg.journal.then(|| Journal::follow(&cfg.journalctl, place.clone(), status.clone(), stop.clone()));
    crate::status::say(&format!("Agent {} on {} sends to {}", env!("CARGO_PKG_VERSION"), cfg.host, cfg.server));

    let collected = AtomicBool::new(false);
    let (feed, found) = Feed::new(64);
    #[cfg(windows)]
    let from: Vec<_> = cfg.event_logs.iter().map(|l| (l, event_logs.get(wanted(l).0).cloned())).collect();
    let ctx = Ctx::new(cfg, feed.clone(), status.clone(), stop.clone());
    let sources = Sources { files, journal, place, found, event_logs, pending: vec![] };
    std::thread::scope(|s| {
        watch::start(s, &ctx);
        #[cfg(windows)]
        for (name, place) in from {
            let ((name, needed), ctx) = (wanted(name), &ctx);
            s.spawn(move || {
                let log = crate::eventlog_windows::Windows::new();
                // A log that was only now configured starts at its end, like a file.
                vital("reads event logs", || crate::eventlog::Reader { log, name: name.into(), needed, feed: &ctx.feed, status: &ctx.status, stop: &ctx.stop, patience: Duration::from_secs(30) }.run(place, first && cfg.read_existing));
            });
        }
        // On Linux a separate service does this, because it needs rights that collecting does not.
        #[cfg(windows)]
        if !cfg.respond.verbs().is_empty() {
            let (stop, status) = (stop.clone(), &status);
            s.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if let Err(e) = vital(crate::respond::PART, || crate::respond::run(cfg, stop.clone())) {
                        status.set("respond", format!("The agent takes no orders: {e:#}"));
                    }
                    (0..50).take_while(|_| !stop.load(Ordering::Relaxed)).for_each(|_| std::thread::sleep(Duration::from_millis(200)));
                }
            });
        }
        s.spawn(|| vital("sends", || sender(&client, &spool, &status, &stop, &collected)));
        s.spawn(|| vital("gives signs of life", || heart(cfg, &client, &spool, &status, &stop, &collected)));
        vital("collects", || collect(cfg, &spool, &status, &stop, sources, batch));
        collected.store(true, Ordering::Relaxed);
    });
    Ok(())
}

/// Everything that lines come from, and how far each was read.
struct Sources {
    files: Files,
    journal: Option<Journal>,
    place: Option<JournalPos>,
    /// From everything that watches the machine.
    found: Receiver<Item>,
    event_logs: BTreeMap<String, String>,
    /// What to do once the lines collected so far are on disk.
    pending: Vec<Done>,
}

impl Sources {
    /// Moves lines into the batch. True when there is probably more.
    fn read(&mut self, batch: &mut Batch) -> bool {
        let more = self.files.read(batch);
        if let Some(j) = &self.journal {
            while !batch.full() {
                let Ok(e) = j.entries.try_recv() else { break };
                if let Some(l) = e.line {
                    batch.add("journal", l.as_bytes());
                }
                self.place = Some(e.pos);
            }
        }
        while !batch.full() {
            let Ok(i) = self.found.try_recv() else { break };
            for l in &i.lines {
                batch.add(&i.path, l.as_bytes());
            }
            self.event_logs.extend(i.place);
            self.pending.extend(i.done);
        }
        if batch.is_empty() {
            // Nothing that would have to be saved first.
            self.pending.drain(..).for_each(|d| d());
        }
        more
    }
    fn places(&self, cfg: &Config) -> Positions {
        Positions { files: self.files.positions(), journal: self.place.clone(), event_logs: self.event_logs.clone(), boot: sys::boot(), looked: self.files.looked, patterns: cfg.scope() }
    }
}

fn collect(cfg: &Config, spool: &Spool, status: &Status, stop: &AtomicBool, mut from: Sources, mut batch: Batch) {
    let (mut scanned, mut every) = (Instant::now(), cfg.scan);
    let mut ready: Option<(Vec<u8>, usize)> = None;
    loop {
        crate::status::alive();
        let stopping = stop.load(Ordering::Relaxed);
        let (count, bytes) = spool.waiting();
        let low_disk = sys::free_bytes(&cfg.state_dir).is_some_and(|f| f < cfg.min_free_mb << 20);
        // On a nearly full disk one batch at a time still goes through.
        let paused = bytes >= cfg.buffer_mb << 20 || (low_disk && count > 0);
        if !paused {
            status.clear("buffer");
        } else if count > 1 || !low_disk {
            let why = if low_disk { "the disk is nearly full" } else { "the buffer is full" };
            status.set("buffer", format!("Reading is paused because {why}. Logs stay in their files until the server takes more"));
        }
        // Keep looking for new files even while paused. An open file can still be
        // read after rotation renamed or deleted it.
        if ready.is_none() && (scanned.elapsed() >= every || from.files.hurry) {
            let began = Instant::now();
            from.files.scan(&mut batch, status, low_disk && paused);
            scanned = Instant::now();
            // Patterns that cover a huge folder must not keep the machine busy.
            every = cfg.scan.max((scanned - began) * 20);
        }
        let mut more = false;
        if ready.is_none() && !paused {
            more = from.read(&mut batch);
        }
        if ready.is_none() && !batch.is_empty() && (batch.due() || stopping) {
            let (body, lines) = batch.body(&cfg.host, sys::utc_offset());
            match body.pack() {
                Ok(b) => ready = Some((b, lines)),
                Err(e) => status.set("disk", format!("A batch could not be packed: {e:#}")),
            }
        }
        if let Some((b, lines)) = &ready {
            match spool.push(Some(b), *lines, &from.places(cfg)) {
                Ok(()) => {
                    ready = None;
                    from.pending.drain(..).for_each(|d| d());
                    status.clear("disk");
                }
                Err(e) => {
                    // Nothing is lost: the places are not saved either.
                    status.set("disk", format!("Cannot write to {}: {e}", cfg.state_dir.display()));
                    if stopping {
                        return;
                    }
                    nap(Duration::from_secs(1), stop);
                    continue;
                }
            }
        }
        if stopping {
            return;
        }
        if !more && !batch.full() {
            std::thread::sleep(LOOK);
        }
    }
}

fn sender(client: &Client, spool: &Spool, status: &Status, stop: &AtomicBool, collected: &AtomicBool) {
    let mut fails = 0u32;
    let mut leaving: Option<Instant> = None;
    loop {
        crate::status::alive();
        if stop.load(Ordering::Relaxed) && leaving.get_or_insert_with(Instant::now).elapsed() > FAREWELL {
            return;
        }
        let done_collecting = collected.load(Ordering::Relaxed);
        let Some((n, loaded)) = spool.oldest() else {
            if done_collecting {
                return;
            }
            spool.wait(LOOK);
            continue;
        };
        let (head, body) = match loaded {
            Ok(b) => b,
            Err(e) => {
                status.set("state", format!("A saved batch became unreadable ({e:#}). Its lines may be missing. It is kept in {}", spool.aside_dir().display()));
                if let Err(e) = spool.skip(n) {
                    status.set("disk", format!("Cannot write to the state folder: {e}"));
                }
                nap(Duration::from_secs(1), stop);
                continue;
            }
        };
        let mut refused = Vec::new();
        let reply = client.deliver(&head.id, &body, &mut |id, data, lines, why| {
            let _ = spool.keep_aside(&format!("{id}.json.zst"), data);
            refused.push((lines, why.to_string()));
        });
        if let Some((_, why)) = refused.first() {
            let lines: usize = refused.iter().map(|r| r.0).sum();
            status.set("refused", format!("The server refused {lines} lines ({why}). They are kept in {}", spool.aside_dir().display()));
        }
        match reply {
            Reply::Stored => {
                if let Err(e) = spool.confirm(n) {
                    // The server knows this batch by name, so a repeat does no harm.
                    status.set("disk", format!("Cannot write to the state folder: {e}"));
                    nap(Duration::from_secs(1), stop);
                }
                status.sent.fetch_add(head.lines as u64, Ordering::Relaxed);
                status.clear("send");
                fails = 0;
            }
            Reply::Retry { why, after } => {
                status.set("send", why);
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                fails += 1;
                // A little chance spreads out many agents that all lost the server at once.
                let base = after.unwrap_or(Duration::from_secs(1 << (fails - 1).min(6))).min(Duration::from_secs(300));
                let chance = u64::from_le_bytes(head.id.as_bytes()[..8].try_into().unwrap_or_default()).wrapping_mul(fails as u64 | 1) % 500;
                nap(base.min(Duration::from_secs(if after.is_some() { 300 } else { 60 })).mul_f64(1.0 + chance as f64 / 1000.0), stop);
            }
            Reply::TooLarge | Reply::Refused(_) => unreachable!("deliver settles these"),
        }
    }
}

fn heart(cfg: &Config, client: &Client, spool: &Spool, status: &Status, stop: &AtomicBool, collected: &AtomicBool) {
    let os = sys::os_name();
    let beat = |stopping| {
        let (waiting_batches, waiting_bytes) = spool.waiting();
        client.beat(&Beat {
            host: &cfg.host, version: env!("CARGO_PKG_VERSION"), os: &os, now: sys::now_ms(), files: status.files.load(Ordering::Relaxed),
            lines_sent: status.sent.load(Ordering::Relaxed), waiting_batches, waiting_bytes, problems: status.short(), stopping, probe: false, central: cfg.central.allow, settings: &cfg.central_id,
        })
    };
    let (mut last, mut told, mut worked) = (None::<Instant>, u64::MAX, true);
    while !stop.load(Ordering::Relaxed) {
        if !worked && cfg.token_replaced() {
            // Whoever started this service starts it again.
            eprintln!("The token was replaced. Starting anew to use it");
            stop.store(true, Ordering::Relaxed);
            break;
        }
        crate::status::look_after(status);
        // New problems are reported soon, but never more than every five seconds.
        let changed = worked && status.changes() != told;
        if last.is_none_or(|t| t.elapsed() >= BEAT || (changed && t.elapsed() >= Duration::from_secs(5))) {
            let now = status.changes();
            let sent = beat(false);
            worked = sent.is_ok();
            match sent {
                Ok(news) => {
                    told = now;
                    status.clear("beat");
                    // An answer without a word about them means that nothing changed.
                    if let Some(n) = news.filter(|_| cfg.central.allow) {
                        match crate::central::save(cfg, &n) {
                            Ok(true) => {
                                crate::status::say("The shared settings changed. Starting anew with them");
                                stop.store(true, Ordering::Relaxed);
                            }
                            Ok(false) => {}
                            Err(e) => status.set("central", format!("{e:#}")),
                        }
                    }
                }
                Err(e) => status.set("beat", format!("The server did not take a sign of life. {e}")),
            }
            last = Some(Instant::now());
        }
        nap(Duration::from_secs(1), stop);
    }
    let until = Instant::now() + FAREWELL;
    while !collected.load(Ordering::Relaxed) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = beat(true);
}

/// For the person installing the agent: tries everything once and changes nothing.
pub fn check(cfg: &Config) -> Result<bool> {
    let status = Status::default();
    let mut files = Files::new(cfg);
    files.restore(None, false, &mut Batch::default(), &status);
    println!("This machine is called {}", cfg.host);
    for f in files.list() {
        println!("Reads    {}", f.display());
    }
    if cfg.journal {
        println!("Reads    the system journal");
        let out = sys::output(std::process::Command::new(&cfg.journalctl).args(["--lines=1", "--no-pager", "--output=cat"]), "");
        let said = out.map(|o| String::from_utf8_lossy(&o.stderr).trim().replace('\n', " ")).unwrap_or_else(|e| crate::journal::trouble(&e));
        if !said.is_empty() {
            status.set("journal", format!("The journal: {said}"));
        }
    }
    #[cfg(windows)]
    for l in &cfg.event_logs {
        use crate::eventlog::{Fail, Log};
        let (name, needed) = wanted(l);
        match crate::eventlog_windows::Windows::new().newest(name) {
            Ok(_) => println!("Reads    the event log {name}"),
            Err(Fail::Missing) if !needed => println!("         {name} is not on this machine. That is fine"),
            Err(e) => status.set(name, match e {
                Fail::Missing => format!("There is no event log named {name}"),
                Fail::Denied => format!("This account may not read the event log {name}. Run this as administrator"),
                Fail::Lost => format!("The event log {name} cannot be read"),
                Fail::Other(e) => format!("The event log {name} cannot be read: {e}"),
            }),
        }
    }
    watch::check(cfg, &status);
    crate::respond::check(cfg, &status);
    let probe = Beat { host: &cfg.host, version: env!("CARGO_PKG_VERSION"), now: sys::now_ms(), probe: true, ..Default::default() };
    match Client::new(cfg)?.beat(&probe) {
        Ok(_) => println!("Reaches  {} and the token works", cfg.server),
        Err(e) => status.set("send", e),
    }
    Ok(status.list().is_empty())
}
