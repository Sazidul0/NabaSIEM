use anyhow::{bail, Context, Result};
use axum_server::tls_rustls::RustlsConfig;
use hyper_util::rt::TokioTimer;
use nabasiem::config::{Config, Tls};
use nabasiem::{agents, api, audit, backup, cluster, fleet, model::now_ms, notify, packs, pipeline, policy, reach, respond, sources, store, syslog, threats, triage, vulns, wal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const HELP: &str = "NabaSIEM server

Usage: nabasiem <command> [--config FILE]
Without --config, /etc/nabasiem/nabasiem.yml is used, or else nabasiem.yml in this folder.

  init                                 Create the database and print the first tokens
  serve                                Run the server
  token add <tenant> <name> <role> [days]
                                       Create a token. Roles: agent (one machine, named
                                       after it), ingest (log senders), monitor (reads
                                       /metrics only), firewall (fetches the block list
                                       only), analyst, approver.
                                       Lasts 90 days for people and 365 for machines
  token renew <tenant> <name> [days]   A new token for the same name. The old one ends
  token list                           Show who has access
  token revoke <tenant> <name>         End a token. Takes effect within 10 seconds
  token no-factor <tenant> <name>      Remove the second factor of somebody who lost it
  audit                                Check that the audit log has not been altered
  audit show [words]                   Print its newest entries, of all tenants and of the
                                       server itself, such as failed sign-ins
  test <file>                          Show how each line is understood and which rules
                                       it triggers. Stores nothing. Use - for stdin
  test past <hours> [tenant] [--each]  Run the rules in use now over the events of the last
                                       hours, to try new ones on your own past first
  check                                Check the settings, rules and parsers, then exit
  rules                                Show collections of public rules and which are in use
  rules add <pack> [version | file]    Fetch one, or take it from a file, and use it
  rules remove <pack>                  Do without it
  rules from-wazuh <folder> [...] [--level N]
                                       Turn rules written for Wazuh 4 into rules for this
                                       program, from this level on (usually 7)
  backup [folder]                      Copy all data while the server runs, to this folder or
                                       to the one in the settings (backup.dir)
  backup check <backup>                Check that a backup is whole and unchanged
  backup-key <file>                    Make a key that encrypts backups (backup.key_file)
  restore <backup>                     Bring a backup back into an empty data folder
  join-key <tenant> [hours] [machines] Print a key with which new machines get their token by
                                       themselves: for 24 hours and one machine unless you say
                                       otherwise. 'join-key <tenant> end' ends all of them
  notify-test                          Send a test message to everybody in notify
  key                                  Print the key that signs evidence packages
  verify <package> [key]               Check a package offline: that nothing in it was
                                       changed, and who signed it
  import <folder> <tenant> [incident]  Take in what 'nabasiem-agent examine' collected on
                                       a machine without a connection to this server
  lists <folder> <system> [...]        Fetch the lists of known weaknesses for a server without
                                       internet (vulnerabilities.dir), such as ubuntu:24.04,
                                       rhel:9 or windows
  cluster key                          Print the public key of this machine for cluster.nodes
  cluster start                        Begin a cluster with the data of this server
  cluster status                       Show the nodes, who leads and who may fail
  cluster hand-over                    Let another node lead, before you work on this one
  cluster remove <node>                Take a node out, and refuse it from then on
  cluster add <node>                   Let it in again
  cluster alone                        Make a single server of this node, for example when most
                                       of the others are lost for good. Asks first
  source <name>                        Try a cloud service from 'sources' and show what it says
                                       first. Nothing is stored
  bench [events | file]                Measure speed here, in a temporary folder, with
                                       made-up events or a file of your own logs
";

fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Settings that anybody may have put into the folder at hand come second.
    let mut path = PathBuf::from("/etc/nabasiem/nabasiem.yml");
    if !path.exists() {
        path = "nabasiem.yml".into();
    }
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            bail!("--config needs a file name");
        }
        path = args.remove(i + 1).into();
        args.remove(i);
        if !path.exists() {
            bail!("{} does not exist", path.display());
        }
    }
    let cfg = Config::load(&path)?;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["init"] => {
            let db = store::open(&cfg.data_dir)?;
            let n: i64 = db.query_row("SELECT COUNT(*) FROM tokens", [], |r| r.get(0))?;
            if n > 0 {
                bail!("already set up. Use 'nabasiem token add' to add tokens");
            }
            println!("Save these now. They are shown once.\n");
            drop(db);
            for (role, token) in in_tx(&cfg, |c| policy::seed(c, "default"))? {
                println!("{:<9} {token}", role.as_str());
            }
            Ok(())
        }
        ["token", "add", tenant, name, role, days @ ..] if days.len() < 2 => {
            let role = store::Role::parse(role).context("role must be agent, ingest, monitor, firewall, analyst or approver")?;
            let days = days.first().map_or(Ok(role.usual_days()), |d| d.parse()).context("days must be a number")?;
            println!("{}", in_tx(&cfg, |c| policy::new_token(c, tenant, name, role, days))?);
            Ok(())
        }
        ["token", "renew", tenant, name, days @ ..] if days.len() < 2 => {
            let days = days.first().map(|d| d.parse()).transpose().context("days must be a number")?;
            println!("{}", in_tx(&cfg, |c| policy::renew_token(c, tenant, name, days))?.with_context(|| format!("there is no token called '{name}' in '{tenant}'"))?);
            Ok(())
        }
        ["token", "list"] => {
            let db = store::look(&cfg.data_dir)?;
            let day = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).map_or("?".into(), |d| d.format("%Y-%m-%d").to_string());
            println!("{:<16} {:<20} {:<9} {:<11} {:<11} {:<11} STATUS", "TENANT", "NAME", "ROLE", "CREATED", "EXPIRES", "LAST USED");
            for t in store::list_tokens(&db)? {
                let status = if t.revoked { "revoked" } else if t.expires <= now_ms() { "expired" } else { "active" };
                println!("{:<16} {:<20} {:<9} {:<11} {:<11} {:<11} {status}", t.tenant, t.name, t.role, day(t.created), day(t.expires), t.used.map_or("never".into(), day));
            }
            Ok(())
        }
        ["token", "revoke", tenant, name] => {
            let Some(taken_back) = in_tx(&cfg, |c| policy::revoke_token(c, tenant, name))? else {
                bail!("no active token called '{name}' in '{tenant}'");
            };
            println!("Revoked. A running server stops accepting it within 10 seconds.");
            if taken_back > 0 {
                println!("{taken_back} approval(s) given with it had no effect yet and were taken back.");
            }
            Ok(())
        }
        ["token", "no-factor", tenant, name] => {
            if !in_tx(&cfg, |c| nabasiem::signin::forget_factor(c, tenant, name))? {
                bail!("'{name}' in '{tenant}' has no second factor");
            }
            println!("Removed. All screens of {name} are signed out. The token alone is enough now, or a new factor is set up at the next sign-in if the settings want one.");
            Ok(())
        }
        ["join-key", tenant, more @ ..] if more.len() < 3 && more.first() != Some(&"end") => {
            let n = |i: usize, usual: i64| more.get(i).map_or(Ok(usual), |v| v.parse::<i64>()).context("hours and machines must be numbers");
            let (hours, machines) = (n(0, 24)?, n(1, 1)?);
            println!("{}", in_tx(&cfg, |c| fleet::join_key(c, tenant, "console", hours, machines))?);
            eprintln!("Good for {machines} machine(s) within {hours} hours. On each of them, as root or administrator:\n  nabasiem-agent join https://THIS-SERVER:7443 KEY");
            Ok(())
        }
        ["backup", "check", from] => {
            let (n, bytes) = backup::check(Path::new(from), backup::key(&cfg)?.as_ref())?;
            println!("Whole and unchanged: {n} files, {} MB.", bytes >> 20);
            Ok(())
        }
        ["backup-key", to] => {
            backup::new_key(Path::new(to))?;
            println!("{to} holds a new key. Name it in the settings with 'backup.key_file'. Every backup from then on is encrypted.\nCopy the key to a safe place away from this machine and from the backups NOW. If it is lost, no backup can be opened, by nobody.");
            Ok(())
        }
        ["backup", to @ ..] if to.len() < 2 => {
            let dir = to.first().map_or(cfg.backup.dir.clone(), PathBuf::from);
            if dir.as_os_str().is_empty() {
                bail!("say where to put it, or set 'backup.dir'");
            }
            println!("{}", backup::make(&cfg, &std::path::absolute(dir)?, &settings(&cfg, &path))?.display());
            Ok(())
        }
        ["restore", from] => {
            let n = backup::restore(&cfg, Path::new(from))?;
            let audit::Check::Intact { rows, .. } = audit::verify(&store::open(&cfg.data_dir)?)? else { bail!("the audit log in this backup was altered") };
            println!("{n} files are back in {}. The audit log is intact, with {rows} entries. The settings, rules and parsers of that time are in {}.", cfg.data_dir.display(), [cfg.data_dir.join("from-backup"), from.into()].iter().map(|p| p.join("settings")).find(|p| p.exists()).unwrap_or_default().display());
            println!("{}", backup::valid_again(&store::open(&cfg.data_dir)?)?);
            Ok(())
        }
        ["join-key", tenant, "end"] => {
            println!("{} key(s) ended.", in_tx(&cfg, |c| fleet::end_join_keys(c, tenant, "console"))?);
            Ok(())
        }
        ["check"] => {
            cfg.check_exposure()?;
            backup::key(&cfg)?;
            fleet::Fleet::open(&cfg.agent_settings)?;
            let parsers = nabasiem::parse::Parsers::load(&cfg.parsers_dir)?;
            let d = nabasiem::detect::Detector::load(&cfg.rules_dir)?;
            let (rules, counting) = d.counts();
            #[cfg(feature = "dfir")]
            if cfg.dfir.on() && !cfg.dfir.yara_dir.as_os_str().is_empty() {
                println!("YARA rules: {} KB.", nabasiem::dfir::yara_rules(&cfg.dfir.yara_dir)?.len().div_ceil(1024));
            }
            println!("Settings are valid. {} parsers, {rules} detection rules, {counting} correlation rules.", parsers.len());
            for s in &d.skipped {
                println!("Skipped rule: {s}");
            }
            if !cfg.notify.on() {
                println!("Warning: nobody is told about serious incidents. Set notify.url to a web address that takes messages, or notify.also to mail or a ticket system.");
            } else if !cfg.notify.url.is_empty() && others_read(&path) {
                println!("Warning: everyone on this machine can read {}, and with it notify.url, which is often a secret. Run: chmod 640 {0}", path.display());
            }
            let hooks: Vec<_> = cfg.reach.hooks.iter().map(|h| Some(h.key_file.clone())).collect();
            let keys = hooks.iter().chain(cfg.notify.also.iter().map(|r| &r.key_file)).chain(cfg.sources.iter().map(|s| &s.key_file)).chain(cfg.threats.lists.iter().map(|l| &l.key_file)).chain(cfg.reputation.ask.iter().map(|l| &l.key_file)).chain([&cfg.triage.local_key_file, &cfg.triage.claude_key_file]).flatten();
            for k in keys {
                match std::fs::metadata(k) {
                    Err(e) => println!("Warning: {} cannot be read: {e}", k.display()),
                    Ok(_) if others_read(k) => println!("Warning: everyone on this machine can read the secret in {}. Run: chmod 640 {0}", k.display()),
                    Ok(_) => {}
                }
            }
            // A misspelled name protects nothing, and nobody would notice before it matters.
            if cfg.data_dir.join("nabasiem.db").exists() {
                let known = store::hosts(&store::look(&cfg.data_dir)?)?;
                for p in cfg.policy.protected.iter().filter(|p| p.kind == "host" && !known.iter().any(|h| store::same_host(&p.value, h))) {
                    println!("Warning: '{}' is on the protected list, but no machine of that name has ever sent anything.", p.value);
                }
            }
            if cfg.triage.mode != nabasiem::config::Mode::Rules {
                match nabasiem::analyst::trial(&cfg.triage) {
                    Ok(t) => println!("{t}"),
                    Err(e) => println!("Warning: the model cannot be used, so fixed rules will do its work: {e:#}"),
                }
            }
            Ok(())
        }
        ["rules"] => {
            let own = nabasiem::detect::Detector::load(&cfg.rules_dir)?.counts();
            println!("In use: {} rules, {} of them count over time.\n", own.0 + own.1, own.1);
            let have = packs::installed(&cfg.rules_dir);
            for p in packs::PACKS {
                let state = have.iter().find(|h| h.0 == p.name).map_or("-".to_string(), |h| format!("installed, {}", h.1));
                println!("{:<14} {state}\n               {}", p.name, p.what);
            }
            Ok(())
        }
        ["rules", "add", pack, from @ ..] if from.len() < 2 => {
            println!("{}", packs::add(&cfg.rules_dir, pack, from.first().copied(), cfg.threats.ca_file.as_deref())?);
            Ok(())
        }
        ["rules", "remove", pack] => {
            packs::remove(&cfg.rules_dir, pack)?;
            println!("{pack} is removed.");
            Ok(())
        }
        ["rules", "from-wazuh", from @ ..] if !from.is_empty() => {
            let (from, level) = match from {
                [f @ .., "--level", n] if !f.is_empty() => (f, n.parse().ok().filter(|n| (1..=16).contains(n)).context("the level is a number from 1 to 16")?),
                f => (f, 7),
            };
            print!("{}", packs::from_wazuh(&cfg.rules_dir, &from.iter().map(PathBuf::from).collect::<Vec<_>>(), level)?);
            Ok(())
        }
        ["audit"] => match audit::verify(&store::look(&cfg.data_dir)?)? {
            audit::Check::Intact { rows, head } => {
                println!("Intact: {rows} entries. Latest hash: {head}");
                Ok(())
            }
            audit::Check::Broken { seq } => bail!("the audit log was altered at entry {seq}"),
        },
        ["notify-test"] => {
            cfg.check_exposure()?;
            notify::test(&cfg)?;
            println!("Look whether it arrived.");
            Ok(())
        }
        ["audit", "show", words @ ..] => {
            for e in audit::newest(&store::look(&cfg.data_dir)?, &words.join(" "), 200)? {
                println!("{}", respond::clean(&e, 2_000));
            }
            Ok(())
        }
        #[cfg(feature = "dfir")]
        ["key"] => {
            use aws_lc_rs::signature::KeyPair;
            println!("{}", hex::encode(in_tx(&cfg, |c| nabasiem::dfir::bundle::key(c, &cfg.data_dir))?.public_key()));
            Ok(())
        }
        #[cfg(feature = "dfir")]
        ["verify", package, key @ ..] if key.len() < 2 => {
            match nabasiem::dfir::bundle::verify(Path::new(package), key.first().copied()) {
                Ok(t) => println!("{t}"),
                // Names in it come from whoever made it. They must not write anything else on this screen.
                Err(e) => bail!("do not trust this package: {}", nabasiem::respond::clean(&format!("{e:#}"), 1000)),
            }
            Ok(())
        }
        #[cfg(feature = "dfir")]
        ["import", folder, tenant, incident @ ..] if incident.len() < 2 => {
            let incident = incident.first().map(|i| i.parse().context("the incident is given by its number")).transpose()?;
            let parsers = nabasiem::parse::Parsers::load(&cfg.parsers_dir)?;
            // Read before the database is locked. A hostile collection may take its time.
            let found = nabasiem::dfir::bundle::collected(&parsers, &cfg.rules_dir, Path::new(folder))?;
            let (id, said) = in_tx(&cfg, |c| nabasiem::dfir::bundle::import(c, &cfg.data_dir.join("evidence"), &found, tenant, incident, "console"))?;
            said.iter().for_each(|s| println!("{s}"));
            println!("All of it belongs to incident {id}.");
            Ok(())
        }
        #[cfg(not(feature = "dfir"))]
        ["key" | "verify" | "import", ..] => bail!("this program was built without the forensic module"),
        ["lists", folder, systems @ ..] if !systems.is_empty() => {
            let n = vulns::download(&cfg, Path::new(folder), systems)?.len();
            println!("{n} files. Copy them to the folder that 'vulnerabilities.dir' names.");
            Ok(())
        }
        ["source", name] => {
            let s = cfg.sources.iter().find(|s| s.name == *name).with_context(|| format!("no source is called '{name}' in the settings"))?.clone();
            let n = sources::Keeper::open(&cfg, s, None, Default::default())?.step(nabasiem::model::now_ms(), &AtomicBool::new(false))?;
            println!("It works. {n} events came with the first answers.");
            Ok(())
        }
        ["test", file] => test_lines(&cfg, file),
        ["test", "past", hours, more @ ..] => {
            let hours = hours.parse().ok().filter(|h| *h > 0).with_context(|| format!("'{hours}' is no number of hours"))?;
            let tenant = more.iter().find(|m| **m != "--each").copied();
            nabasiem::past::run(&cfg, hours, tenant, more.contains(&"--each"), now_ms(), &mut std::io::BufWriter::new(std::io::stdout().lock()))
        }
        ["bench"] => bench(cfg, 200_000, vec![]),
        ["bench", what] => match what.parse() {
            Ok(n) => bench(cfg, n, vec![]),
            Err(_) => {
                let text = std::fs::read(what).with_context(|| format!("'{what}' is neither a number nor a readable file"))?;
                let lines: Vec<String> = String::from_utf8_lossy(&text).lines().filter(|l| !l.trim().is_empty()).map(String::from).collect();
                bench(cfg, lines.len(), lines)
            }
        },
        ["cluster", what @ ..] => cluster::desk::run(&cfg, what),
        ["serve"] => {
            let run = tokio::runtime::Runtime::new()?;
            let r = run.block_on(serve(cfg, &path));
            if let Ok(End::Anew) = r {
                return Err(start_anew());
            }
            // Whatever still hangs now must not keep a supervisor from starting it again.
            run.shutdown_timeout(Duration::from_secs(3));
            r.map(|_| ())
        }
        _ => {
            print!("{HELP}");
            Ok(())
        }
    }
}

/// For people writing parsers and rules.
fn test_lines(cfg: &Config, file: &str) -> Result<()> {
    let input: Box<dyn std::io::BufRead> = match file {
        "-" => Box::new(std::io::stdin().lock()),
        f => Box::new(std::io::BufReader::new(std::fs::File::open(f).with_context(|| format!("opening {f}"))?)),
    };
    let parsers = nabasiem::parse::Parsers::load(&cfg.parsers_dir)?;
    let mut rules = nabasiem::detect::Detector::load(&cfg.rules_dir)?;
    for s in &rules.skipped {
        eprintln!("rule skipped: {s}");
    }
    let (mut n, mut unknown, mut alerts) = (0, 0, 0);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    use std::io::{BufRead, Write};
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        n += 1;
        let mut ev = parsers.parse("test", format!("0-{n}"), now_ms(), &line);
        unknown += (ev.source == "unparsed") as usize;
        let part = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
        writeln!(out, "line {n}: {} [{}/{}/{}] host={} user={} src={} dst={}", ev.source, part(&ev.product), part(&ev.service),
            part(&ev.category), part(&ev.host), part(&ev.user), part(&ev.src_ip), part(&ev.dst_ip))?;
        for h in rules.process(&mut ev) {
            alerts += 1;
            writeln!(out, "    {:<13} {} ({})", h.level.as_str(), h.title, h.rule_id)?;
        }
    }
    writeln!(out, "{n} lines, {unknown} not recognised, {alerts} alerts")?;
    Ok(())
}

fn in_tx<T>(cfg: &Config, f: impl FnOnce(&rusqlite::Connection) -> Result<T>) -> Result<T> {
    let mut db = store::open(&cfg.data_dir)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let out = f(&tx)?;
    tx.commit()?;
    if cluster::clustered(&cfg.data_dir) {
        cluster::desk::ask(&cfg.data_dir, "confirm")?;
    }
    Ok(out)
}

#[cfg(unix)]
fn others_read(f: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(f).is_ok_and(|m| m.permissions().mode() & 0o004 != 0)
}
#[cfg(not(unix))]
fn others_read(_: &Path) -> bool {
    false
}

/// What people wrote themselves and would miss after a loss.
fn settings(cfg: &Config, path: &Path) -> Vec<PathBuf> {
    [path, &cfg.rules_dir, &cfg.parsers_dir, &cfg.agent_settings].into_iter().filter(|p| !p.as_os_str().is_empty()).map(Into::into).collect()
}

/// Runs a part of the server and tells why it ended, even after an error in the program.
fn part(name: &'static str, died: &tokio::sync::mpsc::Sender<String>, f: impl FnOnce() -> Result<()> + Send + 'static) -> std::thread::JoinHandle<()> {
    let died = died.clone();
    std::thread::spawn(move || {
        let end = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(Ok(())) => return,
            Ok(Err(e)) => format!("{name} stopped: {e:#}"),
            Err(_) => format!("{name} stopped: an error in the program, described above"),
        };
        let _ = died.blocking_send(end);
    })
}

/// Tells systemd how it goes. Without a sign of life, systemd starts the server again.
fn tell_systemd(what: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(to) = std::env::var("NOTIFY_SOCKET").ok().filter(|s| !s.is_empty()) else { return };
    let addr = match to.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&to),
    };
    let sent = addr.and_then(|a| UnixDatagram::unbound()?.send_to_addr(what.as_bytes(), &a));
    if let Err(e) = sent {
        eprintln!("systemd could not be told '{what}': {e}");
    }
}

/// How a server ended.
enum End {
    Told,
    /// In a cluster it goes on in another role, and begins that with an empty memory.
    Anew,
}

/// Everything that only one server may do at a time: all but listening.
fn work(cfg: &Config, path: &Path, log: &wal::Wal, stats: &Arc<pipeline::Stats>, stop: &Arc<AtomicBool>, died: &tokio::sync::mpsc::Sender<String>, pipe: Result<pipeline::Pipeline, std::sync::mpsc::Receiver<pipeline::Loaded>>) -> Result<(api::App, Vec<std::thread::JoinHandle<()>>)> {
    [&stats.pipeline, &stats.triage, &stats.watch].iter().for_each(|p| p.beat());
    let app = api::App::new(cfg.clone(), log.clone(), stats.clone())?;
    let tri = triage::Triage::open(cfg.clone())?.with_stats(stats.clone());
    let watch = agents::Watch::open(&cfg.data_dir, app.board.clone(), app.desk.clone(), log.clone(), cfg.agent_silent_secs, now_ms())?.with_stats(stats.clone()).quiet_after(cfg.sender_silent_hours);
    let (s1, s2, s3, st) = (stop.clone(), stop.clone(), stop.clone(), stats.clone());
    if !cfg.notify.on() {
        println!("Nobody is told about serious incidents. Set notify.url or notify.also to change that");
    }
    for tell in notify::Notify::all(cfg, stats)? {
        let stop = stop.clone();
        std::thread::spawn(move || tell.run(stop));
    }
    if cfg.vulnerabilities.enabled {
        // It only gives advice. When it fails, everything else goes on.
        let (keeper, stop) = (vulns::Keeper::open(cfg.clone(), log.clone(), stats.clone())?, stop.clone());
        std::thread::spawn(move || keeper.run(stop));
    }
    if !cfg.threats.lists.is_empty() {
        let (keeper, stop) = (threats::Keeper::open(cfg.clone(), stats.clone())?, stop.clone());
        std::thread::spawn(move || keeper.run(stop));
    }
    if !cfg.backup.dir.as_os_str().is_empty() {
        let (keeper, stop) = (backup::Keeper { settings: settings(cfg, path), cfg: cfg.clone(), stats: stats.clone() }, stop.clone());
        std::thread::spawn(move || keeper.run(stop));
    }
    for caller in reach::Caller::all(cfg, stats)? {
        let stop = stop.clone();
        std::thread::spawn(move || caller.run(stop));
    }
    for s in &cfg.sources {
        let (keeper, stop) = (sources::Keeper::open(cfg, s.clone(), Some(log.clone()), stats.clone())?, stop.clone());
        std::thread::spawn(move || keeper.run(stop));
    }
    let (c, l, stats) = (cfg.clone(), log.clone(), stats.clone());
    let parts = vec![
        part("storing events", died, move || {
            // Whoever takes over answers people first, and reads the last hour again meanwhile.
            let pipe = pipe.or_else(|rules| loaded(rules.recv().context("the rules cannot be used")?, &c, &l, stats))?;
            pipe.run(s1)
        }),
        part("reviewing incidents", died, move || tri.run(s2, &st.triage)),
        part("the watch over agents", died, move || watch.run(s3)),
    ];
    Ok((app, parts))
}
fn loaded(rules: pipeline::Loaded, cfg: &Config, log: &wal::Wal, stats: Arc<pipeline::Stats>) -> Result<pipeline::Pipeline> {
    let mut pipe = pipeline::Pipeline::with(rules, cfg.clone(), stats)?;
    pipe.follow(log);
    println!("Loaded {}", pipe.describe());
    for s in pipe.skipped_rules().iter().take(10) {
        eprintln!("Skipped rule: {s}");
    }
    Ok(pipe)
}

/// Starts this node of a cluster. It takes requests at once and works as soon as it leads.
async fn join(cfg: &Config, path: &Path, stats: &Arc<pipeline::Stats>, stop: &Arc<AtomicBool>, died: &tokio::sync::mpsc::Sender<String>) -> Result<(wal::Wal, axum::Router)> {
    let began = cluster::begin(cfg)?;
    let log = began.log.keep_free(&cfg.data_dir, cfg.min_free_mb).limit_senders(cfg.max_sender_gb_per_day);
    let front = cluster::front::Front::new(began.here.clone());
    let here = began.here;
    let _ = here.log.set(log.clone());
    let answers = front.clone();
    here.links.clone().run(&cfg.cluster.listen, Arc::new(move |_, r| Box::pin(answers.clone().from_node(r)))).await?;
    cluster::desk::listen(here.clone()).await?;
    tokio::spawn(here.clone().describe(cfg.clone()));
    println!("Node {} of a cluster of {}. The others reach it at {}", here.name(), cfg.cluster.nodes.len(), cfg.cluster.listen);
    if !here.node.me.witness {
        tokio::spawn(here.clone().keep_evidence());
        // The others need this node at once, and its rules only when it takes over. But whoever
        // cannot use its rules must not find that out only then.
        let (tx, rules) = std::sync::mpsc::channel();
        let (c, fit) = (cfg.clone(), here.fit.clone());
        part("loading the rules", died, move || {
            let _ = tx.send(pipeline::Loaded::load(&c)?);
            fit.store(true, Ordering::Release);
            Ok(())
        });
        let (cfg, path, log, stats, stop, died2, ready) = (cfg.clone(), path.to_path_buf(), log.clone(), stats.clone(), stop.clone(), died.clone(), front.clone());
        let (db, confirms) = (began.db, began.confirms);
        let (reads, open, c, l) = (front.clone(), here.readable.clone(), cfg.clone(), log.clone());
        part("reading for others", died, move || {
            let app = api::App::of_copy(c, l)?;
            while !open.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(50));
            }
            *reads.reads.write().unwrap_or_else(|p| p.into_inner()) = Some(api::reads(app));
            Ok(())
        });
        part("the database of this node", died, move || {
            db.work(confirms, move || {
                here.open.store(true, Ordering::Release);
                let died = died2.clone();
                // Meanwhile this thread already sends on what is written.
                part("taking over", &died2, move || {
                    let (app, _) = work(&cfg, &path, &log, &stats, &stop, &died, Err(rules))?;
                    here.clone().watch(stats);
                    *ready.app.write().unwrap_or_else(|p| p.into_inner()) = Some(api::router(app));
                    println!("This node serves everybody now");
                    Ok(())
                });
                Ok(())
            })
        });
    }
    Ok((log, front.router()))
}

async fn serve(cfg: Config, path: &Path) -> Result<End> {
    cfg.check_exposure()?;
    std::fs::create_dir_all(&cfg.data_dir).with_context(|| format!("creating {}", cfg.data_dir.display()))?;
    let _only = wal::only_one(&cfg.data_dir)?;
    #[cfg(feature = "dfir")]
    nabasiem::dfir::web::clean_up(&cfg.data_dir);
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(pipeline::Stats::default());
    // A worker that dies silently would look like a quiet network. If one stops
    // with an error, the whole process exits and a supervisor restarts it.
    let (died_tx, mut died) = tokio::sync::mpsc::channel::<String>(3);
    let (log, app, parts) = if cfg.cluster.on() {
        let (log, app) = join(&cfg, path, &stats, &stop, &died_tx).await?;
        (log, app, vec![])
    } else {
        if cluster::clustered(&cfg.data_dir) {
            bail!("{} belongs to a cluster, but the settings name none. To go on as a single server, run: nabasiem cluster alone", cfg.data_dir.display());
        }
        let read = pipeline::place(&store::open(&cfg.data_dir)?)?;
        let log = wal::Wal::open_after(&cfg.data_dir.join("wal"), read)?.keep_free(&cfg.data_dir, cfg.min_free_mb).limit_senders(cfg.max_sender_gb_per_day);
        let pipe = loaded(pipeline::Loaded::load(&cfg)?, &cfg, &log, stats.clone())?;
        let (app, parts) = work(&cfg, path, &log, &stats, &stop, &died_tx, Ok(pipe))?;
        (log, api::router(app), parts)
    };

    let at = syslog::listen(&cfg, log).await?;
    if let Some(a) = at.plain {
        println!("Syslog on {a} (TCP and UDP)");
    }
    if let Some(a) = at.tls {
        println!("Syslog on {a} (TLS)");
    }
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await.with_context(|| format!("listening on {}", cfg.listen))?.into_std()?;
    println!("Console and API on http{}://{}", if cfg.tls.is_some() { "s" } else { "" }, cfg.listen);
    let handle = axum_server::Handle::new();
    // Clients that connect and send nothing are dropped.
    const IDLE: Duration = Duration::from_secs(15);
    macro_rules! run {
        ($server:expr) => {{
            let mut server = $server.handle(handle.clone());
            server.http_builder().http1().timer(TokioTimer::new()).header_read_timeout(IDLE);
            server.http_builder().http2().timer(TokioTimer::new()).keep_alive_interval(IDLE).max_concurrent_streams(32);
            tokio::spawn(server.serve(app))
        }};
    }
    let mut web = match &cfg.tls {
        Some(t) => run!(axum_server::from_tcp_rustls(listener, tls(t).await?)?),
        None => run!(axum_server::from_tcp(listener)?),
    };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tell_systemd("READY=1");
    // Three missed signs of life end the server, see WatchdogSec in the unit file.
    let ended = async {
        let mut round = 0u64;
        loop {
            // A part that fails stops the others at once, but may itself wait for a model.
            if stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                return Some("a part of the server failed, see above".to_string());
            }
            if round.is_multiple_of(60) {
                // Whoever does not lead has none of these parts, but its log has to go on.
                let stuck = match cluster::here() {
                    Some(h) if !h.node.alive() => vec!["the log of the cluster"],
                    Some(h) if !h.open.load(Ordering::Acquire) => vec![],
                    _ => stats.stuck(),
                };
                if stuck.is_empty() {
                    tell_systemd("WATCHDOG=1");
                } else {
                    eprintln!("no sign of life for minutes from: {}", stuck.join(", "));
                }
            }
            round += 1;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    // Another node leads now, or this one needs a copy.
    let over = async {
        match cluster::here() {
            Some(h) => h.over().await,
            None => std::future::pending().await,
        }
    };
    let mut anew = None;
    let failed = tokio::select! {
        biased;
        why = over => {
            anew = Some(why);
            None
        }
        r = &mut web => Some(format!("web server stopped: {r:?}")),
        e = died.recv() => e,
        e = ended => e,
        _ = tokio::signal::ctrl_c() => None,
        _ = term.recv() => None,
    };
    if let Some(e) = &failed {
        eprintln!("{e}. The server ends");
    }
    if let Some(why) = anew {
        println!("The server starts anew, because {why}");
        // What is open gets its answer. Everything else is in the log or void.
        handle.graceful_shutdown(Some(Duration::from_millis(300)));
        let _ = tokio::time::timeout(Duration::from_millis(400), web).await;
        return Ok(End::Anew);
    }
    if let Some(h) = cluster::here() {
        // The others go on at once, instead of finding out that this node is gone.
        h.leave().await;
    }
    handle.graceful_shutdown(Some(Duration::from_secs(5)));
    stop.store(true, Ordering::Relaxed);
    // One of them may be waiting minutes for a model, or hang. Nothing is lost: what
    // arrived is in the log, and open questions stay in the database.
    let since = std::time::Instant::now();
    while parts.iter().any(|p| !p.is_finished()) && since.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if failed.is_none() {
        let _ = web.await;
    }
    match failed {
        Some(e) => bail!(e),
        None => Ok(End::Told),
    }
}

/// The same program with the same arguments, in this process, so that nobody has to start it.
fn start_anew() -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    // Whatever goes wrong again and again must not keep the machine busy.
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    std::thread::sleep(Duration::from_millis(500).saturating_sub(START.get_or_init(Instant::now).elapsed()));
    let e = std::process::Command::new("/proc/self/exe").args(std::env::args_os().skip(1)).exec();
    anyhow::Error::from(e).context("starting anew")
}

/// TLS 1.2 and 1.3 only. A renewed certificate is picked up without a restart.
async fn tls(t: &Tls) -> Result<RustlsConfig> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&t.key).with_context(|| format!("reading {}", t.key.display()))?.permissions().mode();
        if mode & 0o007 != 0 {
            bail!("{} can be read by every user on this machine. Run: chmod 640 {0}", t.key.display());
        }
    }
    let conf = RustlsConfig::from_pem_file(&t.cert, &t.key).await.context("loading the TLS certificate and key")?;
    let (live, t) = (conf.clone(), t.clone());
    tokio::spawn(async move {
        let stamp = |t: &Tls| [&t.cert, &t.key].map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
        let mut seen = stamp(&t);
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let now = stamp(&t);
            if now != seen {
                match live.reload_from_pem_file(&t.cert, &t.key).await {
                    Ok(()) => {
                        println!("TLS certificate reloaded");
                        seen = now;
                    }
                    Err(e) => eprintln!("new TLS certificate not usable, keeping the old one: {e}"),
                }
            }
        }
    });
    Ok(conf)
}

fn rss_mb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)?.parse::<f64>().ok()))
        .unwrap_or(0.0)
        / 1024.0
}

/// End to end: durable log, parsing, storage, detection and correlation.
fn bench(mut cfg: Config, n: usize, own: Vec<String>) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("nabasiem-bench-{}", std::process::id()));
    cfg.data_dir = dir.clone();
    let res = run_bench(cfg, n, own, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    res
}

fn run_bench(cfg: Config, n: usize, own: Vec<String>, dir: &Path) -> Result<()> {
    let workers = cfg.worker_count();
    let log = wal::Wal::open(&dir.join("wal"))?;
    let mut p = pipeline::Pipeline::open(cfg, Default::default())?;
    println!("{}", p.describe());
    for s in p.skipped_rules().iter().take(5) {
        println!("Skipped rule: {s}");
    }
    let start = now_ms();
    let mut bytes = 0usize;
    let t = Instant::now();
    for (b, first) in (0..n).step_by(1000).enumerate() {
        let lines: Vec<String> = (first..(first + 1000).min(n)).map(|i| own.get(i).cloned().unwrap_or_else(|| bench_line(i, start))).collect();
        bytes += lines.iter().map(String::len).sum::<usize>();
        let batch = wal::Batch { tenant: "bench".into(), batch_id: b.to_string(), received: start, sender: "bench".into(), lines };
        while let Err(e) = log.append_blocking(&batch) {
            if e != wal::AppendError::Busy {
                bail!("{e:?}");
            }
        }
    }
    let logged = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut done = 0;
    while done < n {
        done += p.step()?;
    }
    let took = t.elapsed().as_secs_f64();
    let one = |q: &str| p.db.query_row(q, [], |r| r.get::<_, i64>(0));
    println!("Events            {n} ({:.0} MB raw)", bytes as f64 / 1e6);
    println!("Durable log       {:.0} events/s", n as f64 / logged);
    println!("Full pipeline     {:.0} events/s on {workers} worker thread(s)", n as f64 / took);
    println!("Alerts            {}", one("SELECT COUNT(*) FROM alerts")?);
    println!("Incidents         {}", one("SELECT COUNT(*) FROM incidents WHERE status='open'")?);
    let mut st = p.db.prepare("SELECT title,SUM(count) n FROM alerts GROUP BY 1 ORDER BY n DESC LIMIT 5")?;
    for r in st.query_map([], |r| Ok(format!("  {:>6}  {}", r.get::<_, i64>(1)?, r.get::<_, String>(0)?)))? {
        println!("{}", r?);
    }
    p.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    println!("Database          {:.0} MB", std::fs::metadata(dir.join("nabasiem.db"))?.len() as f64 / 1e6);
    println!("Peak memory       {:.0} MB", rss_mb());
    Ok(())
}

/// Mostly ordinary traffic. One line in 500 is a failed login from one outside address.
fn bench_line(i: usize, now: i64) -> String {
    let ts = chrono::DateTime::from_timestamp_millis(now).unwrap_or_default().format("%Y-%m-%dT%H:%M:%SZ");
    let h = i % 200;
    match i % 500 {
        0 => format!("<38>1 {ts} srv{:03} sshd 1 - - Failed password for invalid user test from 203.0.113.7 port {} ssh2", h % 5, 1024 + i % 60000),
        k if k % 4 == 0 => format!("<38>1 {ts} srv{h:03} sshd 1 - - Accepted publickey for user{} from 10.0.{}.{} port 5022 ssh2: ED25519", i % 300, h, i % 250),
        k if k % 4 == 1 => format!(
            r#"{{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Computer":"PC{h:03}","UtcTime":"{ts}","User":"CORP\\user{}","Image":"C:\\Windows\\System32\\svchost.exe","CommandLine":"svchost.exe -k netsvcs -p -s Task{}","ParentImage":"C:\\Windows\\System32\\services.exe","Hashes":"SHA256={:064x}"}}"#,
            i % 300, i % 97, i % 97),
        k if k % 4 == 2 => format!(
            r#"{{"timestamp":"{ts}","flow_id":{i},"event_type":"flow","src_ip":"10.0.{h}.5","src_port":50000,"dest_ip":"198.51.100.{}","dest_port":443,"proto":"TCP","flow":{{"bytes_toserver":1200,"bytes_toclient":53000}}}}"#,
            i % 250),
        _ => format!("<134>1 {ts} fw1 filterlog 1 - - CEF:0|Acme|Firewall|1|100|allow|1|src=10.0.{h}.9 dst=198.51.100.{} spt=5000 dpt=443 act=allow", i % 250),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use nabasiem::wal::only_one;

    #[test]
    fn a_second_server_on_the_same_data_is_refused() {
        let d = std::env::temp_dir().join(format!("nabasiem-lock-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let first = only_one(&d).unwrap();
        assert!(only_one(&d).unwrap_err().to_string().contains("another"));
        drop(first);
        only_one(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn an_error_in_the_program_ends_a_part_with_a_word_about_it() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        part("counting", &tx, || panic!("on purpose"));
        assert!(rx.recv().await.unwrap().starts_with("counting stopped"));
    }
}
