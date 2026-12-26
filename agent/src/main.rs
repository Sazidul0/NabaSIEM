use anyhow::{bail, Result};
use nabasiem_agent::{central, config::Config, respond, run, sys};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const HELP: &str = "NabaSIEM agent

Usage: nabasiem-agent <command> [--config FILE]

  run          Collect, watch and send, until stopped
  join <server> <key> [--ca FILE] [--managed]
               Get a token of its own for this machine with a join key ('-' = type it in),
               and write the settings if there are none. --managed also takes the settings
               that its group shares on the server
  check        Show what would be read and watched, and test the connection. Changes nothing
  measures     Show what was done to this machine from the console and is still in force
  undo <n>     Undo one of them, or 'all'. Works without the server
  forget <n>   Take one off that list which cannot be undone any more. This undoes nothing
";
#[cfg(feature = "dfir")]
const EXAMINE: &str = "
  examine <folder> [--days N] [--yara FILE]
               Look for traces of an attack on this machine, without a server and as
               administrator or root. Writes them into a new folder. Changes nothing else
";
#[cfg(not(feature = "dfir"))]
const EXAMINE: &str = "";
#[cfg(windows)]
const MORE: &str = "
As administrator:
  install      Install as a Windows service and start it. Again after an update
  uninstall    Stop and remove the service. Settings and state stay
  audit on     Let Windows record every program that starts, with its command line.
               Passwords given on a command line end up in the Security log, too
  audit off    Undo that
";
#[cfg(not(windows))]
const MORE: &str = "
As root:
  install      Install as a service for systemd or OpenRC and start it. Again after an
               update, or after a change to 'respond' in the settings
  uninstall    Stop and remove the service. Settings and state stay
  respond      Carry out what people approve in the console. The service does this
  wall         Block again what was blocked before the machine restarted. A service of its
               own does this before the network is up
";

/// Ends the program in an orderly way when someone presses Ctrl+C or the system asks.
#[cfg(unix)]
fn on_stop(stop: &Arc<AtomicBool>) -> Result<()> {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        let s = stop.clone();
        // SAFETY: setting a flag is allowed inside a signal handler.
        unsafe { signal_hook_registry::register(sig, move || s.store(true, Ordering::Relaxed)) }?;
    }
    Ok(())
}
#[cfg(windows)]
fn on_stop(stop: &Arc<AtomicBool>) -> Result<()> {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    static STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    unsafe extern "system" fn asked(_: u32) -> i32 {
        if let Some(s) = STOP.get() {
            s.store(true, Ordering::Relaxed);
        }
        1
    }
    let _ = STOP.set(stop.clone());
    // SAFETY: the function stays valid for as long as the program runs.
    if unsafe { SetConsoleCtrlHandler(Some(asked), 1) } == 0 {
        bail!(std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = PathBuf::from(sys::CONFIG);
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            bail!("--config needs a file name");
        }
        path = args.remove(i + 1).into();
        args.remove(i);
    }
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["run"] => {
            let stop = Arc::new(AtomicBool::new(false));
            on_stop(&stop)?;
            return run::keep(|| Config::load(&path), &stop);
        }
        ["respond"] => {
            let cfg = Config::load(&path)?;
            let stop = Arc::new(AtomicBool::new(false));
            on_stop(&stop)?;
            return nabasiem_agent::status::vital(respond::PART, || respond::run(&cfg, stop));
        }
        ["measures"] => {
            let all = respond::list(&Config::load(&path)?)?;
            for e in &all {
                println!("{:>6}  {}  {}", e.order.id, &sys::utc(e.at.max(0) as u64 * 1000)[..19], e.text);
            }
            if all.is_empty() {
                println!("Nothing is in force on this machine.");
            }
        }
        ["undo", which] => {
            let which = if *which == "all" { None } else { Some(which.parse().map_err(|_| anyhow::anyhow!("give the number from 'measures', or 'all'"))?) };
            respond::undo_here(&Config::load(&path)?, which)?.iter().for_each(|t| println!("{t}"));
        }
        ["forget", which] => {
            respond::needs_every_right()?;
            let id = which.parse().map_err(|_| anyhow::anyhow!("give the number from 'measures'"))?;
            respond::forget_here(&Config::load(&path)?, id)?.iter().for_each(|t| println!("{t}"));
        }
        // Also with broken settings: what was blocked stays blocked.
        #[cfg(target_os = "linux")]
        ["wall"] => {
            if respond::wall_up(&Config::load(&path).map_or_else(|_| sys::RESPOND.into(), |c| c.respond.dir))? {
                println!("What was blocked before is blocked again.");
            }
        }
        ["join", server, key, more @ ..] => {
            let (mut ca, mut managed, mut it) = (None, false, more.iter());
            while let Some(o) = it.next() {
                match *o {
                    "--managed" => managed = true,
                    "--ca" => ca = Some(*it.next().ok_or_else(|| anyhow::anyhow!("--ca needs a file"))?),
                    _ => bail!("'join' takes --ca FILE and --managed"),
                }
            }
            let mut typed = String::new();
            if *key == "-" {
                std::io::stdin().read_line(&mut typed)?;
            }
            central::join(&path, server, if *key == "-" { typed.trim() } else { key }, ca, managed)?.iter().for_each(|t| println!("{t}"));
            println!("Next: nabasiem-agent check, and then nabasiem-agent install");
        }
        ["check"] => {
            if !run::check(&central::merge(Config::load(&path)?))? {
                std::process::exit(1);
            }
            println!("Everything works.");
        }
        #[cfg(windows)]
        ["service"] => return nabasiem_agent::service::serve(&path),
        #[cfg(target_os = "linux")]
        ["install"] => nabasiem_agent::setup::install(&path)?.iter().for_each(|t| println!("{t}")),
        #[cfg(target_os = "linux")]
        ["uninstall"] => {
            nabasiem_agent::setup::uninstall(&path)?;
            println!("The service is removed.");
        }
        #[cfg(windows)]
        ["install"] => {
            nabasiem_agent::service::install(&path)?;
            println!("The service runs and starts with Windows.");
        }
        #[cfg(windows)]
        ["uninstall"] => {
            nabasiem_agent::service::uninstall(&path)?;
            println!("The service is removed.");
        }
        #[cfg(windows)]
        ["audit", how @ ("on" | "off")] => {
            nabasiem_agent::service::audit(*how == "on")?;
            println!("Done. A policy of your domain can change it back.");
        }
        #[cfg(feature = "dfir")]
        ["examine", dir, more @ ..] => {
            let (mut days, mut yara) = (30, String::new());
            for o in more.chunks(2) {
                match o {
                    ["--days", n] => days = n.parse()?,
                    #[allow(clippy::disallowed_methods, reason = "whoever types this chose the file")]
                    ["--yara", f] => yara = std::fs::read_to_string(f)?,
                    _ => bail!("'examine' takes a folder, --days and --yara"),
                }
            }
            let stop = Arc::new(AtomicBool::new(false));
            on_stop(&stop)?;
            nabasiem_agent::dfir::by_hand(&sys::hostname(), std::path::Path::new(dir), days, yara, &stop)?.iter().for_each(|t| println!("{t}"));
        }
        [] | ["help" | "--help" | "-h"] => print!("{HELP}{EXAMINE}{MORE}\nThe usual file is {}\n", sys::CONFIG),
        ["version" | "--version" | "-V"] => println!("{}", env!("CARGO_PKG_VERSION")),
        other => bail!("there is no command '{}'. Try 'help'", other.join(" ")),
    }
    Ok(())
}
