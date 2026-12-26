//! The few things that need the system's own functions. Everything else in the
//! agent is the same on every system.
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::Receiver;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What tells one file from another, and whether it changed.
#[derive(Clone, Debug, PartialEq)]
pub struct Meta {
    /// Disk and number on that disk. Stays the same when a file is renamed.
    pub id: (u64, u64),
    pub len: u64,
    /// Last change of the contents, in ms.
    pub changed: i64,
    /// Last change of anything, including the name, in ms.
    pub touched: i64,
    /// When the file was created, in ms. None where that is unknown, and on Windows,
    /// where a new file can inherit it from the one that had its name before.
    pub born: Option<i64>,
    pub is_file: bool,
    pub is_link: bool,
    /// No name leads to this file any more.
    pub gone: bool,
    /// Rights, user and group. Zero on Windows.
    pub mode: u32,
    pub owner: (u32, u32),
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// Microseconds since 1970 as text in UTC.
pub fn utc(us: u64) -> String {
    let secs = us / 1_000_000;
    let (days, s) = ((secs / 86_400) as i64, secs % 86_400);
    // Days to a date, counting years from March so that leap days come last.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:06}Z", s / 3600, s / 60 % 60, s % 60, us % 1_000_000)
}

/// Whether nobody else holds this file. A program that the last owner was just starting
/// can hold it a moment longer than the owner itself, so this waits up to three seconds.
pub fn take_lock(f: &File) -> io::Result<bool> {
    for _ in 0..60 {
        match f.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(false)
}

/// What a tool may say, and how long it may take, before it is given up.
const TOOL_SAYS: u64 = 64 << 20;
const TOOL_TIME: Duration = Duration::from_secs(120);

/// Runs a tool of the system to its end. One that hangs is stopped, and one that leaves a
/// child behind which keeps its output open does not hold us up either.
pub fn output(c: &mut Command, input: &str) -> io::Result<Output> {
    crate::status::alive();
    output_within(c, input, TOOL_TIME)
}
fn output_within(c: &mut Command, input: &str, time: Duration) -> io::Result<Output> {
    let mut child = c.stdin(if input.is_empty() { Stdio::null() } else { Stdio::piped() }).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let until = Instant::now() + time;
    if let Some(mut i) = child.stdin.take() {
        let text = input.to_string();
        // It may end without reading all of it.
        std::thread::spawn(move || drop(i.write_all(text.as_bytes())));
    }
    fn take(from: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(f) = from {
                let _ = f.take(TOOL_SAYS).read_to_end(&mut b);
            }
            let _ = tx.send(b);
        });
        rx
    }
    let (out, err) = (take(child.stdout.take()), take(child.stderr.take()));
    let mut nap = Duration::from_millis(1);
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "it did not come to an end"));
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(50));
    };
    let said = |r: Receiver<Vec<u8>>| r.recv_timeout(until.saturating_duration_since(Instant::now()).max(Duration::from_secs(1))).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "something that it started keeps its output open"));
    Ok(Output { status, stdout: said(out)?, stderr: said(err)? })
}

/// What does not answer at the moment.
static HELD: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
const MOST_HELD: usize = 16;

/// Does something that another program can hold up for ever, such as looking into its memory:
/// it can put a file there that never answers. Whoever hangs is left behind and is not asked
/// again until it answers.
pub fn within<T: Send + 'static>(time: Duration, what: &str, f: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    crate::status::alive();
    let no = || io::Error::new(io::ErrorKind::TimedOut, format!("{what} does not answer"));
    {
        let held = HELD.lock().unwrap();
        if held.contains(what) || held.len() >= MOST_HELD {
            return Err(no());
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let name = what.to_string();
    std::thread::Builder::new().stack_size(512 << 10).spawn(move || {
        let _ = tx.send(f());
        HELD.lock().unwrap().remove(&name);
    })?;
    rx.recv_timeout(time).unwrap_or_else(|_| {
        let mut held = HELD.lock().unwrap();
        // It may have answered just now, and then nobody would take the name away again.
        rx.try_recv().unwrap_or_else(|_| {
            held.insert(what.into());
            Err(no())
        })
    })
}
pub fn held() -> Vec<String> {
    HELD.lock().unwrap().iter().take(5).cloned().collect()
}

pub fn random_hex() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(io::Error::other)?;
    Ok(hex::encode(b))
}

pub fn read_exact_at(f: &File, mut buf: &mut [u8], mut at: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match read_at(f, buf, at) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                at += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// How patterns in the settings are compared with names.
pub const MATCH: glob::MatchOptions = glob::MatchOptions { case_sensitive: cfg!(not(windows)), require_literal_separator: false, require_literal_leading_dot: false };

pub fn matches(p: &glob::Pattern, path: &Path) -> bool {
    p.matches_path_with(path, MATCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(utc(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(utc(951_782_400_000_007), "2000-02-29T00:00:00.000007Z");
        assert_eq!(utc(1_798_675_199_999_999), "2026-12-30T23:59:59.999999Z");
        assert_eq!(utc(4_107_542_400_000_000), "2100-03-01T00:00:00.000000Z");
    }

    #[test]
    fn whoever_never_answers_is_left_behind_and_not_asked_again() {
        let (free, held_up) = std::sync::mpsc::channel::<()>();
        let (what, short) = ("the memory of a test", Duration::from_millis(50));
        assert_eq!(within(Duration::from_secs(20), what, || Ok(7)).unwrap(), 7);
        let e = within(short, what, move || held_up.recv().map_err(io::Error::other)).unwrap_err();
        assert!(e.kind() == io::ErrorKind::TimedOut && held().iter().any(|h| h == what), "{e}");
        assert!(within(Duration::from_secs(20), what, || -> io::Result<()> { panic!("nobody asks twice") }).is_err());
        assert_eq!(within(Duration::from_secs(20), "another", || Ok(8)).unwrap(), 8);
        // Once it answers, all is well again.
        drop(free);
        let until = Instant::now() + Duration::from_secs(20);
        while held().iter().any(|h| h == what) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(within(Duration::from_secs(20), what, || Ok(9)).unwrap(), 9);
    }

    #[test]
    fn files_keep_their_identity_under_a_new_name() {
        let t = tempfile::tempdir().unwrap();
        let (a, b) = (t.path().join("a.log"), t.path().join("b.log"));
        std::fs::write(&a, "hello").unwrap();
        let f = open_log(&a, false).unwrap();
        let m = meta(&f).unwrap();
        assert!(m.is_file && !m.is_link && !m.gone && m.len == 5 && (now_ms() - m.changed).abs() < 60_000 && (now_ms() - m.touched).abs() < 60_000, "{m:?}");
        std::fs::rename(&a, &b).unwrap();
        assert_eq!(meta(&open_log(&b, false).unwrap()).unwrap().id, m.id);
        assert_eq!(real_path(&open_log(&b, false).unwrap(), &b).unwrap(), std::fs::canonicalize(&b).unwrap());
        std::fs::write(&a, "other").unwrap();
        assert_ne!(meta_at(&a, false).unwrap().id, m.id);
        // A log that is open here can still be deleted by whoever owns it.
        std::fs::remove_file(&b).unwrap();
        // Wine does not tell. Windows does.
        assert!(meta(&f).unwrap().gone || std::env::var("WINEPREFIX").is_ok());
        let mut buf = [0; 5];
        read_exact_at(&f, &mut buf, 0).unwrap();
        assert_eq!(&buf, b"hello");
        assert!(free_bytes(t.path()).unwrap() > 0 && !hostname().is_empty() && !os_name().is_empty() && utc_offset().abs() <= 18 * 3600);
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_hangs_or_leaves_something_behind_holds_nobody_up() {
        let sh = |c: &str, secs| output_within(Command::new("/bin/sh").args(["-c", c]), "hello", Duration::from_secs(secs));
        let o = sh("cat; echo bad >&2; exit 3", 20).unwrap();
        assert_eq!((o.status.code(), o.stdout.as_slice(), o.stderr.as_slice()), (Some(3), &b"hello"[..], &b"bad\n"[..]));
        let since = Instant::now();
        assert_eq!(sh("exec sleep 30", 1).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(sh("sleep 30 & exit 0", 1).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(since.elapsed() < Duration::from_secs(10));
        // One that does not read what it is given.
        assert!(output_within(Command::new("/bin/true").env("A", "b"), &"x".repeat(1 << 20), Duration::from_secs(20)).unwrap().status.success());
    }
}
