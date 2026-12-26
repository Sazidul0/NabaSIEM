//! Reads the systemd journal through journalctl, which copes with every journal
//! version and handles rotation. The cursor of each entry marks our place.
use crate::status::Status;
use crate::sys;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const FIELDS: &str = "MESSAGE,SYSLOG_IDENTIFIER,_COMM,SYSLOG_PID,_PID,PRIORITY,SYSLOG_FACILITY,_HOSTNAME,_SYSTEMD_UNIT,_UID,_EXE";
const MAX_ENTRY: u64 = 8 << 20;
/// Of one message. Two thousand of them can wait in memory.
const MAX_MESSAGE: usize = 64 << 10;
/// Programs whose messages say who signed in and who got which rights.
const SPOKEN_FOR: &[&str] = &["sshd", "sudo", "su", "login", "kernel", "systemd", "cron", "crond", "auditd", "audit", "useradd", "userdel", "usermod", "groupadd", "groupmod", "gpasswd", "passwd", "chpasswd", "polkitd", "pkexec", "doas"];
const UNIT: &str = "nabasiem-agent.service";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct JournalPos {
    /// Empty until the first entry was read.
    pub cursor: String,
    pub time_us: u64,
}

pub struct Entry {
    /// None for entries that hold nothing to send.
    pub line: Option<String>,
    pub pos: JournalPos,
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        // Text with unusual bytes comes as a list of numbers, repeated fields as a list of texts.
        Value::Array(a) if a.iter().all(Value::is_u64) => {
            Some(String::from_utf8_lossy(&a.iter().map(|n| n.as_u64().unwrap_or(0) as u8).collect::<Vec<_>>()).into_owned())
        }
        Value::Array(a) => a.iter().find_map(text),
        _ => None,
    }
}

/// Turns an entry into a standard syslog line, so the same parsers and rules work
/// whether a message came through the journal, a file or the network.
fn entry(json: &str) -> Option<Entry> {
    let v: Value = serde_json::from_str(json).ok()?;
    let get = |k: &str| v.get(k).and_then(text).filter(|s| !s.is_empty());
    let pos = JournalPos { cursor: get("__CURSOR")?, time_us: get("__REALTIME_TIMESTAMP")?.parse().ok()? };
    // Our own messages must not come back to us.
    let own = get("_SYSTEMD_UNIT").as_deref() == Some(UNIT) || get("_PID") == Some(std::process::id().to_string());
    let line = get("MESSAGE").filter(|_| !own).map(|msg| {
        let word = |s: Option<String>, max: usize| {
            let w: String = s.unwrap_or_default().chars().map(|c| if c.is_whitespace() || c.is_control() { '_' } else { c }).take(max).collect();
            if w.is_empty() { "-".to_string() } else { w }
        };
        let num = |k: &str, or: u32, max: u32| get(k).and_then(|s| s.parse().ok()).filter(|n| *n <= max).unwrap_or(or);
        let pri = num("SYSLOG_FACILITY", 3, 23) * 8 + num("PRIORITY", 6, 7);
        let msg = crate::feed::cut(&msg, MAX_MESSAGE);
        let mut app = word(get("SYSLOG_IDENTIFIER").or_else(|| get("_COMM")), 100);
        // Anyone may write to the journal under any name. Who really wrote it, the journal knows.
        let person = get("_UID").and_then(|u| u.parse::<u32>().ok()).is_some_and(|u| u >= 1000);
        let name = app.to_ascii_lowercase();
        if person && SPOKEN_FOR.iter().any(|n| name == *n || name.starts_with(&format!("{n}-"))) {
            let own = match get("_EXE") {
                Some(e) => sys::out_of_reach(Path::new(&e)) && Path::new(&e).file_name().is_some_and(|f| f.to_string_lossy().to_ascii_lowercase().starts_with(&name)),
                None => get("_COMM").is_some_and(|c| c.eq_ignore_ascii_case(&app)),
            };
            if !own {
                app = format!("claimed-{app}");
            }
        }
        format!("<{pri}>1 {} {} {app} {} - - {msg}", sys::utc(pos.time_us), word(get("_HOSTNAME"), 255), word(get("SYSLOG_PID").or_else(|| get("_PID")), 20))
    });
    Some(Entry { line, pos })
}

fn command(program: &Path, from: Option<&JournalPos>, by_time: bool) -> Command {
    let mut c = Command::new(program);
    c.args(["--follow", "--no-pager", "--output=json", "--all"]).arg(format!("--output-fields={FIELDS}"));
    match from {
        None => c.arg("--no-tail"),
        Some(p) if by_time || p.cursor.is_empty() => c.arg("--no-tail").arg(format!("--since=@{}", p.time_us.div_ceil(1_000_000))),
        Some(p) => c.arg("--no-tail").arg(format!("--after-cursor={}", p.cursor)),
    };
    c.env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

/// Reads what was logged between two times (ms) about sign-ins, rights and planned
/// tasks. `take` gets each line with its time, and says whether to go on.
pub fn past(program: &Path, since: i64, until: i64, take: &mut dyn FnMut(String, i64) -> bool) -> Result<(), String> {
    let mut c = Command::new(program);
    c.args(["--no-pager", "--output=json", "--all", "--quiet"]).arg(format!("--output-fields={FIELDS}")).arg(format!("--since=@{}", since / 1000)).arg(format!("--until=@{}", until / 1000));
    // Joined by "or": the kinds auth, authpriv and cron.
    c.args(["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "SYSLOG_FACILITY=9"]);
    let mut c = c.env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| trouble(&e))?;
    for l in BufReader::new(c.stdout.take().expect("piped")).split(b'\n').map_while(Result::ok) {
        if let Some(Entry { line: Some(line), pos }) = entry(&String::from_utf8_lossy(&l)) {
            if !take(line, (pos.time_us / 1000) as i64) {
                let _ = c.kill();
                break;
            }
        }
    }
    let _ = c.wait();
    Ok(())
}

pub struct Journal {
    pub entries: Receiver<Entry>,
    child: Arc<Mutex<Option<Child>>>,
}

impl Journal {
    /// `from` None reads the whole journal. When nobody takes entries, journalctl
    /// waits, and the journal itself keeps what is still to be read.
    pub fn follow(program: &Path, from: Option<JournalPos>, status: Arc<Status>, stop: Arc<AtomicBool>) -> Self {
        let (tx, entries) = std::sync::mpsc::sync_channel(2_000);
        let child = Arc::new(Mutex::new(None));
        let (slot, program) = (child.clone(), program.to_path_buf());
        std::thread::spawn(move || crate::status::vital("reads the journal", || follow(&program, from, &tx, &slot, &status, &stop)));
        Self { entries, child }
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Why journalctl did not start, in words that help.
pub fn trouble(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "this machine has no systemd journal. Set 'journal: false' and name its log files under 'files', such as /var/log/messages".into()
    } else {
        format!("journalctl does not start: {e}")
    }
}

fn follow(program: &Path, mut from: Option<JournalPos>, tx: &SyncSender<Entry>, slot: &Mutex<Option<Child>>, status: &Status, stop: &AtomicBool) {
    let (mut fails, mut by_time) = (0u32, false);
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let mut got = false;
        let mut said = String::new();
        match command(program, from.as_ref(), by_time).spawn() {
            Err(e) => said = trouble(&e),
            Ok(mut c) => {
                let (out, err) = (c.stdout.take().unwrap(), c.stderr.take().unwrap());
                *slot.lock().unwrap() = Some(c);
                std::thread::scope(|s| {
                    let errors = s.spawn(|| {
                        // Such as "not seeing messages from other users", which is not fatal.
                        let mut all = String::new();
                        for l in BufReader::new(err).lines().map_while(Result::ok) {
                            if !l.trim().is_empty() && all.len() < 250 {
                                all = format!("{all} {}", l.trim());
                                status.set("journal", format!("journalctl says:{all}"));
                            }
                        }
                        all
                    });
                    let mut r = BufReader::with_capacity(64 * 1024, out);
                    let mut buf = Vec::new();
                    loop {
                        buf.clear();
                        match (&mut r).take(MAX_ENTRY).read_until(b'\n', &mut buf) {
                            Ok(n) if n > 0 => {}
                            _ => break,
                        }
                        if let Some(e) = entry(&String::from_utf8_lossy(&buf)) {
                            (from, by_time) = (Some(e.pos.clone()), false);
                            if !got {
                                got = true;
                                fails = 0;
                                status.clear("journal stopped");
                            }
                            if tx.send(e).is_err() {
                                return;
                            }
                        }
                    }
                    if let Some(mut c) = slot.lock().unwrap().take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    said = errors.join().unwrap_or_default();
                });
            }
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if started.elapsed() > Duration::from_secs(60) {
            fails = 0;
        }
        fails += 1;
        // The saved place may be unusable after the journal was cleaned up. Its time still works.
        by_time = fails >= 2 && !got;
        // Stays until entries arrive again, so that it does not come and go with each attempt.
        status.set("journal stopped", format!("The journal is not being read: {}", if said.is_empty() { "journalctl ended without a reason" } else { said.trim() }));
        let wait = Duration::from_secs(1 << fails.min(6)).min(Duration::from_secs(60));
        let until = Instant::now() + wait;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
        status.clear("journal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(extra: &str) -> Option<String> {
        entry(&format!(r#"{{"__CURSOR":"s=1","__REALTIME_TIMESTAMP":"1797959821203128","_HOSTNAME":"web01"{extra}}}"#)).unwrap().line
    }

    #[test]
    fn entries_become_standard_lines() {
        assert_eq!(
            line(r#","MESSAGE":"Accepted password for a from 1.2.3.4 port 5 ssh2","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"7","PRIORITY":"6","SYSLOG_FACILITY":"10""#).unwrap(),
            "<86>1 2026-12-22T17:17:01.203128Z web01 sshd 7 - - Accepted password for a from 1.2.3.4 port 5 ssh2");
        assert_eq!(line(r#","MESSAGE":[104,255,105],"_COMM":"my app""#).unwrap(), "<30>1 2026-12-22T17:17:01.203128Z web01 my_app - - - h\u{fffd}i");
        assert!(line(r#","MESSAGE":["first","second"]"#).unwrap().ends_with(" first"));
        assert!(line(r#","MESSAGE":"a\nb","PRIORITY":"99""#).unwrap().ends_with("- a\nb"));
        for nothing in ["", r#","MESSAGE":null"#, r#","MESSAGE":"x","_SYSTEMD_UNIT":"nabasiem-agent.service""#] {
            assert_eq!(line(nothing), None);
        }
        let by = |uid: &str, exe: &str, name: &str| line(&format!(r#","MESSAGE":"Accepted password","_UID":"{uid}","_EXE":"{exe}","_COMM":"x","SYSLOG_IDENTIFIER":"{name}""#)).unwrap().contains(" claimed-");
        assert!(by("1000", "/usr/bin/logger", "sshd") && by("1000", "/tmp/sshd", "sshd") && by("1000", "/usr/bin/logger", "sshd-session"), "anyone can say that");
        assert!(!by("0", "/usr/bin/logger", "sshd") && !by("1000", "/usr/bin/logger", "backup"));
        assert!(!Path::new("/usr/bin/su").is_file() || !by("1000", "/usr/bin/su", "su"), "this one is real");
        assert!(entry("not json").is_none() && entry(r#"{"MESSAGE":"no cursor"}"#).is_none());
    }
}
