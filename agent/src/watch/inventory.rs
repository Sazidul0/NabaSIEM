//! What this machine is and has: accounts, administrators, open ports, software,
//! and everything that starts by itself. The server gets the whole list once a day
//! and each change when it is noticed.
use super::{checks, facts, integrity::software_update, load, pack, write, Ctx};
use crate::feed::{cut, Done, Event};
use crate::sys;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const PICTURE: &str = "inventory.picture";
const EVERY: Duration = Duration::from_secs(120);
/// The shortest time between two looks, when important files keep changing.
const SOON: Duration = Duration::from_secs(15);
const DAY: i64 = 86_400_000;
/// Stays below the longest line the server takes.
const MAX_PART: usize = 180_000;

/// Name to description. What the names are depends on the part.
pub type Part = Map<String, Value>;

/// What was found in the settings of one person, part by part. Windows can only read them while
/// that person is signed in.
pub type Theirs = BTreeMap<String, BTreeMap<String, Part>>;

#[derive(Default, Serialize, Deserialize)]
struct Picture {
    parts: BTreeMap<String, Part>,
    /// When each part was last sent in full.
    sent: BTreeMap<String, i64>,
    /// How the values of a part were written, see `form`.
    #[serde(default)]
    forms: BTreeMap<String, u32>,
    #[serde(default)]
    theirs: Theirs,
}

/// Settings of people who signed out did not disappear, and those of somebody who is seen for
/// the first time are not new. `known` = this person still has an account here.
fn with_those_away(old: &mut Picture, new: &mut BTreeMap<String, Part>, here: Theirs, known: &dyn Fn(&str) -> bool) {
    old.theirs.retain(|who, _| here.contains_key(who) || known(who));
    for (part, all) in old.theirs.iter().filter(|(who, _)| !here.contains_key(*who)).flat_map(|x| x.1) {
        if let Some(n) = new.get_mut(part) {
            all.iter().filter(|(k, _)| !n.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>().into_iter().for_each(|(k, v)| drop(n.insert(k, v)));
        }
    }
    for (who, parts) in here {
        if !old.theirs.contains_key(&who) {
            for (part, all) in &parts {
                if let Some(had) = old.parts.get_mut(part) {
                    for (k, v) in all {
                        had.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                    // The server gets them with the whole list.
                    old.sent.remove(part);
                }
            }
        }
        old.theirs.insert(who, parts);
    }
}

/// Accounts are the same when their number is, which is the value here. A name cannot be looked
/// up while the domain does not answer. Then the number stands in its place, and must not look
/// like another account.
fn by_number(old: &mut Picture, new: &mut BTreeMap<String, Part>, part: &str) {
    let (Some(had), Some(now)) = (old.parts.get_mut(part), new.get_mut(part)) else { return };
    let strange: Vec<_> = now.iter().filter(|(n, id)| !had.contains_key(*n) && id.as_str().is_some_and(|i| !i.is_empty())).map(|(n, id)| (n.clone(), id.clone())).collect();
    for (name, id) in strange {
        let Some(before) = had.iter().find(|(n, i)| **i == id && !now.contains_key(*n)).map(|x| x.0.clone()) else { continue };
        if name.starts_with(id.as_str().unwrap_or("")) {
            now.remove(&name);
            now.insert(before, id);
        } else {
            had.remove(&before);
            had.insert(name, id);
            old.sent.remove(part);
        }
    }
}

/// A name from the registry as people can see it. It may hold characters of zero, which end it
/// for most tools, and so hide it.
#[cfg(any(windows, test))]
pub fn shown(name: &[u16]) -> String {
    String::from_utf16_lossy(name).replace('\0', "\u{2400}")
}
/// The key and the name of a value in it, from both in one. A value may have any name, also one
/// with backslashes, so the `keys` that hold such values are looked for first.
#[cfg(any(windows, test))]
pub fn key_and_value<'a>(all: &'a str, keys: &[&str]) -> Option<(&'a str, &'a str)> {
    let known = keys.iter().filter_map(|k| {
        let at = k.len();
        (all.get(..at)?.eq_ignore_ascii_case(k) && all.as_bytes().get(at) == Some(&b'\\')).then(|| (&all[..at], &all[at + 1..]))
    });
    known.max_by_key(|x| x.0.len()).or_else(|| all.rsplit_once('\\'))
}

/// The events for one part: what a new, a different and a missing entry are called.
fn names(part: &str) -> Option<[&'static str; 3]> {
    Some(match part {
        "users" => ["user_added", "user_changed", "user_removed"],
        "admins" => ["admin_added", "", "admin_removed"],
        "ports" => ["port_opened", "", "port_closed"],
        "autoruns" => ["autorun_added", "autorun_changed", "autorun_removed"],
        "packages" => ["package_added", "package_changed", "package_removed"],
        "modules" => ["module_added", "", "module_removed"],
        "checks" => ["", "setting_weakened", ""],
        _ => return None,
    })
}

fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}

fn change(part: &str, kind: &str, name: &str, now_is: Option<&Value>, was: Option<&Value>, now: i64, update: bool) -> String {
    let v = Event::new(kind, now).with("Name", cut(name, 1000)).with("Value", now_is.map(|v| cut(&text(v), 4000).to_string())).with("PreviousValue", was.map(|v| cut(&text(v), 4000).to_string()));
    match part {
        "users" => v.with("TargetUserName", name),
        "admins" => {
            // "name (group)"
            let (who, group) = name.rsplit_once(" (").unwrap_or((name, ""));
            v.with("TargetUserName", who).with("Group", group.trim_end_matches(')'))
        }
        "ports" => {
            // "tcp 0.0.0.0:22"
            let (protocol, rest) = name.split_once(' ').unwrap_or(("", name));
            let (ip, port) = rest.rsplit_once(':').unwrap_or((rest, ""));
            let inside = ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
            v.with("Protocol", protocol).with("SourceIp", ip).with("SourcePort", port.parse::<u16>().ok()).with("Image", now_is.or(was).map(text)).with("Public", !inside)
        }
        "packages" => v.with("PackageUpdate", update),
        "checks" => {
            let (title, level) = checks::about(name).unwrap_or_default();
            v.with("PackageUpdate", update).with("Title", title).with("Importance", level)
        }
        // Anyone can install something harmless to have the rest overlooked, so each entry is looked at.
        "autoruns" => v.with("PackageUpdate", update && facts::from_software(name, now_is.or(was).and_then(Value::as_str).unwrap_or(""), was.is_some())),
        _ => v,
    }
    .line()
}

/// Goes up when a new version of the agent describes the same thing in other words or
/// looks in more places. Otherwise an update would look as if everything had changed.
fn form(part: &str) -> u32 {
    match part {
        "autoruns" | "packages" => 2,
        "admins" if cfg!(windows) => 2,
        "checks" => checks::form(),
        _ => 1,
    }
}

/// Lines to send for the difference between two pictures. A part that could not be
/// read this time is absent from `new` and keeps its old state.
fn compare(old: &mut Picture, new: BTreeMap<String, Part>, now: i64, update: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for (part, now_has) in new {
        // A list in the old form cannot be compared, so this one counts as the first.
        let had = old.parts.get(&part).filter(|_| old.forms.get(&part).copied().unwrap_or(1) == form(&part));
        if let (Some(had), Some([added, changed, removed])) = (had, names(&part)) {
            for (k, v) in &now_has {
                // Only a setting that was good and is not any more is worth an event.
                let good = |v: Option<&Value>, how: &str| v.is_some_and(|v| v["result"].as_str().or(v.as_str()).is_some_and(|s| s.starts_with(how)));
                if part == "checks" && !(good(had.get(k), "pass") && good(Some(v), "fail")) {
                    continue;
                }
                match had.get(k) {
                    None => lines.push(change(&part, added, k, Some(v), None, now, update)),
                    Some(b) if b != v && !changed.is_empty() => lines.push(change(&part, changed, k, Some(v), Some(b), now, update)),
                    _ => {}
                }
            }
            for (k, v) in had.iter().filter(|(k, _)| !removed.is_empty() && !now_has.contains_key(*k)) {
                lines.push(change(&part, removed, k, None, Some(v), now, update));
            }
        }
        if had != Some(&now_has) || now - old.sent.get(&part).copied().unwrap_or(0) >= DAY {
            full(&part, &now_has, now, &mut lines);
            old.sent.insert(part.clone(), now);
        }
        old.forms.insert(part.clone(), form(&part));
        old.parts.insert(part, now_has);
    }
    lines
}

fn full(part: &str, all: &Part, now: i64, lines: &mut Vec<String>) {
    let (mut piece, mut size, mut n) = (Part::new(), 0, 1);
    let mut push = |piece: Part, n: usize| {
        let name = if n == 1 { part.to_string() } else { format!("{part} {n}") };
        lines.push(Event::new("inventory", now).with("part", name).with("data", Value::Object(piece)).line());
    };
    for (k, v) in all {
        let v = if v.is_string() { cut(&text(v), 2000).into() } else { v.clone() };
        let more = k.len() + v.to_string().len() + 8;
        if size + more > MAX_PART {
            push(std::mem::take(&mut piece), n);
            (size, n) = (0, n + 1);
        }
        size += more;
        piece.insert(cut(k, 1000).to_string(), v);
    }
    push(piece, n);
}

pub fn run(ctx: &Ctx) {
    let mut old: Picture = load(&ctx.state_dir, PICTURE).unwrap_or_else(|e| {
        ctx.status.set("inventory", format!("The saved list of accounts and software is damaged ({e:#}). A new one is taken"));
        None
    }).unwrap_or_default();
    let mut facts = facts::Facts::default();
    while !ctx.stop.load(Ordering::Relaxed) {
        let mut trouble = Vec::new();
        ctx.changed.store(false, Ordering::Relaxed);
        let mut new = facts.collect(&mut trouble);
        new.insert("checks".into(), checks::look(&ctx.monitor.check_files, new.get("packages").unwrap_or(&Part::new()), &mut trouble));
        if let Some((here, known)) = facts.theirs() {
            with_those_away(&mut old, &mut new, here, &known);
        }
        by_number(&mut old, &mut new, "admins");
        match trouble.first() {
            Some(t) => ctx.status.set("inventory", format!("The list of what this machine has is incomplete: {t}")),
            None => ctx.status.clear("inventory"),
        }
        let now = sys::now_ms();
        let lines = compare(&mut old, new, now, software_update(now));
        if !lines.is_empty() {
            if let Ok(data) = pack(&old) {
                let (dir, status) = (ctx.state_dir.clone(), ctx.status.clone());
                let done: Done = Box::new(move || {
                    if let Err(e) = write(&dir, PICTURE, &data) {
                        status.set("inventory", format!("The list of accounts and software cannot be saved: {e}"));
                    }
                });
                if !ctx.feed.events(lines, Some(done), &ctx.stop) {
                    return;
                }
            }
        }
        ctx.nap(SOON);
        let until = Instant::now() + EVERY - SOON;
        while Instant::now() < until && !ctx.stop.load(Ordering::Relaxed) && !ctx.changed.load(Ordering::Relaxed) {
            ctx.nap(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(items: &[(&str, &str)]) -> Part {
        items.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect()
    }

    #[test]
    fn only_differences_become_events() {
        let mut old = Picture::default();
        let shot = |admins: &[(&str, &str)], ports: &[(&str, &str)]| BTreeMap::from([("admins".to_string(), part(admins)), ("ports".to_string(), part(ports))]);
        let kinds = |l: Vec<String>| l.iter().map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            [&v["nabasiem_event"], &v["part"], &v["TargetUserName"], &v["SourceIp"], &v["Public"]].iter().filter(|x| !x.is_null()).map(|x| text(x)).collect::<Vec<_>>().join(" ")
        }).collect::<Vec<_>>();
        // The first look is only an inventory. Nobody "added" what was there before.
        assert_eq!(kinds(compare(&mut old, shot(&[("ann (sudo)", "")], &[("tcp 0.0.0.0:22", "/sshd")]), 1000 + DAY, false)), ["inventory admins", "inventory ports"]);
        assert!(compare(&mut old, shot(&[("ann (sudo)", "")], &[("tcp 0.0.0.0:22", "/sshd")]), 2000 + DAY, false).is_empty());
        let l = compare(&mut old, shot(&[("ann (sudo)", ""), ("bob (sudo)", "")], &[("tcp [::1]:22", "/sshd"), ("tcp ::1:80", "/x")]), 3000 + DAY, false);
        assert_eq!(kinds(l), ["admin_added bob", "inventory admins", "port_opened ::1 false", "port_opened [::1] true", "port_closed 0.0.0.0 true", "inventory ports"]);
        // One part could not be read. That does not look like everything being removed.
        assert!(compare(&mut old, BTreeMap::new(), 4000 + DAY, false).is_empty() && old.parts.len() == 2);
        assert_eq!(kinds(compare(&mut old, BTreeMap::from([("admins".into(), part(&[("ann (sudo)", ""), ("bob (sudo)", "")]))]), 3000 + 2 * DAY, false)), ["inventory admins"]);
    }

    fn events(l: Vec<String>) -> Vec<String> {
        l.iter().map(|l| serde_json::from_str::<Value>(l).unwrap()).map(|v| [&v["nabasiem_event"], &v["Name"], &v["part"]].iter().filter(|x| !x.is_null()).map(|x| text(x)).collect::<Vec<_>>().join(" ")).collect()
    }

    /// On Windows the settings of a person are there only while they are signed in.
    #[test]
    fn signing_out_and_in_again_changes_nothing() {
        let mut old = Picture::default();
        let run = |who: &str, name: &str| format!("HKU\\{who}\\Run\\{name}");
        // Who is signed in, with the names under Run, and who has an account.
        let mut look = |here: &[(&str, &[(&str, &str)])], accounts: &[&str]| {
            let theirs: Theirs = here.iter().map(|(who, all)| (who.to_string(), BTreeMap::from([("autoruns".to_string(), all.iter().map(|(n, v)| (run(who, n), Value::from(*v))).collect::<Part>())]))).collect();
            let mut new = BTreeMap::from([("autoruns".to_string(), part(&[("service x", "x.exe")]))]);
            theirs.values().for_each(|p| new.get_mut("autoruns").unwrap().extend(p["autoruns"].clone()));
            with_those_away(&mut old, &mut new, theirs, &|w| accounts.contains(&w));
            events(compare(&mut old, new, 1000 + DAY, false))
        };
        let ann: &[(&str, &str)] = &[("OneDrive", "1")];
        assert_eq!(look(&[("ann", ann)], &["ann", "bob"]), ["inventory autoruns"]);
        assert!(look(&[], &["ann", "bob"]).is_empty() && look(&[("ann", ann)], &["ann", "bob"]).is_empty());
        // Bob signs in for the first time since the agent is here. The server hears of the entry.
        assert_eq!(look(&[("bob", &[("Teams", "1")])], &["ann", "bob"]), ["inventory autoruns"]);
        // What changed while nobody could look is told at the next sign-in.
        assert_eq!(look(&[("ann", &[("OneDrive", "2"), ("evil", "x")])], &["ann", "bob"]), [format!("autorun_changed {}", run("ann", "OneDrive")), format!("autorun_added {}", run("ann", "evil")), "inventory autoruns".into()]);
        assert_eq!(look(&[("ann", ann)], &["ann", "bob"]).len(), 3);
        // The account is gone, and with it what it started.
        assert_eq!(look(&[("ann", ann)], &["ann"]), [format!("autorun_removed {}", run("bob", "Teams")), "inventory autoruns".into()]);
    }

    #[test]
    fn a_domain_that_does_not_answer_makes_no_new_administrators() {
        let mut old = Picture::default();
        let mut look = |all: &[(&str, &str)]| {
            let mut new = BTreeMap::from([("admins".to_string(), part(all))]);
            by_number(&mut old, &mut new, "admins");
            events(compare(&mut old, new, 1000 + DAY, false))
        };
        let (here, away) = (("CORP\\Domain Admins (A)", "S-1-5-21-1-512"), ("S-1-5-21-1-512 (A)", "S-1-5-21-1-512"));
        assert_eq!(look(&[("ann (A)", "S-1-5-21-2-1001"), here]), ["inventory admins"]);
        assert!(look(&[("ann (A)", "S-1-5-21-2-1001"), away]).is_empty() && look(&[("ann (A)", "S-1-5-21-2-1001"), here]).is_empty());
        // Somebody else, whose name is not known. Later it is.
        assert_eq!(look(&[("ann (A)", "S-1-5-21-2-1001"), away, ("S-1-5-21-1-9 (A)", "S-1-5-21-1-9")]), ["admin_added S-1-5-21-1-9 (A)", "inventory admins"]);
        assert_eq!(look(&[("ann (A)", "S-1-5-21-2-1001"), here, ("CORP\\eve (A)", "S-1-5-21-1-9")]), ["inventory admins"]);
        // The same name with another number is another account, and one that is gone is gone.
        assert_eq!(look(&[("ann (A)", "S-1-5-21-2-1001"), here]), ["admin_removed CORP\\eve (A)", "inventory admins"]);
    }

    #[test]
    fn names_from_the_registry_hide_nothing() {
        let keys = [r"SOFTWARE\CurrentVersion\Run", r"SOFTWARE\CurrentVersion\RunOnce"];
        for (all, want) in [
            (r"SOFTWARE\CurrentVersion\Run\a\b", (r"SOFTWARE\CurrentVersion\Run", r"a\b")), (r"software\currentversion\runonce\x", (r"software\currentversion\runonce", "x")),
            (r"SOFTWARE\CurrentVersion\Run\", (r"SOFTWARE\CurrentVersion\Run", "")), (r"SOFTWARE\IFEO\x.exe\Debugger", (r"SOFTWARE\IFEO\x.exe", "Debugger")),
        ] {
            assert_eq!(key_and_value(all, &keys), Some(want), "{all}");
        }
        assert_eq!(key_and_value("Run", &keys), None);
        assert_eq!(shown(&[0, 'x' as u16, 0, 'y' as u16]), "\u{2400}x\u{2400}y");
    }

    #[test]
    fn an_update_of_the_agent_does_not_look_like_an_attack() {
        // Saved by a version that described start-up files in other words.
        let mut old: Picture = serde_json::from_value(serde_json::json!({"parts": {"autoruns": {"/etc/init.d/crond": "content 1"}, "admins": {"ann (sudo)": ""}}, "sent": {}, "forms": {"admins": form("admins")}})).unwrap();
        let now = |cron: &str| BTreeMap::from([("autoruns".to_string(), part(&[("/etc/init.d/crond", cron), ("/etc/crontabs/root", "x")])), ("admins".to_string(), part(&[("ann (sudo)", ""), ("bob (sudo)", "")]))]);
        let kinds = |l: Vec<String>| l.iter().map(|l| text(&serde_json::from_str::<Value>(l).unwrap()["nabasiem_event"])).collect::<Vec<_>>();
        assert_eq!(kinds(compare(&mut old, now("command=crond"), 1000, false)), ["admin_added", "inventory", "inventory"]);
        assert_eq!(kinds(compare(&mut old, now("command=/tmp/x"), 2000, false)), ["autorun_changed", "inventory"]);
    }

    #[test]
    fn a_setting_that_got_worse_is_an_event_and_nothing_else_is() {
        let mut old = Picture::default();
        let mut step = |id: &str, v: Value| {
            let l = compare(&mut old, BTreeMap::from([("checks".to_string(), [(id.to_string(), v)].into_iter().collect::<Part>())]), 1000 + DAY, false);
            l.iter().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|v| v["nabasiem_event"] != "inventory").collect::<Vec<_>>()
        };
        let root = if cfg!(windows) { "win-rdp-nla" } else { "ssh-root" };
        assert!(step(root, "fail: x".into()).is_empty() && step(root, "pass".into()).is_empty() && step(root, "unknown: x".into()).is_empty() && step(root, "pass".into()).is_empty());
        let e = step(root, "fail: permitrootlogin is yes".into());
        assert_eq!(e.len(), 1);
        assert_eq!((&e[0]["nabasiem_event"], &e[0]["Importance"], &e[0]["Value"]), (&"setting_weakened".into(), &"high".into(), &"fail: permitrootlogin is yes".into()));
        assert!(step("ours", serde_json::json!({"result": "pass"})).is_empty());
        assert_eq!(step("ours", serde_json::json!({"result": "fail: y"})).len(), 1);
    }

    #[test]
    fn long_lists_are_split_and_stay_whole() {
        let all: Part = (0..20_000).map(|i| (format!("package-{i:05}"), Value::from("1.2.3-4"))).collect();
        let mut lines = vec![];
        full("packages", &all, 0, &mut lines);
        assert!(lines.len() > 1 && lines.iter().all(|l| l.len() < crate::batch::MAX_LINE));
        let n: usize = lines.iter().map(|l| serde_json::from_str::<Value>(l).unwrap()["data"].as_object().unwrap().len()).sum();
        assert_eq!(n, 20_000);
        full("users", &Part::new(), 0, &mut lines);
        assert!(lines.last().unwrap().contains(r#""data":{}"#));
    }
}
