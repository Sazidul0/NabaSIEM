//! Runs the rules that are in use now over events that are stored already. So people see
//! what a new rule or a collection would have found, and how much noise it would have made,
//! before it wakes anybody. Changes nothing.
use crate::config::Config;
use crate::detect::Detector;
use crate::model::Level;
use crate::parse::Parsers;
use crate::store;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

#[derive(Default)]
struct Found {
    title: String,
    level: Level,
    times: usize,
    hosts: BTreeSet<String>,
    example: String,
}

/// `each` = also print every single match.
pub fn run(cfg: &Config, hours: i64, tenant: Option<&str>, each: bool, now: i64, out: &mut dyn Write) -> Result<()> {
    let parsers = Parsers::load(&cfg.parsers_dir)?;
    let mut rules = Detector::load(&cfg.rules_dir)?;
    let c = store::open_reader(&cfg.data_dir)?;
    let from = now - hours.clamp(1, 24 * 3660) * 3_600_000;
    // One block at a time, so that a server that is running can go on writing and tidying up.
    let mut next = c.prepare("SELECT b.id,t.name,b.data FROM blocks b JOIN tenants t ON t.id=b.tid WHERE b.id>?1 AND b.received>=?2 AND (?3 IS NULL OR t.name=?3) ORDER BY b.id LIMIT 1")?;
    let (mut last, mut events, mut damaged) = (0i64, 0usize, 0usize);
    let mut found: BTreeMap<String, Found> = BTreeMap::new();
    loop {
        let mut rows = next.query(rusqlite::params![last, from, tenant])?;
        let Some(r) = rows.next()? else { break };
        last = r.get(0)?;
        let (who, data): (String, Vec<u8>) = (r.get(1)?, r.get(2)?);
        let Ok(block) = store::open_block(&data) else {
            damaged += 1;
            continue;
        };
        for (i, line) in store::lines(&block).enumerate() {
            let Ok((received, line)) = line else {
                damaged += 1;
                break;
            };
            events += 1;
            let mut ev = parsers.parse(&who, format!("{last}-{i}"), received, &line);
            for h in rules.process(&mut ev) {
                let what = ev.cmdline.as_ref().or(ev.message.as_ref()).or(ev.process.as_ref()).unwrap_or(&ev.raw);
                let what: String = what.chars().map(|c| if c.is_control() { ' ' } else { c }).take(160).collect();
                if each {
                    let time = chrono::DateTime::from_timestamp_millis(ev.time).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    writeln!(out, "{time}  {:<8} {}  {}  {what}", h.level.as_str(), ev.host.as_deref().unwrap_or("-"), h.title)?;
                }
                let f = found.entry(h.rule_id.clone()).or_default();
                (f.title, f.level) = (h.title.clone(), h.level);
                f.times += 1;
                f.hosts.extend(ev.host.clone());
                if f.example.is_empty() {
                    f.example = what;
                }
            }
        }
    }
    let mut found: Vec<Found> = found.into_values().collect();
    found.sort_by_key(|f| (std::cmp::Reverse(f.level), std::cmp::Reverse(f.times)));
    writeln!(out, "{events} events of the last {hours} hours. {} rules match:", found.len())?;
    for f in &found {
        writeln!(out, "{:>7} x {:<8} {}  (on {} machine{}, such as: {})", f.times, f.level.as_str(), f.title, f.hosts.len(), if f.hosts.len() == 1 { "" } else { "s" }, f.example)?;
    }
    if damaged > 0 {
        writeln!(out, "{damaged} damaged blocks were left out.")?;
    }
    writeln!(out, "Matches of the same rule on the same machine become one alert, and alerts that belong together one incident.")?;
    Ok(())
}
