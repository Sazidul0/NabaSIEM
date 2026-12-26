//! Decides which incidents get reviewed, when, and by what. Runs on its own
//! thread, so a slow model never holds up detection.
use crate::analyst::{validate, Analyst, Answer, Rules, Verdict};
use crate::brief::{self, Brief};
use crate::config::Config;
use crate::model::{now_ms, Level};
use crate::parse::Parsers;
use crate::{audit, correlate, policy, reputation, respond, store, study};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::json;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Triage {
    pub db: Connection,
    cfg: Config,
    parsers: Parsers,
    model: Option<Box<dyn Analyst>>,
    /// Failures of the model in a row, and until when it is not asked again.
    fails: u32,
    rest: Option<Instant>,
    tidied: Tidied,
    /// Whoever may know more about a file or an address.
    others: Option<reputation::Asker>,
    /// Incidents with files and addresses that nobody could be asked about, and how often that was tried again.
    unasked: HashMap<i64, u32>,
}
#[derive(Default)]
struct Tidied {
    /// When the clock was looked at last.
    last: Option<Instant>,
    looked: Option<Instant>,
    warned: bool,
}

const DAY_MS: i64 = 86_400_000;
/// So often is asked again about what a service had no time for. The pauses get longer, two and a half hours in all.
const ASK_AGAIN: u32 = 14;
/// A model that does not answer costs minutes each time, and everyone else waits.
const MODEL_FAILS: u32 = 3;
const MODEL_RESTS: Duration = Duration::from_secs(600);
/// A review that never came to an end is tried again after this.
const REVIEW_AGAIN_MS: i64 = 3_600_000;

/// Tokens that this tenant used today.
pub fn spent(c: &Connection, tenant: &str) -> Result<i64> {
    let day = now_ms() / 86_400_000 * 86_400_000;
    Ok(c.query_row(
        "SELECT (SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM verdicts WHERE tenant=?1 AND created>=?2)+(SELECT COALESCE(SUM(in_tokens+out_tokens),0) FROM studies WHERE tenant=?1 AND created>=?2)",
        params![tenant, day], |r| r.get::<_, i64>(0))? + crate::words::spent(c, tenant, now_ms())?)
}

impl Triage {
    pub fn open(cfg: Config) -> Result<Self> {
        let model = crate::analyst::open(&cfg.triage);
        Self::with(cfg, model)
    }
    pub fn with(cfg: Config, model: Option<Box<dyn Analyst>>) -> Result<Self> {
        Ok(Self { db: store::open(&cfg.data_dir)?, parsers: Parsers::load(&cfg.parsers_dir)?, others: reputation::Asker::open(&cfg)?, cfg, model, fails: 0, rest: None, tidied: Default::default(), unasked: HashMap::new() })
    }

    pub fn with_stats(mut self, stats: Arc<crate::pipeline::Stats>) -> Self {
        if let Some(o) = &mut self.others {
            o.stats = Some(stats);
        }
        self
    }

    /// Asks others about the files and addresses. What is known to be bad becomes an alert of
    /// its own, so it also counts for the score.
    fn ask_others(&mut self, id: i64, tenant: &str) -> Result<()> {
        let Some(o) = &mut self.others else { return Ok(()) };
        let score: i64 = self.db.query_row("SELECT score FROM incidents WHERE id=?1", [id], |r| r.get(0))?;
        if score < o.min_score {
            return Ok(());
        }
        let Some(case) = crate::investigate::incident(&self.db, &self.parsers, tenant, id)? else { return Ok(()) };
        let (bad, left) = o.ask(&self.db, &case.things)?;
        if left {
            *self.unasked.entry(id).or_insert(0) += 1;
        } else {
            self.unasked.remove(&id);
        }
        for (i, who) in bad {
            let t = &case.things[i];
            let rule_id = format!("reputation:{}:{}", who.to_lowercase(), t.kind);
            let told: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM alerts WHERE incident_id=?1 AND rule_id=?2)", params![id, rule_id], |r| r.get(0))?;
            let Some(ev) = store::events_by_id(&self.db, &self.parsers, tenant, std::slice::from_ref(&t.event))?.pop().filter(|_| !told) else { continue };
            let (what, tags) = match t.kind { "hash" => ("File", ["attack.execution", "attack.t1204"]), _ => ("Address", ["attack.command-and-control", "attack.t1071"]) };
            let hit = crate::detect::Hit { rule_id, title: format!("Known Malicious {what} ({who})"), author: String::new(), level: Level::High, tags: tags.map(String::from).to_vec(), group: vec![], evidence: vec![ev.id.clone()] };
            let mut crowd = correlate::Crowd::default();
            crowd.next("reputation", now_ms());
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if crate::work::hidden(&tx, &ev, &hit)? {
                tx.commit()?;
                continue;
            }
            let at = correlate::on_hit(&tx, &self.cfg.correlation, self.cfg.triage.settle_secs * 1000, &ev, &hit, &mut crowd)?;
            correlate::score(&tx, at)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Removes data past its retention period. Returns true when more is waiting.
    pub fn retire(&mut self) -> Result<bool> {
        let now = self.clock(now_ms())?;
        #[cfg(feature = "dfir")]
        if self.cfg.dfir.keep_days > 0 {
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            crate::dfir::retire(&tx, &self.cfg.data_dir.join("evidence"), now - self.cfg.dfir.keep_days * DAY_MS)?;
            tx.commit()?;
        }
        const STEP: i64 = 20;
        let mut before = if self.cfg.retention_days > 0 { now - self.cfg.retention_days * DAY_MS } else { 0 };
        // Close to the point where nothing more is taken in, old events go early. The newest
        // are worth more, and a server that stops recording is blind.
        let (free, least) = (crate::wal::free(&self.cfg.data_dir).unwrap_or(u64::MAX), self.cfg.min_free_mb << 20);
        let tight = self.cfg.full_disk_keep_days > 0 && free < least.saturating_mul(2);
        if tight {
            before = before.max(now - self.cfg.full_disk_keep_days * DAY_MS);
        }
        if before <= 0 {
            return Ok(false);
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = store::retire(&tx, before, STEP)?;
        if n > 0 && tight && !std::mem::replace(&mut self.tidied.warned, true) {
            audit::record(&tx, "-", "system", "events.deleted_early", json!({"free_mb": free >> 20, "older_than_days": self.cfg.full_disk_keep_days}))?;
            eprintln!("The disk is nearly full. Events older than {} days are deleted early", self.cfg.full_disk_keep_days);
        }
        tx.commit()?;
        if n > 0 {
            store::shrink(&self.db)?;
        }
        let mut more = n as i64 == STEP;
        if self.tidied.looked.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
            let left = store::forget(&mut self.db, before)?;
            if !left {
                self.tidied.looked = Some(Instant::now());
            }
            more |= left;
        }
        Ok(more)
    }

    /// The time that counts for deleting. A clock that jumps ahead must not delete everything:
    /// compared with the last look, two days may pass at once, and then two for each real one.
    fn clock(&mut self, now: i64) -> Result<i64> {
        let last: Option<i64> = match store::meta_get(&self.db, "clock")? {
            Some(s) => s.parse().ok(),
            // Kept until 2026 as the time up to which was deleted, and the days that are kept.
            None => store::meta_get(&self.db, "deleted_before")?.and_then(|s| serde_json::from_str::<(i64, i64)>(&s).ok()).map(|(to, days)| to + days * DAY_MS),
        };
        let step = self.tidied.last.map_or(2 * DAY_MS, |t| 2 * t.elapsed().as_millis() as i64);
        let to = match last {
            Some(l) if now > l + step => {
                if now > l + step + DAY_MS && !std::mem::replace(&mut self.tidied.warned, true) {
                    eprintln!("The clock is far ahead of the last clean-up, so old data is deleted slowly. Check the clock of this machine");
                }
                l + step
            }
            _ => now,
        };
        // Not written each second.
        if last.is_none_or(|l| (to - l).abs() > 60_000) {
            self.tidied.last = Some(Instant::now());
            store::meta_set(&self.db, "clock", &to.to_string())?;
        }
        Ok(to)
    }

    /// Reviews every incident that is due. Returns how many were reviewed.
    pub fn step(&mut self) -> Result<usize> {
        self.urgent()?;
        let now = now_ms();
        let due: Vec<(i64, String)> = self
            .db
            .prepare_cached("SELECT id,tenant FROM incidents WHERE status='open' AND rescore_at<=?1 ORDER BY ROW_NUMBER() OVER (PARTITION BY tenant ORDER BY score DESC), score DESC LIMIT 20")?
            .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let n = due.len();
        for (id, tenant) in due {
            // One that cannot be reviewed must not hold up the others, nor end the server.
            if let Err(e) = self.review(id, &tenant).and_then(|_| self.follow_up(id, &tenant)) {
                if store::is_busy(&e) {
                    return Err(e);
                }
                eprintln!("incident {id} could not be reviewed: {e:#}");
                let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                audit::record(&tx, &tenant, "system", "incident.review_failed", json!({"incident": id, "why": format!("{e:#}"), "again_in_minutes": REVIEW_AGAIN_MS / 60_000}))?;
                tx.execute("UPDATE incidents SET rescore_at=?2 WHERE id=?1", [id, now_ms() + REVIEW_AGAIN_MS])?;
                tx.commit()?;
            }
            // Someone may be waiting for one, and a model can take minutes for each review.
            self.study()?;
        }
        Ok(n + self.study()?)
    }

    /// What must not wait for a model.
    pub fn urgent(&mut self) -> Result<()> {
        let now = now_ms();
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        policy::expire(&tx, now)?;
        tx.commit()?;
        self.evidence_now(now)
    }

    fn spent(&self, tenant: &str) -> Result<i64> {
        spent(&self.db, tenant)
    }

    /// The review waits until related alerts had time to arrive. By then programs and
    /// connections can be gone, so a serious incident has its machines recorded at once.
    fn evidence_now(&mut self, now: i64) -> Result<()> {
        let enough = self.cfg.policy.auto_evidence_score;
        if enough <= 0 || !self.cfg.dfir.on() {
            return Ok(());
        }
        let hot: Vec<(i64, String, i64)> = self
            .db
            .prepare_cached("SELECT id,tenant,score FROM incidents WHERE status='open' AND score>=?1 AND last_seen>?2 AND id NOT IN (SELECT incident_id FROM orders WHERE verb='collect_evidence') AND id NOT IN (SELECT incident_id FROM lent) ORDER BY score DESC LIMIT 20")?
            .query_map([enough, now - 3_600_000], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, tenant, score) in hot {
            self.record(id, &tenant, score)?;
        }
        Ok(())
    }
    fn record(&mut self, id: i64, tenant: &str, score: i64) -> Result<()> {
        self.each_host(id, |c, cfg, h| respond::ensure_evidence(c, &cfg.policy, tenant, id, h, &format!("The incident scored {score}")))
    }
    fn each_host(&mut self, id: i64, f: impl Fn(&Connection, &Config, &str) -> Result<bool>) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hosts: Vec<String> = tx.prepare_cached("SELECT value FROM incident_entities WHERE incident_id=?1 AND kind='host' ORDER BY linking DESC,value LIMIT 5")?.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for h in hosts {
            f(&tx, &self.cfg, &h)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// What a serious incident sets off by itself. Neither changes anything on a machine.
    fn follow_up(&mut self, id: i64, tenant: &str) -> Result<()> {
        let score: i64 = self.db.query_row("SELECT final_score FROM incidents WHERE id=?1", [id], |r| r.get(0))?;
        let (dfir, evidence, explain) = (self.cfg.dfir.on(), self.cfg.policy.auto_evidence_score, self.cfg.triage.study_score);
        if dfir && evidence > 0 && score >= evidence {
            self.record(id, tenant, score)?;
        }
        if dfir && self.cfg.dfir.examine_score > 0 && score >= self.cfg.dfir.examine_score {
            self.each_host(id, |c, cfg, h| respond::ensure_examined(c, &cfg.policy, tenant, id, h, &format!("The incident scored {score}")))?;
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if explain > 0 && score >= explain && self.model.is_some() {
            study::want(&tx, tenant, id, "policy")?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Does one study that someone asked for. Returns how many were done.
    fn study(&mut self) -> Result<usize> {
        let next: Option<(i64, String, i64, String, i64)> = self.db.prepare_cached("SELECT id,tenant,incident_id,asked_by,ms FROM studies WHERE state='waiting' ORDER BY id LIMIT 1")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional()?;
        let Some((id, tenant, incident, by, tries)) = next else { return Ok(0) };
        // As long as it waits, `ms` counts the attempts. One that ends the server must not come first for ever.
        self.db.execute("UPDATE studies SET ms=ms+1 WHERE id=?1", [id])?;
        let done = if tries >= 3 { Err(anyhow::anyhow!("the server ended each time it tried")) } else { self.one_study(id, &tenant, incident, &by) };
        if let Err(e) = done {
            if store::is_busy(&e) {
                self.db.execute("UPDATE studies SET ms=?2 WHERE id=?1", [id, tries])?;
                return Err(e);
            }
            eprintln!("incident {incident} could not be explained: {e:#}");
            self.db.execute("UPDATE studies SET state='failed',problems=?2,finished=?3 WHERE id=?1", params![id, json!([format!("{e:#}")]).to_string(), now_ms()])?;
        }
        Ok(1)
    }

    /// The model, unless it failed too often.
    fn model(&self, notes: &mut Vec<String>) -> Option<&dyn Analyst> {
        let m = self.model.as_deref()?;
        if self.rest.is_some_and(|t| Instant::now() < t) {
            notes.push("Model skipped: it did not answer several times in a row, so it is left alone for a while".into());
            return None;
        }
        Some(m)
    }
    fn answered(&mut self, ok: bool) {
        self.fails = if ok { 0 } else { self.fails + 1 };
        self.rest = (self.fails >= MODEL_FAILS).then(|| Instant::now() + MODEL_RESTS);
    }

    fn one_study(&mut self, id: i64, tenant: &str, incident: i64, by: &str) -> Result<()> {
        let started = Instant::now();
        let file = study::file(&self.db, &self.parsers, &self.cfg.policy, tenant, incident, &self.cfg.triage)?;
        let last: Option<String> = self.db.query_row("SELECT facts FROM studies WHERE incident_id=?1 AND state='done' ORDER BY id DESC LIMIT 1", [incident], |r| r.get(0)).optional()?;
        let Some(file) = file.filter(|f| by != "policy" || last.as_deref() != Some(&f.hash)) else {
            // Same facts, same answer, no new cost.
            self.db.execute("DELETE FROM studies WHERE id=?1", [id])?;
            return Ok(());
        };
        let mut notes = Vec::new();
        let mut model = self.model(&mut notes);
        if let Some(m) = model {
            if self.spent(tenant)? + study::worst_cost(&self.cfg.triage, m.thinks()) > self.cfg.triage.daily_token_budget {
                notes.push("Model skipped: today's token budget is used up".to_string());
                model = None;
            }
        }
        let asked = model.is_some();
        let o = study::run(&file, model, notes);
        if asked {
            self.answered(o.in_tokens + o.out_tokens > 0);
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        study::save(&tx, tenant, incident, id, &file.hash, &o, started.elapsed().as_millis() as i64)?;
        tx.commit()?;
        Ok(())
    }

    fn review(&mut self, id: i64, tenant: &str) -> Result<()> {
        self.ask_others(id, tenant)?;
        // The timer is set far ahead first. An alert that lands during the review brings it
        // forward again, and after a crash the review is not forgotten.
        let again = now_ms() + REVIEW_AGAIN_MS.max(self.cfg.triage.settle_secs * 1000 + 60_000);
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let score = correlate::score(&tx, id)?;
        tx.execute("UPDATE incidents SET final_score=?2, rescore_at=?3 WHERE id=?1", [id, score, again])?;
        tx.commit()?;
        self.look(id, tenant, score)?;
        // Services answer a few questions a minute. The rest is asked soon, but not for ever.
        let soon = self.unasked.get(&id).filter(|n| **n <= ASK_AGAIN).map(|n| now_ms() + 90_000 * i64::from(*n));
        self.db.execute("UPDATE incidents SET rescore_at=?3 WHERE id=?1 AND rescore_at=?2", params![id, again, soon])?;
        if self.unasked.len() > 10_000 {
            self.unasked.clear();
        }
        Ok(())
    }
    fn look(&mut self, id: i64, tenant: &str, score: i64) -> Result<()> {
        let brief = brief::build(&self.db, &self.parsers, tenant, id, self.cfg.triage.max_brief_tokens)?;
        for (other, why) in &brief.related {
            correlate::relate(&self.db, id, *other, why)?;
        }
        let last: Option<String> = self
            .db
            .query_row("SELECT brief_hash FROM verdicts WHERE incident_id=?1 ORDER BY id DESC LIMIT 1", [id], |r| r.get(0))
            .optional()?;
        if last.as_deref() == Some(&brief.hash) {
            return Ok(()); // Same facts, same answer, no new cost.
        }

        let started = Instant::now();
        let mut notes = Vec::new();
        let mut result: Option<(Verdict, Vec<String>, Answer, String)> = None;
        let mut answered = None;
        if let Some(m) = self.model(&mut notes) {
            let spent = self.spent(tenant)?;
            let worst = brief.est_tokens as i64 + self.cfg.triage.max_output_tokens as i64 + 600 + m.thinks();
            if brief.before.settled(self.cfg.triage.same_before) && brief.highest_level < Level::Critical {
                notes.push(format!("Model skipped: people have closed exactly the same as harmless {} times", brief.before.same_harmless));
            } else if score < self.cfg.triage.min_score {
                notes.push(format!("Model skipped: score {score} is below {}", self.cfg.triage.min_score));
            } else if spent + worst > self.cfg.triage.daily_token_budget {
                notes.push("Model skipped: today's token budget is used up".into());
            } else {
                let name = m.name().to_string();
                let answer = m.analyse(&brief);
                answered = Some(answer.is_ok());
                match answer {
                    Ok(a) if a.useless.is_some() => {
                        notes.push(format!("Model reply rejected after {} tokens: {}", a.out_tokens, a.useless.unwrap_or("")));
                        self.save(tenant, id, &brief, &Verdict { verdict: "needs_human".into(), ..Default::default() }, &notes, &a, "rejected", started)?;
                    }
                    Ok(a) => match validate(&brief, &a.text) {
                        Ok((v, p)) => result = Some((v, p, a, name)),
                        Err(e) => {
                            notes.push(format!("Model reply rejected: {e}"));
                            // Tokens were still spent, so they still count.
                            self.save(tenant, id, &brief, &Verdict { verdict: "needs_human".into(), ..Default::default() },
                                &notes, &a, "rejected", started)?;
                        }
                    },
                    Err(e) => notes.push(format!("Model unavailable: {e}")),
                }
            }
        }
        if let Some(ok) = answered {
            self.answered(ok);
        }
        let (v, mut problems, a, mode) = match result {
            Some(r) => r,
            None => {
                let a = Rules.analyse(&brief)?;
                let (v, p) = validate(&brief, &a.text)?;
                (v, p, a, "rules".into())
            }
        };
        problems.extend(notes);
        self.save(tenant, id, &brief, &v, &problems, &a, &mode, started)
    }

    #[allow(clippy::too_many_arguments)]
    fn save(&mut self, tenant: &str, id: i64, b: &Brief, v: &Verdict, problems: &[String], a: &Answer, mode: &str, started: Instant) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO verdicts(tenant,incident_id,brief_hash,mode,model,verdict,problems,brief,raw_output,in_tokens,out_tokens,ms,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![tenant, id, b.hash, mode, a.model, serde_json::to_string(v)?, serde_json::to_string(problems)?,
                serde_json::to_string(b)?, a.text, a.in_tokens, a.out_tokens, started.elapsed().as_millis() as i64, now_ms()],
        )?;
        audit::record(&tx, tenant, mode, "incident.reviewed",
            json!({"incident": id, "verdict": v.verdict, "brief": b.hash, "tokens": a.in_tokens + a.out_tokens, "problems": problems}))?;
        if mode != "rejected" {
            for r in &v.actions {
                if let Some(e) = &r.entity {
                    policy::request(&tx, &self.cfg.policy, tenant, id, &r.action, e, &format!("Recommended by {mode}"), mode)?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Works until told to stop. Other threads see to what is urgent and to old data, because
    /// a model without a graphics card can need ten minutes for one answer.
    pub fn run(self, stop: Arc<AtomicBool>, pulse: &crate::pipeline::Pulse) -> Result<()> {
        let mut quick = Self::with(self.cfg.clone(), None)?;
        let mut tidy = Self::with(self.cfg.clone(), None)?;
        // An error in one ends the others, too. Otherwise the server would look well without it.
        let part = |what: &str, f: &mut dyn FnMut() -> Result<Duration>| -> Result<()> {
            let r = catch_unwind(AssertUnwindSafe(|| {
                while !stop.load(Ordering::Relaxed) {
                    let until = Instant::now() + f()?;
                    while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100).min(until.saturating_duration_since(Instant::now())));
                    }
                }
                Ok(())
            }));
            let r = r.unwrap_or_else(|_| Err(anyhow::anyhow!("an error in the program"))).with_context(|| what.to_string());
            if let Err(e) = &r {
                // Said at once. The others may still be waiting for a model.
                eprintln!("{e:#}");
                stop.store(true, Ordering::Relaxed);
            }
            r
        };
        let part = &part;
        std::thread::scope(|s| {
            let urgent = s.spawn(move || part("urgent work", &mut || {
                pulse.beat();
                store::patient("urgent work", quick.urgent()).map(|_| Duration::from_secs(1))
            }));
            let tidying = s.spawn(move || part("deleting old data", &mut || {
                Ok(match store::patient("deleting old data", tidy.retire())? {
                    Some(true) => Duration::from_millis(50),
                    Some(false) => Duration::from_secs(600),
                    None => Duration::from_secs(10),
                })
            }));
            let (mut me, mut next_head) = (self, Instant::now());
            let done = part("reviewing incidents", &mut || {
                if Instant::now() >= next_head {
                    // A copy outside the database. Without one, someone who rewrites
                    // the whole audit log could hide it.
                    if let Some((seq, hash)) = audit::head(&me.db)? {
                        println!("audit head: entry {seq} hash {hash}");
                    }
                    next_head = Instant::now() + Duration::from_secs(3600);
                }
                Ok(if store::patient("reviewing incidents", me.step())?.unwrap_or(0) == 0 { Duration::from_secs(1) } else { Duration::ZERO })
            });
            let end = |r: std::thread::Result<Result<()>>| r.unwrap_or_else(|_| Err(anyhow::anyhow!("a part stopped unexpectedly")));
            done.and(end(urgent.join())).and(end(tidying.join()))
        })
    }
}
