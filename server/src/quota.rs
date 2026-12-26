//! How much one sender may hand in per day. Without a limit, one stolen token or one
//! broken program could fill the disk, and then nobody's events would be taken in.
use std::collections::HashMap;
use std::sync::Mutex;

const DAY_MS: i64 = 86_400_000;
/// Syslog senders have no names, only addresses, and those can be made up.
const MAX_TRACKED: usize = 10_000;

/// Stands for all that came after those.
pub const OTHERS: &str = "all other senders";

/// Tenant and sender.
type Who = (String, String);

#[derive(Default)]
struct Today {
    day: i64,
    sent: HashMap<Who, u64>,
    /// Reached the limit, and nobody was told yet.
    news: Vec<Who>,
    /// When each sender last handed something in, since somebody asked.
    heard: HashMap<Who, i64>,
}

pub struct Quota {
    most: u64,
    today: Mutex<Today>,
}

impl Quota {
    /// 0 = no limit.
    pub fn new(gb_per_day: u64) -> Self {
        Self { most: gb_per_day.saturating_mul(1 << 30), today: Default::default() }
    }

    fn with<T>(&self, tenant: &str, name: &str, now: i64, f: impl FnOnce(&mut Today, Who) -> T) -> T {
        let mut t = self.today.lock().unwrap_or_else(|p| p.into_inner());
        if t.day != now.div_euclid(DAY_MS) {
            *t = Today { day: now.div_euclid(DAY_MS), news: std::mem::take(&mut t.news), heard: std::mem::take(&mut t.heard), ..Default::default() };
        }
        let mut who = (tenant.to_string(), name.to_string());
        if t.sent.len() >= MAX_TRACKED && !t.sent.contains_key(&who) {
            who.1 = OTHERS.into();
        }
        f(&mut t, who)
    }

    /// Whether this sender may hand in more today.
    pub fn left(&self, tenant: &str, name: &str, now: i64) -> bool {
        self.most == 0 || self.with(tenant, name, now, |t, who| t.sent.get(&who).is_none_or(|n| *n < self.most))
    }

    /// Counts what was taken in.
    pub fn add(&self, tenant: &str, name: &str, bytes: usize, now: i64) {
        self.with(tenant, name, now, |t, who| {
            t.heard.insert(who.clone(), now);
            let n = t.sent.entry(who.clone()).or_default();
            let before = *n;
            *n = n.saturating_add(bytes as u64);
            if self.most > 0 && before < self.most && *n >= self.most {
                t.news.push(who);
            }
        });
    }

    /// Who handed something in since the last call, and when.
    pub fn heard(&self) -> HashMap<Who, i64> {
        std::mem::take(&mut self.today.lock().unwrap_or_else(|p| p.into_inner()).heard)
    }

    /// Who reached the limit since the last call.
    pub fn news(&self) -> Vec<Who> {
        std::mem::take(&mut self.today.lock().unwrap_or_else(|p| p.into_inner()).news)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_sender_reaches_its_limit_and_the_others_do_not() {
        let (q, gb) = (Quota::new(1), 1 << 30);
        q.add("t", "a", gb - 1, 0);
        assert!(q.left("t", "a", 0) && q.news().is_empty(), "below the limit");
        q.add("t", "a", 1, 5);
        assert!(!q.left("t", "a", 5) && q.left("t", "b", 5) && q.left("u", "a", 5));
        q.add("t", "a", gb, 6);
        assert_eq!((q.news(), q.news()), (vec![("t".into(), "a".into())], vec![]), "said once");
        assert!(q.left("t", "a", DAY_MS), "a new day");
        q.add("t", "b", usize::MAX, DAY_MS);
        q.add("t", "b", usize::MAX, DAY_MS);
        assert!(!q.left("t", "b", DAY_MS));
        let free = Quota::new(0);
        free.add("t", "a", usize::MAX, 0);
        assert!(free.left("t", "a", 0) && free.news().is_empty());
    }

    #[test]
    fn made_up_senders_share_one_limit_and_no_endless_memory() {
        let q = Quota::new(1);
        (0..MAX_TRACKED * 3).for_each(|i| q.add("t", &i.to_string(), 1 << 20, 0));
        assert_eq!(q.today.lock().unwrap().sent.len(), MAX_TRACKED + 1);
        assert!(!q.left("t", "new", 0) && q.left("t", "1", 0));
    }
}
