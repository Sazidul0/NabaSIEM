//! Rules that the simulator hardly ever gets to break, each with the shortest story that needs it.
use super::*;

const P: u64 = 1000;

pub(in crate::cluster) fn id(n: u8) -> Id {
    Id { key: Key([n; 32]), disk: 0 }
}
fn member(n: u8) -> Member {
    Member { id: id(n), witness: false }
}
fn node(me: u8, of: &[u8], now: u64) -> Core {
    let mut first = Part { n: 1, term: 1, members: of.iter().map(|n| member(*n)).collect(), before: None, len: 0 };
    first.len = first.head().len() as u64;
    let mut c = Core::new(member(me), Kept { term: 1, ..Default::default() }, vec![first], Pos { segment: 1, offset: 0 }, P, 7, 1 << 20, now);
    c.ready = true;
    of.iter().for_each(|n| c.met(id(*n)));
    c
}
fn ask(c: &Core, term: u64, pre: bool) -> Msg {
    Msg::Ask { term, pre, handed: false, last: c.last() }
}
fn says(out: &[Do]) -> Option<bool> {
    out.iter().find_map(|d| if let Do::Send(_, Msg::Say { yes, .. }) = d { Some(*yes) } else { None })
}
/// Node 1 of `of`, elected by node 2. Nothing of its term is confirmed yet.
pub(in crate::cluster) fn leader(of: &[u8]) -> Core {
    let mut c = node(1, of, 0);
    c.tick(3 * P);
    c.hear(id(2), Msg::Say { term: 2, pre: true, yes: true });
    c.hear(id(2), Msg::Say { term: 2, pre: false, yes: true });
    assert!(c.leads());
    c
}
/// Everybody has all that the leader has.
pub(in crate::cluster) fn all_have(c: &mut Core, now: u64) {
    c.clock(now);
    c.written(c.end());
    for i in c.others() {
        let (term, upto) = (c.term(), c.end());
        c.hear(i, Msg::Have { term, parts: c.parts.iter().map(Part::spot).collect(), base: 1, had: upto, echo: now });
        c.hear(i, Msg::Got { term, upto, ready: true, echo: now });
    }
}

#[test]
fn members_change_only_after_something_of_the_own_term_is_confirmed() {
    // Otherwise two changes begun in two terms can each find a majority (the error of 2015 in Raft).
    let mut c = leader(&[1, 2, 3]);
    let more: Vec<Member> = [1, 2, 3, 4].map(member).into();
    c.met(id(4));
    assert!(!c.change(more.clone(), &mut vec![]));
    all_have(&mut c, 3 * P + 1);
    assert!(c.settled() && c.change(more, &mut vec![]));
    // And the next change waits for this one.
    assert!(!c.change([1, 2, 3].map(member).into(), &mut vec![]));
}

#[test]
fn members_come_and_go_one_at_a_time() {
    let mut c = leader(&[1, 2, 3]);
    all_have(&mut c, 3 * P + 1);
    for wrong in [&[1, 2, 3, 4, 5][..], &[1], &[1, 2, 4], &[]] {
        assert!(!c.change(wrong.iter().map(|n| member(*n)).collect(), &mut vec![]), "{wrong:?}");
    }
    assert!(c.change([1, 2].map(member).into(), &mut vec![]));
}

#[test]
fn a_vote_is_on_disk_before_it_is_given_and_is_given_once() {
    let mut c = node(1, &[1, 2, 3], 0);
    c.clock(3 * P);
    let m = ask(&c, 2, false);
    let out = c.hear(id(2), m.clone());
    let saved = out.iter().rposition(|d| matches!(d, Do::Save)).expect("saved");
    let sent = out.iter().position(|d| matches!(d, Do::Send(..))).expect("sent");
    assert!(saved < sent && says(&out) == Some(true));
    // After a restart it still knows whom it voted for.
    let mut c = Core::new(c.me, c.kept.clone(), c.parts.clone(), c.commit, P, 7, 1 << 20, 0);
    c.clock(3 * P);
    assert_eq!(says(&c.hear(id(3), m.clone())), Some(false));
    assert_eq!(says(&c.hear(id(2), m)), Some(true));
}

#[test]
fn a_node_that_threw_its_log_away_remembers_how_far_it_was() {
    let mut c = node(1, &[1, 2, 3], 0);
    let had = c.last();
    c.copied(1);
    c.clock(3 * P);
    let older = Mark { term: 1, pos: Pos { segment: 1, offset: 0 } };
    assert_eq!(says(&c.hear(id(2), Msg::Ask { term: 2, pre: false, handed: false, last: older })), Some(false));
    assert_eq!(says(&c.hear(id(2), Msg::Ask { term: 3, pre: false, handed: false, last: had })), Some(true));
    // Nor does it ask for votes itself.
    assert!(!c.tick(9 * P).iter().any(|d| matches!(d, Do::Send(..))));
}

#[test]
fn a_newer_term_does_not_end_the_promise_to_wait() {
    let mut c = node(1, &[1, 2, 3], 0);
    c.clock(3 * P);
    let sign = Msg::More { term: 1, at: c.end(), part: 1, head: None, commit: c.commit, now: 50, keep: 1, data: Default::default() };
    c.hear(id(2), sign);
    // Node 3 tells of a newer term, then asks for a vote, while node 2 counts on this node.
    c.hear(id(3), Msg::Say { term: 5, pre: true, yes: false });
    let m = ask(&c, 5, false);
    assert_eq!(says(&c.hear(id(3), m.clone())), Some(false));
    c.clock(4 * P);
    let out = c.hear(id(3), m);
    // It knew the term already, so that the vote is the only thing to save.
    assert!(says(&out) == Some(true) && matches!(out[0], Do::Save));
}

#[test]
fn a_leader_is_never_told_the_time_of_another() {
    let mut c = node(1, &[1, 2, 3], 0);
    let sign = |c: &Core, term, now| Msg::More { term, at: c.end(), part: 1, head: None, commit: c.commit, now, keep: 1, data: Default::default() };
    let m = sign(&c, 1, 900_000);
    c.hear(id(2), m);
    c.tick(3 * P);
    c.hear(id(2), Msg::Say { term: 2, pre: true, yes: true });
    assert_eq!(c.term(), 2);
    // Node 3 wins the same term. Its machine was started a moment ago.
    let m = sign(&c, 2, 40);
    let out = c.hear(id(3), m);
    assert!(out.iter().any(|d| matches!(d, Do::Send(_, Msg::Got { echo: 40, .. }))), "{out:?}");
    // And a leader does not believe a time that has not come yet.
    let mut l = leader(&[1, 2, 3]);
    all_have(&mut l, 3 * P + 1);
    let (term, upto) = (l.term(), l.end());
    for i in [2, 3] {
        l.hear(id(i), Msg::Got { term, upto, ready: true, echo: u64::MAX });
    }
    assert!(l.in_office().unwrap() <= 4 * P);
}

#[test]
fn a_leader_with_only_the_newest_part_still_finds_where_others_go_on() {
    let mut l = leader(&[1, 2, 3]);
    let old: Vec<Spot> = l.parts.iter().map(Part::spot).collect();
    all_have(&mut l, 3 * P + 1);
    // It forgets everything before its own term.
    let first = l.parts.last().unwrap().n;
    assert!(!l.prune(first, false).is_empty() && l.parts.len() == 1);
    let have = |parts: Vec<Spot>| Msg::Have { term: 2, had: Pos { segment: parts[0].n, offset: parts[0].len }, parts, base: 1, echo: 0 };
    let (whole, short) = (vec![old[0]], vec![Spot { len: old[0].len - 1, ..old[0] }]);
    l.peers.values_mut().for_each(|p| p.matched = Pos::default());
    assert!(l.hear(id(2), have(whole)).is_empty() && l.peers[&id(2)].sent == Some(Pos { segment: first, offset: 0 }));
    // And whoever lacks only one byte of what is gone needs a copy.
    assert!(l.hear(id(3), have(short)).iter().any(|d| matches!(d, Do::Send(_, Msg::Copy { .. }))));
}

#[test]
fn whoever_has_everything_can_take_over_after_its_line_broke() {
    // A witness that leads writes nothing. So nobody ever lacks something and says so.
    let mut l = leader(&[1, 2, 3]);
    all_have(&mut l, 3 * P + 1);
    l.gone(id(2));
    l.peers.clear();
    l.met(id(2));
    let (term, upto, now) = (l.term(), l.end(), 3 * P + 1);
    l.hear(id(2), Msg::Got { term, upto, ready: true, echo: now });
    let mut out = vec![];
    assert!(l.hand_over(&mut out) && out.iter().any(|d| matches!(d, Do::Send(to, Msg::Lead { .. }) if *to == id(2))));
}

#[test]
fn nothing_is_forgotten_before_something_newer_is_on_the_own_disk() {
    let mut l = leader(&[1, 2, 3]);
    let mut c = node(2, &[1, 2, 3], 0);
    let (first, new) = (l.parts[0].clone(), l.parts[1].clone());
    let (term, end) = (l.term(), l.end());
    // The others have the new part already, so that it is confirmed.
    c.hear(id(1), Msg::More { term, at: Pos { segment: new.n, offset: 0 }, part: new.term, head: Some(new.clone()), commit: end, now: 1, keep: new.n, data: Arc::new(new.head()) });
    assert!(c.commit.segment == new.n && c.durable().segment == first.n);
    assert!(c.prune(u64::MAX, false).is_empty());
    c.written(end);
    assert_eq!(c.prune(u64::MAX, false), [first.n]);
    l.written(end);
}

#[test]
fn a_node_with_half_a_copy_votes_and_does_not_lead() {
    let mut c = node(1, &[1, 2, 3], 0);
    c.lame = true;
    let asks = |out: Vec<Do>| out.iter().any(|d| matches!(d, Do::Send(_, Msg::Ask { .. })));
    assert!(!asks(c.tick(9 * P)));
    let m = ask(&c, 2, false);
    assert_eq!(says(&c.hear(id(2), m)), Some(true));
    c.lame = false;
    assert!(asks(c.tick(99 * P)));
}

#[test]
fn an_older_part_is_not_confirmed_by_counting() {
    // Figure 8 of the Raft paper: a majority has it, and still another leader can replace it.
    let mut c = leader(&[1, 2, 3]);
    let (old, new) = (c.parts[0].end(), c.end());
    c.written(new);
    let got = |c: &mut Core, upto| c.hear(id(2), Msg::Got { term: 2, upto, ready: true, echo: 0 });
    got(&mut c, old);
    assert_eq!(c.commit, Pos { segment: 1, offset: 0 });
    got(&mut c, new);
    assert_eq!(c.commit, new);
}

#[test]
fn a_node_confirms_only_what_the_leader_has_seen_to_fit() {
    let mut c = node(1, &[1, 2, 3], 0);
    let fits = c.end();
    // It has more than that, from a leader that is gone.
    let old = Msg::More { term: 1, at: fits, part: 1, head: None, commit: c.commit, now: 1, keep: 1, data: Arc::new(vec![7; 100]) };
    c.hear(id(2), old);
    c.written(c.end());
    c.clock(3 * P);
    let sign = Msg::More { term: 2, at: fits, part: 1, head: None, commit: Pos { offset: fits.offset + 100, ..fits }, now: 1, keep: 1, data: Default::default() };
    let out = c.hear(id(3), sign);
    assert!(out.iter().any(|d| matches!(d, Do::Send(_, Msg::Got { upto, .. }) if *upto == fits)), "{out:?}");
    assert_eq!(c.commit, fits);
}
