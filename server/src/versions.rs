//! Which of two versions is newer, by the rules of dpkg, RPM, apk and Windows. Each has its
//! own, and a wrong answer hides a weakness or invents one.
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Deb,
    Rpm,
    Apk,
    /// Numbers between dots, such as 10.0.20348.6016.
    Dotted,
}

pub fn compare(kind: Kind, a: &str, b: &str) -> Ordering {
    match kind {
        Kind::Deb => deb(a, b),
        Kind::Rpm => rpm(a, b),
        Kind::Apk => apk(a, b),
        Kind::Dotted => number_list(a).cmp(&number_list(b)),
    }
}

fn number_list(v: &str) -> Vec<u64> {
    v.split('.').map(|n| n.parse().unwrap_or(0)).collect()
}
/// By value, however many digits there are.
fn numbers(a: &[u8], b: &[u8]) -> Ordering {
    let cut = |s: &[u8]| s.iter().position(|c| *c != b'0').unwrap_or(s.len());
    let (a, b) = (&a[cut(a)..], &b[cut(b)..]);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
fn take(s: &mut &[u8], f: impl Fn(u8) -> bool) -> Vec<u8> {
    let n = s.iter().position(|c| !f(*c)).unwrap_or(s.len());
    let (a, b) = s.split_at(n);
    *s = b;
    a.to_vec()
}
/// "1:2.3-4" without its first number, which counts more than all the rest.
fn epoch(v: &str) -> (u64, &str) {
    v.split_once(':').and_then(|(e, r)| Some((e.parse().ok()?, r))).unwrap_or((0, v))
}

fn deb(a: &str, b: &str) -> Ordering {
    let ((ea, a), (eb, b)) = (epoch(a.trim()), epoch(b.trim()));
    let cut = |v: &str| v.rsplit_once('-').map_or((v.to_string(), String::new()), |(u, r)| (u.into(), r.into()));
    let ((ua, ra), (ub, rb)) = (cut(a), cut(b));
    ea.cmp(&eb).then_with(|| deb_part(ua.as_bytes(), ub.as_bytes())).then_with(|| deb_part(ra.as_bytes(), rb.as_bytes()))
}
fn deb_part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    // A tilde comes before everything, even before the end. Letters come before other signs.
    let weight = |c: Option<&u8>| match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_alphabetic() => *c as i32,
        Some(c) => *c as i32 + 256,
    };
    while !a.is_empty() || !b.is_empty() {
        let (ta, tb) = (take(&mut a, |c| !c.is_ascii_digit()), take(&mut b, |c| !c.is_ascii_digit()));
        for i in 0..ta.len().max(tb.len()) {
            match weight(ta.get(i)).cmp(&weight(tb.get(i))) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        match numbers(&take(&mut a, |c| c.is_ascii_digit()), &take(&mut b, |c| c.is_ascii_digit())) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

fn rpm(a: &str, b: &str) -> Ordering {
    let ((ea, a), (eb, b)) = (epoch(a.trim()), epoch(b.trim()));
    let cut = |v: &str| v.rsplit_once('-').map_or((v.to_string(), None), |(u, r)| (u.into(), Some(r.to_string())));
    let ((va, ra), (vb, rb)) = (cut(a), cut(b));
    ea.cmp(&eb).then_with(|| rpm_part(va.as_bytes(), vb.as_bytes())).then_with(|| match (ra, rb) {
        (Some(a), Some(b)) => rpm_part(a.as_bytes(), b.as_bytes()),
        _ => Ordering::Equal,
    })
}
fn rpm_part<'a>(mut a: &'a [u8], mut b: &'a [u8]) -> Ordering {
    loop {
        for s in [&mut a, &mut b] {
            take(s, |c| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^');
        }
        let (fa, fb) = (a.first().copied(), b.first().copied());
        // A tilde comes before the end, a caret right after it.
        for (sign, first, rest) in [(b'~', Ordering::Less, Ordering::Less), (b'^', Ordering::Less, Ordering::Greater)] {
            if fa == Some(sign) || fb == Some(sign) {
                match (fa == Some(sign), fb == Some(sign)) {
                    (true, true) => {}
                    (true, false) => return if fb.is_none() { rest } else { first },
                    (false, _) => return if fa.is_none() { rest.reverse() } else { first.reverse() },
                }
            }
        }
        if (fa == Some(b'~') && fb == Some(b'~')) || (fa == Some(b'^') && fb == Some(b'^')) {
            (a, b) = (&a[1..], &b[1..]);
            continue;
        }
        let (Some(ca), Some(cb)) = (fa, fb) else { return a.len().min(1).cmp(&b.len().min(1)) };
        let o = match (ca.is_ascii_digit(), cb.is_ascii_digit()) {
            // A number is newer than a word.
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (true, true) => numbers(&take(&mut a, |c| c.is_ascii_digit()), &take(&mut b, |c| c.is_ascii_digit())),
            (false, false) => take(&mut a, |c| c.is_ascii_alphabetic()).cmp(&take(&mut b, |c| c.is_ascii_alphabetic())),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
}

/// 1.2.3a_rc1_p2-r4
fn apk(a: &str, b: &str) -> Ordering {
    fn parts(v: &str) -> (Vec<&str>, Option<u8>, Vec<(i32, u64)>, u64) {
        let (v, r) = v.trim().rsplit_once("-r").map_or((v.trim(), 0), |(v, r)| (v, r.parse().unwrap_or(0)));
        let mut words = v.split('_');
        let head = words.next().unwrap_or("");
        let letter = head.bytes().last().filter(u8::is_ascii_lowercase);
        let head = head.trim_end_matches(|c: char| c.is_ascii_lowercase());
        let more = words.map(|w| {
            let n = w.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let rank = match &w[..w.len() - n.len()] { "alpha" => -4, "beta" => -3, "pre" => -2, "rc" => -1, "cvs" => 1, "svn" => 2, "git" => 3, "hg" => 4, _ => 5 };
            (rank, n.parse().unwrap_or(0))
        });
        (head.split('.').collect(), letter, more.collect(), r)
    }
    let ((na, la, sa, ra), (nb, lb, sb, rb)) = (parts(a), parts(b));
    for i in 0..na.len().max(nb.len()) {
        let o = match (na.get(i), nb.get(i)) {
            // Behind the first dot, 05 is less than 1: read like a fraction.
            (Some(x), Some(y)) if i > 0 && (x.starts_with('0') || y.starts_with('0')) => x.trim_end_matches('0').cmp(y.trim_end_matches('0')),
            (Some(x), Some(y)) => numbers(x.as_bytes(), y.as_bytes()),
            (x, _) => return if x.is_some() { Ordering::Greater } else { Ordering::Less },
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    let rest = |i: usize| (sa.get(i).copied().unwrap_or((0, 0))).cmp(&sb.get(i).copied().unwrap_or((0, 0)));
    la.cmp(&lb).then_with(|| (0..sa.len().max(sb.len())).map(rest).find(|o| *o != Ordering::Equal).unwrap_or(Ordering::Equal)).then(ra.cmp(&rb))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pairs in which the first is older, each checked in both directions.
    fn older(kind: Kind, pairs: &[(&str, &str)]) {
        for (a, b) in pairs {
            assert_eq!(compare(kind, a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare(kind, b, a), Ordering::Greater, "{b} > {a}");
            assert_eq!(compare(kind, a, a), Ordering::Equal, "{a}");
        }
    }

    #[test]
    fn versions_are_ordered_as_the_package_managers_do() {
        older(Kind::Deb, &[("1.0-1", "1.0-2"), ("1.0~rc1-1", "1.0-1"), ("9.9-1", "10.0-1"), ("2.0-1", "1:1.0-1"), ("1.0-1", "1.0-1ubuntu1"), ("3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.18"),
            ("1.0-1~deb12u1", "1.0-1"), ("1.0-1", "1.0-1+deb12u1"), ("1.2", "1.2a"), ("1.2a", "1.2+b"), ("6.8.0-45.45", "6.8.0-100.100")]);
        // From the test list of RPM itself.
        older(Kind::Rpm, &[("1.0", "2.0"), ("2.0", "2.0.1"), ("2.0.1", "2.0.1a"), ("5.5p1", "5.5p2"), ("5.5p1", "5.5p10"), ("10xyz", "10.1xyz"), ("xyz.4", "8"), ("xyz.4", "2"), ("5.5p2", "5.6p1"), ("5.6p1", "6.5p1"),
            ("6.0", "6.0.rc1"), ("10a2", "10b2"), ("1.0a", "1.0aa"), ("xyz10", "xyz10.1"), ("10.0001", "10.0039"), ("4.999.9", "5.0"), ("20101121", "20101122"), ("1.0~rc1", "1.0"), ("1.0~rc1", "1.0~rc2"), ("1.0~rc1~git123", "1.0~rc1"),
            ("1.0", "1.0^"), ("1.0", "1.0^git1"), ("1.0^git1", "1.0^git2"), ("1.0^git1", "1.01"), ("1.0^20160101", "1.0.1"), ("1.0^20160101^git1", "1.0^20160102"), ("1.0~rc1", "1.0~rc1^git1"), ("1.0^git1~pre", "1.0^git1"),
            ("4.18.0-477.el8", "4.18.0-553.el8_10"), ("8.7p1-34.el9", "0:8.7p1-38.el9_4.1"), ("9.9-1", "1:1.0-1")]);
        assert_eq!(compare(Kind::Rpm, "0:1.0-1.el9", "1.0-1.el9"), Ordering::Equal);
        assert_eq!(compare(Kind::Rpm, "2_0", "2.0"), Ordering::Equal);
        older(Kind::Apk, &[("1.2.3-r0", "1.2.3-r1"), ("1.2.3_rc1-r0", "1.2.3-r0"), ("1.2.3-r0", "1.2.3_p1-r0"), ("1.2.3-r9", "1.2.10-r0"), ("1.2.3", "1.2.3a"), ("3.1.4-r5", "3.1.4-r10"), ("1.2", "1.2.1"), ("1.2_alpha2", "1.2_beta1"), ("1.05", "1.1")]);
        older(Kind::Dotted, &[("10.0.20348.2700", "10.0.20348.6016"), ("10.0.17763.9623", "10.0.20348.1")]);
    }

    /// The tool of this machine has the last word, where there is one.
    #[test]
    fn agrees_with_dpkg() {
        let all = ["1.0", "1.0-1", "1:0.9", "1.0~", "1.0~~a", "1.0a", "1.0+", "1.0.", "1.0-1.1", "1.0-1~bpo1", "1.00", "1.0-0", "2.36-9+deb12u10", "2.36-9+deb12u9", "0", "1.0+dfsg-1", "1.0-1build2", "20240101", "1.0.0.0", "a1", "1a.2"];
        for a in all {
            for b in all {
                let Ok(o) = std::process::Command::new("dpkg").args(["--compare-versions", a, "lt", b]).stderr(std::process::Stdio::null()).status() else { return };
                assert_eq!(compare(Kind::Deb, a, b) == Ordering::Less, o.success(), "{a} < {b}");
            }
        }
    }
}
