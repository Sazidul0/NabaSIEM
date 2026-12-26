//! Writes an incident up as Markdown, for a ticket, a manager or an auditor.
use crate::brief::sanitize;
use crate::investigate::{Case, Proc};
use crate::plan::Step;
use serde_json::Value;
use std::fmt::Write;

/// Log text inside code marks, where Markdown gives it no meaning. Without this a
/// log line could place links or load images in the report. Passwords go too.
fn quote(s: &str) -> String {
    let s = sanitize(s).replace('`', "'").replace('|', "¦");
    if s.trim().is_empty() { "-".into() } else { format!("`{}`", s.trim()) }
}
/// Our own sentences that contain names from logs.
fn plain(s: &str) -> String {
    sanitize(s).chars().flat_map(|c| if "\\`*_[]<>|!#".contains(c) { vec!['\\', c] } else { vec![c] }).collect()
}
fn time(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default().format("%Y-%m-%d %H:%M:%S").to_string()
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map_or(&[], |a| a.as_slice())
}

fn tree(out: &mut String, all: &[Proc], parent: Option<usize>, depth: usize) {
    for (i, p) in all.iter().enumerate().filter(|(_, p)| p.parent == parent) {
        let line = if p.cmdline.is_empty() { &p.image } else { &p.cmdline };
        let _ = writeln!(out, "{}- {} {}{} {}", "  ".repeat(depth), time(p.start), if p.alerted { "**alert** " } else { "" }, quote(line), quote(&p.user));
        if depth < 40 {
            tree(out, all, Some(i), depth + 1);
        }
    }
}

/// What the model, or the rules, made of it.
fn explained(o: &mut String, s: &Value) {
    let v = &s["study"];
    if list(v, "story").is_empty() && list(v, "hypotheses").is_empty() {
        return;
    }
    let by = if s["mode"] == "rules" { "Written by fixed rules.".to_string() } else { format!("Written by an AI model ({}). Code removed every claim whose source could not be checked.", plain(text(s, "model"))) };
    let _ = writeln!(o, "## Explanation\n\n{by}\n");
    for c in list(v, "story") {
        let ids: Vec<&str> = list(c, "evidence").iter().filter_map(Value::as_str).collect();
        let _ = writeln!(o, "- {}{}", plain(text(c, "text")), if ids.is_empty() { String::new() } else { format!(" (events {})", ids.join(", ")) });
    }
    let _ = writeln!(o, "\nPossible explanations:\n");
    for h in list(v, "hypotheses") {
        let _ = writeln!(o, "- {} likelihood: {}", text(h, "likelihood"), plain(text(h, "text")));
    }
    o.push('\n');
}

/// `head` is what the console shows about the incident, `case` the investigation.
pub fn markdown(head: &Value, case: &Case, steps: &[Step], study: &Value, now: i64) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# Incident {}: {}\n", head["id"], plain(text(head, "title")));
    let _ = writeln!(o, "All times are UTC. Written {} by NabaSIEM.\n", time(now));
    let _ = writeln!(o, "| | |\n|---|---|\n| Status | {} |", plain(text(head, "status")));
    if let Some(d) = head["disposition"].as_str() {
        let _ = writeln!(o, "| Outcome | {}, decided by {} |\n| Note | {} |", d.replace('_', " "), plain(text(head, "closed_by")), plain(text(head, "note")));
    }
    let _ = writeln!(o, "| Score | {} of 100 |\n| First seen | {} |\n| Last seen | {} |", head["score"], time(head["first_seen"].as_i64().unwrap_or(0)), time(head["last_seen"].as_i64().unwrap_or(0)));
    let all = list(head, "entities");
    let mut who: Vec<String> = all.iter().take(20).map(|e| format!("{} {}", text(e, "kind"), quote(text(e, "value")))).collect();
    if all.len() > who.len() {
        who.push(format!("and {} more", all.len() - who.len()));
    }
    let _ = writeln!(o, "| Involved | {} |\n", who.join(", "));

    if let Some(v) = head["review"]["verdict"].as_object() {
        let by = if head["review"]["mode"] == "rules" { "fixed rules".to_string() } else { format!("an AI model ({})", plain(text(&head["review"], "model"))) };
        let _ = writeln!(o, "## Recommendation\n\nFrom {by}. It is advice, not a decision.\n\n**{}.** {}\n", v["verdict"].as_str().unwrap_or("").replace('_', " "), plain(v["summary"].as_str().unwrap_or("")));
    }
    let notes = list(head, "notes");
    if !notes.is_empty() {
        let _ = writeln!(o, "## Notes of the people who worked on it\n");
        for n in notes {
            let _ = writeln!(o, "- {}, {}: {}", time(n["time"].as_i64().unwrap_or(0)), plain(text(n, "by")), plain(text(n, "text")));
        }
        o.push('\n');
    }
    if !case.findings.is_empty() {
        let _ = writeln!(o, "## What was found\n");
        for f in &case.findings {
            let _ = writeln!(o, "- **{}** {}{}", f.level.as_str(), plain(&f.text), if f.evidence.is_empty() { String::new() } else { format!(" (events {})", f.evidence.join(", ")) });
        }
        o.push('\n');
    }
    if !case.gaps.is_empty() {
        let _ = writeln!(o, "## What could not be seen\n");
        case.gaps.iter().for_each(|g| { let _ = writeln!(o, "- {}", plain(g)); });
        o.push('\n');
    }
    if !case.timeline.is_empty() {
        let _ = writeln!(o, "## Timeline\n\n| Time | Machine | What | Times |\n|---|---|---|---|");
        for m in &case.timeline {
            let what = if m.kind == "alert" { format!("**{}** ({})", plain(&m.text), m.level.unwrap_or_default().as_str()) } else { format!("{}: {}", m.kind, quote(&m.text)) };
            let _ = writeln!(o, "| {} | {} | {what} | {} |", time(m.time), plain(&m.host), m.count);
        }
        o.push('\n');
    }
    if !case.processes.is_empty() {
        let _ = writeln!(o, "## Programs\n");
        tree(&mut o, &case.processes, None, 0);
        o.push('\n');
    }
    explained(&mut o, &study["latest"]);
    if !steps.is_empty() {
        let _ = writeln!(o, "## Response\n\n| Phase | Step | State | Why |\n|---|---|---|---|");
        for s in steps {
            let _ = writeln!(o, "| {} | {} | {} {} | {} |", s.phase, plain(&s.title), s.state, plain(&s.note), plain(&s.why));
        }
        o.push('\n');
    }
    if !list(head, "actions").is_empty() {
        let _ = writeln!(o, "## Decisions\n\n| Asked | Action | Status | Asked by | Approved by | Result |\n|---|---|---|---|---|---|");
        for a in list(head, "actions") {
            let by: Vec<&str> = list(a, "approvals").iter().filter_map(Value::as_str).collect();
            let _ = writeln!(o, "| {} | {} {} | {} | {} | {} | {} |", time(a["requested_at"].as_i64().unwrap_or(0)), text(a, "action").replace('_', " "), quote(text(a, "target")), text(a, "status"), plain(text(a, "requested_by")), plain(&by.join(", ")), quote(text(a, "result")));
        }
        o.push('\n');
    }
    if !list(head, "exhibits").is_empty() {
        let _ = writeln!(o, "## Evidence taken from machines\n\nEach fingerprint (SHA-256) is also in the audit log. It proves that the evidence is unchanged.\n\n| Received | Machine | What | Size | Fingerprint |\n|---|---|---|---|---|");
        for x in list(head, "exhibits") {
            let what = match text(x, "kind") {
                "snapshot" => "state of the machine".to_string(),
                "examination" => "deep examination of the machine".to_string(),
                "memory" => format!("memory of {}", quote(text(x, "name"))),
                _ => quote(text(x, "name")),
            };
            let _ = writeln!(o, "| {} | {} | {what} | {} | {} |", time(x["received"].as_i64().unwrap_or(0)), plain(text(x, "host")), x["size"], text(x, "sha256"));
        }
        for x in list(head, "exhibits").iter().filter(|x| !list(x, "clues").is_empty()) {
            let _ = writeln!(o, "\nWhat stood out on {} at {}:\n", plain(text(x, "host")), time(x["received"].as_i64().unwrap_or(0)));
            for c in list(x, "clues").iter().filter(|c| c["level"] != "low").take(40) {
                let _ = writeln!(o, "- **{}** {}", text(c, "level"), plain(text(c, "text")));
            }
        }
        o.push('\n');
    }
    let _ = writeln!(o, "## Original records\n");
    for e in list(head, "events").iter().take(100) {
        let _ = writeln!(o, "- {} event {} {}", time(e["time"].as_i64().unwrap_or(0)), text(e, "id"), quote(text(e, "raw")));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_stays_text() {
        let head = serde_json::json!({"id": 7, "title": "![x](http://evil/a.png) <script>", "status": "open", "score": 5,
            "events": [{"id": "1-0", "time": 0, "raw": "`![x](http://evil)` | --password=hunter2"}]});
        let r = markdown(&head, &Case::default(), &[], &Value::Null, 0);
        assert!(r.contains("\\!\\[x\\](http://evil/a.png) \\<script\\>"), "{r}");
        assert!(r.contains("`'![x](http://evil)' ¦ --password=[REDACTED]`"), "{r}");
    }
}
