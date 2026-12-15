//! `pit due`, `pit rotate`, `pit ls SCOPE NAME` and the rotation and inventory
//! flags of `pit edit` (ADR-0004, ADR-0005). Prints names, dates and
//! fingerprints only.

use serde_json::{json, Value};

use super::{call, confirm, parse_duration, push, scope_name, tty, EditArgs, PushArgs};
use crate::error::{invalid, Result};
use crate::{protocol, ui};

const DAY: i64 = 86400;

/// A rotation period: `90d`, `12h`…, or `off`.
pub(super) fn period(s: &str) -> Result<u64> {
    match s.trim() {
        "off" | "none" | "never" => Ok(0),
        d => parse_duration(d),
    }
}

fn days(secs: u64) -> String {
    if secs.is_multiple_of(DAY as u64) {
        format!("{}d", secs / DAY as u64)
    } else {
        ui::dur(secs)
    }
}

/// "in 5d", "today", "3d ago".
fn rel(in_secs: i64) -> String {
    let d = in_secs.abs() / DAY;
    match (in_secs > 0, d) {
        (true, 0) => "within a day".into(),
        (true, d) => format!("in {d}d"),
        (false, 0) => "today".into(),
        (false, d) => format!("{d}d ago"),
    }
}

/// The request fields for the rotation and inventory flags that were given.
pub(super) fn edit_args(a: &EditArgs) -> Result<Vec<(&'static str, Value)>> {
    let mut out = vec![];
    if let Some(r) = &a.rotate_every {
        out.push(("rotate_every_secs", json!(period(r)?)));
    }
    if let Some(v) = &a.owner {
        out.push(("owner", json!(v)));
    }
    if let Some(v) = &a.used_by {
        out.push(("used_by", json!(v)));
    }
    if let Some(v) = &a.url {
        out.push(("url", json!(v)));
    }
    if let Some(v) = &a.expires {
        out.push(("expires", json!(v)));
    }
    Ok(out)
}

/// After an edit: when the secret is next due, so the person sees the date it worked out.
pub(super) fn edit_summary(scope: &str, name: &str) -> Result<()> {
    let r = call("secret.info", json!({"scope": scope, "name": name}))?;
    if let Some(line) = rotation_line(&r) {
        ui::note(&format!("rotation: {line}"));
    }
    if let Some(line) = expires_line(&r) {
        ui::note(&format!("expires: {line}"));
    }
    Ok(())
}

pub(super) fn edit_connection(a: &EditArgs) -> Result<()> {
    let name = a.connection.as_deref().unwrap_or("");
    let other = a.rotate_command.is_some()
        || a.owner.is_some()
        || a.used_by.is_some()
        || a.url.is_some()
        || a.expires.is_some()
        || a.rename.is_some()
        || a.protection.is_some()
        || a.tags.is_some()
        || a.description.is_some();
    if other {
        return invalid(
            "a connection takes --rotate-every only; to replace its token, run `pit connect` again",
        );
    }
    let every = a.rotate_every.as_deref().ok_or_else(|| {
        crate::error::Error::Invalid(format!(
            "nothing to change: give --rotate-every, e.g. `pit edit --connection {name} --rotate-every 90d`"
        ))
    })?;
    let r = call(
        "conn.edit",
        json!({"name": name, "rotate_every_secs": period(every)?}),
    )?;
    match (r["rotate_every_secs"].as_u64(), r["rotate_due"].as_str()) {
        (Some(e), Some(d)) => ui::ok(&format!(
            "{name}: replace the token every {}, next by {d}",
            days(e)
        )),
        _ => ui::ok(&format!("{name}: no rotation reminder")),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pit due, and the one line status, doctor and needs show

pub(super) fn due_text(v: &Value) -> Option<String> {
    let o = v["overdue"].as_u64().unwrap_or(0);
    let n = v["soon"].as_u64().unwrap_or(0);
    if o + n == 0 {
        return None;
    }
    let list = |k: &str| -> Vec<&str> {
        v[k].as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default()
    };
    let kinds = list("kinds");
    let noun = |k: u64| match (kinds.as_slice(), k) {
        (["secret"], 1) => "secret",
        (["secret"], _) => "secrets",
        (["connection"], 1) => "token",
        (["connection"], _) => "tokens",
        (_, 1) => "item",
        _ => "items",
    };
    let what = list("what");
    let (late, soon) = match what.as_slice() {
        ["rotate"] => ("overdue for rotation", "due for rotation within 14 days"),
        ["expires"] => ("past expiry", "expiring within 14 days"),
        _ => (
            "overdue for rotation or past expiry",
            "due for rotation or expiring within 14 days",
        ),
    };
    Some(match (o, n) {
        (o, 0) => format!("{o} {} {late} — `pit due`", noun(o)),
        (0, n) => format!("{n} {} {soon} — `pit due`", noun(n)),
        (o, n) => format!(
            "{o} {} overdue and {n} more due within 14 days (rotation or expiry) — `pit due`",
            noun(o)
        ),
    })
}

/// Print the one-line summary, if anything is due. Returns whether it printed.
pub(super) fn due_line(v: &Value) -> bool {
    let Some(t) = due_text(v) else { return false };
    if v["overdue"].as_u64().unwrap_or(0) > 0 {
        ui::warn(&t);
    } else {
        ui::note(&t);
    }
    true
}

pub(super) fn due_summary() {
    if let Ok(r) = protocol::call("cli", "status", json!({}), None) {
        due_line(&r["due"]);
    }
}

pub(super) fn due(within: &str) -> Result<()> {
    let secs = parse_duration(within)?;
    let r = call("due", json!({"within_secs": secs}))?;
    let items = r["items"].as_array().cloned().unwrap_or_default();
    let horizon = days(secs);
    if items.is_empty() {
        ui::ok(&format!(
            "nothing is due for rotation or expiry in the next {horizon}"
        ));
        return Ok(());
    }
    let (late, soon): (Vec<&Value>, Vec<&Value>) =
        items.iter().partition(|e| e["overdue"] == json!(true));
    for (title, group) in [
        ("overdue".to_string(), late),
        (format!("due within {horizon}"), soon),
    ] {
        if group.is_empty() {
            continue;
        }
        ui::title(&title);
        for e in group {
            let name = e["name"].as_str().unwrap_or("");
            let place = match e["kind"].as_str() {
                Some("connection") => format!("connection {name}"),
                _ => format!("{} {name}", e["scope"].as_str().unwrap_or("")),
            };
            let late = e["overdue"] == json!(true);
            let what = match (e["what"].as_str(), late) {
                (Some("expires"), true) => "expired".to_string(),
                (Some("expires"), false) => "expires".to_string(),
                _ => match e["every_secs"].as_u64() {
                    Some(every) => format!("rotate (every {})", days(every)),
                    None => "rotate".to_string(),
                },
            };
            println!(
                "  {:<48} {:<20} {}  {}",
                place,
                what,
                e["date"].as_str().unwrap_or(""),
                ui::dim(&rel(e["in_secs"].as_i64().unwrap_or(0)))
            );
        }
    }
    ui::note("`pit rotate SCOPE NAME` replaces a secret; `pit connect` replaces a token; `pit edit … --expires` records a renewed expiry");
    Ok(())
}

// ---------------------------------------------------------------------------
// pit ls SCOPE NAME

fn rotation_line(r: &Value) -> Option<String> {
    let every = r["rotate_every_secs"].as_u64();
    let cmd = r["rotate_command"].as_str();
    if every.is_none() && cmd.is_none() {
        return None;
    }
    let mut parts = vec![];
    match every {
        Some(e) => {
            parts.push(format!("every {}", days(e)));
            if let Some(d) = r["rotate_due"]["date"].as_str() {
                let in_secs = r["rotate_due"]["in_secs"].as_i64().unwrap_or(0);
                parts.push(if in_secs <= 0 {
                    format!("overdue since {d} ({})", rel(in_secs))
                } else {
                    format!("next by {d} ({})", rel(in_secs))
                });
            }
        }
        None => parts.push("no schedule".into()),
    }
    parts.push(match cmd {
        Some(c) => format!("`pit rotate` runs: {c}"),
        None => "`pit rotate` generates a new value".into(),
    });
    Some(parts.join(" · "))
}

fn expires_line(r: &Value) -> Option<String> {
    let d = r["expires"]["date"].as_str()?;
    let in_secs = r["expires"]["in_secs"].as_i64().unwrap_or(0);
    Some(if in_secs <= 0 {
        format!("{d} (expired {})", rel(in_secs))
    } else {
        format!("{d} ({})", rel(in_secs))
    })
}

pub(super) fn show(target: &str, name: &str) -> Result<()> {
    let r = call("secret.info", json!({"scope": target, "name": name}))?;
    let field = |label: &str, v: &str| {
        if !v.is_empty() {
            println!("  {label:<12} {v}");
        }
    };
    ui::title(&format!("{target}:{name}"));
    let prot = match r["protection"].as_str().unwrap_or("") {
        "hashed" => "one-way",
        o => o,
    };
    let value = if r["set"] == json!(true) {
        format!(
            "● {} · {prot} · {} bytes · set {} · {} version(s) kept",
            r["fp"].as_str().unwrap_or(""),
            r["len"],
            r["set_at"].as_str().unwrap_or(""),
            r["versions"]
        )
    } else {
        format!("○ empty · {prot}")
    };
    field("value", &value);
    field("file", r["filename"].as_str().unwrap_or(""));
    field("description", r["description"].as_str().unwrap_or(""));
    let join = |k: &str| {
        r[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
    };
    field("tags", &join("tags"));
    let rotation = rotation_line(&r);
    let expires = expires_line(&r);
    field("rotation", rotation.as_deref().unwrap_or(""));
    field("expires", expires.as_deref().unwrap_or(""));
    field("owner", r["owner"].as_str().unwrap_or(""));
    field("used by", &join("used_by"));
    field("url", r["url"].as_str().unwrap_or(""));
    for (i, d) in r["pushed_to"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        field(
            if i == 0 { "pushed to" } else { "" },
            d.as_str().unwrap_or(""),
        );
    }
    let inventory = ["owner", "url"]
        .iter()
        .any(|k| !r[k].as_str().unwrap_or("").is_empty())
        || !join("used_by").is_empty();
    if rotation.is_none() && expires.is_none() && !inventory {
        ui::note(&format!(
            "record who owns it and when to replace it: `pit edit {target} {name} --owner … --rotate-every 90d`"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pit rotate, pit connections

pub(super) fn rotate(args: &[String], push_now: bool) -> Result<i32> {
    let (scope, name) = scope_name(args)?;
    let r = call("secret.rotate", json!({"scope": scope, "name": name}))?;
    let via = r["via"].as_str().unwrap_or("");
    ui::ok(&format!(
        "{scope}:{name} rotated → {} ({})",
        r["secret"]["fp"].as_str().unwrap_or(""),
        via.strip_prefix("command:")
            .map(|p| format!("from {p}"))
            .unwrap_or_else(|| "generated".into())
    ));
    ui::note(&format!(
        "the old value is kept: `pit rollback {scope} {name}` puts it back"
    ));
    // Destinations grouped by channel, in the order the agent listed them.
    let mut groups: Vec<(String, Vec<String>)> = vec![];
    for d in r["destinations"].as_array().cloned().unwrap_or_default() {
        let ch = format!(
            "{}/{}",
            d["project"].as_str().unwrap_or(""),
            d["channel"].as_str().unwrap_or("")
        );
        let dn = d["destination"].as_str().unwrap_or("").to_string();
        match groups.iter_mut().find(|(c, _)| *c == ch) {
            Some((_, v)) => v.push(dn),
            None => groups.push((ch, vec![dn])),
        }
    }
    let mut failed = false;
    for (ch, dests) in groups {
        let list = dests.join(" ");
        let go =
            push_now || (tty() && confirm(&format!("Push the new value to {ch} ({list}) now?"))?);
        if !go {
            ui::note(&format!(
                "{ch} still has the old value — `pit push {ch} {list}`"
            ));
            continue;
        }
        let code = push(PushArgs {
            target: Some(ch),
            destinations: dests,
            dry_run: false,
            force: false,
            yes: true,
            trust: false,
        })?;
        failed |= code != 0;
    }
    Ok(failed as i32)
}

/// The token's age, and its rotation reminder, for `pit connections`.
pub(super) fn token_age(c: &Value) -> String {
    let age = c["token_age_secs"].as_i64().unwrap_or(0).max(0) / DAY;
    let due = match c["rotate_in_secs"].as_i64() {
        Some(i) if i <= 0 => " · rotation overdue".to_string(),
        Some(i) => format!(" · rotate {}", rel(i)),
        None => String::new(),
    };
    format!(" · token {age}d old{due}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_line_names_what_is_due() {
        let v = json!({"overdue": 2, "soon": 0, "what": ["rotate"], "kinds": ["secret"]});
        assert_eq!(
            due_text(&v).unwrap(),
            "2 secrets overdue for rotation — `pit due`"
        );
        let v = json!({"overdue": 0, "soon": 1, "what": ["expires"], "kinds": ["secret"]});
        assert_eq!(
            due_text(&v).unwrap(),
            "1 secret expiring within 14 days — `pit due`"
        );
        let v = json!({"overdue": 1, "soon": 2, "what": ["expires", "rotate"], "kinds": ["connection", "secret"]});
        assert!(due_text(&v)
            .unwrap()
            .starts_with("1 item overdue and 2 more"));
        assert!(due_text(&json!({"overdue": 0, "soon": 0})).is_none());
    }

    #[test]
    fn periods() {
        assert_eq!(period("off").unwrap(), 0);
        assert_eq!(period("90d").unwrap(), 90 * 86400);
        assert_eq!(rel(5 * DAY + 10), "in 5d");
        assert_eq!(rel(-3 * DAY), "3d ago");
        assert_eq!(days(90 * 86400), "90d");
    }
}
