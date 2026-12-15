//! Rotation reminders, expiry dates and `pit rotate` (ADR-0004), and the
//! inventory fields kept beside a secret (ADR-0005). Everything here works on
//! names, dates and fingerprints; the only value it touches is the new one
//! `rotate` stores.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::agent::Session;
use crate::error::{invalid, Error, Result};
use crate::model::{fmt_time, now, Connection, Kind, Library, Protection, Scope, Secret};
use crate::{resolve, values};

/// "Due soon" means within this long, in `pit status`, `pit doctor` and `pit ls`.
pub const SOON_SECS: i64 = 14 * 86400;
/// A rotation period shorter than a day is almost always a missing unit (`90` for `90d`).
const MIN_ROTATE_SECS: u64 = 86400;
/// A rotate command that has not finished by then is stopped.
const COMMAND_SECS: u64 = 120;
/// The most a rotate command may print.
const COMMAND_MAX_BYTES: u64 = 1 << 20;

/// One thing that is due: a secret or a token to rotate, or a secret whose issuer ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    /// `secret` or `connection`
    pub kind: &'static str,
    pub scope: String,
    pub name: String,
    /// `rotate` or `expires`
    pub what: &'static str,
    pub at: i64,
    pub every: Option<u64>,
}

pub fn secret_rotate_at(sec: &Secret) -> Option<i64> {
    let every = sec.rotate_every_secs?;
    let set = sec.value.as_ref()?.set_at;
    Some(set.saturating_add(every as i64))
}

/// When a connection's token was set: the stored token's time, or the
/// connection's for one that borrows a vendor CLI's sign-in.
pub fn token_set_at(c: &Connection) -> i64 {
    c.token.as_ref().map(|t| t.set_at).unwrap_or(c.created)
}

pub fn conn_rotate_at(c: &Connection) -> Option<i64> {
    let every = c.rotate_every_secs?;
    Some(token_set_at(c).saturating_add(every as i64))
}

fn secret_dues(scope: &str, sec: &Secret, out: &mut Vec<Due>) {
    if let Some(at) = secret_rotate_at(sec) {
        out.push(Due {
            kind: "secret",
            scope: scope.into(),
            name: sec.name.clone(),
            what: "rotate",
            at,
            every: sec.rotate_every_secs,
        });
    }
    if let Some(at) = sec.expires {
        out.push(Due {
            kind: "secret",
            scope: scope.into(),
            name: sec.name.clone(),
            what: "expires",
            at,
            every: None,
        });
    }
}

/// Everything due by `now + within`, overdue first (the longest overdue at the
/// top), then upcoming (the soonest first).
pub fn list(lib: &Library, now: i64, within: i64) -> Vec<Due> {
    let mut out = vec![];
    for sec in lib.globals.values() {
        secret_dues("global", sec, &mut out);
    }
    for p in lib.projects.values() {
        for sec in p.secrets.values() {
            secret_dues(&p.name, sec, &mut out);
        }
        for c in p.channels.values() {
            for sec in c.secrets.values() {
                secret_dues(&format!("{}/{}", p.name, c.name), sec, &mut out);
            }
        }
    }
    for c in lib.connections.values() {
        if let Some(at) = conn_rotate_at(c) {
            out.push(Due {
                kind: "connection",
                scope: String::new(),
                name: c.name.clone(),
                what: "rotate",
                at,
                every: c.rotate_every_secs,
            });
        }
    }
    out.retain(|d| d.at <= now.saturating_add(within));
    out.sort_by(|a, b| (a.at, &a.scope, &a.name).cmp(&(b.at, &b.scope, &b.name)));
    out
}

pub fn date(t: i64) -> String {
    fmt_time(t).get(..10).unwrap_or("").to_string()
}

fn due_json(d: &Due, now: i64) -> Value {
    json!({
        "kind": d.kind, "scope": d.scope, "name": d.name, "what": d.what,
        "date": date(d.at), "in_secs": d.at - now, "overdue": d.at <= now,
        "every_secs": d.every,
    })
}

/// The `due` op: read-only, names and dates only.
pub fn due(lib: &Library, now: i64, within: Option<u64>) -> Value {
    let within = within.map(|w| w as i64).unwrap_or(SOON_SECS);
    let items = list(lib, now, within);
    json!({
        "within_secs": within,
        "overdue": items.iter().filter(|d| d.at <= now).count(),
        "items": items.iter().map(|d| due_json(d, now)).collect::<Vec<_>>(),
    })
}

/// What `pit status` and `pit doctor` summarise in one line.
pub fn counts(lib: &Library, now: i64) -> Value {
    let items = list(lib, now, SOON_SECS);
    let overdue = items.iter().filter(|d| d.at <= now).count();
    let mut what: Vec<&str> = items.iter().map(|d| d.what).collect();
    what.sort();
    what.dedup();
    let mut kinds: Vec<&str> = items.iter().map(|d| d.kind).collect();
    kinds.sort();
    kinds.dedup();
    json!({"overdue": overdue, "soon": items.len() - overdue, "what": what, "kinds": kinds})
}

/// The nearest date a secret is due on, if that is within `SOON_SECS`, for listings.
pub fn soonest(sec: &Secret, now: i64) -> Option<Value> {
    let mut v = vec![];
    secret_dues("", sec, &mut v);
    v.into_iter()
        .filter(|d| d.at <= now + SOON_SECS)
        .min_by_key(|d| d.at)
        .map(|d| json!({"what": d.what, "in_secs": d.at - now}))
}

/// `YYYY-MM-DD`, or a duration from today (`90d`), as the start of that day (UTC).
pub fn parse_date(s: &str, now: i64) -> Result<i64> {
    let s = s.trim();
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    let day = match time::Date::parse(s, &fmt) {
        Ok(d) => d,
        Err(_) => {
            let secs = crate::cli::parse_duration(s).map_err(|_| {
                Error::Invalid(format!(
                    "{s} is not a date; use YYYY-MM-DD or a time from today such as 90d"
                ))
            })?;
            time::OffsetDateTime::from_unix_timestamp(now.saturating_add(secs as i64))
                .map_err(|_| Error::Invalid(format!("{s} is too far away")))?
                .date()
        }
    };
    Ok(day.midnight().assume_utc().unix_timestamp())
}

/// A rotation period from a request: 0 turns it off.
pub fn rotate_every(v: u64) -> Result<Option<u64>> {
    match v {
        0 => Ok(None),
        v if v < MIN_ROTATE_SECS => invalid(format!(
            "a rotation period of {v}s is under a day; give a unit, e.g. 90d"
        )),
        v => Ok(Some(v)),
    }
}

/// The inventory and rotation fields `secret.edit` takes. `rotate_command` is
/// not one of them: setting it is its own op, because it decides what runs.
pub fn apply_edit(sec: &mut Secret, args: &Value) -> Result<()> {
    if let Some(v) = args.get("rotate_every_secs").and_then(|v| v.as_u64()) {
        sec.rotate_every_secs = rotate_every(v)?;
    }
    if let Some(v) = args.get("owner").and_then(|v| v.as_str()) {
        sec.owner = v.trim().into();
    }
    if let Some(v) = args.get("used_by").and_then(|v| v.as_array()) {
        sec.used_by = v
            .iter()
            .filter_map(|x| x.as_str())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect();
    }
    if let Some(v) = args.get("url").and_then(|v| v.as_str()) {
        sec.url = v.trim().into();
    }
    if let Some(v) = args.get("expires").and_then(|v| v.as_str()) {
        sec.expires = match v.trim() {
            "" | "off" | "none" => None,
            d => Some(parse_date(d, now())?),
        };
    }
    Ok(())
}

/// Everything about one secret except its value, for `pit ls SCOPE NAME`.
pub fn info(lib: &Library, sc: &Scope, name: &str, ai: bool) -> Result<Value> {
    let sec = lib
        .secrets(sc)?
        .get(name)
        .ok_or_else(|| Error::NotFound(format!("{name} in {sc}")))?;
    let mut m = crate::ops::secret_meta(sec);
    let now = now();
    m["scope"] = json!(sc.to_string());
    m["set_at"] = json!(sec.value.as_ref().map(|v| fmt_time(v.set_at)));
    m["len"] = json!(sec.value.as_ref().map(|v| v.len));
    m["rotate_every_secs"] = json!(sec.rotate_every_secs);
    m["rotate_due"] =
        json!(secret_rotate_at(sec).map(|t| json!({"date": date(t), "in_secs": t - now})));
    // The command is the owner's own configuration; an AI client learns only that one is set.
    m["rotate_command"] = if ai {
        json!(sec.rotate_command.as_ref().map(|_| "(set)"))
    } else {
        json!(sec.rotate_command)
    };
    m["owner"] = json!(sec.owner);
    m["used_by"] = json!(sec.used_by);
    m["url"] = json!(sec.url);
    m["expires"] = json!(sec
        .expires
        .map(|t| json!({"date": date(t), "in_secs": t - now})));
    m["pushed_to"] = json!(resolve::receivers(lib, &sec.id));
    Ok(m)
}

/// Set or clear the program `pit rotate` runs.
pub fn set_command(
    s: &mut Session,
    actor: &str,
    sc: &Scope,
    name: &str,
    command: &str,
) -> Result<Value> {
    let command = command.trim();
    if !command.is_empty() {
        let argv = shell_words::split(command)
            .map_err(|_| Error::Invalid("could not parse the rotate command".into()))?;
        if argv.is_empty() {
            return invalid("the rotate command is empty");
        }
    }
    let sec = s
        .lib
        .secrets_mut(sc)?
        .get_mut(name)
        .ok_or_else(|| Error::NotFound(format!("{name} in {sc}")))?;
    sec.rotate_command = (!command.is_empty()).then(|| command.to_string());
    sec.updated = now();
    s.save()?;
    s.audit(
        "secret.rotate_command",
        actor,
        json!({"scope": sc.to_string(), "name": name, "set": !command.is_empty()}),
    );
    Ok(json!({"name": name, "rotate_command": !command.is_empty()}))
}

/// Run a rotate command without a shell and take what it prints as the new
/// value, less one trailing newline. Its stderr is discarded, so nothing it
/// prints ends up in the agent's log.
fn run_command(cmd: &str, sc: &Scope, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let argv = shell_words::split(cmd)
        .map_err(|_| Error::Invalid("could not parse the rotate command".into()))?;
    let (prog, args) = argv
        .split_first()
        .ok_or_else(|| Error::Invalid("the rotate command is empty".into()))?;
    let mut child = Command::new(crate::paths::expand_tilde(prog))
        .args(args)
        .env("PATH", crate::paths::tool_path())
        .env("PIT_SCOPE", sc.to_string())
        .env("PIT_SECRET", name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Invalid(format!("could not start {prog}: {e}")))?;
    let out = child.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(4096));
        out.take(COMMAND_MAX_BYTES + 1).read_to_end(&mut buf)?;
        Ok(buf)
    });
    let deadline = Instant::now() + Duration::from_secs(COMMAND_SECS);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Remote(format!(
                "{prog} did not finish within {COMMAND_SECS}s; nothing changed"
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut v = reader
        .join()
        .map_err(|_| Error::Remote(format!("could not read what {prog} printed")))??;
    if !status.success() {
        return Err(Error::Remote(format!(
            "{prog} exited with {status}; nothing changed"
        )));
    }
    if v.len() as u64 > COMMAND_MAX_BYTES {
        return invalid(format!("{prog} printed more than 1 MiB; nothing changed"));
    }
    if v.last() == Some(&b'\n') {
        v.pop();
        if v.last() == Some(&b'\r') {
            v.pop();
        }
    }
    if v.is_empty() {
        return invalid(format!(
            "{prog} printed nothing; a rotate command prints the new value on stdout"
        ));
    }
    Ok(v)
}

/// The `secret.rotate` op: a new value from the rotate command, or generated
/// like `pit set --generate` at the old value's length. The old value goes to
/// history. Returns the destinations that deliver it, so the caller can offer a push.
pub fn rotate(s: &mut Session, actor: &str, sc: &Scope, name: &str) -> Result<Value> {
    let sec = s
        .lib
        .secrets(sc)?
        .get(name)
        .ok_or_else(|| Error::NotFound(format!("{name} in {sc}")))?;
    if sec.protection == Protection::Hashed {
        return Err(Error::Refused(format!(
            "{name} is stored one-way, so nothing could use a generated value; set the new value with `pit set`"
        )));
    }
    let (value, via) = match &sec.rotate_command {
        Some(cmd) => {
            let prog = shell_words::split(cmd)
                .ok()
                .and_then(|a| a.into_iter().next())
                .unwrap_or_default();
            (run_command(cmd, sc, name)?, format!("command:{prog}"))
        }
        None if matches!(sec.kind, Kind::File { .. }) => {
            return invalid(format!(
                "{name} is a file; give it a rotate command (`pit edit {sc} {name} --rotate-command \"…\"`) or set the new file with `pit set --file`"
            ))
        }
        None => {
            let len = sec.value.as_ref().map(|v| v.len).filter(|l| *l > 0);
            let len = len.unwrap_or(48).clamp(16, 4096);
            (crate::ops::generate(len, "base64url"), "generated".into())
        }
    };
    if let Kind::Text = sec.kind {
        if std::str::from_utf8(&value).is_err() {
            return invalid(format!(
                "the rotate command printed binary data, but {name} holds text; nothing changed"
            ));
        }
    }
    let old_fp = sec.fingerprint().map(String::from);
    let keys = &s.keys;
    let sec = s
        .lib
        .secrets_mut(sc)?
        .get_mut(name)
        .ok_or_else(|| Error::NotFound(format!("{name} in {sc}")))?;
    values::set(keys, sec, &value)?;
    let meta = crate::ops::secret_meta(sec);
    let id = sec.id.clone();
    let to: Vec<Value> = resolve::receiving(&s.lib, &id)
        .into_iter()
        .map(|(p, c, d)| json!({"project": p, "channel": c, "destination": d.name, "kind": d.kind}))
        .collect();
    s.save()?;
    s.audit(
        "secret.rotate",
        actor,
        json!({"scope": sc.to_string(), "name": name, "via": via, "old_fp": old_fp, "fp": meta.get("fp")}),
    );
    Ok(json!({"secret": meta, "via": via, "old_fp": old_fp, "destinations": to}))
}

/// The `conn.edit` op: a connection's rotation reminder.
pub fn conn_edit(s: &mut Session, actor: &str, name: &str, every: Option<u64>) -> Result<Value> {
    let c = s
        .lib
        .connections
        .get_mut(name)
        .ok_or_else(|| Error::NotFound(format!("connection {name}")))?;
    if let Some(v) = every {
        c.rotate_every_secs = rotate_every(v)?;
    }
    let out = json!({
        "name": name, "rotate_every_secs": c.rotate_every_secs,
        "rotate_due": conn_rotate_at(c).map(date),
    });
    s.save()?;
    s.audit("conn.edit", actor, out.clone());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Project, Stored, StoredData};
    use std::collections::BTreeMap;

    const DAY: i64 = 86400;

    fn secret(name: &str, set_at: Option<i64>, every: Option<u64>, expires: Option<i64>) -> Secret {
        let mut s = crate::ops::new_secret(name, Protection::Plain, Kind::Text);
        s.value = set_at.map(|t| Stored {
            fp: "fp".into(),
            set_at: t,
            len: 3,
            data: StoredData::Plain {
                bytes: b"abc".to_vec(),
            },
        });
        s.rotate_every_secs = every;
        s.expires = expires;
        s
    }

    fn lib(secrets: Vec<Secret>) -> Library {
        let mut l: Library = serde_json::from_value(json!({
            "version": 1,
            "owner": {"name": "t", "identity_public": "", "identity_secret": "", "created": 0},
            "settings": crate::model::Settings::default(),
        }))
        .unwrap();
        l.projects.insert(
            "app".into(),
            Project {
                name: "app".into(),
                description: String::new(),
                created: 0,
                secrets: secrets.into_iter().map(|s| (s.name.clone(), s)).collect(),
                channels: BTreeMap::new(),
            },
        );
        l
    }

    #[test]
    fn due_orders_overdue_first_then_soonest() {
        let now = 1000 * DAY;
        let l = lib(vec![
            // set 100 days ago, every 90: 10 days overdue
            secret("OLD", Some(now - 100 * DAY), Some(90 * DAY as u64), None),
            // set 85 days ago, every 90: due in 5 days
            secret("SOON", Some(now - 85 * DAY), Some(90 * DAY as u64), None),
            // expired 2 days ago
            secret("GONE", Some(now), None, Some(now - 2 * DAY)),
            // due in 60 days: outside 14
            secret("LATER", Some(now - 30 * DAY), Some(90 * DAY as u64), None),
            // empty: nothing to rotate
            secret("EMPTY", None, Some(DAY as u64), None),
        ]);
        let names: Vec<(String, &str)> = list(&l, now, SOON_SECS)
            .into_iter()
            .map(|d| (d.name, d.what))
            .collect();
        assert_eq!(
            names,
            vec![
                ("OLD".into(), "rotate"),
                ("GONE".into(), "expires"),
                ("SOON".into(), "rotate")
            ]
        );
        let c = counts(&l, now);
        assert_eq!(c["overdue"], 2);
        assert_eq!(c["soon"], 1);
        assert_eq!(list(&l, now, 90 * DAY).len(), 4);
    }

    #[test]
    fn dates_accept_iso_and_durations() {
        let now = time::macros::datetime!(2026-12-14 15:30 UTC).unix_timestamp();
        let d = parse_date("2027-03-01", now).unwrap();
        assert_eq!(date(d), "2027-03-01");
        assert_eq!(date(parse_date("90d", now).unwrap()), "2027-03-14");
        assert_eq!(parse_date("30d", now).unwrap() % DAY, 0);
        assert!(parse_date("next tuesday", now).is_err());
        assert!(parse_date("2027-13-01", now).is_err());
    }

    #[test]
    fn rotation_periods_need_a_unit() {
        assert_eq!(rotate_every(0).unwrap(), None);
        assert!(rotate_every(90).is_err());
        assert_eq!(rotate_every(86400).unwrap(), Some(86400));
    }
}
