//! A secret's earlier values and a connection's earlier tokens: listing them by
//! number and making one current (ADR-0001, ADR-0002). Listings carry
//! fingerprints, dates, lengths and accounts, never values.

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::model::{fmt_time, Connection, KeptToken, Secret, Stored, StoredData};

/// How many earlier values a secret or a connection keeps.
pub const KEEP: usize = 5;

/// Make version `n` (1 = newest earlier) current. The value it replaces moves
/// to the front of the history; nothing else moves, so `--to 1` twice puts
/// things back as they were.
pub fn promote<T>(
    current: &mut Option<T>,
    history: &mut Vec<T>,
    n: usize,
    what: &str,
) -> Result<()> {
    if history.is_empty() {
        return Err(Error::Invalid(format!("{what} has no earlier value")));
    }
    if n == 0 {
        return Err(Error::Invalid(format!(
            "version 0 is {what}'s current value; pick an earlier one (1 to {})",
            history.len()
        )));
    }
    if n > history.len() {
        return Err(Error::Invalid(format!(
            "{what} has earlier versions 1 to {}; `pit versions` lists them",
            history.len()
        )));
    }
    let picked = history.remove(n - 1);
    if let Some(old) = current.replace(picked) {
        history.insert(0, old);
    }
    history.truncate(KEEP);
    Ok(())
}

fn stored_as(st: &Stored) -> &'static str {
    match st.data {
        StoredData::Sealed { .. } => "sealed",
        StoredData::Plain { .. } => "plain",
        StoredData::Hashed { .. } => "hashed",
    }
}

/// Version `n` of a secret: 0 is the current value.
pub fn pick(sec: &Secret, n: usize) -> Result<&Stored> {
    if n == 0 {
        return sec
            .value
            .as_ref()
            .ok_or_else(|| Error::Invalid(format!("{} is empty", sec.name)));
    }
    sec.history.get(n - 1).ok_or_else(|| {
        Error::Invalid(match sec.history.len() {
            0 => format!("{} has no earlier value", sec.name),
            k => format!(
                "{} has earlier versions 1 to {k}; `pit versions` lists them",
                sec.name
            ),
        })
    })
}

pub fn list_secret(sec: &Secret) -> Value {
    let rows: Vec<Value> = sec
        .value
        .iter()
        .map(|st| (0, st))
        .chain(sec.history.iter().enumerate().map(|(i, st)| (i + 1, st)))
        .map(|(n, st)| {
            json!({
                "version": n, "fp": st.fp, "set": fmt_time(st.set_at),
                "len": st.len, "stored_as": stored_as(st),
            })
        })
        .collect();
    json!({"name": sec.name, "versions": rows})
}

/// The token a connection pushes with now, as a history entry. `None` in
/// `cli` mode, where The Pit holds no token.
pub fn current_token(conn: &Connection) -> Option<KeptToken> {
    match (conn.mode.as_str(), &conn.token) {
        ("token", Some(t)) => Some(KeptToken {
            token: t.clone(),
            account: conn.account.clone(),
        }),
        _ => None,
    }
}

pub fn list_connection(conn: &Connection) -> Value {
    let mut rows = vec![];
    match current_token(conn) {
        Some(k) => rows.push(json!({
            "version": 0, "fp": k.token.fp, "account": k.account, "set": fmt_time(k.token.set_at),
        })),
        None => rows.push(json!({
            "version": 0, "fp": null, "account": conn.account, "set": fmt_time(conn.verified_at),
            "note": format!("{} mode: borrows the CLI's sign-in", conn.mode),
        })),
    }
    rows.extend(conn.token_history.iter().enumerate().map(|(i, k)| {
        json!({
            "version": i + 1, "fp": k.token.fp, "account": k.account, "set": fmt_time(k.token.set_at),
        })
    }));
    json!({"name": conn.name, "kind": conn.kind, "mode": conn.mode, "versions": rows})
}

/// The history a connection keeps when `conn.add` replaces it. Its token goes
/// to the front unless it is the same token again; a connection to another
/// kind of service starts afresh, since its tokens cannot push there.
pub fn carried_history(
    old: Option<Connection>,
    kind: &str,
    new_fp: Option<&str>,
) -> Vec<KeptToken> {
    let Some(old) = old.filter(|o| o.kind == kind) else {
        return vec![];
    };
    let mut history = old.token_history.clone();
    if let Some(k) = current_token(&old) {
        if Some(k.token.fp.as_str()) != new_fp {
            history.insert(0, k);
            history.truncate(KEEP);
        }
    }
    history
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(fp: &str) -> Stored {
        Stored {
            fp: fp.into(),
            set_at: 0,
            len: 0,
            data: StoredData::Plain { bytes: vec![] },
        }
    }

    fn conn(kind: &str, mode: &str, fp: Option<&str>, history: &[&str]) -> Connection {
        Connection {
            name: "c".into(),
            kind: kind.into(),
            description: String::new(),
            mode: mode.into(),
            account: format!("{}@x", fp.unwrap_or("cli")),
            token: fp.map(token),
            config: Default::default(),
            created: 0,
            verified_at: 0,
            rotate_every_secs: None,
            token_history: history
                .iter()
                .map(|f| KeptToken {
                    token: token(f),
                    account: format!("{f}@x"),
                })
                .collect(),
        }
    }

    fn fps(h: &[KeptToken]) -> Vec<&str> {
        h.iter().map(|k| k.token.fp.as_str()).collect()
    }

    #[test]
    fn a_replaced_token_goes_to_the_front_with_its_account() {
        let old = conn("fly", "token", Some("b"), &["a"]);
        let h = carried_history(Some(old), "fly", Some("c"));
        assert_eq!(fps(&h), vec!["b", "a"]);
        assert_eq!(h[0].account, "b@x");
    }

    #[test]
    fn carried_history_is_capped_skips_repeats_and_survives_cli_mode() {
        let old = conn("fly", "token", Some("f"), &["e", "d", "c", "b", "a"]);
        assert_eq!(
            fps(&carried_history(Some(old.clone()), "fly", Some("g"))),
            vec!["f", "e", "d", "c", "b"]
        );
        assert_eq!(
            fps(&carried_history(Some(old), "fly", Some("f"))),
            vec!["e", "d", "c", "b", "a"]
        );
        let cli = conn("fly", "cli", None, &["b", "a"]);
        assert_eq!(
            fps(&carried_history(Some(cli), "fly", Some("c"))),
            vec!["b", "a"]
        );
    }

    #[test]
    fn another_kind_of_service_starts_afresh() {
        let old = conn("fly", "token", Some("b"), &["a"]);
        assert!(carried_history(Some(old), "vercel", Some("c")).is_empty());
        assert!(carried_history(None, "fly", Some("c")).is_empty());
    }

    #[test]
    fn promote_moves_only_the_two_values_involved() {
        let mut cur = Some("c");
        let mut h = vec!["h1", "h2", "h3", "h4", "h5"];
        promote(&mut cur, &mut h, 3, "X").unwrap();
        assert_eq!(cur, Some("h3"));
        assert_eq!(h, vec!["c", "h1", "h2", "h4", "h5"]);
    }

    #[test]
    fn promote_one_twice_puts_things_back() {
        let mut cur = Some("c");
        let mut h = vec!["h1", "h2"];
        promote(&mut cur, &mut h, 1, "X").unwrap();
        assert_eq!((cur, h.clone()), (Some("h1"), vec!["c", "h2"]));
        promote(&mut cur, &mut h, 1, "X").unwrap();
        assert_eq!((cur, h), (Some("c"), vec!["h1", "h2"]));
    }

    #[test]
    fn promote_refuses_numbers_that_do_not_exist() {
        let mut cur = Some("c");
        let mut h: Vec<&str> = vec![];
        assert!(promote(&mut cur, &mut h, 1, "X")
            .unwrap_err()
            .to_string()
            .contains("no earlier value"));
        let mut h = vec!["h1", "h2"];
        assert!(promote(&mut cur, &mut h, 0, "X").is_err());
        assert!(promote(&mut cur, &mut h, 3, "X")
            .unwrap_err()
            .to_string()
            .contains("1 to 2"));
        assert_eq!((cur, h), (Some("c"), vec!["h1", "h2"]));
    }

    #[test]
    fn promote_into_an_empty_current_keeps_the_history_short() {
        let mut cur = None;
        let mut h = vec!["h1", "h2"];
        promote(&mut cur, &mut h, 2, "X").unwrap();
        assert_eq!((cur, h), (Some("h2"), vec!["h1"]));
    }
}
