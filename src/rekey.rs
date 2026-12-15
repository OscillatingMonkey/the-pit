//! `pit rekey` (ADR-0011): a new vault key, everything sealed under the old
//! one sealed again under it, and every key slot rewrapped so the password,
//! the recovery code and Touch ID quick unlock keep working.

use std::time::Instant;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::agent::{self, Caller, Session};
use crate::crypto::{self, Key};
use crate::error::{Error, Result};
use crate::model::{Library, Secret};
use crate::protocol::{Auth, Request};
use crate::vault::{self, Keys, Unlocker};
use crate::{audit, codes, paths, values};

fn reseal_secret(old: &Keys, new: &Keys, sec: &mut Secret) -> Result<usize> {
    let mut n = 0;
    for st in sec.value.iter_mut().chain(sec.history.iter_mut()) {
        n += values::reseal(old, new, &sec.id, st)? as usize;
    }
    Ok(n)
}

/// Every sealed value in the library: `{"as": "sealed", "sealed": …}`.
fn count_sealed(v: &Value) -> usize {
    match v {
        Value::Object(m) => {
            let here = m.get("as") == Some(&json!("sealed")) && m.contains_key("sealed");
            here as usize + m.values().map(count_sealed).sum::<usize>()
        }
        Value::Array(a) => a.iter().map(count_sealed).sum(),
        _ => 0,
    }
}

/// Seal every individually sealed value in a library again under new keys.
/// Refuses if the library holds a sealed value this walk does not reach, so
/// a value added to the model later cannot be left under the old key.
pub fn reseal_library(lib: &mut Library, old: &Keys, new: &Keys) -> Result<usize> {
    let mut n = 0;
    for sec in lib.globals.values_mut() {
        n += reseal_secret(old, new, sec)?;
    }
    for p in lib.projects.values_mut() {
        for sec in p.secrets.values_mut() {
            n += reseal_secret(old, new, sec)?;
        }
        for ch in p.channels.values_mut() {
            for sec in ch.secrets.values_mut() {
                n += reseal_secret(old, new, sec)?;
            }
        }
    }
    for c in lib.connections.values_mut() {
        let id = format!("connection:{}", c.name);
        if let Some(st) = c.token.as_mut() {
            n += values::reseal(old, new, &id, st)? as usize;
        }
        // ADR-0002: earlier tokens are sealed under the same context as the current one.
        for kept in c.token_history.iter_mut() {
            n += values::reseal(old, new, &id, &mut kept.token)? as usize;
        }
    }
    let total = count_sealed(&serde_json::to_value(&*lib)?);
    if total != n {
        return Err(Error::Invalid(format!(
            "the library holds {total} sealed values and rekey reaches {n} of them; nothing was changed. \
             This is a bug in pit — please report it"
        )));
    }
    Ok(n)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn run(s: &mut Session, caller: &Caller, req: &Request) -> Result<Value> {
    // The password is asked every time, even inside an elevation window: it
    // rewraps the password slot, and a rekey is never a side effect.
    let pw = Zeroizing::new(
        req.auth
            .as_ref()
            .and_then(|a| a.password.clone())
            .ok_or_else(|| Error::Invalid("rekey needs your password".into()))?,
    );
    let current = s.header.unwrap(Unlocker::Password(pw.as_bytes()))?;
    if !crypto::ct_eq(current.as_bytes(), s.keys.vmk.as_bytes()) {
        return Err(Error::Denied);
    }
    let mut steps = vec!["checked your password".to_string()];
    if s.lib.mfa.any() {
        let code = req
            .args
            .get("code")
            .and_then(|v| v.as_str())
            .map(String::from);
        agent::second_factor(
            &mut s.lib,
            Some(&Auth {
                password: None,
                totp: code,
                ticket: None,
            }),
        )?;
        steps.push("checked your second factor".into());
    }
    let recovery = match req
        .args
        .get("recovery_code")
        .and_then(|v| v.as_str())
        .filter(|c| !c.trim().is_empty())
    {
        Some(code) => {
            let wrong = || {
                Error::Invalid(
                    "that recovery code does not open this vault — check it, or leave it empty to get a new one".into(),
                )
            };
            let rk = agent::recovery_key(code).map_err(|_| wrong())?;
            let k = s
                .header
                .unwrap(Unlocker::Recovery(&rk))
                .map_err(|_| wrong())?;
            if !crypto::ct_eq(k.as_bytes(), s.keys.vmk.as_bytes()) {
                return Err(wrong());
            }
            steps.push("checked your recovery code".into());
            Some(rk)
        }
        None => None,
    };

    let new_vmk = Key::generate();
    let mut new = Keys::from(new_vmk.clone());
    // ADR-0011: fingerprints stay the same, so the fingerprint key carries over.
    new.fp = s.keys.fp.clone();

    let mut lib = s.lib.clone();
    lib.fingerprint_key
        .get_or_insert_with(|| s.keys.fp.as_bytes().to_vec());
    lib.log_seq = lib.log_seq.max(audit::last_seq());
    let n = reseal_library(&mut lib, &s.keys, &new)?;
    steps.push(format!(
        "re-encrypted {} (current and earlier values, connection tokens)",
        plural(n, "sealed value", "sealed values")
    ));

    let mut files: Vec<(String, Vec<u8>)> = vec![];
    let history = vault::history();
    for (g, path) in &history {
        let mut old = vault::load_generation(&s.header, &s.keys, path).map_err(|e| {
            Error::Invalid(format!(
                "the earlier generation {} does not open ({e}); move it out of {} and run `pit rekey` again",
                path.display(),
                paths::history_dir().display()
            ))
        })?;
        old.fingerprint_key = lib.fingerprint_key.clone();
        reseal_library(&mut old, &s.keys, &new)?;
        files.push((
            format!("vault/history/library.{g:08}.sealed"),
            vault::library_bytes(&s.header, &new, &old, *g)?,
        ));
    }
    let generation = s.generation + 1;
    files.push((
        format!("vault/history/library.{:08}.sealed", s.generation),
        vault::library_bytes(&s.header, &new, &lib, s.generation)?,
    ));
    files.push((
        "vault/library.sealed".into(),
        vault::library_bytes(&s.header, &new, &lib, generation)?,
    ));
    steps.push(format!(
        "re-encrypted the library and {}",
        plural(
            history.len() + 1,
            "earlier generation",
            "earlier generations"
        )
    ));

    if let Some(log) = audit::resealed(&s.keys, &new, lib.log_seq)? {
        files.push(("log/audit.log".into(), log.log));
        files.push(("log/anchor.sealed".into(), log.anchor));
        steps.push(format!(
            "re-encrypted the audit log ({})",
            plural(log.entries, "entry", "entries")
        ));
    }

    let rk = s.header.rekeyed(
        &new_vmk,
        pw.as_bytes(),
        recovery.as_deref().map(|r| r.as_slice()),
    )?;
    let mut slots = vec!["password"];
    match (&recovery, &rk.new_recovery) {
        (Some(_), _) => slots.push("recovery code"),
        (None, Some(_)) => slots.push("a NEW recovery code"),
        _ => {}
    }
    if rk.header.has("device") {
        slots.push("Touch ID quick unlock");
    }
    steps.push(format!("wrapped the new key for: {}", slots.join(", ")));
    // The header goes last: it is the file that names the key everything else is under.
    files.push((
        "vault/header.json".into(),
        serde_json::to_vec_pretty(&rk.header)?,
    ));

    if let Err(e) = vault::stage_rekey(&files) {
        if vault::rekey_pending() {
            s.expires = Instant::now();
            return Err(Error::Invalid(format!(
                "the new vault is written but not all of it is in place yet ({e}); \
                 the pit is locked, and `pit unlock` finishes the switch"
            )));
        }
        return Err(e);
    }
    steps.push("switched to the new key; the old files are replaced".into());

    vault::note_generation(&rk.header, generation);
    s.header = rk.header;
    s.keys = new;
    s.lib = lib;
    s.generation = generation;
    s.audit(
        "rekey",
        &caller.actor,
        json!({"values": n, "generations": history.len() + 1, "new_recovery_code": rk.new_recovery.is_some(), "quick_unlock_dropped": rk.device_dropped}),
    );

    let mut notes = vec![
        "snapshots taken before now are still under the old key: they open with the password and recovery code that were current when they were taken. Delete them if the old key may be exposed".to_string(),
        "bundles made before now open only with their passphrase or recipient key, not with this vault".to_string(),
    ];
    if rk.device_dropped {
        notes.push(
            "Touch ID quick unlock is off: the keychain did not hand over its key. Turn it on again with `pit quick-unlock on`".into(),
        );
    }
    let mut out = json!({"steps": steps, "notes": notes, "generation": generation});
    if let Some(code) = &rk.new_recovery {
        out["recovery_code"] = json!(codes::encode("R", code));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Connection, Kind, Project, Protection};

    fn secret(keys: &Keys, id: &str, p: Protection, vals: &[&[u8]]) -> Secret {
        let mut sec = Secret {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            protection: p,
            kind: Kind::Text,
            tags: vec![],
            value: None,
            history: vec![],
            created: 0,
            updated: 0,
            rotate_every_secs: None,
            rotate_command: None,
            owner: String::new(),
            used_by: vec![],
            url: String::new(),
            expires: None,
        };
        for v in vals {
            values::set(keys, &mut sec, v).unwrap();
        }
        sec
    }

    fn library(keys: &Keys) -> Library {
        let mut lib: Library = serde_json::from_value(json!({
            "version": 1,
            "owner": {"name": "t", "identity_public": "", "identity_secret": "", "created": 0},
            "settings": serde_json::to_value(crate::model::Settings::default()).unwrap(),
        }))
        .unwrap();
        lib.globals.insert(
            "G".into(),
            secret(keys, "g1", Protection::Sealed, &[b"one", b"two"]),
        );
        let mut proj: Project = serde_json::from_value(json!({"name": "p", "created": 0})).unwrap();
        proj.secrets.insert(
            "PLAIN".into(),
            secret(keys, "p1", Protection::Plain, &[b"url"]),
        );
        let mut ch: crate::model::Channel = serde_json::from_value(json!({"name": "dev"})).unwrap();
        ch.secrets.insert(
            "K".into(),
            secret(keys, "c1", Protection::Sealed, &[b"a", b"b", b"c"]),
        );
        proj.channels.insert("dev".into(), ch);
        lib.projects.insert("p".into(), proj);
        lib.connections.insert(
            "fly".into(),
            Connection {
                name: "fly".into(),
                kind: "fly".into(),
                description: String::new(),
                mode: "token".into(),
                account: String::new(),
                token: Some(
                    values::store(keys, "connection:fly", Protection::Sealed, b"tok").unwrap(),
                ),
                config: Default::default(),
                created: 0,
                verified_at: 0,
                rotate_every_secs: None,
                token_history: vec![crate::model::KeptToken {
                    token: values::store(keys, "connection:fly", Protection::Sealed, b"old-tok")
                        .unwrap(),
                    account: String::new(),
                }],
            },
        );
        lib
    }

    #[test]
    fn every_sealed_value_moves_to_the_new_key() {
        let old = Keys::from(Key::generate());
        let mut new = Keys::from(Key::generate());
        new.fp = old.fp.clone();
        let mut lib = library(&old);
        let before = lib.projects["p"].channels["dev"].secrets["K"]
            .fingerprint()
            .unwrap()
            .to_string();
        // 2 global (value + 1 earlier), 3 channel (value + 2 earlier), 1 token + 1 earlier
        // token; plain is not sealed.
        assert_eq!(reseal_library(&mut lib, &old, &new).unwrap(), 7);
        let k = &lib.projects["p"].channels["dev"].secrets["K"];
        assert_eq!(&values::open(&new, k).unwrap().unwrap()[..], b"c");
        assert!(values::open(&old, k).is_err());
        assert_eq!(
            &values::open_stored(&new, "c1", &k.history[1]).unwrap()[..],
            b"a"
        );
        let tok = lib.connections["fly"].token.as_ref().unwrap();
        assert_eq!(
            &values::open_stored(&new, "connection:fly", tok).unwrap()[..],
            b"tok"
        );
        let kept = &lib.connections["fly"].token_history[0].token;
        assert_eq!(
            &values::open_stored(&new, "connection:fly", kept).unwrap()[..],
            b"old-tok"
        );
        assert_eq!(k.fingerprint().unwrap(), before);
        assert_eq!(
            values::store(&new, "x", Protection::Sealed, b"c")
                .unwrap()
                .fp,
            before,
            "the same value fingerprints the same under the carried fingerprint key"
        );
    }

    #[test]
    fn sealed_values_are_counted_wherever_they_sit() {
        // The count is what catches a sealed value the walk does not reach, such as
        // one in a field added to the model later.
        let old = Keys::from(Key::generate());
        let lib = library(&old);
        let mut v = serde_json::to_value(&lib).unwrap();
        assert_eq!(count_sealed(&v), 7);
        v["projects"]["p"]["channels"]["dev"]["secrets"]["K"]["future_field"] =
            serde_json::to_value(values::store(&old, "x", Protection::Sealed, b"v").unwrap())
                .unwrap();
        assert_eq!(count_sealed(&v), 8);
    }
}
