//! Sending a channel as a channel bundle (see `deploy`): to a deploy key on a
//! server (ADR-0009), and to the members of a team channel (ADR-0010) through
//! the team target. Also taking team bundles in as read-only mirrored channels.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::agent::Session;
use crate::backup::{self, Target};
use crate::deploy::{self, Item};
use crate::error::{invalid, Error, Result};
use crate::model::{
    fmt_time, now, valid_channel, valid_name, valid_slug, Contact, Destination, Kind, Library,
    Mirror, Project, Protection, Secret,
};
use crate::{codes, crypto, rail, resolve, values};

pub const SUFFIX: &str = ".pitchannel";

/// The next bundle number: milliseconds since the epoch, and always above the
/// last one sent, so it keeps growing even if the clock steps back or the
/// library is rolled back to an older generation.
pub fn next_seq(lib: &Library) -> u64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    ms.max(lib.bundle_seq + 1)
}

pub fn my_id(lib: &Library) -> String {
    codes::encode("ID", &lib.owner.identity_public)
}

/// A short, recognisable form of an identity for names and messages.
fn short(id: &str) -> String {
    id.trim_start_matches("PIT-ID-").chars().take(11).collect()
}

/// Where team bundles go: a backup target by name, or a target spec.
pub fn target(lib: &Library) -> Result<Target> {
    let spec = lib.settings.team_target.trim();
    if spec.is_empty() {
        return invalid(
            "no team target yet: choose a folder (or server) every member can reach, e.g. \
             `pit settings team_target dir:/path/to/shared/folder`",
        );
    }
    if spec == "local" {
        return invalid("team_target cannot be `local` (this vault's own backups folder)");
    }
    if let Some(t) = backup::Config::load()?.target(spec) {
        return Ok(t);
    }
    backup::adhoc_target(spec).ok_or_else(|| {
        Error::Invalid(format!(
            "team_target `{spec}` is not a backup target, nor dir:PATH, ssh:USER@HOST:PATH or rclone:REMOTE:PATH"
        ))
    })
}

/// A bundle's file name in the team target. It names no one and no channel.
fn file_name(to: &str, from: &str, project: &str, channel: &str) -> String {
    let h = crypto::sha256_hex(format!("{to}|{from}|{project}/{channel}").as_bytes());
    format!("{}{SUFFIX}", &h[..32])
}

type Chosen = (Vec<Item>, Vec<Value>, Vec<Value>);

/// The values a destination's selection picks from a channel: items, their
/// names and fingerprints, and what was skipped (one-way or empty) and why.
fn items(s: &Session, project: &str, channel: &str, d: &Destination) -> Result<Chosen> {
    let mut items = vec![];
    let mut keys = vec![];
    let mut skipped = vec![];
    for sel in resolve::select(&s.lib, project, channel, d)? {
        if let Err(why) = resolve::pushable(sel.secret) {
            skipped.push(json!({"name": sel.deliver_as, "why": why}));
            continue;
        }
        let v = values::open(&s.keys, sel.secret)?.expect("pushable implies set");
        keys.push(json!({"name": sel.deliver_as, "fp": sel.secret.fingerprint()}));
        items.push(Item {
            name: sel.deliver_as.clone(),
            description: sel.secret.description.clone(),
            protection: if sel.secret.protection == Protection::Plain {
                "plain".into()
            } else {
                "sealed".into()
            },
            filename: match &sel.secret.kind {
                Kind::File { filename } => Some(filename.clone()),
                Kind::Text => None,
            },
            value: v.to_vec(),
        });
    }
    Ok((items, keys, skipped))
}

fn names(items: &[Item]) -> Vec<String> {
    items.iter().map(|i| i.name.clone()).collect()
}

/// What `pit push` hands back for one destination (see `ops::push`).
pub type PushOut = (Value, Vec<Value>, Vec<Value>, String, String);

/// Push a channel to a `deploy` destination: write a bundle sealed to its
/// identity at its path. A first push to an identity needs `trust` — the
/// owner has compared it with what the server shows.
pub fn push_deploy(
    s: &Session,
    project: &str,
    channel: &str,
    d: &Destination,
    dry: bool,
    trust: bool,
    seq: u64,
) -> Result<PushOut> {
    let id = deploy::canonical_id(
        d.config
            .get("id")
            .ok_or_else(|| Error::Invalid(format!("destination {} needs `id`", d.name)))?,
    )?;
    let path = d
        .config
        .get("path")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| Error::Invalid(format!("destination {} needs `path`", d.name)))?;
    // ADR-0009: the first push to a deploy identity is confirmed by a person.
    let new = !s.lib.deploy_ids.contains_key(&id);
    if new && !trust && !dry {
        return Err(Error::Refused(format!(
            "{id} is a deploy identity you have not pushed to before; compare it with what \
             `pit deploy-key show` prints on the server, then push again and confirm (or pass --trust)"
        )));
    }
    let (items, keys, skipped) = items(s, project, channel, d)?;
    if items.is_empty() {
        return invalid(format!(
            "nothing to push to {} — every selected secret is empty",
            d.name
        ));
    }
    let sent = names(&items);
    let mut address = format!("deploy:{path}");
    if !dry {
        let data = deploy::seal(
            deploy::Seal {
                from_secret: &s.lib.owner.identity_secret,
                from_name: &s.lib.owner.name,
                to: &id,
                project,
                channel,
                protected: s.lib.channel_protected(project, channel),
                seq,
            },
            items,
        )?;
        address = format!("deploy:{}", rail::local::write_bundle(path, &data)?);
    }
    let v = json!({
        "destination": d.name, "kind": "deploy", "address": address, "sent": sent,
        "skipped": skipped, "notes": [format!("bundle {seq} for {}", short(&id))], "via": "local",
        "identity": id, "new_identity": new,
    });
    Ok((v, keys, skipped, address, "local".into()))
}

/// Send the channel to its members (all, or only those named) through the
/// team target. One result per member: (sent, details).
pub fn deliver(
    s: &Session,
    actor: &str,
    project: &str,
    channel: &str,
    seq: u64,
    dry: bool,
    only: Option<&[String]>,
) -> Result<Vec<(bool, Value)>> {
    let ch = s.lib.channel(project, channel)?;
    let t = target(&s.lib)?;
    let me = my_id(&s.lib);
    let all = Destination {
        name: "team".into(),
        kind: "deploy".into(),
        description: String::new(),
        select: vec!["*".into()],
        config: BTreeMap::new(),
        connection: None,
        pushed: Default::default(),
        pushed_at: 0,
    };
    let mut out = vec![];
    for (id, m) in &ch.members {
        if only.map(|o| !o.contains(id)).unwrap_or(false) {
            continue;
        }
        let dest = format!("team:{}", m.name);
        let r = (|| -> Result<Value> {
            let (items, keys, skipped) = items(s, project, channel, &all)?;
            let sent = names(&items);
            let name = file_name(id, &me, project, channel);
            let mut address = format!("{}/{name}", backup::describe(&t));
            if !dry {
                s.audit_strict(
                    "push.start",
                    actor,
                    json!({"project": project, "channel": channel, "destination": dest, "kind": "team", "address": address}),
                )?;
                let data = deploy::seal(
                    deploy::Seal {
                        from_secret: &s.lib.owner.identity_secret,
                        from_name: &s.lib.owner.name,
                        to: id,
                        project,
                        channel,
                        protected: s.lib.channel_protected(project, channel),
                        seq,
                    },
                    items,
                )?;
                address = backup::send(&t, &name, &data)?;
                s.audit(
                    "push",
                    actor,
                    json!({"project": project, "channel": channel, "destination": dest, "kind": "team",
                           "address": address, "to": id, "keys": keys, "skipped": skipped, "result": "ok"}),
                );
            }
            Ok(json!({
                "destination": dest, "kind": "team", "address": address, "sent": sent,
                "skipped": skipped, "notes": [format!("bundle {seq} for {}", short(id))], "via": "team",
            }))
        })();
        out.push(match r {
            Ok(v) => (true, v),
            Err(e) => {
                s.audit(
                    "push",
                    actor,
                    json!({"project": project, "channel": channel, "destination": dest, "kind": "team",
                           "to": id, "result": "error", "error": e.to_string()}),
                );
                (false, json!({"destination": dest, "error": e.to_string()}))
            }
        });
    }
    Ok(out)
}

/// `NAME`, `PIT-ID-…` or `NAME=PIT-ID-…` → (identity, name if one was given).
fn parse_member(lib: &Library, raw: &str) -> Result<(String, Option<String>)> {
    let raw = raw.trim();
    let (name, spec) = match raw.split_once('=') {
        Some((n, id)) => (Some(n.trim().to_string()), id.trim()),
        None => (None, raw),
    };
    if spec.to_uppercase().starts_with("PIT-ID-") {
        return Ok((deploy::canonical_id(spec)?, name));
    }
    lib.contacts
        .iter()
        .find(|(_, c)| c.name == spec)
        .map(|(id, c)| (id.clone(), Some(c.name.clone())))
        .ok_or_else(|| {
            Error::NotFound(format!(
                "no contact named {spec} — give their identity instead: --to {spec}=PIT-ID-…"
            ))
        })
}

/// `pit channel share`: add members and send them the channel now.
pub fn share(
    s: &mut Session,
    actor: &str,
    project: &str,
    channel: &str,
    to: &[String],
    trust: bool,
) -> Result<Value> {
    if to.is_empty() {
        return invalid("say who to share it with: --to NAME, --to PIT-ID-… or --to NAME=PIT-ID-…");
    }
    if let Some(m) = &s.lib.channel(project, channel)?.mirror {
        return Err(Error::Refused(format!(
            "{project}/{channel} is a team channel you receive from {}; only they can share it",
            m.from_name
        )));
    }
    target(&s.lib)?;
    let me = my_id(&s.lib);
    let mut adding: Vec<(String, String, bool)> = vec![];
    for raw in to {
        let (id, given) = parse_member(&s.lib, raw)?;
        if id == me {
            return invalid("that is your own identity");
        }
        match s.lib.contacts.get(&id) {
            Some(c) => adding.push((id, c.name.clone(), false)),
            None if trust => {
                let name = given.unwrap_or_else(|| short(&id));
                valid_slug("member name", &name)?;
                adding.push((id, name, true));
            }
            None => {
                return Err(Error::Refused(format!(
                    "{id} is not a confirmed contact; compare it with what they see in `pit identity`, \
                     then run again with --to NAME={id} --trust"
                )))
            }
        }
    }
    let seq = next_seq(&s.lib);
    s.lib.bundle_seq = seq;
    for (id, name, new) in &adding {
        let c = Contact {
            name: name.clone(),
            added: now(),
        };
        if *new {
            s.lib.contacts.insert(id.clone(), c.clone());
        }
        s.lib
            .channel_mut(project, channel)?
            .members
            .insert(id.clone(), c);
    }
    s.save()?;
    s.audit(
        "channel.share",
        actor,
        json!({"project": project, "channel": channel, "members": adding.iter().map(|(id, n, _)| json!({"identity": id, "name": n})).collect::<Vec<_>>()}),
    );
    let ids: Vec<String> = adding.iter().map(|(id, _, _)| id.clone()).collect();
    let results = deliver(s, actor, project, channel, seq, false, Some(&ids))?;
    Ok(json!({
        "channel": format!("{project}/{channel}"),
        "added": adding.iter().map(|(id, n, _)| json!({"identity": id, "name": n})).collect::<Vec<_>>(),
        "results": results.into_iter().map(|(ok, v)| json!({"ok": ok, "result": v})).collect::<Vec<_>>(),
    }))
}

pub fn members(s: &Session, project: &str, channel: &str) -> Result<Value> {
    let ch = s.lib.channel(project, channel)?;
    Ok(json!({
        "channel": format!("{project}/{channel}"),
        "members": ch.members.iter().map(|(id, m)| json!({"identity": id, "name": m.name, "added": fmt_time(m.added)})).collect::<Vec<_>>(),
        "mirror": ch.mirror.as_ref().map(|m| json!({"from": m.from, "from_name": m.from_name, "seq": m.seq, "received": fmt_time(m.received)})),
        "team_target": s.lib.settings.team_target,
    }))
}

/// `pit channel unshare`: stop sending to a member, and take down the last
/// bundle left for them. What they already received stays with them.
pub fn unshare(
    s: &mut Session,
    actor: &str,
    project: &str,
    channel: &str,
    who: &str,
) -> Result<Value> {
    let me = my_id(&s.lib);
    let ch = s.lib.channel_mut(project, channel)?;
    let id = ch
        .members
        .iter()
        .find(|(id, m)| id.as_str() == who || m.name == who)
        .map(|(id, _)| id.clone())
        .ok_or_else(|| Error::NotFound(format!("member {who} of {project}/{channel}")))?;
    let m = ch.members.remove(&id).expect("found above");
    s.save()?;
    s.audit(
        "channel.unshare",
        actor,
        json!({"project": project, "channel": channel, "identity": id, "name": m.name}),
    );
    let name = file_name(&id, &me, project, channel);
    let cleanup = target(&s.lib).and_then(|t| backup::remove_named(&t, &name, SUFFIX));
    Ok(json!({
        "removed": m.name, "identity": id,
        "bundle_removed": cleanup.is_ok(),
        "cleanup_error": cleanup.err().map(|e| e.to_string()),
    }))
}

/// `pit team pull`: open the bundles addressed to this vault and bring each
/// into a read-only mirrored channel. Mirrors already accepted are refreshed
/// when a newer bundle arrives; a new mirror is only created with
/// `accept_new`, and an unconfirmed sender only with their identity in `trust`.
pub fn pull(s: &mut Session, actor: &str, accept_new: bool, trust: &[String]) -> Result<Value> {
    let t = target(&s.lib)?;
    let trust: Vec<String> = trust
        .iter()
        .map(|i| deploy::canonical_id(i))
        .collect::<Result<_>>()?;
    let me = my_id(&s.lib);
    let mut report: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut changed = false;
    for name in backup::list_named(&t, SUFFIX)? {
        let data = match backup::fetch_named(&t, &name, SUFFIX) {
            Ok(d) => d,
            Err(e) => {
                report
                    .entry("errors")
                    .or_default()
                    .push(json!({"file": name, "error": e.to_string()}));
                continue;
            }
        };
        // Bundles for other people share the folder; they are not ours to open.
        let Ok(h) = deploy::peek(&data) else { continue };
        if deploy::canonical_id(&h.to).ok().as_deref() != Some(me.as_str()) || h.from == me {
            continue;
        }
        let at = format!("{}/{}", h.project, h.channel);
        let got = match deploy::open(&s.lib.owner.identity_secret, &data) {
            Ok(o) => o,
            Err(e) => {
                report
                    .entry("errors")
                    .or_default()
                    .push(json!({"channel": at, "from": h.from, "error": e.to_string()}));
                continue;
            }
        };
        let from = got.header.from.clone();
        let entry =
            json!({"channel": at, "from": from, "from_name": got.from_name, "seq": got.header.seq});
        if !s.lib.contacts.contains_key(&from) {
            if !trust.contains(&from) {
                report.entry("unconfirmed").or_default().push(entry);
                continue;
            }
            s.lib.contacts.insert(
                from.clone(),
                Contact {
                    name: got.from_name.clone(),
                    added: now(),
                },
            );
            changed = true;
        }
        let existing = s
            .lib
            .projects
            .get(&got.header.project)
            .and_then(|p| p.channels.get(&got.header.channel));
        let outcome = match existing {
            Some(ch) => match &ch.mirror {
                Some(m) if m.from == from && got.header.seq > m.seq => "updated",
                Some(m) if m.from == from && got.header.seq == m.seq => "unchanged",
                Some(m) if m.from == from => "older",
                _ => "conflict",
            },
            None if accept_new => "added",
            None => "new",
        };
        match outcome {
            "updated" | "added" => match apply(s, &got) {
                Ok(()) => {
                    changed = true;
                    s.audit(
                        "team.pull",
                        actor,
                        json!({"channel": at, "from": from, "seq": got.header.seq, "outcome": outcome,
                               "keys": got.items.iter().map(|i| i.name.clone()).collect::<Vec<_>>()}),
                    );
                    report.entry(outcome).or_default().push(entry);
                }
                Err(e) => {
                    let mut e2 = entry;
                    e2["error"] = json!(e.to_string());
                    report.entry("errors").or_default().push(e2);
                }
            },
            _ => report.entry(outcome).or_default().push(entry),
        }
    }
    if changed {
        s.save()?;
    }
    Ok(json!(report))
}

/// Write an opened team bundle into its mirrored channel, creating the
/// project and channel if needed. Secrets whose value did not change keep
/// their id and history.
fn apply(s: &mut Session, got: &deploy::Opened) -> Result<()> {
    let (p, c) = (&got.header.project, &got.header.channel);
    valid_slug("project", p)?;
    valid_channel(c)?;
    for it in &got.items {
        valid_name("secret", &it.name)?;
        if let Some(f) = &it.filename {
            if !crate::model::safe_relative(f) {
                return invalid(format!("{} has an unsafe file name", it.name));
            }
        }
    }
    let project = s.lib.projects.entry(p.clone()).or_insert_with(|| Project {
        name: p.clone(),
        description: String::new(),
        created: now(),
        secrets: BTreeMap::new(),
        channels: BTreeMap::new(),
    });
    if !project.channels.contains_key(c.as_str()) {
        crate::ops::add_channel_path(project, c, "", Some(got.protected));
    }
    let keys = &s.keys;
    let ch = project.channels.get_mut(c.as_str()).expect("just made");
    let mut old = std::mem::take(&mut ch.secrets);
    for it in &got.items {
        let protection = if it.protection == "plain" {
            Protection::Plain
        } else {
            Protection::Sealed
        };
        let kind = match &it.filename {
            Some(f) => Kind::File {
                filename: f.clone(),
            },
            None => Kind::Text,
        };
        let mut sec: Secret = match old.remove(&it.name) {
            Some(sec) if sec.protection == protection && sec.kind == kind => sec,
            _ => crate::ops::new_secret(&it.name, protection, kind),
        };
        sec.description = it.description.clone();
        if sec.fingerprint() != Some(crypto::fingerprint(&keys.fp, &it.value).as_str()) {
            values::set(keys, &mut sec, &it.value)?;
        }
        ch.secrets.insert(it.name.clone(), sec);
    }
    ch.inherit = false;
    ch.protected = got.protected;
    ch.mirror = Some(Mirror {
        from: got.header.from.clone(),
        from_name: got.from_name.clone(),
        seq: got.header.seq,
        received: now(),
    });
    Ok(())
}
