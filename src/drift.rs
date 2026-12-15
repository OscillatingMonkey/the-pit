//! What changed since the last push (ADR-0006). A push records the
//! fingerprint of each value it sent; `pit diff` compares those with the
//! values the pit holds now and, for files on this machine, with what the
//! files hold. Only names and labels leave this module.

use serde_json::{json, Value};

use crate::agent::Session;
use crate::crypto;
use crate::error::Result;
use crate::model::{fmt_time, Destination};
use crate::rail::{self, Ctx};

/// A secret a destination receives: the name it is delivered as, its file
/// name (file secrets), and its current fingerprint.
pub struct Current {
    pub name: String,
    pub filename: Option<String>,
    pub fp: String,
}

/// Which comparison `pit diff` could make for a destination kind.
fn check(kind: &str) -> &'static str {
    match kind {
        "dotenv" | "files" => "values compared",
        "fly" | "vercel" | "github" => "names only",
        _ => "last push only",
    }
}

/// Add drift to one destination's `remote` entry: names changed in the pit
/// since the last push, and, where the destination can be read back, names
/// whose value there is not the pit's.
pub fn annotate(
    entry: &mut Value,
    s: &Session,
    d: &Destination,
    current: &[Current],
    ctx: &Ctx,
) -> Result<()> {
    entry["check"] = json!(check(&d.kind));
    entry["last_push"] = json!((d.pushed_at > 0).then(|| fmt_time(d.pushed_at)));
    entry["changed_since_push"] = json!(current
        .iter()
        .filter(|c| d.pushed.get(&c.name).is_some_and(|fp| *fp != c.fp))
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>());
    if !matches!(d.kind.as_str(), "dotenv" | "files") {
        return Ok(());
    }
    let names: Vec<(String, Option<String>)> = current
        .iter()
        .map(|c| (c.name.clone(), c.filename.clone()))
        .collect();
    // A rendered file that does not exist yet holds nothing.
    let missing = d.kind == "dotenv" && !crate::paths::expand_tilde(ctx.req("path")?).exists();
    let found = if missing {
        vec![]
    } else {
        rail::local::read_back(&d.kind, ctx, &names)?
    };
    let mut differs = vec![];
    let mut there = vec![];
    for (name, value) in &found {
        if let Some(c) = current.iter().find(|c| c.name == *name) {
            there.push(name.clone());
            if crypto::fingerprint(&s.keys.fp, value) != c.fp {
                differs.push(name.clone());
            }
        }
    }
    entry["differs_there"] = json!(differs);
    if d.kind == "files" {
        // A folder of files cannot be listed by name, but each expected file can be looked for.
        entry["missing_there"] = json!(current
            .iter()
            .filter(|c| !there.contains(&c.name))
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>());
        entry["only_there"] = json!([]);
        entry["in_both"] = json!(there.len());
        if let Some(m) = entry.as_object_mut() {
            m.remove("note");
        }
    }
    Ok(())
}
