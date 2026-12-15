//! Following another machine's vault through one of its backup targets
//! (ADR-0008). The state lives beside the vault, not in the library, because
//! every applied snapshot replaces the library with the main machine's.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::backup::{self, Target};
use crate::error::{Error, Result};
use crate::paths;

pub const DEFAULT_INTERVAL_SECS: u64 = 15 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    /// What the person typed (`dir:PATH`, `ssh:…`, a target name), for messages.
    pub label: String,
    pub target: Target,
    pub vault_id: String,
    /// The newest library generation applied here. Only a newer one is applied.
    pub generation: u64,
    #[serde(default)]
    pub snapshot: String,
    /// When a snapshot was last applied.
    pub updated: i64,
    /// When the target was last checked, and what went wrong if it could not be read.
    #[serde(default)]
    pub checked: i64,
    #[serde(default)]
    pub error: Option<String>,
    /// The main machine's `follow_interval_secs`, as last seen in an open session,
    /// so the agent knows it while locked.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

fn default_interval() -> u64 {
    DEFAULT_INTERVAL_SECS
}

fn path() -> PathBuf {
    paths::state_dir().join("follow.json")
}

/// The follow state, if this vault follows a target.
pub fn load() -> Option<State> {
    std::fs::read(path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

pub fn save(st: &State) -> Result<()> {
    paths::private_dir(&paths::state_dir())?;
    paths::write_private(&path(), &serde_json::to_vec_pretty(st)?)
}

pub fn remove() -> Result<()> {
    match std::fs::remove_file(path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The refusal every change gets on a following vault.
pub fn refusal(label: &str) -> Error {
    Error::Refused(format!(
        "this vault follows {label} and is read-only — make the change on the main machine, or `pit follow --off` to make this one independent"
    ))
}

/// This vault's newest snapshot among `names`, by when it was taken, and the
/// generation its name gives. Names without a generation are skipped. Going by
/// time, not generation, means snapshots made before the main machine restored
/// an older backup are never mistaken for newer ones.
pub fn newest(names: &[String], vault_id: &str) -> Option<(String, u64)> {
    let prefix = format!("the-pit-{}-", vault_id.get(..8).unwrap_or(vault_id));
    names
        .iter()
        .filter(|n| n.starts_with(&prefix))
        .filter_map(|n| match backup::parse_name(n) {
            Some((t, Some(g))) => Some(((t, g), n)),
            _ => None,
        })
        .max_by_key(|(k, _)| *k)
        .map(|((_, g), n)| (n.clone(), g))
}

/// The newest snapshot among `names` by when it was taken, whichever vault it holds.
pub fn newest_any(names: &[String]) -> Option<String> {
    names
        .iter()
        .filter_map(|n| backup::parse_name(n).map(|(t, g)| ((t, g.unwrap_or(0)), n)))
        .max_by_key(|(k, _)| *k)
        .map(|(_, n)| n.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(vault: &str, stamp: &str, g: u64) -> String {
        format!("the-pit-{vault}-{stamp}-g{g}.pitvault")
    }

    #[test]
    fn picks_this_vaults_newest_snapshot_by_time() {
        let names = vec![
            name("aaaaaaaa", "20261201-100000", 50),
            name("aaaaaaaa", "20261202-100000", 7),
            name("aaaaaaaa", "20261202-100000", 8),
            name("bbbbbbbb", "20261204-100000", 99),
            "the-pit-aaaaaaaa-20261205-100000.pitvault".into(),
        ];
        assert_eq!(
            newest(&names, "aaaaaaaa-full-id"),
            Some((name("aaaaaaaa", "20261202-100000", 8), 8))
        );
        assert_eq!(newest(&names, "cccccccc"), None);
    }

    #[test]
    fn newest_any_goes_by_time() {
        let names = vec![
            name("aaaaaaaa", "20261201-100000", 50),
            name("bbbbbbbb", "20261202-100000", 1),
        ];
        assert_eq!(
            newest_any(&names),
            Some(name("bbbbbbbb", "20261202-100000", 1))
        );
    }
}
