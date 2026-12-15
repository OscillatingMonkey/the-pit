//! Channel bundles: one channel's values, sealed from one vault's identity to
//! one other identity, for a server or CI job (a deploy key, ADR-0009) or for a
//! teammate's vault (a team channel, ADR-0010).
//!
//! The values are encrypted under a fresh key (XChaCha20-Poly1305). That key is
//! boxed from the sender's identity to the recipient's (crypto_box), so only
//! the recipient can open it and it is authenticated as coming from the
//! sender. The header — who from, who to, which project and channel, and the
//! push number — is the AAD of the payload, so none of it can be changed or
//! moved to another bundle without the payload failing to open.
//!
//! The push number (`seq`) only grows: a receiver that remembers the highest
//! number it has used can tell an older bundle from the current one.
//!
//! A deploy key is an X25519 key pair made on the server with no vault. Its
//! private half is a `PIT-DK-…` code kept in a file or in `PIT_DEPLOY_KEY`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crypto_box::aead::generic_array::GenericArray;
use crypto_box::aead::{Aead, AeadCore};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, b64, Key, Sealed};
use crate::error::{invalid, Error, Result};
use crate::{codes, paths};

pub const FORMAT: &str = "the-pit-channel/1";
pub const KEY_KIND: &str = "DK";
pub const KEY_ENV: &str = "PIT_DEPLOY_KEY";
pub const STATE_ENV: &str = "PIT_DEPLOY_STATE";

/// One secret in a channel bundle.
#[derive(Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `sealed` or `plain`: how the receiving vault stores it.
    #[serde(default = "sealed")]
    pub protection: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(with = "b64")]
    pub value: Vec<u8>,
}

fn sealed() -> String {
    "sealed".into()
}

impl Drop for Item {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Inner {
    from_name: String,
    #[serde(default)]
    protected: bool,
    items: Vec<Item>,
}

/// What anyone holding a bundle can read: who it is from and for, which
/// channel, and its push number. Never a value.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub format: String,
    pub from: String,
    pub to: String,
    pub project: String,
    pub channel: String,
    pub seq: u64,
    pub created: i64,
}

impl Header {
    fn aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.format, self.from, self.to, self.project, self.channel, self.seq, self.created
        )
        .into_bytes()
    }
}

#[derive(Serialize, Deserialize)]
struct File {
    #[serde(flatten)]
    header: Header,
    #[serde(with = "b64")]
    nonce: Vec<u8>,
    #[serde(with = "b64")]
    key: Vec<u8>,
    payload: Sealed,
}

pub struct Opened {
    pub header: Header,
    pub from_name: String,
    pub protected: bool,
    pub items: Vec<Item>,
}

/// `PIT-ID-…` → the 32-byte public key.
pub fn identity_key(id: &str) -> Result<[u8; 32]> {
    codes::decode("ID", id)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid("identity has the wrong length".into()))
}

/// The canonical spelling of an identity (upper case, no stray spaces).
pub fn canonical_id(id: &str) -> Result<String> {
    Ok(codes::encode("ID", &identity_key(id)?))
}

fn secret_key(b: &[u8]) -> Result<SecretKey> {
    SecretKey::from_slice(b).map_err(|_| Error::Crypto("identity has the wrong length".into()))
}

pub struct Seal<'a> {
    pub from_secret: &'a [u8],
    pub from_name: &'a str,
    pub to: &'a str,
    pub project: &'a str,
    pub channel: &'a str,
    pub protected: bool,
    pub seq: u64,
}

pub fn seal(p: Seal, items: Vec<Item>) -> Result<Vec<u8>> {
    let sk = secret_key(p.from_secret)?;
    let to_pk = PublicKey::from(identity_key(p.to)?);
    let header = Header {
        format: FORMAT.into(),
        from: codes::encode("ID", sk.public_key().as_bytes()),
        to: canonical_id(p.to)?,
        project: p.project.into(),
        channel: p.channel.into(),
        seq: p.seq,
        created: crate::model::now(),
    };
    let inner = Inner {
        from_name: p.from_name.into(),
        protected: p.protected,
        items,
    };
    let pt = Zeroizing::new(serde_json::to_vec(&inner)?);
    let bk = Key::generate();
    let payload = crypto::seal(&bk, &pt, &header.aad());
    let nonce = SalsaBox::generate_nonce(&mut rand_core::OsRng);
    let key = SalsaBox::new(&to_pk, &sk)
        .encrypt(&nonce, bk.as_bytes().as_slice())
        .map_err(|_| Error::Crypto("box".into()))?;
    Ok(serde_json::to_vec_pretty(&File {
        header,
        nonce: nonce.to_vec(),
        key,
        payload,
    })?)
}

fn parse(data: &[u8]) -> Result<File> {
    let f: File = serde_json::from_slice(data)
        .map_err(|_| Error::Invalid("that is not a channel bundle".into()))?;
    if f.header.format != FORMAT {
        return invalid(format!("unknown channel bundle format {}", f.header.format));
    }
    Ok(f)
}

/// The header, without opening anything.
pub fn peek(data: &[u8]) -> Result<Header> {
    parse(data).map(|f| f.header)
}

/// Open a bundle with the recipient's identity secret.
pub fn open(identity_secret: &[u8], data: &[u8]) -> Result<Opened> {
    let f = parse(data)?;
    let sk = secret_key(identity_secret)?;
    let me = codes::encode("ID", sk.public_key().as_bytes());
    if canonical_id(&f.header.to)? != me {
        return Err(Error::Refused(format!(
            "this bundle was made for {}, not for this key ({me})",
            f.header.to
        )));
    }
    let from = PublicKey::from(identity_key(&f.header.from)?);
    if f.nonce.len() != 24 {
        return invalid("bundle nonce has the wrong length");
    }
    let bk = Zeroizing::new(
        SalsaBox::new(&from, &sk)
            .decrypt(GenericArray::from_slice(&f.nonce), f.key.as_slice())
            .map_err(|_| Error::Denied)?,
    );
    let pt = crypto::open(&Key::from_bytes(&bk)?, &f.payload, &f.header.aad())?;
    let inner: Inner = serde_json::from_slice(&pt)?;
    Ok(Opened {
        header: f.header,
        from_name: inner.from_name,
        protected: inner.protected,
        items: inner.items,
    })
}

// ---------------------------------------------------------------------------
// deploy keys (no vault, no agent)

/// `$XDG_CONFIG_HOME/pit`, or `~/.config/pit`.
fn config_dir() -> PathBuf {
    match std::env::var("XDG_CONFIG_HOME") {
        Ok(d) if !d.is_empty() => PathBuf::from(d).join("pit"),
        _ => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config/pit"),
    }
}

pub fn default_key_path() -> PathBuf {
    config_dir().join("deploy.key")
}

/// A new deploy key: the `PIT-DK-…` code for the private half, and the
/// `PIT-ID-…` identity to give the vault that pushes to it.
pub fn new_key() -> (Zeroizing<String>, String) {
    let sk = SecretKey::generate(&mut rand_core::OsRng);
    let id = codes::encode("ID", sk.public_key().as_bytes());
    let bytes = Zeroizing::new(sk.to_bytes());
    (
        Zeroizing::new(codes::encode(KEY_KIND, bytes.as_slice())),
        id,
    )
}

/// Write a new key to `path` (0600). An existing key is never replaced
/// unless `force`: bundles made for it could no longer be opened.
pub fn write_key(path: &Path, code: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(Error::Exists(format!(
            "{} already holds a deploy key; bundles made for it would stop opening. \
             Use --force to replace it, or --out to write somewhere else",
            path.display()
        )));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !dir.exists() {
        paths::private_dir(dir)?;
    }
    paths::write_private(path, format!("{code}\n").as_bytes())
}

/// The deploy key's private half, from `--key FILE`, then `PIT_DEPLOY_KEY`,
/// then the default file. Returns the key and where it came from.
pub fn load_key(path: Option<&Path>) -> Result<(Zeroizing<Vec<u8>>, String)> {
    let (text, from) = match path {
        Some(p) => (read_key_file(p)?, p.display().to_string()),
        None => match std::env::var(KEY_ENV) {
            Ok(v) if !v.trim().is_empty() => (Zeroizing::new(v), KEY_ENV.to_string()),
            _ => {
                let p = default_key_path();
                if !p.exists() {
                    return Err(Error::NotFound(format!(
                        "deploy key: no --key FILE, no {KEY_ENV}, and nothing at {}. \
                         Create one with `pit deploy-key new`",
                        p.display()
                    )));
                }
                (read_key_file(&p)?, p.display().to_string())
            }
        },
    };
    let key = codes::decode(KEY_KIND, text.trim()).map_err(|_| {
        Error::Invalid(format!(
            "{from} does not hold a deploy key (PIT-DK-…); it may be cut short"
        ))
    })?;
    if key.len() != 32 {
        return invalid(format!("{from} holds a deploy key of the wrong length"));
    }
    Ok((key, from))
}

fn read_key_file(p: &Path) -> Result<Zeroizing<String>> {
    fs::read_to_string(p)
        .map(Zeroizing::new)
        .map_err(|e| Error::Invalid(format!("cannot read deploy key {}: {e}", p.display())))
}

pub fn public_id(secret: &[u8]) -> Result<String> {
    Ok(codes::encode(
        "ID",
        secret_key(secret)?.public_key().as_bytes(),
    ))
}

#[derive(Serialize, Deserialize, Default)]
struct Seen {
    #[serde(default)]
    channels: BTreeMap<String, SeenEntry>,
}

#[derive(Serialize, Deserialize)]
struct SeenEntry {
    from: String,
    seq: u64,
}

/// Where a server remembers the newest bundle it has used, per channel.
pub fn state_path() -> PathBuf {
    match std::env::var(STATE_ENV) {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => config_dir().join("deploy-seen.json"),
    }
}

/// Refuse a bundle older than one already used for the same channel, or one
/// from a different vault than before; remember this one otherwise. The same
/// bundle can be used again (a restart runs the same file).
pub fn check_newer(h: &Header) -> Result<()> {
    let path = state_path();
    let mut seen: Seen = match fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| {
            Error::Invalid(format!(
                "{} is not a deploy state file; move it away to start over",
                path.display()
            ))
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Seen::default(),
        Err(e) => return Err(e.into()),
    };
    let at = format!("{}/{}", h.project, h.channel);
    if let Some(e) = seen.channels.get(&at) {
        if e.from != h.from {
            return Err(Error::Refused(format!(
                "this bundle for {at} comes from {}, but bundles for it have come from {}. \
                 If the vault that pushes it really changed, remove {at} from {}",
                h.from,
                e.from,
                path.display()
            )));
        }
        if h.seq < e.seq {
            return Err(Error::Refused(format!(
                "this bundle for {at} is older (push {}) than one already used here (push {}); \
                 push the channel again from the vault",
                h.seq, e.seq
            )));
        }
        if h.seq == e.seq {
            return Ok(());
        }
    }
    seen.channels.insert(
        at,
        SeenEntry {
            from: h.from.clone(),
            seq: h.seq,
        },
    );
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !dir.exists() {
            paths::private_dir(dir)?;
        }
    }
    paths::write_private(&path, &serde_json::to_vec_pretty(&seen)?).map_err(|e| {
        Error::Invalid(format!(
            "could not record the bundle in {} ({e}); set {STATE_ENV} to a writable file",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(n: &str, v: &str) -> Item {
        Item {
            name: n.into(),
            description: String::new(),
            protection: "sealed".into(),
            filename: None,
            value: v.as_bytes().to_vec(),
        }
    }

    fn make(from: &SecretKey, to: &str, seq: u64) -> Vec<u8> {
        seal(
            Seal {
                from_secret: &from.to_bytes(),
                from_name: "alice",
                to,
                project: "app",
                channel: "production",
                protected: true,
                seq,
            },
            vec![item("API_KEY", "sk_live_1")],
        )
        .unwrap()
    }

    #[test]
    fn round_trip_only_for_the_recipient() {
        let alice = SecretKey::generate(&mut rand_core::OsRng);
        let (code, id) = new_key();
        let server = codes::decode(KEY_KIND, &code).unwrap();
        let b = make(&alice, &id, 7);
        assert!(!String::from_utf8_lossy(&b).contains("sk_live"));
        let o = open(&server, &b).unwrap();
        assert_eq!(o.items[0].value, b"sk_live_1");
        assert_eq!(o.from_name, "alice");
        assert!(o.protected);
        assert_eq!(o.header.seq, 7);
        assert_eq!(
            o.header.from,
            codes::encode("ID", alice.public_key().as_bytes())
        );
        // someone else's key cannot open it
        let other = SecretKey::generate(&mut rand_core::OsRng);
        assert!(open(&other.to_bytes(), &b).is_err());
    }

    #[test]
    fn header_is_bound_to_the_payload() {
        let alice = SecretKey::generate(&mut rand_core::OsRng);
        let (code, id) = new_key();
        let server = codes::decode(KEY_KIND, &code).unwrap();
        let b = make(&alice, &id, 7);
        for (field, val) in [
            ("seq", serde_json::json!(8)),
            ("channel", serde_json::json!("development")),
            ("project", serde_json::json!("other")),
            ("created", serde_json::json!(1)),
        ] {
            let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            v[field] = val;
            let t = serde_json::to_vec(&v).unwrap();
            assert!(open(&server, &t).is_err(), "changing {field} must fail");
        }
        // a different claimed sender fails authentication
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let mallory = SecretKey::generate(&mut rand_core::OsRng);
        v["from"] = serde_json::json!(codes::encode("ID", mallory.public_key().as_bytes()));
        assert!(open(&server, &serde_json::to_vec(&v).unwrap()).is_err());
    }
}
