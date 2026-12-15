//! The operating system's credential store. On macOS, the login Keychain; on
//! Linux, the freedesktop Secret Service (GNOME Keyring, KWallet, KeePassXC)
//! when one is running; on Windows, Credential Manager (ADR-0014). Holds only the device unlock key, the newest library
//! generation, the wrong-guess counter and backup-target credentials.

use zeroize::Zeroizing;

#[cfg(any(feature = "e2e", not(any(target_os = "linux", windows))))]
use crate::error::Error;
use crate::error::Result;

pub const SERVICE: &str = "dev.thepit";

#[cfg(all(target_os = "macos", not(feature = "e2e")))]
pub fn set(account: &str, secret: &[u8]) -> Result<()> {
    use security_framework::passwords::{delete_generic_password, set_generic_password};
    let _ = delete_generic_password(SERVICE, account);
    set_generic_password(SERVICE, account, secret)
        .map_err(|e| Error::Crypto(format!("keychain: {e}")))
}

#[cfg(all(target_os = "macos", not(feature = "e2e")))]
pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use security_framework::passwords::get_generic_password;
    match get_generic_password(SERVICE, account) {
        Ok(v) => Ok(Some(Zeroizing::new(v))),
        Err(e) if e.code() == -25300 => Ok(None),
        Err(e) => Err(Error::Crypto(format!("keychain: {e}"))),
    }
}

#[cfg(all(target_os = "macos", not(feature = "e2e")))]
pub fn delete(account: &str) -> Result<()> {
    use security_framework::passwords::delete_generic_password;
    match delete_generic_password(SERVICE, account) {
        Ok(()) => Ok(()),
        Err(e) if e.code() == -25300 => Ok(()),
        Err(e) => Err(Error::Crypto(format!("keychain: {e}"))),
    }
}

/// Which credential store this computer has, for `pit doctor`. `None` when
/// there is none: items are then not kept anywhere outside the vault folder.
#[cfg(all(target_os = "macos", not(feature = "e2e")))]
pub fn backend() -> Option<&'static str> {
    Some("macOS Keychain")
}

// ADR-0007: on Linux the same items go to the Secret Service. Without one (a
// headless server), set fails, get finds nothing and delete does nothing —
// exactly what Linux did before.
#[cfg(all(target_os = "linux", not(feature = "e2e")))]
pub fn set(account: &str, secret: &[u8]) -> Result<()> {
    secret_service::set(account, secret)
}

#[cfg(all(target_os = "linux", not(feature = "e2e")))]
pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    secret_service::get(account)
}

#[cfg(all(target_os = "linux", not(feature = "e2e")))]
pub fn delete(account: &str) -> Result<()> {
    secret_service::delete(account)
}

#[cfg(all(target_os = "linux", not(feature = "e2e")))]
pub fn backend() -> Option<&'static str> {
    secret_service::available().then_some("Secret Service")
}

// ADR-0014: on Windows the same items are generic credentials in Credential Manager, named
// "dev.thepit/<account>". Windows keeps them encrypted for this user's logon.
#[cfg(all(windows, not(feature = "e2e")))]
pub fn set(account: &str, secret: &[u8]) -> Result<()> {
    wincred::set(account, secret)
}
#[cfg(all(windows, not(feature = "e2e")))]
pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    wincred::get(account)
}
#[cfg(all(windows, not(feature = "e2e")))]
pub fn delete(account: &str) -> Result<()> {
    wincred::delete(account)
}
#[cfg(all(windows, not(feature = "e2e")))]
pub fn backend() -> Option<&'static str> {
    Some("Windows Credential Manager")
}

#[cfg(all(windows, not(feature = "e2e")))]
mod wincred {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_MAX_CREDENTIAL_BLOB_SIZE,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    use zeroize::Zeroizing;

    use super::SERVICE;
    use crate::error::{Error, Result};
    use crate::win::wide;

    fn target(account: &str) -> Vec<u16> {
        wide(format!("{SERVICE}/{account}"))
    }

    fn err() -> Error {
        Error::Crypto(format!(
            "Credential Manager: {}",
            std::io::Error::last_os_error()
        ))
    }

    fn not_found() -> bool {
        std::io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32)
    }

    pub fn set(account: &str, secret: &[u8]) -> Result<()> {
        if secret.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
            return Err(Error::Invalid(format!(
                "{account} is too large for Credential Manager ({} bytes, at most {CRED_MAX_CREDENTIAL_BLOB_SIZE})",
                secret.len()
            )));
        }
        let mut name = target(account);
        let mut user = wide(account);
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: name.as_mut_ptr(),
            CredentialBlobSize: secret.len() as u32,
            CredentialBlob: secret.as_ptr() as *mut u8,
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user.as_mut_ptr(),
            ..Default::default()
        };
        if unsafe { CredWriteW(&cred, 0) } == 0 {
            return Err(err());
        }
        Ok(())
    }

    pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
        if unsafe { CredReadW(target(account).as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) } == 0 {
            return if not_found() { Ok(None) } else { Err(err()) };
        }
        unsafe {
            let c = &*cred;
            let blob = c.CredentialBlob;
            let n = c.CredentialBlobSize as usize;
            let v = if blob.is_null() {
                Zeroizing::new(Vec::new())
            } else {
                let v = Zeroizing::new(std::slice::from_raw_parts(blob, n).to_vec());
                std::ptr::write_bytes(blob, 0, n);
                v
            };
            CredFree(cred as *const _);
            Ok(Some(v))
        }
    }

    pub fn delete(account: &str) -> Result<()> {
        if unsafe { CredDeleteW(target(account).as_ptr(), CRED_TYPE_GENERIC, 0) } == 0
            && !not_found()
        {
            return Err(err());
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows, feature = "e2e")))]
pub fn set(_account: &str, _secret: &[u8]) -> Result<()> {
    Err(Error::Invalid("no OS keychain on this platform yet".into()))
}
#[cfg(not(any(target_os = "macos", target_os = "linux", windows, feature = "e2e")))]
pub fn get(_account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(None)
}
#[cfg(not(any(target_os = "macos", target_os = "linux", windows, feature = "e2e")))]
pub fn delete(_account: &str) -> Result<()> {
    Ok(())
}
#[cfg(not(any(target_os = "macos", target_os = "linux", windows, feature = "e2e")))]
pub fn backend() -> Option<&'static str> {
    None
}

// ADR-0013: test builds keep keychain items as files inside the throwaway PIT_HOME, so the
// end-to-end suite never touches the login Keychain (each rebuilt binary would make macOS
// ask the user for their password). Release builds are made without this feature.
#[cfg(feature = "e2e")]
fn test_item(account: &str) -> std::path::PathBuf {
    let safe: String = account
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    crate::paths::home().join("test-keychain").join(safe)
}
#[cfg(feature = "e2e")]
pub fn set(account: &str, secret: &[u8]) -> Result<()> {
    let p = test_item(account);
    if let Some(dir) = p.parent() {
        crate::paths::private_dir(dir)?;
    }
    crate::paths::write_private(&p, secret)
}
#[cfg(feature = "e2e")]
pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match std::fs::read(test_item(account)) {
        Ok(v) => Ok(Some(Zeroizing::new(v))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Crypto(format!("test keychain: {e}"))),
    }
}
#[cfg(feature = "e2e")]
pub fn delete(account: &str) -> Result<()> {
    match std::fs::remove_file(test_item(account)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Crypto(format!("test keychain: {e}"))),
    }
}
#[cfg(feature = "e2e")]
pub fn backend() -> Option<&'static str> {
    Some("test keychain (files in PIT_HOME)")
}

/// The attributes that find one item: the same service/account pair the macOS
/// Keychain uses, so both platforms name items the same way.
#[cfg_attr(not(all(target_os = "linux", not(feature = "e2e"))), allow(dead_code))]
fn attributes(account: &str) -> std::collections::HashMap<&'static str, String> {
    std::collections::HashMap::from([
        ("service", SERVICE.to_string()),
        ("account", account.to_string()),
    ])
}

#[cfg_attr(not(all(target_os = "linux", not(feature = "e2e"))), allow(dead_code))]
fn label(account: &str) -> String {
    format!("The Pit ({account})")
}

/// A small client for the freedesktop Secret Service API over the D-Bus
/// session bus. Secrets travel in a "plain" session: the session bus is a
/// private Unix socket of this user, the same channel `secret-tool` uses.
#[cfg(all(target_os = "linux", not(feature = "e2e")))]
mod secret_service {
    use std::collections::HashMap;
    use std::time::Duration;

    use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Variant};
    use zeroize::Zeroizing;

    use super::{attributes, label};
    use crate::error::{Error, Result};

    const DEST: &str = "org.freedesktop.secrets";
    const ROOT: &str = "/org/freedesktop/secrets";
    const SERVICE_IF: &str = "org.freedesktop.Secret.Service";
    const COLLECTION_IF: &str = "org.freedesktop.Secret.Collection";
    const ITEM_IF: &str = "org.freedesktop.Secret.Item";

    /// (session, parameters, value, content type): the Secret Service's `Secret` struct.
    type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

    struct Client {
        conn: Connection,
        session: OwnedObjectPath,
    }

    fn err(e: impl std::fmt::Display) -> Error {
        Error::Crypto(format!("Secret Service: {e}"))
    }

    fn locked() -> Error {
        Error::Invalid(
            "the Secret Service keyring is locked — unlock it (log in to the desktop, or open your keyring app) and try again".into(),
        )
    }

    /// Connect and open a session; `None` when no Secret Service answers.
    async fn open() -> Option<Client> {
        let conn = zbus::conn::Builder::session()
            .method_timeout(Duration::from_secs(10))
            .build()
            .await
            .ok()?;
        let reply = conn
            .call_method(
                Some(DEST),
                ROOT,
                Some(SERVICE_IF),
                "OpenSession",
                &("plain", Variant::from("")),
            )
            .await
            .ok()?;
        let body = reply.body();
        let (_, session): (OwnedVariant, OwnedObjectPath) = body.deserialize().ok()?;
        Some(Client { conn, session })
    }

    impl Client {
        async fn call<B, R>(&self, path: &str, iface: &str, method: &str, body: &B) -> Result<R>
        where
            B: serde::Serialize + zbus::DynamicType,
            R: for<'d> serde::Deserialize<'d> + zbus::Type,
        {
            let reply = self
                .conn
                .call_method(Some(DEST), path, Some(iface), method, body)
                .await
                .map_err(err)?;
            let body = reply.body();
            body.deserialize::<R>().map_err(err)
        }

        /// Unlock objects without a prompt; a prompt means a person must unlock the keyring.
        async fn unlock(&self, objects: &[OwnedObjectPath]) -> Result<()> {
            let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
                self.call(ROOT, SERVICE_IF, "Unlock", &(objects,)).await?;
            if prompt.as_str() == "/" {
                Ok(())
            } else {
                Err(locked())
            }
        }

        async fn find(&self, account: &str) -> Result<Option<OwnedObjectPath>> {
            let (unlocked, locked_items): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
                .call(ROOT, SERVICE_IF, "SearchItems", &(attributes(account),))
                .await?;
            if let Some(item) = unlocked.into_iter().next() {
                return Ok(Some(item));
            }
            match locked_items.into_iter().next() {
                Some(item) => {
                    self.unlock(std::slice::from_ref(&item)).await?;
                    Ok(Some(item))
                }
                None => Ok(None),
            }
        }

        async fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            let Some(item) = self.find(account).await? else {
                return Ok(None);
            };
            let (_, _, value, _): Secret = self
                .call(item.as_str(), ITEM_IF, "GetSecret", &(&self.session,))
                .await?;
            Ok(Some(Zeroizing::new(value)))
        }

        async fn set(&self, account: &str, secret: &[u8]) -> Result<()> {
            let (collection,): (OwnedObjectPath,) = self
                .call(ROOT, SERVICE_IF, "ReadAlias", &("default",))
                .await?;
            if collection.as_str() == "/" {
                return Err(Error::Invalid(
                    "the Secret Service has no default keyring — create one in your keyring app"
                        .into(),
                ));
            }
            self.unlock(std::slice::from_ref(&collection)).await?;
            let props: HashMap<&str, Variant<'_>> = HashMap::from([
                (
                    "org.freedesktop.Secret.Item.Label",
                    Variant::from(label(account)),
                ),
                (
                    "org.freedesktop.Secret.Item.Attributes",
                    Variant::from(attributes(account)),
                ),
            ]);
            let value = Zeroizing::new(secret.to_vec());
            let session: ObjectPath<'_> = self.session.as_ref();
            let s = (
                session,
                &[] as &[u8],
                value.as_slice(),
                "application/octet-stream",
            );
            let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = self
                .call(
                    collection.as_str(),
                    COLLECTION_IF,
                    "CreateItem",
                    &(props, s, true),
                )
                .await?;
            if prompt.as_str() == "/" {
                Ok(())
            } else {
                Err(locked())
            }
        }

        async fn delete(&self, account: &str) -> Result<()> {
            // Several items can match if another program made one too; remove them all.
            for _ in 0..16 {
                let Some(item) = self.find(account).await? else {
                    break;
                };
                let (prompt,): (OwnedObjectPath,) =
                    self.call(item.as_str(), ITEM_IF, "Delete", &()).await?;
                if prompt.as_str() != "/" {
                    return Err(locked());
                }
            }
            Ok(())
        }
    }

    pub fn available() -> bool {
        zbus::block_on(open()).is_some()
    }

    pub fn set(account: &str, secret: &[u8]) -> Result<()> {
        zbus::block_on(async {
            match open().await {
                Some(c) => c.set(account, secret).await,
                None => Err(Error::Invalid(
                    "no Secret Service found (GNOME Keyring, KWallet or KeePassXC) — start one in this login session".into(),
                )),
            }
        })
    }

    pub fn get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        zbus::block_on(async {
            match open().await {
                Some(c) => c.get(account).await,
                None => Ok(None),
            }
        })
    }

    pub fn delete(account: &str) -> Result<()> {
        zbus::block_on(async {
            match open().await {
                Some(c) => c.delete(account).await,
                None => Ok(()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_are_named_like_the_macos_keychain() {
        let a = attributes("vault-abc-generation");
        assert_eq!(a.len(), 2);
        assert_eq!(a["service"], "dev.thepit");
        assert_eq!(a["account"], "vault-abc-generation");
        assert_eq!(
            label("vault-abc-generation"),
            "The Pit (vault-abc-generation)"
        );
    }

    /// Needs a running, unlocked Secret Service:
    /// `dbus-run-session -- sh -c 'echo pw | gnome-keyring-daemon --unlock --components=secrets; cargo test -- --ignored secret_service_round_trip'`
    #[cfg(all(target_os = "linux", not(feature = "e2e")))]
    #[test]
    #[ignore]
    fn secret_service_round_trip() {
        assert_eq!(backend(), Some("Secret Service"));
        let account = format!("test-{}", std::process::id());
        set(&account, b"one").unwrap();
        set(&account, b"two\x00\xff").unwrap();
        assert_eq!(get(&account).unwrap().unwrap().as_slice(), b"two\x00\xff");
        delete(&account).unwrap();
        assert!(get(&account).unwrap().is_none());
        delete(&account).unwrap();
    }
}
