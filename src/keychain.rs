//! The operating system's credential store. On macOS, the login Keychain.
//! Holds only the device unlock key and backup-target credentials.

use zeroize::Zeroizing;

use crate::error::{Error, Result};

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

#[cfg(not(any(target_os = "macos", feature = "e2e")))]
pub fn set(_account: &str, _secret: &[u8]) -> Result<()> {
    Err(Error::Invalid("no OS keychain on this platform yet".into()))
}
#[cfg(not(any(target_os = "macos", feature = "e2e")))]
pub fn get(_account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(None)
}
#[cfg(not(any(target_os = "macos", feature = "e2e")))]
pub fn delete(_account: &str) -> Result<()> {
    Ok(())
}

// ADR-0013: test builds keep keychain items as files inside the throwaway PIT_HOME, so the
// end-to-end suite never touches the login Keychain (each rebuilt binary would make macOS
// ask the user for their password). Release builds are made without this feature.
#[cfg(feature = "e2e")]
fn test_item(account: &str) -> std::path::PathBuf {
    let safe: String = account
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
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
