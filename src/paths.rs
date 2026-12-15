//! Where The Pit keeps things. Everything lives under one directory
//! (`$PIT_HOME`, default `~/.the-pit`), owner-only.
//!
//!   vault/header.json        key slots (wrapped keys only)
//!   vault/library.sealed     the encrypted library
//!   vault/history/           the previous generations, encrypted
//!   log/audit.log            the hash-chained, encrypted audit log
//!   run/agent.sock           the agent's socket (Windows: a named pipe, ADR-0014)
//!   state/                   throttling and agent bookkeeping (no secrets)
//!   backups/                 default local backup location
//!   backup.toml              backup targets and schedule (no secrets)

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("PIT_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".the-pit")
}

pub fn vault_dir() -> PathBuf {
    home().join("vault")
}
pub fn header_path() -> PathBuf {
    vault_dir().join("header.json")
}
pub fn library_path() -> PathBuf {
    vault_dir().join("library.sealed")
}
pub fn history_dir() -> PathBuf {
    vault_dir().join("history")
}
pub fn log_path() -> PathBuf {
    home().join("log").join("audit.log")
}
/// Unix socket paths are limited to ~104 bytes. A deep `$PIT_HOME` uses a short
/// private directory instead, which must be owned by us and mode 0700.
#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    let p = home().join("run").join("agent.sock");
    if p.as_os_str().len() < 100 {
        return p;
    }
    let uid = unsafe { libc::getuid() };
    let tag = &crate::crypto::sha256_hex(home().as_os_str().as_encoded_bytes())[..12];
    PathBuf::from(format!("/tmp/the-pit-{uid}-{tag}")).join("agent.sock")
}

// ADR-0014: on Windows the agent listens on a named pipe, one per user and vault folder.
// Pipe names are machine-wide, so the transport also checks who serves and who connects.
#[cfg(windows)]
pub fn socket_path() -> PathBuf {
    let sid = crate::win::my_sid().unwrap_or_default();
    let tag = &crate::crypto::sha256_hex(format!("{sid}\n{}", home().display()).as_bytes())[..32];
    PathBuf::from(format!(r"\\.\pipe\the-pit-{tag}"))
}

/// Before talking to a socket, make sure it and its folder belong to us and
/// nobody else can write to the folder (a socket placed by someone else would
/// receive our password).
#[cfg(unix)]
pub fn verify_socket(sock: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::getuid() };
    let refuse = |what: &str| {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{what} is not private to you; refusing to use it"),
        ))
    };
    if let Some(dir) = sock.parent() {
        if let Ok(md) = fs::symlink_metadata(dir) {
            if !md.is_dir() || md.uid() != uid || md.mode() & 0o022 != 0 {
                return refuse(&dir.display().to_string());
            }
        }
    }
    if let Ok(md) = fs::symlink_metadata(sock) {
        if md.uid() != uid || md.file_type().is_symlink() {
            return refuse(&sock.display().to_string());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn check_socket_dir() -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn check_socket_dir() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let sock = socket_path();
    let dir = sock
        .parent()
        .ok_or_else(|| Error::Invalid("socket path".into()))?;
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            let uid = unsafe { libc::getuid() };
            if !md.is_dir() || md.uid() != uid || md.mode() & 0o077 != 0 {
                return Err(Error::Refused(format!(
                    "{} is not a private directory owned by you",
                    dir.display()
                )));
            }
        }
        Err(_) => {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}
pub fn state_dir() -> PathBuf {
    home().join("state")
}
pub fn backups_dir() -> PathBuf {
    home().join("backups")
}
pub fn backup_config() -> PathBuf {
    home().join("backup.toml")
}

/// Create a directory (and parents) with mode 0700, and tighten it if it exists.
/// Windows: an owner-only access list instead of a mode (ADR-0014).
pub fn private_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::create_dir_all(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        if !p.exists() {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            match crate::win::create_private_dir(p) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
                _ => {}
            }
        }
        // Rewriting an access list walks everything below it, so only when it is not private.
        let sid = crate::win::my_sid()?;
        if sddl_owner_only(
            &crate::win::sddl_of(p)?,
            sid,
            crate::win::default_owner_sid().ok(),
        )
        .1
        {
            return Ok(());
        }
        crate::win::make_private(p, true)?;
    }
    Ok(())
}

/// Create a fresh 0700 directory; fails if anything already exists at `p`.
pub fn new_private_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    #[cfg(windows)]
    crate::win::create_private_dir(p)?;
    Ok(())
}

pub fn ensure_layout() -> Result<()> {
    for d in [
        home(),
        vault_dir(),
        history_dir(),
        home().join("log"),
        home().join("run"),
        state_dir(),
        backups_dir(),
    ] {
        private_dir(&d)?;
    }
    check_socket_dir()
}

/// Write a file atomically with mode 0600: temp file, fsync, rename, fsync dir.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Invalid("path has no parent".into()))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        crate::crypto::random_id()
    ));
    {
        #[cfg(unix)]
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        #[cfg(windows)]
        let mut f = crate::win::open_private(
            &tmp,
            windows_sys::Win32::Storage::FileSystem::CREATE_NEW,
            false,
        )?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    let moved = fs::rename(&tmp, path);
    #[cfg(windows)]
    let moved = crate::win::replace_file(&tmp, path);
    if let Err(e) = moved {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Append one line to a 0600 file.
pub fn append_private(path: &Path, line: &[u8]) -> Result<()> {
    #[cfg(unix)]
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    #[cfg(windows)]
    let mut f = crate::win::open_private(
        path,
        windows_sys::Win32::Storage::FileSystem::OPEN_ALWAYS,
        true,
    )?;
    f.write_all(line)?;
    f.write_all(b"\n")?;
    f.sync_data()?;
    Ok(())
}

/// Refuse to operate if The Pit's home is group/world accessible or not ours.
#[cfg(unix)]
pub fn check_home_permissions() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let h = home();
    if !h.exists() {
        return Ok(());
    }
    let md = fs::metadata(&h)?;
    let uid = unsafe { libc::getuid() };
    if md.uid() != uid {
        return Err(Error::Refused(format!(
            "{} is not owned by you",
            h.display()
        )));
    }
    if md.mode() & 0o077 != 0 {
        fs::set_permissions(&h, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Refuse to operate if The Pit's home is not owned by us; give it back its owner-only
/// access list if anyone else was added to it (ADR-0014).
#[cfg(windows)]
pub fn check_home_permissions() -> Result<()> {
    let h = home();
    if !h.exists() {
        return Ok(());
    }
    let sddl = crate::win::sddl_of(&h)?;
    let (mine, private) = sddl_owner_only(
        &sddl,
        crate::win::my_sid()?,
        crate::win::default_owner_sid().ok(),
    );
    if !mine {
        let owner = sddl
            .strip_prefix("O:")
            .and_then(|r| r.split("G:").next())
            .and_then(|r| r.split("D:").next())
            .unwrap_or("?");
        return Err(Error::Refused(format!(
            "{} is not owned by you (owner {owner}, you are {})",
            h.display(),
            crate::win::my_sid()?
        )));
    }
    if !private {
        crate::win::make_private(&h, true)?;
    }
    Ok(())
}

/// True when The Pit's home is private: mode 0700 on Unix; on Windows, owned by us with an
/// access list that grants nobody else anything.
pub fn home_is_private() -> bool {
    let h = home();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&h)
            .map(|m| m.mode() & 0o077 == 0)
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        match (crate::win::sddl_of(&h), crate::win::my_sid()) {
            (Ok(sddl), Ok(sid)) => {
                sddl_owner_only(&sddl, sid, crate::win::default_owner_sid().ok()) == (true, true)
            }
            _ => false,
        }
    }
}

/// Reads an owner + access-list SDDL string: (owned by `sid` or by `default_owner`, the owner
/// this process gives what it creates; protected list whose every allow entry is for `sid`).
/// Deny entries narrow access, so they are fine. An elevated administrator's files are owned
/// by BUILTIN\\Administrators, which SDDL writes as `BA`.
#[cfg_attr(not(windows), allow(dead_code))]
fn sddl_owner_only(sddl: &str, sid: &str, default_owner: Option<&str>) -> (bool, bool) {
    let owner = sddl
        .strip_prefix("O:")
        .and_then(|r| r.split("D:").next())
        .unwrap_or("");
    // SDDL abbreviates some SIDs: `BA` is BUILTIN\Administrators, and `LA` is this machine's
    // built-in Administrator account (a local SID ending in -500), which may be us.
    let alias = |s: &str| match s {
        "BA" => "S-1-5-32-544".to_string(),
        "LA" if sid.ends_with("-500") => sid.to_string(),
        _ => s.to_string(),
    };
    let mine = alias(owner) == sid || default_owner.is_some_and(|d| alias(owner) == alias(d));
    let Some(dacl) = sddl.split_once("D:").map(|(_, d)| d) else {
        return (mine, false);
    };
    let (flags, aces) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
    let mut private = flags.contains('P');
    for ace in aces.split(')').filter(|a| !a.is_empty()) {
        let fields: Vec<&str> = ace.trim_start_matches('(').split(';').collect();
        let allow = fields.first().map(|t| t.starts_with('A')).unwrap_or(false);
        if allow && fields.last().map(|f| alias(f)) != Some(sid.to_string()) {
            private = false;
        }
    }
    (mine, private)
}

/// True when `p` sits inside a git work tree.
pub fn in_git_tree(p: &Path) -> Option<PathBuf> {
    let mut cur = if p.is_dir() { Some(p) } else { p.parent() };
    while let Some(d) = cur {
        if d.join(".git").exists() {
            return Some(d.to_path_buf());
        }
        cur = d.parent();
    }
    None
}

/// True if git says `p` is ignored in its repository.
pub fn git_ignored(repo: &Path, p: &Path) -> bool {
    std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["check-ignore", "-q", "--no-index"])
        .arg(p)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn expand_tilde(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(s)
}

/// The executable's own path, for launchd and MCP configuration.
pub fn self_exe() -> PathBuf {
    // Only written into the user's own launchd/systemd/MCP config; never used to decide trust.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("pit"))
}

/// PATH used when The Pit runs vendor CLIs from the agent (launchd gives a minimal PATH).
/// Windows: the agent starts with the user's own PATH, which is used as it is.
#[cfg(windows)]
pub fn tool_path() -> String {
    std::env::var("PATH").unwrap_or_default()
}

/// PATH used when The Pit runs vendor CLIs from the agent (launchd gives a minimal PATH).
#[cfg(unix)]
pub fn tool_path() -> String {
    let mut parts: Vec<String> = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(String::from)
        .collect();
    for extra in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ] {
        if !parts.iter().any(|p| p == extra) {
            parts.push(extra.into());
        }
    }
    if let Some(h) = dirs::home_dir() {
        for extra in [".fly/bin", ".cargo/bin", ".local/bin"] {
            let p = h.join(extra).display().to_string();
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
    }
    parts.join(":")
}

#[cfg(test)]
mod tests {
    use super::sddl_owner_only;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn owner_only_access_lists_are_recognised() {
        let ok = format!("O:{ME}D:P(A;OICI;FA;;;{ME})");
        assert_eq!(sddl_owner_only(&ok, ME, None), (true, true));
        let ai = format!("O:{ME}D:PAI(A;OICI;FA;;;{ME})(D;;FA;;;WD)");
        assert_eq!(sddl_owner_only(&ai, ME, None), (true, true));
        let inherited = format!("O:{ME}D:AI(A;OICI;FA;;;{ME})");
        assert_eq!(sddl_owner_only(&inherited, ME, None), (true, false));
        let shared = format!("O:{ME}D:P(A;OICI;FA;;;{ME})(A;OICI;FR;;;BU)");
        assert_eq!(sddl_owner_only(&shared, ME, None), (true, false));
        let theirs = "O:S-1-5-21-9-9-9-500D:P(A;;FA;;;S-1-5-21-9-9-9-500)";
        assert_eq!(sddl_owner_only(theirs, ME, None), (false, false));
        // An elevated administrator's own files are owned by Administrators (`BA`).
        let elevated = format!("O:BAD:P(A;OICI;FA;;;{ME})");
        assert_eq!(
            sddl_owner_only(&elevated, ME, Some("S-1-5-32-544")),
            (true, true)
        );
        assert_eq!(sddl_owner_only(&elevated, ME, Some(ME)), (false, true));
        // The built-in Administrator account (…-500) is written `LA`.
        let admin = "S-1-5-21-7-8-9-500";
        assert_eq!(
            sddl_owner_only("O:LAD:P(A;OICI;FA;;;LA)", admin, None),
            (true, true)
        );
        assert_eq!(
            sddl_owner_only("O:LAD:P(A;OICI;FA;;;LA)", ME, None),
            (false, false)
        );
    }
}
