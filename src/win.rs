//! Small Win32 helpers for the Windows port (ADR-0014): the current user's SID, owner-only
//! security descriptors for files, folders and the agent's pipe, and process facts for the
//! audit log and approval windows.

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenOwner, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, MoveFileExW, FILE_ATTRIBUTE_NORMAL, FILE_CREATION_DISPOSITION,
    FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// A NUL-terminated UTF-16 copy of `s`, for the W functions.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// A string Windows allocated with LocalAlloc, copied out and freed.
unsafe fn take_local_string(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
    LocalFree(p as *mut c_void);
    s
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

fn open_process(pid: u32) -> io::Result<OwnedHandle> {
    owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
}

/// The SID ("S-1-5-21-…") of the user a process runs as; `None` is this process.
pub fn process_sid(pid: Option<u32>) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    let opened = match pid {
        Some(p) => Some(open_process(p)?),
        None => None,
    };
    let process = match &opened {
        Some(h) => h.as_raw_handle(),
        None => unsafe { GetCurrentProcess() },
    };
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = owned(token)?;
        let mut len = 0u32;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut len,
        );
        if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(io::Error::last_os_error());
        }
        // u64 words keep the TOKEN_USER header aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take_local_string(s))
    }
}

/// The owner this process gives what it creates, as a SID string. For a user it is the user;
/// for an elevated administrator Windows makes it BUILTIN\\Administrators (S-1-5-32-544).
pub fn default_owner_sid() -> io::Result<&'static str> {
    static OWNER: OnceLock<String> = OnceLock::new();
    if let Some(s) = OWNER.get() {
        return Ok(s);
    }
    use std::os::windows::io::AsRawHandle;
    let s = unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = owned(token)?;
        let mut len = 0u32;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            std::ptr::null_mut(),
            0,
            &mut len,
        );
        if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let owner = &*(buf.as_ptr() as *const TOKEN_OWNER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(owner.Owner, &mut s) == 0 {
            return Err(io::Error::last_os_error());
        }
        take_local_string(s)
    };
    Ok(OWNER.get_or_init(|| s))
}

/// This process's user SID, looked up once.
pub fn my_sid() -> io::Result<&'static str> {
    static SID: OnceLock<String> = OnceLock::new();
    if let Some(s) = SID.get() {
        return Ok(s);
    }
    let s = process_sid(None)?;
    Ok(SID.get_or_init(|| s))
}

/// True when process `pid` runs as the same user as this one.
pub fn same_user(pid: u32) -> bool {
    match (my_sid(), process_sid(Some(pid))) {
        (Ok(me), Ok(them)) => me == them,
        _ => false,
    }
}

/// A security descriptor built from SDDL, freed when dropped.
pub struct SecurityDescriptor(*mut c_void);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<SecurityDescriptor> {
        let mut sd: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }

    /// Attributes for a Create* call. Borrows `self`, which must outlive the call.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    fn dacl(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(dacl)
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Owned by this user, who alone has full control; nothing inherited from the folder above.
/// A folder hands the same single entry down to everything created inside it.
pub fn private_sd(dir: bool) -> io::Result<SecurityDescriptor> {
    let sid = my_sid()?;
    let inherit = if dir { "OICI" } else { "" };
    SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;{inherit};FA;;;{sid})"))
}

/// Create a folder that is private from its first moment; fails if anything is at `p`.
pub fn create_private_dir(p: &Path) -> io::Result<()> {
    let sd = private_sd(true)?;
    let sa = sd.attributes();
    if unsafe { CreateDirectoryW(wide(p).as_ptr(), &sa) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replace the access list of an existing file or folder with the owner-only one.
pub fn make_private(p: &Path, dir: bool) -> io::Result<()> {
    let sd = private_sd(dir)?;
    let r = unsafe {
        SetNamedSecurityInfoW(
            wide(p).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sd.dacl()?,
            std::ptr::null(),
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    Ok(())
}

/// The owner and access list of `p`, as SDDL ("O:S-1-…D:P(A;;FA;;;S-1-…)").
pub fn sddl_of(p: &Path) -> io::Result<String> {
    unsafe {
        let mut sd: *mut c_void = std::ptr::null_mut();
        let r = GetNamedSecurityInfoW(
            wide(p).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        let sd = SecurityDescriptor(sd);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut s,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(take_local_string(s))
    }
}

/// Open `p` with the owner-only access list applied if this call creates it.
pub fn open_private(
    p: &Path,
    disposition: FILE_CREATION_DISPOSITION,
    append: bool,
) -> io::Result<File> {
    let sd = private_sd(false)?;
    let sa = sd.attributes();
    // Appending: write access without the right to overwrite, as std's `append(true)`.
    let access = if append {
        FILE_GENERIC_WRITE & !FILE_WRITE_DATA
    } else {
        GENERIC_READ | GENERIC_WRITE
    };
    let h = unsafe {
        CreateFileW(
            wide(p).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    Ok(File::from(owned(h)?))
}

/// Move `from` over `to`, replacing it, and return only once the move is on disk.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    let ok = unsafe {
        MoveFileExW(
            wide(from).as_ptr(),
            wide(to).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Executable path of a process.
pub fn process_path(pid: u32) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    let h = open_process(pid).ok()?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            h.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// Parent of a process, from a snapshot of the process list.
pub fn parent_pid(pid: u32) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    let snap = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }).ok()?;
    let mut e = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Process32FirstW(snap.as_raw_handle(), &mut e) };
    while ok != 0 {
        if e.th32ProcessID == pid {
            return Some(e.th32ParentProcessID);
        }
        ok = unsafe { Process32NextW(snap.as_raw_handle(), &mut e) };
    }
    None
}

/// When a process started (100 ns units since 1601).
pub fn start_time(pid: u32) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    let h = open_process(pid).ok()?;
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let ok = unsafe {
        GetProcessTimes(
            h.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    (ok != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}
