//! The channel between `pit` and its agent. The protocol on top (one JSON line each way, see
//! `protocol`) is the same everywhere; only how the two processes meet differs.
//!
//! Unix: a socket in a private folder; the agent checks each peer's uid.
//! Windows (ADR-0014): a named pipe whose access list admits only this user; the agent checks
//! each client's user SID, and a client checks the server's before it sends anything.
//!
//! Both sides offer the same interface: `connect`, `Listener::bind` / `accept`, `Stream`
//! (Read + Write, `set_read_timeout`, `try_clone`), `present` and `remove`.

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    pub type Stream = UnixStream;

    /// Connect to the agent, after checking that its socket is ours (see `paths::verify_socket`).
    pub fn connect(endpoint: &Path) -> io::Result<Stream> {
        crate::paths::verify_socket(endpoint)?;
        UnixStream::connect(endpoint)
    }

    /// True when something answers at `endpoint`.
    pub fn in_use(endpoint: &Path) -> bool {
        UnixStream::connect(endpoint).is_ok()
    }

    pub struct Listener(UnixListener);

    impl Listener {
        pub fn bind(endpoint: &Path) -> io::Result<Listener> {
            let _ = std::fs::remove_file(endpoint);
            let l = UnixListener::bind(endpoint)?;
            std::fs::set_permissions(
                endpoint,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )?;
            Ok(Listener(l))
        }

        /// The next connection from this same user, with the peer's pid (-1 when unknown).
        /// Connections from anyone else are closed unanswered.
        pub fn accept(&self) -> io::Result<(Stream, i32)> {
            let me = unsafe { libc::getuid() };
            loop {
                let (stream, _) = self.0.accept()?;
                match crate::harden::peer(stream.as_raw_fd()) {
                    Some((uid, pid)) if uid == me => return Ok((stream, pid)),
                    _ => continue,
                }
            }
        }
    }

    /// False once the socket file is gone (its folder was removed): the agent then exits.
    pub fn present(endpoint: &Path) -> bool {
        endpoint.exists()
    }

    pub fn remove(endpoint: &Path) {
        let _ = std::fs::remove_file(endpoint);
    }
}

#[cfg(windows)]
mod windows {
    use std::cell::RefCell;
    use std::io::{self, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, WaitNamedPipeW, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use crate::win;

    fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedHandle::from_raw_handle(h) })
        }
    }

    /// One end of a connected pipe. Opened for overlapped I/O, so a read can give up after
    /// a timeout the way a socket read does.
    pub struct Stream {
        handle: Arc<OwnedHandle>,
        /// Read timeout in milliseconds; 0 waits forever.
        timeout_ms: AtomicU32,
    }

    impl Stream {
        fn new(handle: OwnedHandle) -> Stream {
            Stream {
                handle: Arc::new(handle),
                timeout_ms: AtomicU32::new(0),
            }
        }

        pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            let ms = t.map(|d| d.as_millis().clamp(1, u128::from(INFINITE - 1)) as u32);
            self.timeout_ms.store(ms.unwrap_or(0), Ordering::Relaxed);
            Ok(())
        }

        pub fn try_clone(&self) -> io::Result<Stream> {
            Ok(Stream {
                handle: self.handle.clone(),
                timeout_ms: AtomicU32::new(self.timeout_ms.load(Ordering::Relaxed)),
            })
        }

        /// Run one overlapped read or write and wait for it, up to `wait_ms`.
        fn io(
            &self,
            wait_ms: u32,
            start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
        ) -> io::Result<usize> {
            let h = self.handle.as_raw_handle();
            let event = owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?;
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event.as_raw_handle();
            if start(h, &mut ov) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(e);
                }
                if unsafe { WaitForSingleObject(ov.hEvent, wait_ms) } == WAIT_TIMEOUT {
                    // Cancel, then wait for the cancel to land: `ov` and the buffer must stay
                    // valid until Windows is done with them.
                    let mut n = 0u32;
                    unsafe {
                        CancelIoEx(h, &ov);
                        GetOverlappedResult(h, &ov, &mut n, 1);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the pipe read timed out",
                    ));
                }
            }
            let mut n = 0u32;
            if unsafe { GetOverlappedResult(h, &ov, &mut n, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    fn is_eof(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error().map(|c| c as u32),
            Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED)
        )
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(u32::MAX as usize) as u32;
            let wait = match self.timeout_ms.load(Ordering::Relaxed) {
                0 => INFINITE,
                ms => ms,
            };
            let ptr = buf.as_mut_ptr();
            match self.io(wait, |h, ov| unsafe {
                ReadFile(h, ptr, len, std::ptr::null_mut(), ov)
            }) {
                Err(e) if is_eof(&e) => Ok(0),
                r => r,
            }
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = buf.len().min(u32::MAX as usize) as u32;
            let ptr = buf.as_ptr();
            self.io(INFINITE, |h, ov| unsafe {
                WriteFile(h, ptr, len, std::ptr::null_mut(), ov)
            })
        }

        /// Waits until the other end has read everything written, so closing right after
        /// a reply never drops it.
        fn flush(&mut self) -> io::Result<()> {
            if unsafe { FlushFileBuffers(self.handle.as_raw_handle()) } == 0 {
                let e = io::Error::last_os_error();
                if !is_eof(&e) {
                    return Err(e);
                }
            }
            Ok(())
        }
    }

    fn refuse(endpoint: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is held by a process of another user; refusing to use it",
                endpoint.display()
            ),
        )
    }

    /// Connect to the agent's pipe. Before a byte is sent, the process serving it must run as
    /// this user: a pipe someone else created first would otherwise receive our password.
    pub fn connect(endpoint: &Path) -> io::Result<Stream> {
        let name = win::wide(endpoint);
        let mut tries = 0;
        let h = loop {
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    // The agent may learn who we are, but never act as us.
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                break unsafe { OwnedHandle::from_raw_handle(h) };
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 10 {
                tries += 1;
                unsafe { WaitNamedPipeW(name.as_ptr(), 500) };
                continue;
            }
            return Err(e);
        };
        let mut pid = 0u32;
        if unsafe { GetNamedPipeServerProcessId(h.as_raw_handle(), &mut pid) } == 0
            || !win::same_user(pid)
        {
            return Err(refuse(endpoint));
        }
        Ok(Stream::new(h))
    }

    /// True when an agent answers at `endpoint`.
    pub fn in_use(endpoint: &Path) -> bool {
        connect(endpoint).is_ok()
    }

    pub struct Listener {
        name: Vec<u16>,
        /// The instance waiting for the next client.
        next: RefCell<OwnedHandle>,
    }

    fn instance(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
        // Full control for this user and nobody else (ADR-0014).
        let sid = win::my_sid()?;
        let sd = win::SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
        let sa = sd.attributes();
        let first_flag = if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        owned(unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first_flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        })
    }

    impl Listener {
        /// Create the pipe. Fails if any process already holds this name, so nobody can be
        /// listening on it alongside the agent.
        pub fn bind(endpoint: &Path) -> io::Result<Listener> {
            let name = win::wide(endpoint);
            let first = instance(&name, true).map_err(|e| {
                // FILE_FLAG_FIRST_PIPE_INSTANCE fails this way when an agent already owns the
                // pipe, even one that did not answer the `in_use` probe.
                let taken = matches!(
                    e.raw_os_error(),
                    Some(c) if c == ERROR_ACCESS_DENIED as i32 || c == ERROR_PIPE_BUSY as i32
                );
                if taken {
                    io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("an agent is already running at {}", endpoint.display()),
                    )
                } else {
                    io::Error::new(
                        e.kind(),
                        format!("cannot create {}: {e}", endpoint.display()),
                    )
                }
            })?;
            Ok(Listener {
                name,
                next: RefCell::new(first),
            })
        }

        /// The next connection from this same user, with the client's pid. Connections from
        /// anyone else are closed unanswered.
        pub fn accept(&self) -> io::Result<(Stream, i32)> {
            loop {
                let connected = {
                    let h = self.next.borrow();
                    wait_for_client(h.as_raw_handle())
                };
                // Always have an instance listening before handing this one off.
                let fresh = instance(&self.name, false)?;
                let h = self.next.replace(fresh);
                if connected.is_err() {
                    continue;
                }
                let mut pid = 0u32;
                if unsafe { GetNamedPipeClientProcessId(h.as_raw_handle(), &mut pid) } == 0
                    || !win::same_user(pid)
                {
                    continue;
                }
                return Ok((Stream::new(h), pid as i32));
            }
        }
    }

    fn wait_for_client(h: HANDLE) -> io::Result<()> {
        let event = owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.as_raw_handle();
        if unsafe { ConnectNamedPipe(h, &mut ov) } != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_PIPE_CONNECTED) => Ok(()),
            Some(ERROR_IO_PENDING) => {
                let mut n = 0u32;
                if unsafe { GetOverlappedResult(h, &ov, &mut n, 1) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            _ => Err(e),
        }
    }

    /// The pipe lives exactly as long as the agent. The agent still exits when its home folder
    /// is removed, as it does on Unix when the socket's folder goes.
    pub fn present(_endpoint: &Path) -> bool {
        crate::paths::home().join("run").exists()
    }

    pub fn remove(_endpoint: &Path) {}
}
