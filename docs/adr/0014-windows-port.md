# ADR-0014: `pit` runs on Windows, with Windows mechanisms in place of the Unix ones

- Status: Accepted
- Date: 2026-12-15
- Decided by: the user (2026-12-14, 'fill in all the gaps'; asked for a Windows port knowing it is large), design proposed by Claude
- Related: ADR-0007, ADR-0012, ADR-0013, `src/transport.rs`, `src/win.rs`, `src/paths.rs`, `src/keychain.rs`, `src/service.rs`, `docs/security.md`, `tests/windows_smoke.py`

## Context

`pit` built for macOS and Linux only. The Unix-only parts: the agent's Unix socket and its
peer-uid check, file modes `0600`/`0700` and the `0077` umask, launchd and systemd for the login
service, the macOS Keychain and Linux Secret Service, `flock` for the backup lock, signal handling
around `pit run`, `setsid` when the CLI starts the agent, and the process facts (`/proc`,
`proc_pidinfo`) the audit log and approval windows use. Touch ID is macOS-only.

## Decision

1. **Transport.** A small `transport` module offers the same interface on both platforms
   (`connect`, `Listener::bind`/`accept`, a `Stream` with `set_read_timeout` and `try_clone`,
   `present`, `remove`). The JSON-lines protocol is unchanged. On Windows the agent listens on a
   named pipe `\\.\pipe\the-pit-<first 32 hex of sha256(user SID, vault folder)>`, one per user
   and vault folder, created with:
   - a security descriptor owned by the user whose only entry gives that user full control;
   - `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the agent fails if any process already holds the name;
   - `PIPE_REJECT_REMOTE_CLIENTS`.
   The agent checks each client's user SID (`GetNamedPipeClientProcessId` and that process's
   token), where Unix checks the peer uid. Pipe names are machine-wide, so the client also checks,
   before sending anything, that the process serving the pipe runs as the same user
   (`GetNamedPipeServerProcessId`), and opens the pipe with identification-only impersonation.
   The pipe uses overlapped I/O so reads time out as socket reads do.
2. **Private files.** `paths::write_private` stays the single entry point. On Windows, files and
   folders are created with an owner-only access list (owner: the user; one allow entry: the
   user, full control; protected, so nothing is inherited from above; folders pass that entry
   down). The atomic write is a temporary file created with that list, flushed, then
   `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`. `private_dir` rewrites a folder's list only
   when it is not already owner-only. `check_home_permissions` refuses a vault folder owned by
   someone else and restores the owner-only list if entries were added; `pit doctor` reports
   "private (owner-only access)".
3. **Keyring.** Windows Credential Manager, generic credentials with target name
   `dev.thepit/<account>` (`CredWriteW`/`CredReadW`/`CredDeleteW`). `pit doctor` says
   "keyring: Windows Credential Manager". The `e2e` feature (ADR-0013) keeps its file-based
   stand-in on Windows too.
4. **Login service.** `pit service install` registers a per-user Task Scheduler task
   (`dev.thepit.agent`, and `dev.thepit.backup` for the 15-minute catch-up) with
   `schtasks /Create /XML`, from an XML file written through `write_private` into the private
   state folder and removed right after. The task runs as the user, in their logon session
   (`InteractiveToken`, least privilege), so Credential Manager is available to it.
   `uninstall`, `status` and `restart` work as on the other platforms. A task cannot set
   environment variables: a custom `PIT_HOME` must be set in the user's environment, and install
   says so.
5. **Background agent.** The CLI starts the agent with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`
   (what `setsid` does on Unix). `pit agent` without `--foreground` detaches from its console, so
   the window a logon task opens closes at once.
6. **`pit run`.** Already spawns the program and waits, passing on its exit code; on Windows `pit`
   answers Ctrl-C and Ctrl-Break itself (a console handler, which children do not inherit) so it
   stays alive to clean up, where Unix installs signal handlers.
7. **Touch ID and quick unlock** stay macOS-only. On Windows, `pit mfa touchid on` says "Touch ID
   is not available on this platform", and turning quick unlock on says it is not available on
   this platform. **Windows Hello is out of scope.**
8. **Process facts** for the audit log and approval windows come from
   `QueryFullProcessImageNameW`, a Toolhelp snapshot (parent pid) and `GetProcessTimes` (start
   time). `cmd`, `powershell` and `pwsh` count as shells when finding a request's origin.
9. **Win32 calls** go through `windows-sys` (MIT/Apache-2.0, already in `Cargo.lock`
   transitively), a Windows-only dependency. The backup lock uses `std::fs::File::lock` on every
   platform.
10. **CI and releases.** A Windows job runs clippy (with and without `e2e`), the unit tests, an
    `e2e` build and `tests/windows_smoke.py`, a standard-library smoke test (pexpect cannot drive a
    Windows console). The release builds `pit-<version>-windows-x86_64.zip` holding `pit.exe`,
    with the same provenance attestation and SBOM attestation as the other platforms (ADR-0012).

## Consequences

- Windows users get the same vault, CLI, MCP server and integrations, with the security
  properties of the Unix build where Windows has an equivalent (`docs/security.md`, "On Windows").
- No equivalent of "no core dumps" or the agent's debugger refusal is set on Windows: a process
  running as the user can read the agent's memory. This matches the threat model's statement that
  The Pit does not protect against malware running as you with full access.
- A client and agent running at different elevation levels may not be able to read each other's
  token; the connection is then refused rather than trusted.
- Not ported: `pit reveal --copy` (uses `pbcopy`, macOS only), shell completion scripts (bash, zsh
  and fish only). Both fail with a clear error rather than doing something unsafe.
- Whether a standard (non-administrator) user may register a logon task with `schtasks` depends
  on local policy; if Task Scheduler refuses, `pit service install` reports its error, and the
  agent still starts on demand with any `pit` command.
- The Windows code is compile-checked and clippy-checked from macOS; it runs only in the Windows CI
  job. The end-to-end suite (`tests/e2e.py`) stays Unix-only.

## Addendum (2026-12-15): elevated administrators

Run from an elevated prompt, Windows makes BUILTIN\Administrators, not the user, the owner of what
`pit` creates. The ownership check therefore accepts the user's SID or the owner this process's
token assigns by default (`TokenOwner`), and nothing else. A home folder some other account owns is
still refused. Found by the first CI run on Windows, which runs elevated.

SDDL also writes the machine's built-in Administrator account (a local SID ending in -500, as
GitHub's Windows runner user is) as `LA`, and BUILTIN\Administrators as `BA`. The owner-only check
resolves both before comparing, so that account's own vault folder is recognised as its own.
