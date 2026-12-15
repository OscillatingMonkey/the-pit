# ADR-0007: On Linux, the OS keyring is the freedesktop Secret Service

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: GitHub issue #2, `src/keychain.rs`, `src/vault.rs` (`record_generation`), `src/agent.rs` (`unlock`, throttle), `docs/assurance/threat-model.md`

## Context

`keychain.rs` stores a few items outside the vault folder: the newest library generation (so an
older library file put back is refused), the persistent copy of the wrong-guess counter, S3 backup
keys and, with Touch ID, the device key for quick unlock. On macOS they live in the login
Keychain. On Linux `keychain.rs` was a stub: `set` failed, `get` found nothing, `delete` did
nothing. So on Linux there was no rollback detection, no S3 target, and the wrong-guess counter
lived only in a file and in the agent's memory (issue #2, ASVS V16.5.3).

## Decision

1. On Linux, the same items go to the **freedesktop Secret Service** (GNOME Keyring, KWallet,
   KeePassXC) over the D-Bus session bus, named as on macOS: attributes `service=dev.thepit`,
   `account=<item>`, in the default collection.
2. The client is a small module on **`zbus`** (MIT, pure Rust, no C library), a Linux-only
   dependency. Secrets travel in a `plain` Secret Service session: the session bus is this user's
   private Unix socket. No new cryptographic primitive.
3. **No Secret Service** (a headless server, no session bus): behaviour is exactly today's: `set`
   fails with a message naming what to start, `get` finds nothing, `delete` does nothing. Nothing
   is written to a file in its place.
4. A **locked keyring** is not unlocked with a prompt from the agent: the call fails with a message
   saying to unlock it. Items the agent reads quietly (generation, counter) are then skipped as
   when there is no keyring.
5. `pit doctor` reports the keyring: `keyring: macOS Keychain`, `keyring: Secret Service`, or a
   warning `keyring: none (no Secret Service found)` with what that turns off.
6. **Migration:** at every unlock the agent records the library generation if it is newer than
   the recorded one. An existing Linux vault keeps working unchanged and gets its generation item
   at its next unlock once a Secret Service is present.
7. Quick unlock stays macOS-only: it is gated on Touch ID, which Linux does not have.

## Consequences

- Linux desktops get rollback detection, S3 targets and a persistent wrong-guess copy, like macOS.
- Headless Linux keeps working as before; `pit doctor` says what is missing instead of being silent.
- New dependency `zbus` (and its small runtime crates) on Linux only; `cargo deny check` passes.
- The D-Bus path is compile-checked and clippy-clean for Linux; the Linux CI job (no Secret Service
  daemon) exercises the fallback path. The real D-Bus path needs a desktop session to test.
