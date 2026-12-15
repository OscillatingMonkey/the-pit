# ADR-0013: End-to-end tests run on an `e2e` build that never touches the login Keychain

- Status: Accepted
- Date: 2026-12-15
- Decided by: the user ("I am not happy that my mac is continuously asking me to enter my password and grant access to the keychain. Is it possible to change the approach"), design proposed by Claude
- Related: ADR-0003, ADR-0007, ADR-0011, `src/keychain.rs`, `tests/e2e.py`, `.github/workflows/`

## Context

The end-to-end suite runs `pit` against a throwaway `PIT_HOME`, but the binary still used the
login Keychain for the device key, the newest library generation and the wrong-guess counter.
macOS ties a Keychain item's access to the app that created it, and every rebuild is a different
app to macOS, so each test run on a developer's Mac asked for the login password, once per
item. Several builds running tests in parallel turned that into a stream of prompts. Every
run also left items behind for vaults that no longer exist.

Other test-only hooks had grown separately: `PIT_TEST_API_BASE` (debug builds only, ADR-0003),
and `PIT_TEST_FAULT` (read in every build, ADR-0011).

## Decision

1. A Cargo feature `e2e`. With it, `keychain::set/get/delete` keep each item as a 0600 file
   under `$PIT_HOME/test-keychain/`, written through `paths::write_private`. It is never enabled by
   default and never in release builds.
2. The same feature gates every test hook: `PIT_TEST_API_BASE` and `PIT_TEST_FAULT` are compiled
   only into `e2e` builds. A debug build is no longer needed for the API rail tests.
3. An `e2e` build says so: `pit --version` prints `X.Y.Z (e2e build)`. `tests/e2e.py` refuses to
   run any binary that does not, with a message saying how to build one. The release workflow
   fails if the binary it is about to ship says `e2e build`.
4. CI builds the e2e binary with `cargo build --release --features e2e`, and runs clippy both with
   and without the feature, so the shipped configuration stays lint-clean.

## Consequences

- No test run on a developer's Mac prompts for the Keychain, and none leaves items behind.
- The end-to-end suite no longer exercises the real Keychain call path. It stays covered by the
  unit-level code being small and by manual use; the Linux Secret Service path is covered by its
  own ignored test run in a D-Bus session (ADR-0007).
- Rollback protection in an e2e build relies on a file inside `PIT_HOME`, which is weaker than the
  Keychain by design. That is acceptable only because the feature never ships, which the release
  check enforces.
- Separately, people who install with Homebrew build from source, so after each upgrade macOS
  asks once whether the new `pit` may use its Keychain items ("Always Allow" settles it until the
  next upgrade). Signing release binaries with a stable Developer ID would remove even that; it
  needs an Apple Developer account and is left for a later decision.
