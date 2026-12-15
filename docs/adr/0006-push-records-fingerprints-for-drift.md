# ADR-0006: A push records what it sent by fingerprint, so `pit diff` shows values changed since, and compares values in local files

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0004, `src/drift.rs`, `src/ops.rs` (`push`, `remote`), `src/rail/local.rs` (`read_back`)

## Context

`pit diff` compares the names a channel holds with the names each destination has. It cannot
tell that a value changed in the pit after the last push (the destination still has the old one),
nor that someone edited a rendered `.env` file by hand. Every stored value already has an HMAC
fingerprint, and `pit absorb` can already read dotenv and files destinations back in the agent.

## Decision

1. `Destination` gains `pushed: BTreeMap<String, String>` (delivered name → fingerprint) and
   `pushed_at: i64`, both `#[serde(default)]`. After a successful, non-dry push to a destination,
   both are replaced with what that push sent, and the library is saved.
2. `pit diff` (op `remote`) adds, per destination:
   - `changed_since_push`: secrets whose current fingerprint differs from the one last pushed;
   - for `dotenv` and `files` destinations, `differs_there`: secrets whose value in the file
     differs from the pit's. The agent reads the file, computes the HMAC fingerprint with the
     vault's fingerprint key, and drops the value; only names come back. `files` destinations
     also get a names comparison this way (each expected file is looked for);
   - `check`: which comparison was made — "values compared" (dotenv, files), "names only" (fly,
     vercel, github), or "last push only" (command) — and `last_push`.
3. The op stays value-free, so the MCP `pit_diff` tool keeps working as a listing.
4. Bundle import clears `pushed`: fingerprints from another vault mean nothing here.

## Consequences

- After a rotation (ADR-0004) or any `pit set`, `pit diff` says which destinations still hold the
  old value, even for services whose values cannot be read back.
- A hand edit to a rendered file shows up before the next push would overwrite it.
- A push now saves the library once, which also triggers a backup like any other change.
