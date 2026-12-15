# ADR-0011: `pit rekey` replaces the vault key and re-encrypts everything, crash-safely

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: GitHub issue #5, `src/rekey.rs`, `src/vault.rs` (`Header::rekeyed`, `stage_rekey`,
  `finish_rekey`), `src/audit.rs` (`resealed`), `docs/security.md`, `docs/crypto-migration.md`

## Context

One random vault key encrypts everything. It is wrapped once per slot (password, recovery,
device). `pit password` rewraps one slot, but nothing ever replaces the key itself, so a key that
may have been exposed (a memory dump, a stolen unlocked laptop) stays valid for the life of the
vault. Issue #5 asks for `pit rekey`.

Under the vault key, HKDF derives one key each for the library document, for individually sealed
values, for the audit log and for fingerprints. Sealed values (secret values, their earlier values,
connection tokens) are encrypted a second time with the values key, bound to `the-pit/value|ID`.
Earlier library generations in `vault/history/` and the audit log are under the same keys.

The vault is several files (header, library, history generations, log, log anchor), and an atomic
write of one file does not make a change to several of them atomic.

## Decision

1. `pit rekey` generates a new vault key and encrypts again, under keys derived from it: every
   sealed value (current and earlier, in every scope, and connection tokens), the library, **every
   earlier generation** in `vault/history/` (re-encrypted, not dropped, so `pit history --restore`
   and `pit rollback` keep working), and the audit log (its hash chain and anchor are rebuilt;
   sequence numbers and entries are unchanged). A log that does not verify stops the rekey, since
   re-encrypting it would hide where it was altered.
2. Every slot is rewrapped so each factor keeps working: the password slot with the password the
   command asks for; the recovery slot with the recovery code, if the person types it in, otherwise
   a new recovery code is issued and shown once; the device slot with the key already in the
   keychain (if the keychain does not hand it over, quick unlock is turned off and the output says
   how to turn it on again). A slot kind this version does not know stops the rekey.
3. **Fingerprints stay the same.** The fingerprint key is carried over: on the first rekey it is
   stored in the library (`Library.fingerprint_key`, `#[serde(default)]`), and from then on the
   agent uses it instead of deriving one from the vault key. Each re-encrypted earlier generation
   gets the same field, so restoring one keeps fingerprints stable too.
4. **Crash-safe by staging and one commit.** The new header, library, history files, log and
   anchor are written in full to `vault/rekey/` (each with `paths::write_private`), and then a
   plan naming where each file goes is written there atomically. The plan is the commit point.
   Before it exists the old vault is untouched; once it exists, `Header::load` (which every open,
   status and snapshot goes through) first moves each staged file into place, header last. Moving
   is idempotent, so a crash part way through is finished on the next open. A snapshot taken while
   files are moving is retaken. The plan may only name the vault's own files.
5. Policy: `rekey` is in `ALWAYS_APPROVE` and `AI_REFUSED`. The op itself also requires the
   password in the request every time (even inside an elevation window) and, when a second factor
   is enrolled, Touch ID or an authenticator code — the same check as unlocking.
6. The command prints each step it completed (checks, values, generations, log, slots, switch).
   The agent answers once, so the steps are printed when the answer arrives, not one by one.
7. **Backups are not touched.** A snapshot is a copy of the encrypted vault files, so one taken
   before a rekey keeps the old key and opens with the password and recovery code that were current
   when it was taken. Bundles made for this vault before a rekey were wrapped with a key derived
   from the old vault key; they open only with their passphrase or recipient slot. Both are said in
   the command's output and in `docs/security.md`.
8. The library loader now reads `Library.version` and refuses a version newer than
   `LIBRARY_VERSION` with "upgrade pit"; a header format other than `the-pit/1` says the same.

## Consequences

- A suspected key exposure has a remedy that does not need a new vault, re-imports or new
  destinations.
- Old snapshots remain a way into the old key. That is the price of snapshots that need no unlock;
  the remedy is to delete them after a rekey (and change the password, if the old snapshots could
  otherwise still be opened with it).
- Carrying the fingerprint key means someone who had the old vault key can still compute
  fingerprints of guessed values. Fingerprints are 48-bit truncated HMACs that appear only inside
  the vault, its log and push records; stable fingerprints were judged worth more.
- Any field added to the model later that holds a sealed value must be added to the walk in
  `rekey::reseal_library`. The walk counts every `{"as": "sealed"}` object in the serialized
  library and refuses to continue when it reached fewer, so a missed field fails loudly instead of
  leaving a value under the old key.
- A pit older than this one ignores `fingerprint_key`, so after a rekey a downgraded pit would show
  new fingerprints for values set from then on. Downgrades are not supported.
- The fault switch `PIT_TEST_FAULT=rekey-before-commit|rekey-after-commit` stops the agent at the
  two crash points, so the end-to-end suite can check both.
