# Crypto and format migration plan

How The Pit would move to a new algorithm or file format without stranding a vault, a backup or
a bundle. Nothing here is built yet except the pieces marked **today**. The vault key itself is
replaced with `pit rekey` (ADR-0011, [security.md](security.md#changing-the-vault-key)); this
document covers changing *how* things are encrypted, not *which key* encrypts them.

## Where the versions live (today)

| Identifier | Where | What it pins |
| --- | --- | --- |
| `the-pit/1` (`vault::FORMAT`) | `format` in `vault/header.json` and in `vault/library.sealed`; prefix of the slot and library AAD | The whole suite: XChaCha20-Poly1305 for every sealed record, HKDF-SHA256 for key separation, HMAC-SHA256 fingerprints, the slot and file layout |
| `the-pit/v1` | HKDF salt in `crypto::Key::derive` | How subkeys come from the vault key |
| `the-pit/value\|ID`, `the-pit/log\|…` | AAD of sealed values and log lines | Binding of each record to its place |
| `LIBRARY_VERSION` (`model.rs`, now 1) | `version` inside the decrypted library | The meaning of the library document's fields |
| `alg` in `KdfParams` (`argon2id`) | Every password slot, every one-way secret, passphrase bundles | The KDF and its cost, per record |
| `the-pit-bundle/1`, `the-pit-channel/1` (deploy and team bundles, ADR-0009/0010), `the-pit-snapshot/1`, `the-pit-sealed-file/1`, `the-pit-plain-export/1` | `format` of each exported file | Each export's layout and suite |
| A version byte | First byte of `PIT-RQ-…` share requests | The share envelope |

**Algorithm identifiers.** A sealed record (`{"n": …, "c": …}`) carries no identifier of its own:
its algorithm is the one its file's `format` names. KDF records do carry one (`alg`), and
`KdfParams::derive` refuses any other value. Format 2 adds an identifier to each sealed record
(below), so a single file could hold records of two suites during a migration.

**Checks (today).** A header whose `format` is not `the-pit/1` is refused with "upgrade pit". A
library whose `version` is greater than `LIBRARY_VERSION` is refused the same way, before any field
of it is used. An unknown bundle, snapshot or sealed-file format is refused.

## Two kinds of change

### 1. The library document changes (LIBRARY_VERSION)

- **Adding a field** never needs a version bump: every new field is `#[serde(default)]`, so an older
  library loads, and an older pit ignores a field it does not know. This is how every change so far
  has shipped.
- **Changing what a field means** (or removing one an older pit relies on) bumps
  `LIBRARY_VERSION`. The new pit upgrades the document in memory right after decrypting it (one
  function per step, 1→2, 2→3, …) and writes the new version at the next save. An older pit then
  refuses the library with "upgrade pit" instead of misreading it.
- History generations and snapshots keep the version they were written with; the same upgrade
  steps run when one is opened or restored.

### 2. The cryptography changes (`the-pit/2`)

A new cipher, KDF default, subkey derivation or record layout means a new `FORMAT`. The
migration reuses the rekey machinery (ADR-0011), which already re-encrypts every record of a vault
and commits the result atomically:

1. **Read both, write one.** The pit that introduces `the-pit/2` opens `the-pit/1` and
   `the-pit/2` vaults. Sealed records in format 2 carry `"a"` (for example `"a": "xc20p"`); a
   record without it is format 1's XChaCha20-Poly1305. An unknown `"a"` is refused, never guessed.
2. **Migrate explicitly.** After unlocking a format-1 vault, the pit says once per session that
   `pit rekey --format 2` will move it. That command is `pit rekey` writing every file in the new
   format: new vault key, every value, earlier value, connection token, history generation, log
   line and slot re-encrypted, staged in `vault/rekey/` and committed by the plan file, header last.
   A crash leaves the format-1 vault or the format-2 vault, never a mix.
3. **Fingerprints and identities stay.** The fingerprint key is carried over as in any rekey, and
   the X25519 identity is inside the library, so contacts and shares keep working.
4. **Backups.** Format-1 snapshots stay format 1. The reading code for format 1 stays for at least
   one major version after format 2 ships, so `pit backup restore` of an old snapshot works and is
   followed by the migration prompt. Bundles get their own `the-pit-bundle/2`; a pit that writes
   bundle 2 keeps reading bundle 1.
5. **Dropping format 1** is a separate, announced release, after which `pit` points to the last
   version that reads it.

### Checklist for a format change

- An ADR stating the new suite and why (CLAUDE.md: no new primitive without one).
- New constants (`FORMAT`, HKDF salt) and AAD prefixes, so a format-2 ciphertext cannot be opened
  as format 1 or the other way round.
- Both readers, one writer; a unit test per record type that format 1 still opens.
- `pit rekey --format 2`, with the e2e checks rekey already has: reveal, rollback, history restore,
  password and recovery unlock, fingerprints unchanged, both crash points.
- `docs/security.md`, this file and the inventory below updated.

## Post-quantum options

The symmetric parts are not the concern: 256-bit XChaCha20 keys, HKDF/HMAC-SHA256 and Argon2id keep
a large margin against quantum search. The exposure is the **X25519** key agreement, which a large
quantum computer would break, and the data at risk is anything encrypted to a public key that an
attacker could record today and decrypt later:

| Use of X25519 | Risk if recorded | Option |
| --- | --- | --- |
| Recipient slots in bundles, and the key box in deploy and team channel bundles (`crypto_box` to an identity) | High: bundles travel over email, chat, CI secret stores and shared folders | A hybrid KEM: X25519 combined with ML-KEM-768 (FIPS 203), the two shared secrets fed through HKDF (the X-Wing construction). A new slot kind in `the-pit-bundle/2`; identities gain an ML-KEM public key, so `PIT-ID-…` codes grow (about 1.2 KB) |
| Shares (`PIT-SH-…`: box to a one-time window key, sealed to the identity) | Medium: short-lived windows, but the envelope is long-lived ciphertext | The same hybrid KEM for both layers, signalled by the request's version byte |
| GitHub secrets (libsodium sealed box) | Set by GitHub | Follows whatever GitHub adopts |

Passphrase bundles, the vault itself, snapshots and sealed files use no public-key cryptography and
need nothing. No audited RustCrypto ML-KEM release exists as this is written; adding one is a new
primitive and needs its own ADR. Until then the advice is: prefer passphrase bundles for anything
that must stay secret for decades.

## Inventory of cryptographic crates

Every file in `src/` that uses a cryptographic crate. CI runs `scripts/crypto-inventory`, which
fails when this list and the code differ, so a new use cannot land without this plan saying where
it is (issue #5). After a deliberate change, run `scripts/crypto-inventory --write`.

<!-- crypto-inventory: generated by scripts/crypto-inventory -->
- `src/agent.rs`: `crypto_box`, `rand_core`
- `src/backup.rs`: `crypto_box`, `rand_core`
- `src/codes.rs`: `sha2`
- `src/crypto.rs`: `argon2`, `chacha20poly1305`, `getrandom`, `hkdf`, `hmac`, `sha2`, `subtle`
- `src/deploy.rs`: `crypto_box`, `rand_core`
- `src/ops.rs`: `crypto_box`, `rand_core`
- `src/rail/github.rs`: `crypto_box`, `rand_core`
- `src/s3.rs`: `hmac`, `sha2`
- `src/share.rs`: `crypto_box`, `rand_core`
- `src/totp.rs`: `hmac`, `sha1`
<!-- /crypto-inventory -->
