# ADR-0009: A server or CI job gets its own deploy key and receives one channel as a sealed bundle

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0010, `src/deploy.rs`, `src/team.rs` (`push_deploy`), `src/ops.rs` (`push`, `first_deploy`), `src/cli.rs` (`deploy-key`, `run --bundle`), `docs/integrations.md`

## Context

`pit run` hands a channel's values to a program on the machine that holds the vault. A server or a
CI job has no vault and should not get one: it needs one channel's values, nothing else, and nothing
that listens on the network. The existing pieces are an identity key per vault (X25519), bundles
sealed to an identity with `crypto_box`, and destinations that write files owner-only.

## Decision

1. **The server makes its own key.** `pit deploy-key new [--out FILE]` makes an X25519 key pair
   with no vault and no agent, writes the private half as a `PIT-DK-…` code to
   `$XDG_CONFIG_HOME/pit/deploy.key` (default `~/.config/pit/deploy.key`), mode 0600, and prints
   its identity `PIT-ID-…`. It never replaces an existing key without `--force`. `--out -` prints
   the private key instead, for pasting into a CI secret store. `pit deploy-key show` prints the
   identity of the key in use.
2. **The key can come from the environment.** The key is looked up in `--key FILE`, then
   `PIT_DEPLOY_KEY`, then the default file. The deploy key is not a value from the vault; CI secret
   stores inject environment variables. `pit run` removes `PIT_DEPLOY_KEY` from the program's
   environment, so only `pit` reads it.
3. **A `deploy` destination.** Settings `id=PIT-ID-…` and `path=FILE`. `pit push` writes a channel
   bundle sealed to that identity at that path, under the same location rules as a `.env` file
   (absolute, not in The Pit's folder, git-ignored if in a repository, 0600). The selection rules are
   those of other destinations; wildcards include file secrets, as for `files`. One-way secrets are
   skipped as on every push, and `guard_one_way` covers deploy destinations because they are
   destinations. Copying the file to the server is the owner's job (scp, rsync, a deploy step).
4. **Bundle format** (`the-pit-channel/1`, shared with ADR-0010). The values go under a fresh key
   (XChaCha20-Poly1305); that key is boxed from the vault's identity to the deploy identity
   (`crypto_box`), so the bundle is authenticated as coming from the vault. The clear header — from,
   to, project, channel, push number, time — is the AAD of the payload.
5. **Older bundles are detected.** Each bundle carries a push number that only grows: milliseconds
   since the epoch, and always above the last number this vault sent (`Library.bundle_seq`), so a
   clock step or a library rollback does not make it go backwards. The server remembers, per
   channel, the highest number it has used and the identity it came from
   (`$XDG_CONFIG_HOME/pit/deploy-seen.json`, or `PIT_DEPLOY_STATE`). It refuses an older bundle, and
   a bundle for the same channel from a different vault. The same bundle can be used again.
6. **`pit run --bundle FILE [--key FILE] -- cmd`** opens the bundle and runs the program with the
   values exactly as `pit run` does (text in the environment, files in a 0700 temp folder named by
   `PIT_FILE_*`, `PIT_PROJECT`/`PIT_CHANNEL`). No vault, no agent. `--print-names` lists the names
   and the bundle's origin and runs nothing.
7. **The first push to a deploy identity is confirmed.** Adding or changing a deploy destination
   needs approval like every destination, and the approval names the identity. The first push to an
   identity also needs approval and a confirmation that the identity was compared with
   `pit deploy-key show` on the server: the push preview shows it and the confirmation answers it;
   without a terminal, `--trust`. Confirmed identities are kept in `Library.deploy_ids`.
8. **GitHub as transport is not built yet.** Storing the bundle as a GitHub Actions secret through
   the github rail was a nice-to-have; `path` came first.

## Consequences

- A server needs only the `pit` binary, its key, and a bundle file. Nothing listens anywhere.
- A stolen bundle is useless without the server's key; a stolen key opens only bundles made for it.
  Removing a server means removing its destination and rotating what it received.
- On an ephemeral CI runner the "seen" state does not persist, so an older bundle is only detected
  within one job. The bundle there comes from the CI secret store the owner controls.
- New library fields (`bundle_seq`, `deploy_ids`) load as empty in older vaults.
