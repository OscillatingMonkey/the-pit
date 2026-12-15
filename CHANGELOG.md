# Changelog

## Unreleased

## 0.2.0 — 2026-12-15

Every application secret in one place: earlier versions, rotation, more destinations, deploy keys,
team channels, a second machine, a new vault key on demand, Linux keyring and Windows.

- Windows (x86_64): `pit` runs on Windows 10 and 11. The agent listens on a named pipe only you
  can open, the vault folder and its files get owner-only access lists, the OS keyring is Windows
  Credential Manager, and `pit service install` registers a scheduled task that starts the agent
  at login. `pit run` passes on the program's exit code. There is no Touch ID or quick unlock on
  Windows; `pit reveal --copy` and shell completion are not there yet. Releases include
  `pit-<version>-windows-x86_64.zip`, with the same signed provenance as the other downloads
  (ADR-0014).
- Tests no longer touch your login Keychain: the end-to-end suite runs on an `e2e` build
  (`cargo build --release --features e2e`) that keeps keychain items inside the throwaway vault,
  so running it on a Mac never asks for your password. Release builds are checked not to be e2e
  builds (ADR-0013).
- New destinations: AWS Secrets Manager (`aws-secrets`, one JSON secret for the channel or one
  secret per key), AWS Parameter Store (`aws-ssm`, SecureString), Cloudflare Workers
  (`cloudflare`), Netlify (`netlify`), Railway (`railway`), Render (`render`), Supabase Edge
  Functions (`supabase`) and Kubernetes Secrets (`kubernetes`, through kubectl). Connect with
  `pit connect aws|cloudflare|netlify|railway|render|supabase|kubernetes`; `pit connect aws
  --use-cli [--profile NAME]` borrows the aws CLI's credentials. `pit diff` works where the
  service can list names without values. Docker Compose is served by a `dotenv` destination.
  See [docs/integrations.md](docs/integrations.md) and ADR-0003.
- Rotation reminders (issue #10): `pit edit … --rotate-every 90d` on a secret, and
  `pit connect … --rotate-every 90d` or `pit edit --connection NAME --rotate-every 90d` on a
  connection token. `pit due` lists what is overdue, then what is due soon; `pit status`,
  `pit doctor`, `pit needs` and `pit ls` say when something is overdue or due within 14 days, and
  `pit connections` shows each token's age. `pit rotate` replaces a value (generated, or printed by
  a rotate command you set with `pit edit … --rotate-command`), keeps the old one in history, and
  offers to push it. Rotating and setting a rotate command always ask for approval; AI clients can
  list what is due (`pit_due`) but cannot rotate.
- A secret can record its owner, what uses it, where it is managed and when its issuer ends it:
  `pit edit … --owner --used-by --url --expires 2027-03-01` (or `--expires 90d`). `pit ls SCOPE NAME`
  shows everything about one secret except its value; expiry dates appear in `pit due`.
- `pit diff` lists secrets changed since the last push to each destination, and, for `.env` files
  and file destinations, values that were edited there by hand. Each destination says which check
  was made.
- A secret's earlier values can be listed and chosen: `pit versions [SCOPE] NAME` shows the current
  value and the five before it by number, fingerprint, date, length and how each is stored (never
  the values). `pit rollback NAME --to N` makes any of them current, keeping the rest in order, and
  `pit reveal NAME --version N` shows one, with approval. AI clients can list versions
  (`pit_versions`), never reveal or roll back.
- Connections keep their previous five tokens. Running `pit connect` again no longer loses the old
  token: `pit versions --connection NAME` lists them with the account each verified as, and
  `pit rollback --connection NAME [--to N]` checks one with the service and puts it back.
  `pit disconnect` removes them.
- `docs/importing.md` pointed to `pit history` for a secret's earlier value; that restores the whole
  library. It now points to `pit versions` and `pit rollback`.
- Deploy keys: a server or CI job makes its own key with `pit deploy-key new` (no vault there), you
  add a `deploy` destination with the identity it prints, and `pit push` writes an encrypted bundle of
  the channel that only that key opens. On the server, `pit run --bundle FILE -- cmd` runs the program
  with the values, exactly like `pit run`; the key comes from a file or `PIT_DEPLOY_KEY`, which the
  program never sees. An older bundle is refused once a newer one was used. The first push to a new
  identity asks you to confirm it. See [docs/integrations.md](docs/integrations.md).
- Team channels: `pit channel share PROJECT/CHANNEL --to sam` sends a whole channel to teammates'
  vaults through a shared folder, server or bucket (`pit settings team_target …`), and every push keeps
  them in step. They bring it in with `pit team pull --accept`; after that, unlocking refreshes it. It
  arrives read-only, and only newer copies are applied. `pit channel members` and
  `pit channel unshare` manage who receives it. See [docs/sharing.md](docs/sharing.md).
- `pit rekey` replaces the vault key: every sealed value and its earlier values, connection tokens,
  the library, its earlier generations and the audit log are encrypted again under a new key. Your
  password, recovery code (type it in to keep it, or get a new one) and Touch ID quick unlock keep
  working, fingerprints stay the same, and a crash part way leaves the old vault or the new one,
  never a mix. It asks for your password and second factor every time; AI clients cannot run it.
  Snapshots taken before stay under the old key. See [docs/security.md](docs/security.md).
- A vault written by a newer pit is refused with "upgrade pit" instead of being misread.
  [docs/crypto-migration.md](docs/crypto-migration.md) describes how a future format change would
  migrate, and CI checks its list of every use of a cryptographic crate.
- Releases are built, tested and published by CI from a pushed tag, including the Homebrew formula
  (see CONTRIBUTING.md).
- License: AGPL-3.0-only, with a commercial license available for closed-source or hosted use
  ([COMMERCIAL.md](COMMERCIAL.md)). Contributions are accepted under the contributor agreement in
  [CLA.md](CLA.md). Versions up to 0.1.1 stay MIT.
- Channels nest, as deep as you like: `pit channel add myapp/production/eu/fra` (missing channels
  above it are created). A channel sees its own secrets, then those of each channel above it up to
  the project, the nearest one winning; `--no-inherit` cuts that chain. Channels inside a protected
  channel are protected. `pit ls` shows the tree; renaming moves what is inside; removing a channel
  that holds others needs `--recursive`. Existing vaults, backups and bundles need no change.
- Completion everywhere: Tab in the console and in zsh, bash and fish (`pit completions SHELL`)
  completes commands, flags, flag values and names from the vault, each with a description; the
  console shows a greyed hint of the rest of the word or what comes next. Every option now has help
  text.
- Names `.` and `..` are refused for projects and channels.
- Share a secret with someone else's vault: they run `pit receive`, you run
  `pit share PROJECT/CHANNEL NAME --to PIT-RQ-…`, they save it with `pit receive PIT-SH-… --into …`.
  The value is encrypted end to end and neither person sees it; a share opens only in the recipient's
  vault, once, while their receive window is open (15 minutes by default; locking closes it). Sharing
  always asks for approval; the first exchange with someone asks you to compare identity keys
  (`pit contacts`). See [docs/sharing.md](docs/sharing.md).
- Fewer approval prompts: one approval covers more changes to the same channel or project from the
  same terminal tab (or app) for 5 minutes (`pit settings approval_window_secs`, 0 to turn off).
  Reveals, `pit run`, removals, exports and settings still ask every time, and AI clients always ask.
- A push preview (`--dry-run`, and the preview `pit push` shows before asking) no longer needs
  approval, so a push to a protected channel asks once instead of twice.
- On Linux, `pit log` now names the program that ran `pit`.
- Linux uses the OS keyring: with GNOME Keyring, KWallet or KeePassXC running, the Secret Service
  holds what the macOS Keychain holds, so Linux gets rollback detection (an older library file put
  back is refused), S3 backup targets and a persistent copy of the wrong-guess counter. Without one
  (a headless server) nothing changes. `pit doctor` says which you have. Existing vaults pick it up
  at their next unlock.
- A second machine can follow your vault: `pit follow dir:PATH` (or `ssh:…`, `rclone:…`, a target
  name) restores the newest backup there and keeps applying newer ones, every 15 minutes
  (`pit settings follow_interval_secs`) and at unlock; `pit follow --now` checks at once. The
  follower is read-only: changes are made on the main machine, or after `pit follow --off`. It
  never goes back to an older backup. `pit status` shows what it follows and when it last updated.

## 0.1.1 — 2026-10-15

Security hardening, public assurance, and a friendlier console.

- Console: Tab completes commands, flags and project, channel, secret and destination names;
  `help COMMAND`; a mistyped command gets suggestions and a list of common tasks (on the command
  line too). `view`, `show` and `get` work for `reveal`, `list` for `ls`, `delete`/`remove` for `rm`.

- Adding or changing a destination now always needs approval, on unprotected channels too.
- Reveals, `pit run`, exports and pushes are refused if their audit-log entry cannot be written; a
  push is logged before anything is sent.
- The wrong-guess counter is also kept in the Keychain and in the agent's memory.
- The agent caps request size and simultaneous connections.
- `pit run`'s temporary folder is created exclusively; AI scan results no longer include value lengths.
- `rustls` 0.23.46 (RUSTSEC-2026-0346 to -0349).
- New: crypto test vectors (Wycheproof, RFC 9106), fuzz targets, cargo-deny policy, Security,
  CodeQL, Scorecard, Assurance and Release workflows, threat model, OWASP ASVS self-assessment,
  `unsafe` review, and a public assurance report.

## 0.1.0 — 2026-10-15

First public release.

- Encrypted local vault: Argon2id-wrapped key slots (password, recovery code, Touch ID device key),
  XChaCha20-Poly1305 for the library, hash-chained encrypted audit log, rollback detection.
- Agent with sessions, idle lock, approvals (Touch ID, authenticator code or password), and a
  policy that keeps AI clients from reading values.
- Projects, channels (inherit/protected) and global secrets; sealed, one-way and plain protection;
  file secrets.
- Integration rail: Fly.io, Vercel, GitHub Actions, `.env` files, file drops and commands, with
  delegated connections and a logged record of every push. Warnings when a one-way secret sits where
  a destination expects to push it.
- Import from `.env`/JSON/YAML files and from a folder of them; `pit scan` finds secrets in a project
  without changing it.
- Backups after every change to folders (iCloud), SSH, rclone (Google Drive and others) and S3,
  with retries until each target is current; list, diff and restore from any target.
- Bundles for moving projects between vaults; `pit seal` for any file.
- CLI, interactive console and MCP server.
