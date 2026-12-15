# ADR-0004: Secrets and connection tokens can carry a rotation period; `pit due` lists what is due and `pit rotate` replaces a value

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0002, ADR-0005, issue #10, `src/rotation.rs`, `src/cli/upkeep.rs`, `src/ops.rs` (policy table)

## Context

Issue #10 (from ASVS V13.1.4, V13.2.1, V13.3.4) asks for rotate-by dates on secrets and connection
tokens, shown where people look, and the age of each token. Today nothing records when a value
should be replaced. Each stored value already has `set_at`, and replacing a value already keeps
the old one in the secret's history (`values::set`).

## Decision

1. `Secret` and `Connection` gain `rotate_every_secs: Option<u64>` (`#[serde(default)]`). A
   secret is due at its current value's `set_at` plus the period; an empty secret is never due.
   A connection is due at its token's `set_at` (its `created` time in `cli` mode) plus the period.
   Periods under a day are refused, since `90` almost always means `90d`.
2. Set with `pit edit [SCOPE] NAME --rotate-every 90d|off`. For connections:
   `pit connect KIND --rotate-every 90d` when connecting (the moment the token's expiry is chosen),
   and `pit edit --connection NAME --rotate-every 90d|off` later. Reconnecting keeps the period.
   `pit edit` was chosen over a new `pit connect` flag for later changes because `pit connect`
   asks for a new token; editing a reminder should not.
3. `pit due [--within 14d]` (op `due`) lists overdue items first (longest overdue at the top),
   then upcoming ones (soonest first), with ADR-0005 expiry dates in the same list. Read-only,
   names and dates only: no approval, open to AI clients (MCP tool `pit_due`).
4. `pit status`, `pit doctor` and `pit needs` print one line when something is overdue or due
   within 14 days ("2 secrets overdue for rotation — `pit due`"). In `pit doctor`, overdue counts
   as a problem; due soon is a note. `pit ls` marks a secret due within 14 days, and
   `pit connections` shows each token's age and its next rotation.
5. `pit rotate [SCOPE] NAME` (op `secret.rotate`): if the secret has a `rotate_command`, run it
   without a shell (split like the `command` rail), with stdin closed, stderr discarded, a
   2-minute limit, and `PIT_SCOPE` / `PIT_SECRET` set; its stdout, less one trailing newline, is
   the new value, read into a `Zeroizing` buffer. Without one, generate a value like
   `pit set --generate` at the old value's length, base64url. One-way secrets are refused; file
   secrets need a command. The old value goes to history. The CLI then offers to push each
   channel whose destinations receive the secret, through the normal push path and its approval
   (`--push` pushes without asking).
6. `pit edit … --rotate-command "…"` (op `secret.rotate_command`) sets or clears the command. It
   is stored in the library and never taken from a bundle: bundle import clears it.
7. Policy: `secret.rotate` and `secret.rotate_command` are in both `ALWAYS_APPROVE` and
   `AI_REFUSED`: one runs a program and changes a value, the other decides what that program is.
   `conn.edit` asks for approval from AI clients only, like `secret.edit`.

## Consequences

- People see what is overdue in the commands they already run, without a new habit.
- Rotation of a token still means `pit connect` with a new token; once ADR-0002 lands, the old
  token will also be kept.
- A rotate command is code the owner chose to run with the new value on its stdout; the agent
  runs it as the owner, like the `command` destination.
- New ops `due`, `secret.info`, `secret.rotate`, `secret.rotate_command` and `conn.edit` are in
  `ops::dispatch` and the policy table.
