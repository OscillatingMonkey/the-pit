# ADR-0002: Connection tokens keep their earlier values, like secrets do

- Status: Accepted
- Date: 2026-12-11
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0001, `src/model.rs` (`Connection`, `KeptToken`), `src/ops.rs` (`conn_add`, `conn.rm`), `src/versions.rs`

## Context

A connection holds the token The Pit uses to push to a destination (Fly, Vercel, GitHub, ...).
`Connection.token` is a single sealed value with no history. Running `pit connect` again with
the same name replaces the whole connection, and the old token is gone. The only way back is
`pit history --restore`, which rolls back the entire library. That makes token rotation risky:
if the new token turns out to lack a scope, the working one has already been dropped.

## Decision

1. `Connection` gains `token_history: Vec<KeptToken>` (`#[serde(default)]`, so existing vaults
   need no migration). Each `KeptToken` is the sealed token (`Stored`, with its fingerprint and
   `set_at`) plus the account it verified as. It holds up to five earlier tokens, newest first,
   sealed with the same `connection:NAME` context as the current token.
2. When `conn.add` replaces a token-mode connection of the same name and kind, the old token goes
   to the front of `token_history`. Moving a connection to `cli` mode keeps the history, because
   the earlier tokens are still valid ciphertext. Replacing it with a connection of another kind
   starts a fresh history, because tokens for one service cannot push to another. `conn.rm`
   removes the history along with the connection.
3. `pit versions --connection NAME` (op `conn.versions`) lists the current and earlier tokens:
   number (0 = current), fingerprint, account they verified as, when they were set. No values.
   Read-only: no approval, open to AI clients, and listed over MCP alongside `secret.versions`.
4. `pit rollback --connection NAME [--to N] [--skip-verify]` (op `conn.rollback`) makes an earlier
   token current (default `--to 1`), verifies it against the service first with
   `rail::verify_connection` (as `conn.add` does, unless `--skip-verify`), and records the swap,
   with the new and old fingerprints, in the audit log. The token it replaces moves to the front
   of the history, as with secrets (ADR-0001). Rolling back a connection in `cli` mode puts it
   back in `token` mode. Always asks for approval and is refused to AI clients, the same as
   `conn.add`.
5. Earlier tokens are never revealed. Tokens are never revealed today, and this keeps it that way.
6. Bundles carry no token history, the same as they carry no secret history.

## Consequences

- Rotating a token can be undone in one step without touching any other part of the vault.
- The account each token verified as is kept in each `KeptToken`, so a listing can show which
  identity an old token belongs to.
- New ops `conn.versions` and `conn.rollback` go in `ops::dispatch`. `conn.rollback` goes in both
  policy lists, `conn.versions` in neither.
- Keeping old tokens keeps live credentials in the vault longer. This is the same trade-off
  secrets already make. Once issue #10 (rotation reminders) lands, a listing could also say which
  earlier tokens should be revoked at the service.
- e2e tests needed: replace a token and list both, roll back and check the push uses the earlier
  token, `conn.rm` removes the history, rollback refused over MCP.
