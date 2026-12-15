# ADR-0002: Connection tokens keep their earlier values, like secrets do

- Status: Proposed
- Date: 2026-12-11
- Decided by: proposed by Claude, awaiting the user
- Related: ADR-0001, `src/model.rs` (`Connection`), `src/ops.rs` (`conn_add`, `conn.rm`)

## Context

A connection holds the token The Pit uses to push to a destination (Fly, Vercel, GitHub, ...).
`Connection.token` is a single sealed value with no history. Running `pit connect` again with
the same name replaces the whole connection, and the old token is gone. The only way back is
`pit history --restore`, which rolls back the entire library. That makes token rotation risky:
if the new token turns out to lack a scope, the working one has already been dropped.

## Decision

1. `Connection` gains `token_history: Vec<Stored>` (`#[serde(default)]`, so existing vaults need
   no migration). It holds up to five earlier tokens, newest first, sealed with the same
   `connection:NAME` context as the current token, each with its fingerprint and `set_at`.
2. When `conn.add` replaces a token-mode connection of the same name, the old token goes to the
   front of `token_history`. Moving a connection to `cli` mode keeps the history, because the
   earlier tokens are still valid ciphertext. `conn.rm` removes the history along with the
   connection.
3. `pit connection versions NAME` lists the current and earlier tokens: number, fingerprint,
   account they verified as, when they were set. No values. Read-only: no approval, open to AI
   clients.
4. `pit connection rollback NAME [--to N]` makes an earlier token current, verifies it against the
   service first (as `conn.add` does, unless `--skip-verify`), and records the swap in the audit
   log. Always asks for approval and is refused to AI clients, the same as `conn.add`.
5. Earlier tokens are never revealed. Tokens are never revealed today, and this keeps it that way.

## Consequences

- Rotating a token can be undone in one step without touching any other part of the vault.
- `Connection` needs the account each token verified as, so `account` moves into each kept entry
  (or a small wrapper around `Stored`), so that a listing can show which identity an old token
  belongs to.
- New ops `conn.versions` and `conn.rollback` go in `ops::dispatch`. `conn.rollback` goes in both
  policy lists, `conn.versions` in neither.
- Keeping old tokens keeps live credentials in the vault longer. This is the same trade-off
  secrets already make. Once issue #10 (rotation reminders) lands, a listing could also say which
  earlier tokens should be revoked at the service.
- e2e tests needed: replace a token and list both, roll back and check the push uses the earlier
  token, `conn.rm` removes the history, rollback refused over MCP.
