# ADR-0001: A secret's earlier values can be listed, restored by number, and revealed with approval

- Status: Accepted
- Date: 2026-12-11
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0002, `src/versions.rs`, `src/values.rs` (`set`, `reprotect`), `src/ops.rs` (`secret.rollback`, policy table), `docs/concepts.md`

## Context

Each secret keeps its current value and up to five earlier ones (`Secret.history`, newest first,
filled by `values::set`). Each kept value carries its fingerprint, `set_at` and length. Today:

- Nothing shows the earlier values. `pit ls` reports only a count (`"versions"`).
- `pit rollback` swaps the current value with `history[0]`. Run twice, it puts back the value it
  replaced, so only the newest earlier value can be reached. Anything older needs
  `pit history --restore`, which rolls back the whole library.
- An earlier value cannot be revealed or pushed without first making it current.
- `docs/importing.md` sends readers to `pit history` for a secret's earlier value; that command
  restores the whole library.

## Decision

1. **`pit versions [SCOPE] NAME`** (op `secret.versions`) lists the current value and each
   earlier one: number (0 = current, shown as `current`; 1 = newest earlier), fingerprint, when
   it was set, length, and how it is stored. It never returns a value. It is a read-only listing,
   so it needs no approval and is open to AI clients, like `pit ls`.
2. **`pit rollback [SCOPE] NAME --to N`** makes version N current. The value it replaces moves to
   the front of the history, and version N leaves it. Nothing else is reordered or lost, and the
   five-value limit still holds. Without `--to`, `pit rollback` keeps today's meaning (`--to 1`).
   It still always asks for approval, AI clients are still refused, and the audit entry records
   the new and old fingerprints.
3. **`pit reveal [SCOPE] NAME --version N`** reveals an earlier value. It uses the same op and
   policy as reveal (`secret.reveal`): always asks for approval, refused to AI clients, audit
   entry names the version and its fingerprint. A one-way (`hashed`) version cannot be revealed,
   as today.
4. **Retention stays at five earlier values.** Changing protection still clears the history,
   because the earlier values were stored the old way. Bundles and shares still carry no history.
5. The docs say which command does what: `pit versions`/`pit rollback` for one secret,
   `pit history` for the whole library. `docs/importing.md` is corrected.

## Consequences

- People can see which earlier value was in use when, by fingerprint, without revealing anything,
  and can get back any of the five without rolling back the whole vault.
- New op `secret.versions` goes in `ops::dispatch` and in neither policy list. `--version` on
  reveal and `--to` on rollback add request fields, not new ops, so the policy table keeps one
  line per op.
- The protocol gains optional fields. Older clients keep working, because a missing `to` means 1.
- MCP gets `secret.versions` as a listing tool. It returns no values, so the rule against sending
  values to MCP clients holds.
- e2e tests needed: list after several sets, roll back to version 3 and check the order and
  fingerprints, reveal an earlier version needs approval and is refused over MCP, a hashed
  version cannot be revealed.
