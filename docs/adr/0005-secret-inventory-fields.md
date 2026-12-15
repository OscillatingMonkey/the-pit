# ADR-0005: A secret records its owner, what uses it, where it is managed and when it expires, shown in a single-secret view

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0004, `src/rotation.rs` (`apply_edit`, `info`), `src/cli/upkeep.rs` (`show`)

## Context

A secret has a name, description and tags. When a key leaks or a service changes hands, the
questions are who owns it, what breaks if it changes, where it is issued, and when the issuer
will turn it off. None of that has a place today, so it lives in people's heads or in
descriptions.

## Decision

1. `Secret` gains `owner: String`, `used_by: Vec<String>`, `url: String` and
   `expires: Option<i64>` (the start of the expiry day, UTC), all `#[serde(default)]`.
   `expires` is a hard end the issuer sets, distinct from ADR-0004's rotation period, which is
   the owner's own schedule.
2. Set with `pit edit [SCOPE] NAME --owner X --used-by a,b --url U --expires 2027-03-01`.
   `--expires` accepts `YYYY-MM-DD` or a time from today such as `90d`; `off` clears it. These
   go through `secret.edit` and its existing policy.
3. They are shown only in a single-secret view, `pit ls SCOPE NAME` (op `secret.info`, read-only,
   no values), along with the value's fingerprint, length, when it was set, rotation, and the
   destinations that receive it. The main `pit ls` listing stays as it is, apart from ADR-0004's
   due marker.
4. `pit due` lists secrets whose `expires` is past or within the window, beside rotation dates.

## Consequences

- The facts needed during an incident are one command away, and the main listing stays short.
- `secret.info` returns the rotate command's text to the CLI but only "(set)" to AI clients.
- Bundles carry the inventory fields; shares (one value) do not.
