# ADR-0008: A second machine can follow a vault through its backups, read-only

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: `src/follow.rs`, `src/backup.rs` (`restore_snapshot`, `install_snapshot`), `src/ops.rs` (`FOLLOWER_OPS`, `read_only`), `src/agent.rs` (`follow.apply`, `follow_watch`), `docs/backups.md`

## Context

Snapshots already go to backup targets after every change (folder, ssh, rclone, S3), and
`pit backup restore --from TARGET` sets up a vault on a new computer. A second computer that
wants the same secrets has to restore by hand each time, and nothing stops changes made there
from silently diverging from the main machine.

## Decision

1. **`pit follow TARGET`** on a second machine restores the newest snapshot from that target,
   exactly as `pit backup restore latest --from TARGET` does (same files, same keys: it opens with
   the password or recovery code current on the main machine), then marks the vault as following.
   TARGET is written the same way as `--from` (`dir:`, `ssh:`, `rclone:`, or a configured target).
2. The follow state (target, vault id, newest generation applied, when) lives in
   `state/follow.json` on that machine, **not in the library**: applying a snapshot replaces the
   library with the main machine's.
3. The agent checks the target every `follow_interval_secs` (a library setting, default 15 min,
   60 s to 1 day), when it starts and after each unlock, and applies a snapshot whose library
   generation is newer. Like `pit backup sync`, a separate `pit follow --now` process does the
   fetching, so ssh and rclone never run inside the agent; the agent alone writes the vault.
   `pit follow --now` checks at once.
4. **Rollback protection:** the follower takes the target's newest snapshot of this vault by when
   it was taken, and applies it only if its library generation (read from the library file, which
   the library's AAD binds) is newer than the one applied last. An older one is refused and the
   check reports it; the same one is "up to date". If the main machine restores an older backup,
   its generations go back, so the follower stops updating and says so; `pit follow --off` then
   `pit follow TARGET` starts over.
5. **A following vault is read-only.** One check in the agent, before approval and dispatch
   (`ops::read_only`), refuses every operation not on the `FOLLOWER_OPS` list, kept beside the
   policy table, with: "this vault follows TARGET and is read-only — make the change on the main
   machine, or `pit follow --off` to make this one independent". The list holds only operations
   that do not change the library (listing, reveal, run, push, log, diffs, exports). A new
   operation is refused on a follower until it is added there.
6. `pit follow --off` stops following (op `follow.off`): always asks for approval, refused to AI
   clients. The vault keeps its contents and becomes independent.
7. `pit status` shows `following TARGET, updated <time>`.

## Consequences

- A second laptop gets the main machine's changes within the interval, with no merge logic and no
  way to diverge by accident.
- Password changes on the main machine reach the follower with the next snapshot, so it then opens
  with the new password. If an applied snapshot no longer opens with the open session's keys, the
  session is locked.
- Unlocking a follower still records its own unlock in its copy; the next applied snapshot replaces
  it. Generation numbers on the follower may run ahead locally; only the applied generation counts.
- After `pit follow --off` both machines hold the same vault id. Backing them up to the same target
  mixes their snapshots in listings; give the second one its own target.
