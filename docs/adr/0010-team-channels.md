# ADR-0010: A channel can be shared with teammates' vaults, which keep a read-only mirror in step

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: ADR-0009, `src/team.rs`, `src/deploy.rs`, `src/model.rs` (`Channel.members`, `Channel.mirror`, `Settings.team_target`), `src/backup.rs` (targets), `docs/sharing.md`

## Context

`pit share` hands one secret to one person, once (receive window). Teams need the whole channel in
several vaults, and the copies need to follow when the owner changes a value. ADR-0009 already
gives a channel bundle sealed from one identity to another; backup targets already move files to a
folder, a server (ssh), rclone remotes or S3.

## Decision

1. **Members.** `pit channel share PROJECT/CHANNEL --to …` adds members to a channel (repeatable
   `--to`: a contact's name, their `PIT-ID-…`, or `NAME=PIT-ID-…`). Each must be a confirmed contact;
   someone new is added only with `--trust`, after comparing their `pit identity`, and becomes a
   contact. `pit channel members` lists them; `pit channel unshare --member` removes one. A mirrored
   channel cannot be shared on.
2. **Delivery uses ADR-0009's bundle** and the backup targets as transport. `team_target` (a setting)
   names a backup target or a target spec (`dir:PATH`, `ssh:USER@HOST:PATH`, `rclone:REMOTE:PATH`);
   every member's vault sets the same place. Sharing sends the channel to the new members at once;
   after that, every `pit push` of the channel that does not name destinations sends each member a
   bundle sealed to their identity. The channel may have no destinations at all. The bundle holds
   what the channel sees (its own and inherited secrets), as `pit run` would get them; one-way and
   empty secrets are skipped. File names in the target are a hash and name nobody; the clear header
   inside does name identities, project and channel, never a value.
3. **Receiving.** `pit team pull` lists the target, opens the bundles addressed to this vault, checks
   the sender is a confirmed contact, and writes each into a **mirrored** channel: `Channel.mirror`
   records the owner and the newest bundle applied. A mirror does not inherit from the receiving
   project and takes the owner's protection. Its secrets cannot be set, edited, moved, rolled back,
   imported into or removed: `Library::secrets_mut` refuses with a message naming the owner. The
   recipient may still add their own destinations to it and push it (to a local `.env`, say).
4. **Newer only.** A bundle is applied only if its push number is above the mirror's. An older one is
   reported and ignored. A bundle for a channel that exists and is not that sender's mirror is
   reported as a conflict and not applied.
5. **When pull asks.** Refreshing mirrors already accepted asks for no approval: the person accepted
   that owner and channel before, the values land only in a read-only mirror, and nothing in a bundle
   says where values go. It also runs after every `pit unlock`, quietly unless something changed.
   Creating a new mirror (`--accept`) or trusting a new sender (`--trust PIT-ID`) asks for approval.
   So `team.pull` is not in `ALWAYS_APPROVE`; `channel.share` and `channel.unshare` are. All three
   are refused to AI clients.
6. **Removing a member** stops sending to them and deletes the last bundle left for them in the
   target. They keep what they already received; the docs say to rotate those values
   (`pit rotate`).

## Consequences

- A team needs a shared place, not a server of The Pit's: a synced folder, an ssh host, a bucket.
- Members get changes only when the owner pushes. A change that is set but not pushed stays local.
- Anyone who can write to the team target can replace a bundle with an older copy or delete it; the
  first is refused (newer only), the second just means no update.
- Using a backup target that also receives this vault's snapshots puts encrypted snapshots in the
  shared place. The docs recommend a separate folder given as a spec.
- New fields (`members`, `mirror`, `team_target`) load as empty in older vaults.
