# Architecture Decision Records

One file per decision, numbered in order. Ids are never reused.

| ADR | Status | Decision |
| --- | --- | --- |
| [ADR-0001](0001-secret-versions-listed-and-chosen.md) | Accepted | A secret's earlier values can be listed, restored by number, and revealed with approval |
| [ADR-0002](0002-connection-tokens-keep-history.md) | Accepted | Connection tokens keep their earlier values, like secrets do |
| [ADR-0003](0003-more-destinations.md) | Accepted | More destinations: AWS, Cloudflare, Netlify, Railway, Render, Supabase, Kubernetes |
| [ADR-0004](0004-rotation-reminders-and-pit-rotate.md) | Accepted | Secrets and connection tokens can carry a rotation period; `pit due` lists what is due and `pit rotate` replaces a value |
| [ADR-0005](0005-secret-inventory-fields.md) | Accepted | A secret records its owner, what uses it, where it is managed and when it expires, shown in a single-secret view |
| [ADR-0006](0006-push-records-fingerprints-for-drift.md) | Accepted | A push records what it sent by fingerprint, so `pit diff` shows values changed since, and compares values in local files |
| [ADR-0007](0007-linux-keyring-secret-service.md) | Accepted | On Linux, the OS keyring is the freedesktop Secret Service |
| [ADR-0008](0008-second-machine-follows-backups.md) | Accepted | A second machine can follow a vault through its backups, read-only |
| [ADR-0009](0009-deploy-keys.md) | Accepted | A server or CI job gets its own deploy key and receives one channel as a sealed bundle |
| [ADR-0010](0010-team-channels.md) | Accepted | A channel can be shared with teammates' vaults, which keep a read-only mirror in step |
| [ADR-0011](0011-rekey-replaces-the-vault-key.md) | Accepted | `pit rekey` replaces the vault key and re-encrypts everything, crash-safely |
| [ADR-0012](0012-releases-run-in-ci-from-a-tag.md) | Accepted | Releases run in CI from a pushed tag; nothing is published from a laptop |
| [ADR-0013](0013-e2e-builds-never-touch-the-login-keychain.md) | Accepted | End-to-end tests run on an `e2e` build that never touches the login Keychain |
| [ADR-0014](0014-windows-port.md) | Accepted | `pit` runs on Windows, with Windows mechanisms in place of the Unix ones |
