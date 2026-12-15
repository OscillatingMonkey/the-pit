# ADR-0003: More destinations: AWS, Cloudflare, Netlify, Railway, Render, Supabase, Kubernetes

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: `src/rail/`, `docs/integrations.md`, `tests/fakes/api_server.py`, `tests/fakes/kubectl`

## Context

The rail delivered to Fly, Vercel, GitHub Actions, local files and any program that reads stdin.
Everything else went through `command` and a vendor CLI the user had to wire up themselves. The
common places secrets end up — AWS, Cloudflare Workers, Netlify, Railway, Render, Supabase and
Kubernetes — had no native adapter, so they had no `pit diff`, no connection check and no
per-service settings checks.

## Decision

Add these destination kinds, each in its own `src/rail/` module, shaped like the existing ones
(settings checked before anything is sent, dry run returns names only, `push`, `remote_names`,
`verify_connection`, an entry in `KINDS`, a section in `docs/integrations.md`):

| Kind | Delivery | Connection (`pit connect …`) | Diff |
| --- | --- | --- | --- |
| `aws-secrets` | Secrets Manager JSON API: `PutSecretValue`, `CreateSecret` when missing. Either one JSON secret for the channel (`secret_id`) or one secret per key (`prefix`). | `aws` | `ListSecrets` (metadata only) for `prefix`; none for `secret_id` |
| `aws-ssm` | SSM `PutParameter`, `SecureString`, `Overwrite`, under `path` | `aws` | `DescribeParameters` (metadata only) |
| `cloudflare` | `PUT /accounts/{account}/workers/scripts/{script}/secrets` | `cloudflare` (API token) | list secrets (names and types only) |
| `netlify` | `PATCH /accounts/{acct}/env/{key}?site_id=` (one context's value), `POST` to create when missing; the account is looked up from the site | `netlify` (token) | none |
| `railway` | one GraphQL `variableCollectionUpsert`, values in GraphQL variables | `railway` (account token) | none |
| `render` | `PUT /v1/services/{id}/env-vars/{key}` per key | `render` (API key) | none |
| `supabase` | `POST /v1/projects/{ref}/secrets` | `supabase` (token) | list secrets (names; values come back as digests) |
| `kubernetes` | `kubectl apply --server-side --field-manager=the-pit --force-conflicts -f -` with a Secret manifest | `kubernetes`, `--use-cli` only (kubectl's config); without a connection, kubectl's config is used, as with flyctl | `kubectl get secret -o go-template` printing data keys only |

**Authentication.** Token rails send `Authorization: Bearer`. AWS signs every request with
Signature Version 4, implemented in `src/rail/aws_sig.rs` from the HMAC-SHA256 and SHA-256 already
in `src/crypto.rs` (a request-signing protocol, not a new primitive), tested against AWS's
published vectors. Both AWS rails share one connection kind, `aws`; a destination looks for a
connection named `aws` unless `--connection` says otherwise. The AWS credential is
`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`, pasted at the hidden `Token:` prompt, or, with
`--use-cli`, the JSON that `aws configure export-credentials --format process [--profile P]`
prints, fetched fresh at each push and never stored. STS `GetCallerIdentity` checks it.

**How values travel.** Only in request bodies (HTTPS) or on kubectl's standard input, serialized
into zeroizing buffers; never in argv, URLs, headers or a child's environment. Diff never fetches a
value: where a service lists names only with their values (Netlify, Railway, Render) or the names
live inside a value (one JSON secret), diff says "this kind cannot be listed".

**Kubernetes uses server-side apply** so kubectl does not copy the values into the
`last-applied-configuration` annotation, which client-side apply writes and `kubectl describe`
shows. The Pit owns only the keys it sends; keys other tools set are left alone.

**Docker Compose** needs no rail: Compose reads a `.env` file or `env_file:`, which the existing
`dotenv` destination writes (owner-only, git-ignore guard).

**Testing without the services.** Debug builds only (`cfg(debug_assertions)`) honour
`PIT_TEST_API_BASE=http://127.0.0.1:PORT`, which points every API rail at the stand-in server in
`tests/fakes/api_server.py` and allows plain HTTP to that loopback address. Release builds compile
it out, so a shipped binary always calls the real HTTPS endpoints. The end-to-end suite runs the
API checks against `target/debug/pit` when it exists and says SKIP otherwise; kubectl and the aws
CLI are stand-ins on `PATH`, like ssh and rclone.

## Consequences

- Seven more connection kinds and eight more destination kinds to keep working as vendors change
  their APIs. The request shapes were checked against vendor documentation and a stand-in
  server, not the live services.
- `aws-secrets` with `secret_id` replaces the whole JSON document on each push: keys only that
  secret held are dropped (the push says so). Use `prefix` to leave other keys alone.
- Railway, Netlify and Render have no diff.
- The e2e API checks need a debug build, so CI builds one (`cargo build --locked`) next to the
  release binary it tests.
