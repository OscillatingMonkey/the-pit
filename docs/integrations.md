# The integration rail

A **push** sends one channel's selected secrets to its destinations:

```sh
pit push myapp/production                 # every destination, after a preview and a confirmation
pit push myapp/production web --dry-run   # what would be sent where, nothing sent
pit push                                  # the project/channel linked to this folder (.pit.toml)
```

Every push — dry or real, successful or not — is recorded in the audit log with the destination's
address, the connection used, who asked (CLI, console, or an AI client, with the program that ran it),
and the name and fingerprint of every key sent. `pit log --event push` shows them.

`pit diff myapp/production` compares the names in the channel with the names each destination
currently holds, without moving any values. Each push also records the fingerprint of every value
it sent, so `pit diff` lists the secrets **changed since the last push** to each destination. For
`dotenv` and `files` destinations it also reads the file and compares fingerprints, so a value
**edited there by hand** shows up as "differs there". Each destination says which check was made:
"values compared" (dotenv, files), "names only" (Fly, Vercel, GitHub) or "last push only" (command).
Values never leave the agent.

`pit dest kinds` prints every kind and its settings.

Services receive the **decrypted** value; The Pit decrypts `sealed` secrets only at push time. Secrets
stored one-way (`hashed`) are never sent, and every push says so. See
[Protection](concepts.md#pushed-secrets-must-be-sealed-or-plain).

---

## Fly.io — `fly`

```sh
pit connect fly                        # paste a deploy or org token (recommended)
pit connect fly --use-cli              # or: use flyctl's own sign-in
pit dest add myapp/production api --kind fly --set app=myapp-api
```

| Setting | |
| --- | --- |
| `app` | the Fly app |
| `stage` | `true` (default): secrets apply on the next `fly deploy`. `false`: Fly restarts machines now. |

Delivered through `flyctl secrets import` with values on standard input and the token in the
environment — never on a command line. Needs `flyctl` installed.

Create a scoped token with `fly tokens create deploy -a myapp-api --expiry 8760h`.

## Vercel — `vercel`

```sh
pit connect vercel                     # token from https://vercel.com/account/tokens
pit dest add myapp/production web --kind vercel --set project=myapp-web --set target=production
```

| Setting | |
| --- | --- |
| `project` | project name or id |
| `target` | `production`, `preview` or `development` |
| `team` | team id, if the project belongs to a team |
| `type` | `encrypted` (default) or `sensitive` (Vercel never shows it again, even to you) |
| `git_branch` | preview only: limit to one branch |

Delivered over HTTPS to Vercel's REST API, one idempotent upsert per variable.

Guards: an unprotected channel cannot write to the `production` target, and a protected channel writes
to one target only — production values in `preview` reach every pull request.

## GitHub Actions — `github`

```sh
pit connect github                     # fine-grained token: Secrets + Environments read/write
pit connect github --use-cli           # or: use `gh`'s sign-in
pit dest add myapp/production ci --kind github --set repo=owner/myapp --set environment=production
```

| Setting | |
| --- | --- |
| `repo` | `owner/name` (a `git@github.com:…` or `https://github.com/…` URL also works) |
| `environment` | an Actions environment; created if missing. Omit for repository secrets. |

Each value is encrypted on your machine to the repository's public key (a libsodium sealed box,
as GitHub requires) before it is sent. GitHub's API never sees plaintext.

## AWS Secrets Manager — `aws-secrets`

```sh
pit connect aws                        # paste ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]
pit connect aws --use-cli              # or: borrow the aws CLI's credentials (--profile NAME)
pit dest add myapp/production aws --kind aws-secrets --set region=us-east-1 --set secret_id=myapp/production
pit dest add myapp/production aws --kind aws-secrets --set region=us-east-1 --set prefix=myapp/production/
```

| Setting | |
| --- | --- |
| `region` | the AWS region, like `us-east-1` |
| `secret_id` | one secret holding the whole channel as a JSON object (name or ARN) |
| `prefix` | or: one secret per key, named `PREFIX` + `KEY` (give exactly one of the two) |
| `kms_key_id` | KMS key for secrets The Pit creates (default: `aws/secretsmanager`) |

Calls the Secrets Manager API over HTTPS, each request signed with AWS Signature Version 4.
A secret that does not exist yet is created. With `secret_id`, each push replaces the whole
JSON document: keys only that secret held are dropped (the push says so). With `prefix`, other
secrets are left alone.

The connection is shared with `aws-ssm`: both look for a connection named `aws`. An access key
needs `secretsmanager:PutSecretValue`, `secretsmanager:CreateSecret` and
`secretsmanager:ListSecrets` (plus `kms:Encrypt` and `kms:GenerateDataKey` on a customer-managed
key). With `--use-cli`, The Pit runs `aws configure export-credentials` at each push (SSO and
temporary credentials work) and stores nothing. Credentials are checked with STS
`GetCallerIdentity`.

`pit diff` lists names under `prefix` from secret metadata. It does not list a `secret_id`
secret's keys, since that would mean reading its value.

## AWS Systems Manager Parameter Store — `aws-ssm`

```sh
pit dest add myapp/production params --kind aws-ssm --set region=us-east-1 --set path=/myapp/production/
```

| Setting | |
| --- | --- |
| `region` | the AWS region |
| `path` | parameter path; each key becomes `PATH/KEY` |
| `kms_key_id` | KMS key (default: `aws/ssm`) |

Each key is written as a `SecureString` parameter, overwriting the previous version. Needs
`ssm:PutParameter` and `ssm:DescribeParameters`. `pit diff` reads parameter names one level under
`path` (metadata only, no values).

## Cloudflare Workers — `cloudflare`

```sh
pit connect cloudflare                 # API token with Account → Workers Scripts → Edit
pit dest add myapp/production worker --kind cloudflare --set account=ACCOUNT_ID --set script=my-worker
```

| Setting | |
| --- | --- |
| `account` | the Cloudflare account id |
| `script` | the Worker's name |

One `PUT …/workers/scripts/SCRIPT/secrets` per secret. Cloudflare deploys a new version of the
Worker with each one.

## Netlify — `netlify`

```sh
pit connect netlify                    # personal access token
pit dest add myapp/production site --kind netlify --set site_id=SITE_ID --set context=production
```

| Setting | |
| --- | --- |
| `site_id` | the site's id (Site configuration → General) |
| `context` | `all` (default), `production`, `deploy-preview`, `branch-deploy` or `dev` |
| `account` | the team's account id (default: looked up from the site) |

Sets each variable's value for one deploy context, creating the variable if it is missing. Values
apply on the next deploy. Netlify lists variables with their values, so `pit diff` does not ask it.

## Railway — `railway`

```sh
pit connect railway                    # account token from railway.com/account/tokens
pit dest add myapp/production api --kind railway --set project=PROJECT_ID --set environment=ENV_ID --set service=SERVICE_ID
```

| Setting | |
| --- | --- |
| `project` | project id |
| `environment` | environment id |
| `service` | service id; omit to set the environment's shared variables |

One GraphQL `variableCollectionUpsert` per push, with the values in the request's variables.
Other variables are left alone. No `pit diff` (Railway lists variables with their values).

## Render — `render`

```sh
pit connect render                     # API key
pit dest add myapp/production web --kind render --set service=srv-…
```

| Setting | |
| --- | --- |
| `service` | the service id (`srv-…`) |

One `PUT /v1/services/ID/env-vars/KEY` per key: it adds or updates that variable and leaves the
service's others alone. Values apply on the next deploy. No `pit diff` (Render lists variables with
their values).

## Supabase Edge Functions — `supabase`

```sh
pit connect supabase                   # access token
pit dest add myapp/production functions --kind supabase --set project=PROJECT_REF
```

| Setting | |
| --- | --- |
| `project` | the project ref |

One bulk upsert per push. Names starting with `SUPABASE_` are reserved and refused.
`pit diff` reads names (Supabase lists values as digests).

## Kubernetes — `kubernetes`

```sh
pit connect kubernetes --use-cli       # optional: records kubectl's current context
pit dest add myapp/production k8s --kind kubernetes --set namespace=web --set name=myapp-secrets
```

| Setting | |
| --- | --- |
| `namespace` | the namespace |
| `name` | the Secret's name |
| `context` | kubectl context (default: the current one) |

Writes an `Opaque` Secret with `kubectl apply --server-side -f -`: the manifest goes on kubectl's
standard input, never on a command line. Server-side apply keeps the values out of the
`last-applied-configuration` annotation, and The Pit owns only the keys it sends. File secrets go
as they are (Secret data is base64). kubectl uses its own configuration (kubeconfig, cloud
sign-ins); The Pit stores nothing. Pods read new values when they restart.
`pit diff` asks kubectl for the Secret's keys only.

## Docker Compose

Compose reads a `.env` file next to `compose.yaml`, or the files named in `env_file:`. Point a
`dotenv` destination at it (below); the file is written owner-only and must be git-ignored.

## A `.env` file on this machine — `dotenv`

```sh
pit dest add myapp/development local --kind dotenv --set path=/Users/me/code/myapp/.env
pit push myapp/development local
```

| Setting | |
| --- | --- |
| `path` | absolute path of the file |
| `format` | `dotenv` (default), `export` (`export KEY=…`), or `json` |
| `quote` | `auto` (default; quotes values that need it), `always`, or `never` (verbatim) |

This is how "dump the secrets into a plain text file" works now: your project does not read the vault —
it asks The Pit, and The Pit writes the file it has been told about, owner-only (`0600`), atomically.

Guards:

- the file must not be inside The Pit's own folder;
- if it is inside a git repository, it must be git-ignored;
- if the file already holds a value the pit doesn't, the push stops — bring the value in with
  `pit absorb` (below), or push with `--force` to drop it.

### `pit absorb`: when a tool writes back

Some tools write to their own `.env` (an OAuth refresh token, a session cookie). `absorb` reads the
rendered file and stores every changed value back into the pit:

```sh
pit absorb myapp/development local --dry-run
pit absorb myapp/development local
```

## Files — `files`

```sh
pit set myapp/production APNS_KEY --file AuthKey_ABC123.p8
pit dest add myapp/production keys --kind files --set dir=/Users/me/code/myapp/keys --select APNS_KEY
```

Each selected secret becomes its own file (named after its original file name), `0600`.
Same location guards as `dotenv`.

## Anything else — `command`

```sh
pit dest add myapp/production render --kind command --set "run=render-cli env import --service api"
```

| Setting | |
| --- | --- |
| `run` | the command (no shell; arguments are split like a shell would) |
| `input` | `dotenv` (default) or `json` — written to the command's standard input |
| `cwd` | working directory |

The command also receives `PIT_PROJECT`, `PIT_CHANNEL` and `PIT_DESTINATION`.

## A server or CI job — `deploy`

A server (or a CI job) gets its own **deploy key** and an encrypted copy of one channel. It needs
only the `pit` binary: no vault, no agent, and nothing listens on the network (ADR-0009).

**1. On the server**, make the key:

```sh
pit deploy-key new             # writes ~/.config/pit/deploy.key (0600), prints PIT-ID-…
pit deploy-key new --out FILE  # somewhere else ($XDG_CONFIG_HOME/pit/deploy.key by default)
pit deploy-key new --out -     # for CI: prints the private key; store it as the secret PIT_DEPLOY_KEY
pit deploy-key show            # the identity of the key in use
```

**2. On your Mac**, add a `deploy` destination with the identity it printed, and push:

```sh
pit dest add myapp/production server --kind deploy --set id=PIT-ID-… --set path=/Users/me/deploy/myapp.pitbundle
pit push myapp/production server
```

| Setting | |
| --- | --- |
| `id` | the deploy key's identity, `PIT-ID-…` |
| `path` | where to write the bundle on this machine (same location rules as `dotenv`, `0600`) |

The first push to an identity shows it and asks you to confirm it matches what `pit deploy-key show`
prints on the server (without a terminal: `--trust`), and asks for approval. Copy the file to the
server however you deploy (scp, rsync, a CI artifact or secret). Wildcards include file secrets;
one-way secrets are never in a bundle.

**3. On the server**, run the program with the channel's values:

```sh
pit run --bundle myapp.pitbundle -- ./server               # key from PIT_DEPLOY_KEY or ~/.config/pit/deploy.key
pit run --bundle myapp.pitbundle --key /etc/myapp/deploy.key -- ./server
pit run --bundle myapp.pitbundle --print-names             # what it holds: names only
```

The values reach the program exactly as with `pit run` below. `PIT_DEPLOY_KEY` is read by `pit` and
removed from the program's environment.

Every bundle has a push number that only grows. The server remembers the newest one it has used for
each channel, and which vault it came from, in `~/.config/pit/deploy-seen.json` (`PIT_DEPLOY_STATE`
to put it elsewhere). An older bundle, or one for the same channel from a different vault, is
refused; running the same bundle again (a restart) is fine. On a CI runner that starts empty, that
memory lasts one job.

A bundle opens only with the server's key, and is authenticated as coming from your vault. To retire a
server, remove its destination and rotate the values it had.

---

## Running a program with secrets, without writing a file — `pit run`

```sh
pit run -c myapp/development -- npm run dev
pit run -- cargo run                               # uses .pit.toml
pit run -c slack-hooks/bamboo-forest --only SLACK_BOT_TOKEN -- ./post.sh
```

Text secrets become environment variables. File secrets are written to a private temporary folder for
the life of the program, and their paths are given as `PIT_FILE_<NAME>` (and the folder as
`PIT_FILES_DIR`); the folder is overwritten and removed when the program exits.

## Linking a repository to a channel — `.pit.toml`

```sh
cd ~/code/myapp
pit link myapp/development
```

writes a `.pit.toml` (names only, safe to commit):

```toml
project = "myapp"
channel = "development"
```

Inside that folder, `pit push`, `pit run -- …`, `pit diff` and `pit set NAME` need no project/channel.
