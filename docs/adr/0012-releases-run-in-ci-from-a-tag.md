# ADR-0012: Releases run in CI from a pushed tag; nothing is published from a laptop

- Status: Accepted
- Date: 2026-12-14
- Decided by: the user (2026-12-14, 'fill in all the gaps'), design proposed by Claude
- Related: `.github/workflows/release.yml`, `.github/workflows/ci.yml`, `scripts/release`,
  `CONTRIBUTING.md` (Releasing)

## Context

The user's standing rule: deploys go through git and CI, never by running release tools by hand.
`scripts/release` tagged locally, created the GitHub release with `gh`, cloned the Homebrew tap and
pushed a formula change from the maintainer's machine. `release.yml` built and attested binaries on
`release: published`, but a release created by a workflow with `GITHUB_TOKEN` does not trigger
`on: release`, so moving release creation into CI would have stopped the binaries being built.

## Decision

1. Pushing a tag `vX.Y.Z` starts `release.yml`. Its jobs, in order:
   - **check**: `Cargo.toml` is at X.Y.Z, `CHANGELOG.md` has a `## X.Y.Z ` section, and the tagged
     commit is on `main`. Each failure says what to fix.
   - **test**: `ci.yml` called as a reusable workflow (`workflow_call`), so a release runs exactly
     the CI jobs: fmt, clippy, unit and end-to-end tests on macOS; build and unit tests on Linux.
   - **draft**: a draft GitHub release titled "The Pit X.Y.Z", its notes the CHANGELOG section.
   - **build**: the former `release.yml` build matrix (macOS arm64, Linux x86_64), folded in:
     binaries, SHA-256 sums, CycloneDX SBOM, build-provenance and SBOM attestations, uploaded to
     the draft.
   - **publish**: the draft becomes the latest release only once every binary is attached.
   - **homebrew**: the tap formula (`OscillatingMonkey/homebrew-the-pit`) points at the tag's
     source tarball and its SHA-256, pushed with the `HOMEBREW_TAP_TOKEN` secret. If the secret is
     absent the job fails with instructions (create a fine-grained token with Contents read/write on
     the tap only, save it, re-run the job). It is never skipped silently.
2. Every action stays pinned by commit SHA. The workflow grants nothing by default
   (`permissions: {}`); each job asks for what it uses (`contents: read` to test, `contents: write`
   to draft, upload and publish, `id-token`/`attestations: write` to attest, nothing for the tap
   job, which uses its own token).
3. `scripts/release` only checks the versions, that the tree is clean and that HEAD is
   `origin/main`, then creates the annotated tag and pushes it. `git tag -a vX.Y.Z && git push
   origin vX.Y.Z` does the same without the checks; CI repeats them either way.

## Consequences

- A release cannot skip the tests, and the GitHub release, binaries and formula all come from the
  same run on the same commit.
- A half-finished run leaves a draft (not a release without binaries) and can be resumed with
  "Re-run failed jobs"; the draft job updates notes on a re-run instead of failing.
- The maintainer must create the `HOMEBREW_TAP_TOKEN` secret once before the first release this
  way; until then every release fails at the last job, after publishing.
- Rebuilding an old tag by hand (`workflow_dispatch`) is gone; re-running the tag's workflow run
  replaces it.
- The workflow has not been run on GitHub yet; `actionlint` was not available where it was written.

## Addendum (2026-12-16): a deploy key for the tap

The tap job moved to its own workflow, `homebrew.yml`, which `release.yml` calls after publishing
and which can also be run by hand for a release already out (`gh workflow run homebrew.yml -f
tag=vX.Y.Z`). It pushes with `HOMEBREW_TAP_DEPLOY_KEY`, an SSH deploy key with write access to
`OscillatingMonkey/homebrew-the-pit` alone, in place of a fine-grained token: the key reaches one
repository and nothing else on the account, and it can be created from the command line. Where this
record says `HOMEBREW_TAP_TOKEN`, read `HOMEBREW_TAP_DEPLOY_KEY`.
