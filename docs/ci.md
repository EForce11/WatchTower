# CI

What each CI job guarantees, what environment it assumes, and how to run it locally. The workflow is `.github/workflows/ci.yml`. CodeQL runs separately in `.github/workflows/codeql.yml`.

## Jobs

| Job | Guarantees | Local equivalent |
|---|---|---|
| **Lint** | golangci-lint v1.64.8 (v1 config) is clean. It includes `gofmt`/`goimports` and lints the `netns` build tag. | `make lint` |
| **Tidy** | `go.mod` and `go.sum` are exactly what `go mod tidy` produces. | `go mod tidy && git diff --exit-code -- go.mod go.sum` |
| **Proto** | `buf lint` (STANDARD) is clean, and regenerating `pkg/synapse/v1` with the pinned plugins changes nothing and leaves no untracked file. | `make proto-check` |
| **Build** | Every binary builds with `CGO_ENABLED=0`. `.goreleaser.yml` passes `goreleaser check`. | `CGO_ENABLED=0 go build ./...` |
| **Vulnerabilities** | `govulncheck` finds no known vulnerability **reachable from our code** in dependencies or the standard library. | `go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...` |
| **Test** | Unit tests pass under `-race`. The delivery integration test passes: a sensor enrolls at a fake Core over mTLS and delivers events, heartbeats and a command (`wt-core` itself learns mTLS in v0.7). | `go test -race ./internal/... ./pkg/... ./cmd/wt-turret/ && go test ./test/integration/` |
| **Migrations (PostgreSQL 14, 16)** | The schema migrates on a fresh TimescaleDB 2.17.2 and passes the role and privilege tests on both the minimum and the current PostgreSQL. | see below |
| **Netns** | The nftables firewall, the capability checks, which processes are immune against `KILL_PROCESS`, kills and directories that hang in the kernel, the `wt-turret` smoke test (audit, signed ban, enforce, `panic-flush`) and a short model test pass against the **real kernel** inside an unprivileged user + network namespace. | `make test-netns` |

`make verify` runs Proto, Build (without goreleaser), Lint, Test and, when user namespaces are available, Netns.

## No silent skips

Tests that depend on the environment (memfd exec, root vs non-root, …) skip through `internal/testenv.Skip`. The Test, Migrations and Netns jobs set `WT_NO_SKIP=1`, which turns every such skip into a **failure**. A test that stops running in CI therefore shows up red instead of looking like a pass. The migration tests additionally use `WT_REQUIRE_DB=1`, which fails when `WT_TEST_DATABASE_URL` is missing.

Locally, skips stay skips unless you set `WT_NO_SKIP=1` yourself.

## Model test

`TestModel` in `internal/turret/engine` drives the engine and the real firewall with random commands, clock steps, transactions that fail or whose answer is lost, tables that other programs delete or replace, `panic-flush` (also in the middle of a change), restarts, crashes and a full disk. After every step it compares `bans.json`, the engine and the kernel with what the answers promised.

`make test-netns` runs a few fixed seeds. For a long session, before a release or after a change to `internal/turret/{engine,nft}`:

```bash
WT_MODEL_SEEDS=300 WT_MODEL_STEPS=300 make test-model
```

| Variable | Meaning |
|---|---|
| `WT_MODEL_SEEDS` | how many seeds, starting at 0, or `<first>:<count>` |
| `WT_MODEL_STEPS` | steps per seed |

A failure names the seed and the step, prints the last steps, and says which values repeat it. Real time passes during a run, so a failure near the end of a ban may not repeat exactly.

`TestJournaldModel` in `internal/sentry/source` does the same for reading the journal: a fake journalctl with random boots, clocks, removed and damaged entries, and stops. Nothing may come twice or be lost without a gap. `WT_SENTRY_MODEL_SEEDS=300000 go test -run Model ./internal/sentry/source/` runs more than the usual 1,000 seeds, in about 100 s.

The build tag `netns` replaces `internal/turret/nft/kernel.go` with `kernel_netns.go`, which lets tests make transactions fail. The released binary is built without the tag and has none of it.

## Environment assumptions

- **Runner:** `ubuntu-latest` (x86-64), non-root user with passwordless `sudo`.
- **Go:** the version from `go.mod` (`toolchain` line), installed by `setup-go`.
- **Netns job:**
  - Ubuntu 24.04 blocks unprivileged user namespaces through AppArmor, so the job sets `kernel.apparmor_restrict_unprivileged_userns=0`.
  - It loads `nf_tables`.
  - The tests of the default gateways need `ip` (iproute2) with nexthop objects. They have a network namespace of their own.
  - No test may hold a lock that is global in the kernel, like `rtnl_mutex`: that would stop the network configuration of the whole machine, namespaces included. Injected functions that hang stand in for it.
  - The tests with locked files and directories (`internal/testenv/heldlock`) need `/dev/fuse`, open to every user as usual. They lock only files and directories below a `t.TempDir()` of the calling test itself, or a `/proc` in a PID namespace of their own.
  - What `SIGKILL` does to a hanging call depends on the kernel: a `chmod` ends since Linux 6.16, looking for a name in a locked directory does not, at least up to 7.0. `TestKilledWithStuckChmod` accepts both outcomes; `TestKilledWhileCallHangs` is the one that fails on every kernel tested if a hanging thread keeps the lock of the daemon.
  - It raises `net.core.wmem_max` and `net.core.rmem_max` to 32 MiB. One transaction with 50 000 bans needs a netlink send buffer of about 4 MB. The daemon gets it as root (`SO_SNDBUFFORCE`), but root in a user namespace is bound to these limits. Without them the 50 000 ban tests skip locally, and the 4 000–5 000 ban ones still run.
  - It logs `uname -r`, because nftables behaviour can differ by kernel.
  - The namespace has **no network**. Modules and the toolchain are fetched beforehand, and `make test-netns` runs with `GOPROXY=off` so a missing dependency fails fast.
  - The packages run serially (`-p 1`) because they share one nftables namespace.
- **Migrations job:**
  - Uses the `timescale/timescaledb:2.17.2-pg<N>` service on `localhost:5432` (password `postgres`, test-only).
  - Each test creates and drops its own database.

Local migration run:

```bash
docker run -d --rm --name wt-pg -p 5432:5432 -e POSTGRES_PASSWORD=postgres timescale/timescaledb:2.17.2-pg16
WT_TEST_DATABASE_URL='postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable' WT_REQUIRE_DB=1 go test -race ./internal/core/store/
docker stop wt-pg
```

## Supply chain and token

- Third-party actions are pinned to a **commit SHA**, with the tag in a trailing comment. Dependabot (`.github/dependabot.yml`, ecosystem `github-actions`) proposes updates.
- `golangci-lint-action` stays on v6, because v7+ only supports golangci-lint v2. Migrating the lint config to v2 is a separate change.
- `permissions: contents: read` at workflow level; no job gets write access. CodeQL alone adds `security-events: write`.
- `concurrency` cancels a superseded run when a PR is pushed again.
- Every job has a `timeout-minutes`.

## Branch protection

`master` is protected (applied through the GitHub API). To check it: `gh api repos/EForce11/WatchTower/branches/master/protection`.

- A pull request is required to merge. No approving review is required, because a single maintainer cannot approve their own PR.
- These status checks must pass. Each is bound to the GitHub Actions app, so a commit status from anywhere else cannot satisfy it:
  - `Lint`
  - `Tidy`
  - `Proto`
  - `Build`
  - `Vulnerabilities`
  - `Test`
  - `Migrations (PostgreSQL 14)`
  - `Migrations (PostgreSQL 16)`
  - `Netns`
  - `Analyze (go)`
  - `Analyze (actions)`
- The branch must be up to date with `master` before merging.
- All review conversations must be resolved.
- History must be linear (the repository only allows rebase merges).
- The rule applies to administrators too. Force pushes and deletion of `master` are blocked.

Renaming a CI job renames its check. Update the required list in the same change, or every PR waits forever for a check that no longer exists.

## Known gaps

- **Timing-based tests.** The netns ban-expiry tests sleep a few seconds. A heavily loaded runner can make them flaky; rerun once, and treat a repeat failure as real.
- **Hardware and distribution coverage.** Only one kernel and distribution (the runner's) is tested; there is no arm64 runner.
- **Release workflow.** There is none yet. `goreleaser check` validates the config but nothing builds or publishes artifacts.
