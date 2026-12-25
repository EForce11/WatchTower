# WatchTower XDR

Self-hosted XDR in Go. `docs/architecture.md` is the source of truth for the design; implementation plans are in `docs/superpowers/plans/`. If code and spec disagree, say so instead of silently picking one.

## Layout

- `cmd/wt-{core,sentry,turret,cli}`: binaries.
- `internal/turret`: enforcement daemon. **It runs as root**, so treat every change as security-sensitive.
- `internal/sentry`: unprivileged sensor. It parses attacker-controlled input.
- `internal/core/store`, `deployments/sql`: migrator, SQL bootstrap and migrations.
- `proto/` → `pkg/synapse/v1`: protobuf contracts and generated code.
- `rules/`: Sigma-compatible detection rules and the WES field mapping.

## Rules that must hold

- `CGO_ENABLED=0` for every binary. Do not add a dependency that needs cgo.
- Turret has no network listener, never shells out, and touches only its own nftables table (`inet watchtower`).
- Safety checks fail closed: invalid or ambiguous input is refused. No command, signed or not, overrides self-preservation.
- Sentry is unprivileged and read-only. It never changes system files.
- Core can sign only reversible, time-limited actions. Destructive ones need the administrator's key, which never lives on Core.
- PostgreSQL + TimescaleDB is the only data store.

## Commands

| Task | Command |
|---|---|
| Full local gate | `make verify` |
| nftables tests against the real kernel, no root needed | `make test-netns` |
| Rule tests | `make test-rules` |
| Regenerate protobuf code | `make proto` |
| Lint | `make lint` |

Migration tests need a database; see `docs/ci.md`.

## Conventions

- Never edit `pkg/synapse/v1/*.pb.go`: change `proto/` and run `make proto`.
- Never change a migration that is already on `master`: add a new numbered one.
- Skip environment-dependent tests with `testenv.Skip`, never `t.Skip`. CI turns those skips into failures.
- Netns tests share one kernel namespace: keep `-p 1`.
- `master` is protected: work on a branch, open a PR, rebase merge only. Renaming a CI job also means updating the required checks (`docs/ci.md`).
- Conventional Commits, lowercase description. Code, comments and docs are in English.
- In docs, ✅ means verified in code and CI, not designed.
