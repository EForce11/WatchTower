# Changelog

All notable changes to WatchTower XDR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

**Upgrading:** `wt-turret serve` no longer starts if others than root could replace its state directory (`/var/lib/watchtower/turret` by default): it and the directory above it must belong to root and not be writable by group or others, and so must every directory further up and every one that holds a symbolic link on the way (a sticky directory like `/tmp` is accepted there for names that belong to root). A relative `state_dir` is refused. Such an installation started before, and that account could lift bans. A firewall table that is there goes on enforcing, but after a reboot there is none, so nothing is enforced until the directory is corrected. The error, and `wt-turret doctor` for the default directory, name what is wrong and how to correct it, for example `sudo chown root /var/lib/watchtower` or `sudo chmod go-w /var/lib/watchtower`. Before you start it again, look at the owner and content of `bans.json` and `replay.json`, because somebody else may have written them. `panic-flush` is not affected.

### Added
- Contracts for the sensor: the event classes `dns_activity`, `device_inventory`, `host_inventory` and `agent_health`; `Event.via`, `device`, `container`, `host` and `health`; `PACKAGE_STATUS_UNKNOWN`; the state of each source in the heartbeat
- `ValidateEvent` refuses an inventory with more than 1000 listeners, services or containers, and a container ID that is not empty and not 64 lowercase hex characters
- Parsing of authentication records of `sshd`, `sudo`, `su` and `login`, one event for each attempt. No address is reported from a line in which text of the client could be taken for it
- The connection of the sensor to Core (`internal/sentry/link`): events are delivered at least once, lost events are reported, signed commands are carried to Turret, and it connects again by itself. `wt-sentry` does not use it yet. It needs mTLS, which `wt-core` learns in v0.7
- **gRPC:** `ReportGaps`, for events that the agent has lost
- WES field mapping for containers, `via.ip`, HTTP method, user agent and query, and `source_trust`. The query exists only inside Sentry and is never sent
- Turret listens to the kernel's messages about interfaces, addresses and routes, and protects a new gateway or own address about a second after it appears, instead of up to 60 seconds. Without a default gateway it looks for one every 5 seconds. With a very large routing table it refreshes less often; a refresh that was slow only because a source did not answer does not delay the next one
- `wt-turret doctor --socket PATH` looks for a running daemon with another `socket_path`
- Turret logs a warning that names the entries that were removed from the whitelist file and are not protected any more

### Changed
- An own address, default gateway or resolver that disappears stays protected until two answers in a row lack it and 60 seconds have passed since the first of them, so a short link outage costs no protection. Resolvers lost it at once before. Entries removed from the whitelist file still lose it at the next refresh
- `wt-turret doctor` shows `✖` and exits with 1 if it cannot read the firewall table or the `panic-flush` marker of a running daemon; before, it added a note and could exit with 0
- The log entry `protected set updated` has the number of prefixes and names at most 100 of them
- `User.uid` is optional, so that root (0) can be told from an unknown user
- **Breaking (gRPC):** `StreamEvents` is bidirectional, so that Core can acknowledge while the stream is open. No release has used this call
- Architecture v3.5: journald is the primary log source, and `auth.log` a fallback that is marked as forgeable; container logs come through journald or a shared folder; `ISOLATE_CONTAINER` is a requirement for v0.8.0; IOC matching moves from Phase 2 to Phase 3; the agent key is in `/var/lib/watchtower-sentry/`; new known limitations

## [0.5.0] — 2027-01-01

Phase 1.5 (Core-only decisions and the kernel Flood Guard).

**Upgrading:** a `turret.yaml` that still has `reflex_budget` or `prefix_limiter` no longer loads, and `wt-turret serve` exits with an error that names the key. Delete both keys with everything under them. The new `flood_guard` block is optional; see `configs/turret.yaml`.

**Upgrading:** stop `wt-sentry` before you restart Turret. v0.4.0 let the group `watchtower` read `/run/watchtower`, and a process that opened the directory then can keep the new Turret from starting (`docs/architecture.md` §9). Also set `/etc/watchtower` to `0710 root:watchtower` and create the whitelist file there, even an empty one; otherwise a local user can make Turret refuse new bans after a start.

**Upgrading:** `wt-turret serve` no longer starts if others than root can write to a public key, to its directory or to `admin_keys.d`. A file with mode `0664`, which a `umask` of `002` gives, is enough for that. A firewall table that is there goes on enforcing. The error names the file; make sure that the key is yours, then correct it: `chown root` and `chmod go-w`, for example `sudo chmod go-w /etc/watchtower/automation.pub`.

**Downgrading to v0.4.0:** remove the `flood_guard` block from `turret.yaml` first, because v0.4.0 does not start with a key it does not know. It does not start with `wireguard_cidr: ""` either: remove that line or enter a range. Without the line, v0.4.0 uses `10.8.0.0/24`.

### Added
- Flood Guard: kernel meters per source address for new TCP connections, packets outside established connections, and concurrent connections. Modes are `off`, `audit` (default: offenders are recorded, nothing is dropped) and `enforce` (offenders are dropped until `block_for` after the flood ends). Protected addresses are never metered. The connection meter does not count a source while it is listed, and it counts at most 250 new connections per second over all sources, so neither one source with very many connections nor many sources together can keep a CPU core busy. During a flood of new connections it can therefore miss sources; the other two meters are not affected
- Offender events (`offender_started`, `offender_ended`) in the log and in `<state_dir>/flood-events.jsonl`, which is rotated at 10 MiB with one previous file kept
- `wt-turret doctor` checks what the kernel and the current privileges allow. `thread_isolation` is missing, for example, in a container with the default seccomp profile of Docker: kills work there, but one that hangs in the kernel when Turret ends keeps a new Turret from starting. `private_procfs` is missing without `CAP_SYS_ADMIN` or before Linux 5.8: every user can then make kills hang until their time limit. `kill_rights` names each missing privilege for killing processes of other users (`CAP_KILL`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`) with its effect. It exits with 0 (full), 1 (degraded) or 2 (cannot enforce). It also says if a running daemon has no firewall table, or that this cannot be told
- Degraded modes, each named in the log: observe-only without nf_tables or `CAP_NET_ADMIN`; no Flood Guard and no `RATE_LIMIT` without the needed kernel expressions; no process kill without pidfd
- 50 000 separate bans per address family are tested; without root in the initial user namespace (for example in a container) the limit is lower. A ban that does not fit, or would push out another one, is answered with `FAILED`, and recorded bans that do not fit are logged, kept in `bans.json` and enforced as room appears
- A warning in the log when an address becomes protected although a recorded ban affects it, naming both

### Changed
- **Breaking:** Turret accepts only signed commands. Every unsigned request is refused
- Bans and rate limits now also cover all forwarded traffic, in both directions. Before, a banned address could still reach containers. The Flood Guard also covers connections to published container ports, but not the connections that containers open to other machines, so a container with very many of them is not cut off
- `RATE_LIMIT` is per source: each address has its own 2 packets per second. Before, all limited addresses shared one budget
- `UNBAN` answers `FAILED` when a wider ban still blocks the address, changes nothing, and names the ban to lift instead. Before, it answered `APPLIED` although the address stayed blocked. `UNBAN` of a range says how many narrower bans remain inside it. If a permanent ban covers the address, the automation key gets `REFUSED_SAFETY`.
- Installing the Flood Guard, also in `audit`, enables connection tracking in the host's network namespace. In `audit` a flood can fill its table, and then new connections fail for protected addresses too (`docs/architecture.md` §9)
- Log entries that a client of the socket can cause as often as it wants are limited, below 1,400 per minute in all, so that journald does not drop entries about commands that were carried out. Per minute at most 20 about connections, 20 about requests without a valid signature, 20 about signed commands that are expired or otherwise not valid, one for each command that was already processed (at most 1000), and one for each command that is refused or fails before it is recorded (at most 100 of each), followed by the number of those left out. Every result of a command that was recorded is logged
- `wt-turret serve` limits itself to 1024 open files
- `wt-turret serve` refuses an argument that it does not take, with exit code 2. Before, `serve /path/to/turret.yaml` without `--config` started with the default configuration
- Expired bans are removed together, at most once per second, so a ban can last up to a second longer than requested
- `wt-turret` leaves its socket file in place when it ends; the next start replaces it
- Turret refuses public keys that others than root can change or replace
- Turret sets the mode of its state directory to `0700`. It does not start if others can read the directory and it holds files but no `turret.lock`
- `wt-turret panic-flush` leaves the marker `/run/watchtower/panic-flush`, so that a running daemon does not restore the table. Enforcement is off until the daemon is restarted. This also works while the daemon is starting, from the moment its process exists. A daemon that a script starts after `panic-flush` has ended enforces again. With `--clear-state` it warns if the daemon is still running
- Architecture v3.4: covers homelabs, agentless (IoT) devices and small cloud setups; adds services behind a proxy, per-group enforcement, installation and connectivity, event spool, and backup. The roadmap is reordered, with a first usable release at v0.7.0

### Removed
- The Reflex path: unsigned requests from Sentry, their budget and the per-prefix limiter, with the settings `reflex_budget` and `prefix_limiter`
- `TURRET_RESULT_REFUSED_BUDGET` and the `reflex` field of `TurretRequest` from the protobuf contract; their numbers and names are reserved

### Fixed
These bugs were in v0.4.0:
- **Security:** a protected program with a mount namespace of its own, such as a hardened `sshd` service, could be killed by a signed `KILL_PROCESS` after its file had been removed and the same file linked to that path again
- A process of root in a container, or of a WatchTower service, could keep `KILL_PROCESS` from ending it with the name of a protected program below a path that is a symbolic link on the host
- `wireguard_cidr` could not be turned off, so on a host without a tunnel nothing from `10.8.0.0/24` could be banned or metered. `wireguard_cidr: ""` does it now; the default stays. An IPv4 range written as IPv6 is refused as an error of the configuration
- A line `nameserver` without an address, as in a file that was cut off, counted as no server, and the known ones lost their protection. The file counts as damaged now
- A resolver file full of zeros, as a power failure can leave it, counted as one without servers, and the known ones lost their protection. It counts as damaged now
- **Security:** while `/etc/resolv.conf` or the whitelist file could not be read or parsed, every refresh of the protected addresses failed as a whole, so a new default gateway or own address was not protected and could be banned. On a refresh a damaged file now keeps the addresses it gave last, is logged once per reason and once when it is good again, and the other sources still refresh; if it has not given a usable answer since the start, new bans stay refused. At the start a damaged file is still an error, unless `/etc/resolv.conf` leads, over any links, to a file of systemd-resolved: that account could keep Turret from starting or turn off new bans. Trouble with such a file is only logged. Of `/etc/resolv.conf` at most 64 KiB and 32 servers are taken; more counts as damaged
- **Security:** any local user could keep `KILL_PROCESS` from ending a process that ran from a FUSE file system in a user namespace of its own, by giving the file a name that ends with ` (deleted)`: the path that `/proc` shows was refused as a mismatch. A compromised Sentry could do the same with the name of a protected program. Turret now takes the path that `/proc` shows, and compares the devices if the file system refuses to tell the inode
- An IOC bundle that is no regular file or larger than 64 MiB is now refused. Before, a FIFO kept later bundles from being read, and a huge file could use up the memory
- Before Linux 5.12, two kills of processes with the name of a protected program could hang on a locked directory and take both places for `KILL_PROCESS`
- **Security:** when nobody read the log of `wt-turret serve`, for example because journald hung, Turret stopped: commands got no answer, a removed firewall table was not restored, and `SIGTERM` did not end it. Turret now queues its log in memory and never waits for it. If the queue is full, entries are dropped, and the log says how many as soon as it is read again
- **Security:** `KILL_TEMP_MALWARE` could change the mode of a system program to `0600`, for example of `sshd`. It took a local user who ran the program under a path in `/tmp` with a bind mount in a mount namespace of their own, and an IOC bundle with the hash of that program, which a compromised Core can sign. Turret now requires the file at that path in its own view to be the one that runs, and it does not change the mode of a file with more than one hard link. A process with a private `/tmp` is refused, as is an executable on a mount below a temp directory
- **Security:** malware could make `KILL_TEMP_MALWARE` run for hours without an answer: by ending its process and making its file endless when Turret opened it, or by locking the file. Eight such commands kept Turret from taking any other command, and from ending on `SIGTERM`. Turret now reads at most 512 MiB, gives up after 30 seconds with `FAILED` if it has not killed the process by then, and does not wait for a lease on the file
- **Security:** kills that run long or hang no longer hold up other commands. At most 2 `KILL_TEMP_MALWARE` and 2 `KILL_PROCESS` run at once, each with places of their own; a further one is answered with `FAILED` and "busy", and the same signed command can be sent again. Turret takes 16 connections instead of 8, more than commands can wait for a kill
- `KILL_TEMP_MALWARE` answered `FAILED` although it had killed the process, if the mode of the file could not be changed. It now answers `APPLIED` and says that the mode was not changed, or may still change if the `chmod` takes longer than 2 seconds
- After Turret was killed while a kill hung in the kernel, a new one did not start (`another wt-turret is running`)
- **Security:** a `command_id` could have up to 64 KiB and was written to the disk with every later command. A `command_id` or `target` longer than 64 bytes is now refused
- The shutdown of `wt-turret serve` had no time limit. It now waits at most 5 seconds for commands that still run and logs the ones it cuts off. Then it waits at most 30 seconds for its background jobs and for saving its state; if that is not enough, it exits with 1, and `bans.json` is as it was last saved. A command that comes after the state was saved changes nothing
- A ban that was answered with `APPLIED` and "state not persisted" was not saved when there was room again, but only with the next command or at the end. A crash before that lost it. Turret now tries again within a minute
- `wt-turret serve` exited with 1 on a full disk although every ban was saved
- **Security:** any local user could make Turret hang by keeping a directory locked, for example `/run`, `/run/systemd`, `/tmp` or `/proc`: its start, the refresh of the protected addresses together with the check of the firewall table, and kills. A compromised Sentry could do the same with `/run/watchtower`. Each of these calls now has a time limit and a safe result, see "File system access" in §3.4 of the architecture. `/run/watchtower` now has mode `0710` instead of `0750`, and Turret corrects it at every start. New bans are refused while a file with protected addresses has not answered since the start
- **Security:** not every default gateway was protected, so a ban could cut off the network: only the first next hop of an IPv4 route in the main table was, not the others of a multipath route, an IPv6 next hop of an IPv4 route, nexthop groups or other routing tables. Turret now asks the kernel by rtnetlink instead of reading `/proc/net/route` and `/proc/net/ipv6_route`. It protects up to 256 gateways, and refuses new bans if there are more
- **Security:** any local user could make Turret hang by holding the kernel's lock of the network configuration: its start, the refresh of the protected addresses, and then its end, so that its state was not saved. Reading the interface addresses and routes now has a time limit of 2 seconds each. New bans are refused while the kernel has not answered since the start. `serve` and `doctor` give up if the capability checks take more than 10 seconds, and `panic-flush` if removing the table takes more than 30 seconds
- **Security:** while many default routes changed, the kernel could leave a gateway out of its list without saying so, and for up to a minute a ban of it was accepted. Turret now asks twice per refresh, and an interface address or gateway loses its protection only after it was missing in two refreshes in a row. So one that is removed stays protected for up to a minute longer
- `0.0.0.0` and `::` could be banned. With a ban on `::` the host no longer noticed that another one uses its IPv6 address. Both are protected now, so a ban of a prefix that contains one of them is refused
- `KILL_TEMP_MALWARE` did not kill malware that renamed its own file after Turret had checked the path. Malware that renames its file in a loop is still refused in part of the attempts
- The answer to a kill was lost if the path of the executable was not valid UTF-8
- **Security:** an ordinary user could make a process immune against `KILL_PROCESS`: by running it as `/usr/local/bin/wt-turret` in a mount namespace of their own, by putting other code into an installed `wg`, `sshd` or `wt-*`, or by letting the first thread of the process end, which also worked against `KILL_TEMP_MALWARE`. Immunity by name now also needs uid 0 (or, for `wt-sentry` and `wt-core`, a uid in `allowed_uids`) and the installed file, and kernel threads are recognized by a flag that only the kernel can set
- A copy of a signed command could be applied a second time if it arrived just before the command expired and then had to wait
- On hosts with systemd-resolved the real DNS resolvers were not protected, so a ban could cut off name resolution. Turret now also reads `/run/systemd/resolve/resolv.conf`
- Large ban sets were silently cut in the kernel while Turret reported success: of 2000 bans, only 740 were enforced
- A table with the `dormant` flag, which enforces nothing, was accepted as valid. It is now replaced
- Bans were lost when the firewall table had to be rebuilt without a `bans.json`, and bans found in the kernel without a `bans.json` were not recorded, so they disappeared later
- A ban lasted too long if the clock was corrected forward after Turret started, for example on a Raspberry Pi without a real-time clock. It now ends within a minute of the right time
- A ban ended too early if the clock was set back after it was added, because the kernel kept counting down the old time
- Bans kept across a restart could end early, by about the time it takes to list the set (up to about 2 seconds with 50 000 bans)
- When another program removed or changed the firewall table (`nft flush ruleset`, a reload of `nftables.service`), all bans were off until a restart. Turret now notices within a minute, logs an error and restores the table with all bans. `UNBAN` also works while the table is missing
- `wt-turret serve` did not start on a full disk if a recorded ban or command id had expired. It now logs the failed write and enforces the recorded bans; commands fail until there is room

---

## [0.4.0] — 2026-11-27

Phase 1 (Turret) of the v3.2 architecture.

### Added
- `wt-turret` root enforcement daemon (`serve`, `panic-flush`, `version`) with a single-instance lock on its state directory
- Safety layer: self-preservation ranges, minimum ban prefix, overlap refusal, origin rules, reflex budget and per-prefix limiter
- Signed commands (Ed25519 automation and admin keys) with a persisted replay cache
- Core-signed IOC bundle and `KILL_TEMP_MALWARE` re-verification of the process binary
- nftables firewall (`table inet watchtower`) with persisted bans that never shorten, and `panic-flush`
- Engine and Unix socket server with `SO_PEERCRED` peer checks
- Network-namespace tests (`make test-netns`), a CI `netns` job, and `test-netns` in `make verify` when user namespaces are available

### Changed
- `wt-turret` added to the GoReleaser builds
- Phase 1 defers `ISOLATE_HOST` / `RELEASE_HOST` and WebAuthn signatures
- Ban expiry is driven by Turret's own set rewrites; kernel timeouts carry a 5 s backstop margin
- `bans.json` is authoritative on restart; an unban is persisted before it leaves the firewall
- A failed allow-list update is retried with backoff (1 s up to 60 s)
- `panic-flush --clear-state` moves `bans.json` aside so a restart does not re-apply bans

---

## [0.3.0] — 2026-11-25

Phase 0 (Contracts) of the v3.2 architecture.

### Added
- Phase 0 contracts: `synapse.v1` protobuf definitions under `proto/watchtower/synapse/v1/` with generated code in `pkg/synapse/v1/`, managed with `buf`
- `ValidateEvent` with event size limits
- Length-prefixed IPC framing for local Sentry/Turret messages
- SQL migrations (`deployments/sql`) and migrator in `internal/core/store`, with owner/runtime role split and TimescaleDB-backed tests
- Rule layout (`rules/`), WES field mapping and structural validation in `internal/rules`
- CI gates: lint, proto-check, static build, race-enabled tests, migration tests against TimescaleDB
- `make verify` to run the CI gate locally, and `make test-rules`
- `Migrate` fails with `ErrNoMigrations` on an empty migration set; `Bootstrap` and `Migrate` share an advisory lock

### Changed
- Go toolchain bumped to 1.25
- Heartbeat now carries agent version and collector tier (moved onto `synapse.v1`)
- Default Core address is `127.0.0.1:50051` (avoids `localhost` DNS stalls)
- Integration test builds the binaries first and waits for Core's port (reliable on cold CI caches)
- `REVOKE CREATE ON SCHEMA public FROM PUBLIC` in bootstrap (PostgreSQL 14 hardening)

### Removed
- `pkg/protocol` (replaced by `pkg/synapse/v1`)
- `cmd/wt-interceptor`
- `scripts/verify-phase0.sh` (replaced by `make verify`)
- `proto-clean` and `run-interceptor` Make targets
- Stray `opencode.json`

---

## [0.2.0] — 2025-03-19

### Added
- `internal/sentry`: `LogWatcher` — real-time log monitoring using `fsnotify` (inotify)
- `internal/sentry`: `PatternMatcher` — regex-based security event detection engine
- `cmd/wt-cli`: placeholder binary for future CLI management tool
- CI pipeline with GitHub Actions: unit tests, linting (`golangci-lint`), race detector
- CodeQL security analysis workflow (scheduled weekly + on push/PR)
- Branch protection infrastructure: `CODEOWNERS`, Dependabot, PR title checker, PR template
- GoReleaser configuration for automated binary releases
- Release workflow triggered on semver tags (`v*`)

### Changed
- `cmd/wt-sentry`: replaced deprecated `grpc.Dial` with `grpc.NewClient`
- `cmd/wt-sentry`: replaced deprecated `os.SEEK_SET`/`os.SEEK_CUR` with `io.SeekStart`/`io.SeekCurrent`
- `go.mod`: removed legacy `github.com/golang/protobuf` wrapper dependency
- Integration test: heartbeat interval configurable via `HEARTBEAT_INTERVAL_MS` env variable for faster CI runs

### Fixed
- `LogWatcher.Close()`: added `sync.Once` to prevent double-close panic

---

## [0.2.0-alpha] — 2025-03-09

### Added
- `pkg/protocol`: gRPC protocol definition (`agent.proto`) with `HeartbeatRequest` / `HeartbeatResponse`
- `pkg/protocol`: compiled Go bindings (`agent.pb.go`, `agent_grpc.pb.go`)
- `cmd/wt-core`: central gRPC server, listens on `:50051`, handles `Heartbeat` RPC
- `cmd/wt-sentry`: monitoring agent, connects to core, sends heartbeat every 10s with exponential backoff reconnect
- Graceful shutdown on `SIGINT` / `SIGTERM` in both binaries
- `test/integration`: Phase 0 end-to-end integration test (core ↔ sentry heartbeat)
- `scripts/verify-phase0.sh`: automated Phase 0 completion check
- `Makefile`: `build`, `test`, `integration-test`, `lint`, `fmt`, `proto`, `dev-deps`, `help`
- `LICENSE`: GNU General Public License v3.0

---

## [0.1.0] — 2025-03-09

### Added
- Initial project scaffold (`go.mod`, directory structure)
- `.gitignore`, `.golangci.yml`, `.goreleaser.yml` baseline configuration

---

[Unreleased]: https://github.com/EForce11/WatchTower/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/EForce11/WatchTower/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/EForce11/WatchTower/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/EForce11/WatchTower/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/EForce11/WatchTower/compare/v0.2.0-alpha...v0.2.0
[0.2.0-alpha]: https://github.com/EForce11/WatchTower/compare/v0.1.0...v0.2.0-alpha
[0.1.0]: https://github.com/EForce11/WatchTower/releases/tag/v0.1.0
