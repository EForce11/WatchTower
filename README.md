# WatchTower XDR

<div align="center">
  
<p align="center">
  <img src="assets/banner.png" alt="WatchTower XDR Banner" width="100%">
</p>

  **Self-hosted, explainable detection and response for your home servers, IoT devices and cloud hosts.**

  <p align="center">
    <a href="https://github.com/EForce11/WatchTower/actions/workflows/ci.yml"><img src="https://github.com/EForce11/WatchTower/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
    <a href="https://github.com/EForce11/WatchTower/actions/workflows/codeql.yml"><img src="https://github.com/EForce11/WatchTower/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
    <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-1.26-00ADD8?logo=go" alt="Go Version"></a>
    <a href="https://www.gnu.org/licenses/gpl-3.0"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg" alt="License: GPL v3"></a>
    <a href="https://github.com/EForce11/WatchTower/releases"><img src="https://img.shields.io/github/v/release/EForce11/WatchTower?include_prereleases" alt="Release"></a>
  </p>

</div>

---

## What is WatchTower XDR?

WatchTower is an **open-source, self-hosted XDR (Extended Detection and Response)** platform for homelabs and small fleets: home servers, the IoT devices around them, and the VPSes and containerised services you run in the cloud. Agents collect host, application and network telemetry into one normalized event model. Core correlates weak signals **across layers and across hosts** and responds with bounded, reversible actions. Anything destructive needs a human.

What sets it apart from per-host tools like Fail2Ban:

- **Fleet immunity:** an attack detected on one host becomes a block on every host.
- **One event model:** auth, web, process, file and network events share one schema with entities (host, user, process, IP, file).
- **Detection-as-code:** rules are Sigma-compatible YAML, and each rule ships with positive and negative test samples.
- **Deterministic authority:** a rule-based policy engine decides every action. AI is optional and advisory only.
- **Bounded risk:** every automated action has a TTL. Destructive actions (kill process, isolate host, permanent ban) need an administrator's signature that Core cannot produce. The one exception: Core can have a program killed that runs from a temp directory and is on its signed malware list.

> **Status:** Pre-alpha, single maintainer. The contracts and the enforcement daemon (`wt-turret`) are done; detection, Core and the console are not. On its own, Turret detects nothing except floods, and by default it only records those, so WatchTower does not protect a host yet. The design is in [docs/architecture.md](docs/architecture.md) (v3.5). See the [Roadmap](#roadmap).

---

## Architecture

```
┌──────────────────────── Protected host ──────────────────────────┐
│  wt-sentry  (unprivileged)          wt-turret  (root, no network)│
│  - log watcher → normalized events  - self-preservation rules    │
│  - read-only FIM + package verify   - signature & replay checks  │
│  - process / network telemetry      - nftables table + rollback  │
│  - local Sigma rules                - verified process kill      │
└──────────────┬───────────────────────────────────────────────────┘
               │ gRPC / mTLS (agent-initiated)
┌──────────────▼──────────────── Core host ────────────────────────┐
│  wt-core                                                         │
│  - CSR enrollment CA, ingest, heartbeat, command stream          │
│  - entity correlator + deterministic scoring (tiers T0–T3)       │
│  - fleet immunity, agentless device inventory (IoT)              │
│  - signs reversible network actions and malware kills in /tmp    │
│  Web Console · PostgreSQL + TimescaleDB · wt-frontal (opt. AI)   │
└──────────────┬───────────────────────────────────────────────────┘
               │ LAN, Tailscale or WireGuard
┌──────────────▼──────────── Administrator ────────────────────────┐
│  browser console (passkeys) · wt-cli (admin key) · ntfy          │
└──────────────────────────────────────────────────────────────────┘
```

For full architecture details, see [docs/architecture.md](docs/architecture.md). Earlier revisions are in [docs/archive/](docs/archive/).

---

## Features

### ✅ Done (v0.5.0, Phase 1.5: Core-only decisions and Flood Guard)
- Turret acts only on signed commands; the unsigned local path is gone
- Kernel **Flood Guard**: per-source meters for new TCP connections, packets outside established connections, and concurrent connections. The default mode is `audit`: offenders are logged and written to `flood-events.jsonl`, and nothing is dropped
- Bans and rate limits also cover forwarded traffic, such as containers; the Flood Guard also covers published container ports
- `wt-turret doctor` and named degraded modes for hosts that lack a kernel feature or a privilege
- 50 000 separate bans per address family tested

### ✅ Done (v0.4.0, Phase 1: `wt-turret`)
- Root enforcement daemon on a Unix socket (`SO_PEERCRED`), single-instance lock, `panic-flush` rollback
- Safety layer: self-preservation ranges, overlap refusal, origin×action policy
- Ed25519-signed commands with a persistent replay cache; Core-signed IOC bundle
- nftables enforcement with bans that never shorten and survive restarts; PID-reuse-safe kills
- Real-kernel tests in unprivileged network namespaces, also in CI

### ✅ Done (v0.3.0, Phase 0: contracts)
- `synapse.v1` protobuf contracts (`buf`), event validation and IPC framing
- TimescaleDB schema migrations with an owner/runtime role split
- Sigma rule layout with structural validation
- CI gates: lint, proto drift, static build, race tests, integration and migration tests

### ✅ Done (v0.2.0 prototype)
- gRPC agent ↔ core communication with heartbeat
- Automatic reconnection with exponential backoff, graceful shutdown
- Log file watcher (`fsnotify`), regex pattern matcher and `/proc` metrics collector, with unit tests
- Integration test suite

The prototype's log watcher and pattern matcher are migrated to the new design in Phase 2. The regex patterns become Sigma rules, and the log watcher will emit normalized events.

### 🔲 Planned
| Phase | Focus | Target |
|-------|-------|--------|
| 2 | `wt-sentry`: normalized events, journald, Sigma engine, FIM, event spool | v0.6.0 |
| 3 | `wt-core` + simple installation: correlation, scoring, **fleet immunity** (**first usable release**) | v0.7.0 |
| 4 | `wt-cli`, human-in-the-loop approvals, Tailscale/WireGuard setup, backup | v0.8.0 |
| 5 | **Web Console**: incidents, hosts, bans, approvals, live attack map | v0.9.0 |
| 6 | **IoT and other agentless devices**: network sensor, Pi-hole/AdGuard Home, Home Assistant | v0.10.0 |
| 7 | Process telemetry with auditd | v0.11.0 |
| 8 | Hardening, production release | v1.0.0 |
| 9 | Router integrations, Kubernetes, eBPF, baselines, CTI feeds, optional AI analyst | v1.1+ |

---

## Quick Start

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Go | 1.26+ | Build toolchain |
| buf | v1.50.0 | Lint and generate protobuf (`make dev-deps`) |
| make | Any | Build automation |

`wt-turret` needs Linux and root. What works depends on the kernel, not on the distribution:

| Host | `wt-turret` can |
|------|-----------------|
| Linux 5.12+ with nf_tables (Debian 12+, Ubuntu 22.04+, RHEL/Rocky 9, current Fedora and Arch) | do everything |
| Linux 5.8–5.11 (Debian 11) | do everything, but a local user can block the kill of malware in temp directories and, on hosts without systemd-resolved, new bans after a start |
| Linux 5.3–5.7 (Ubuntu 20.04) | the same, but every local user can make kills hang until their time limit, and `doctor` reports `private_procfs` as missing |
| Linux 4.18–5.2 (Debian 10, RHEL/Rocky 8) | ban, but not kill processes |
| Containers without `CAP_NET_ADMIN` in their own network namespace | only observe: it enforces nothing |

An unprivileged LXC container normally has `CAP_NET_ADMIN` in its own network namespace, so `wt-turret` can enforce there, but fewer bans fit (with the usual kernel settings about 8 000 IPv4 or 5 500 IPv6 bans). Run `wt-turret doctor` inside the container to see what works.

These are expectations; CI tests only the kernel of its Ubuntu runner. The binary is static and does not need the `nft` tool. The Flood Guard enables connection tracking on the host, also in `audit`.

### Install

```bash
# Clone the repository
git clone https://github.com/EForce11/WatchTower
cd WatchTower

# Install Go code generation tools
make dev-deps

# Build all binaries
make build
```

### Run

```bash
# Terminal 1 — Start the central server
make run-core

# Terminal 2 — Start a monitoring agent
make run-sentry

# You should see heartbeats logged every 10 seconds
```

### Test

```bash
# Run all unit and integration tests
make test

# Run integration test only
make integration-test

# Run integration test with race detector
make integration-test-race

# Run the full CI gate locally (proto-check, build, lint, test)
make verify

# Run the Turret nftables tests in an unprivileged network namespace
make test-netns
```

### Turret

After building, first check what the host supports. This needs no configuration and leaves Turret's own table alone:

```bash
sudo ./wt-turret doctor    # exit code 0: full, 1: degraded or something to correct, 2: cannot enforce
```

`doctor` looks for a running daemon at the default socket; with another `socket_path` use `doctor --socket PATH`.

`serve` starts only if the state directory (`/var/lib/watchtower/turret`), the directory above it and every directory further up belong to root and nobody else can write to them (a sticky directory like `/tmp` is accepted further up). Otherwise `doctor` shows `✖` with what to correct and exits with 1; it checks the default state directory only. Before you start Turret again, look at the owner and content of `bans.json` and `replay.json`, because somebody else may have written them.

There is no package or service unit yet. These steps set it up by hand. Run them in the directory where you built it.

**1. Key pairs**, on another machine. The private keys do not belong on the protected host: whoever has one can sign commands, for example bans. Core will manage the automation key later. The admin key is for permanent bans and `KILL_PROCESS`; you can add it later. Turret reads the keys only at its start, so restart it after you add or remove one.

```bash
for k in automation admin; do
  openssl genpkey -algorithm ed25519 -out $k.key
  openssl pkey -in $k.key -pubout -out $k.pub
done
```

Copy only `automation.pub` and `admin.pub` to the protected host.

**2. User, directories and files**, on the protected host. The uid of the user `watchtower` is the only one that may use Turret's socket, unless you set `allowed_uids`.

```bash
sudo useradd --system --user-group --no-create-home --shell /sbin/nologin watchtower
sudo install -d -o root -g watchtower -m 0710 /etc/watchtower
sudo install -d -m 0700 /etc/watchtower/admin_keys.d /var/lib/watchtower
sudo install -m 0600 configs/turret.yaml /etc/watchtower/turret.yaml
sudo install -m 0644 automation.pub /etc/watchtower/automation.pub
sudo install -m 0644 admin.pub /etc/watchtower/admin_keys.d/admin.pub    # every *.pub here is an admin key
sudo touch /etc/watchtower/whitelist.txt
sudo install -m 0755 wt-turret /usr/local/sbin/wt-turret
```

- Keep the mode of `/etc/watchtower` and the whitelist file, even if it is empty. Otherwise a local user can keep the directory locked, and Turret then refuses new bans after a start ([§9](docs/architecture.md)).
- Use `install` for the binary, not `mv`. On systems with SELinux a moved file keeps the label of your home directory, and systemd cannot start it (`203/EXEC`). `sudo restorecon /usr/local/sbin/wt-turret` repairs that.

**3. Configure and start.** Set `agent_id` and `core_endpoint` in `/etc/watchtower/turret.yaml`, and put the addresses that must never be blocked into the whitelist file. Then:

```bash
sudo /usr/local/sbin/wt-turret serve --config /etc/watchtower/turret.yaml
```

Give the absolute path: on RHEL and its relatives `sudo` does not search `/usr/local/sbin`. For a systemd unit see the notes in [§3.4](docs/architecture.md).

Until Core exists (Phase 3), nothing sends it commands, so the Flood Guard is the only part that acts by itself.

**Review before you enforce.** In the default `audit` mode the Flood Guard drops nothing. A flood can therefore fill the connection tracking table of the kernel, and then new connections fail for everybody, whitelisted addresses included ([§9](docs/architecture.md)). Let it run for a while, then see which sources it would have blocked, and on which meter (`syn`, `pkt` or `conn`). This command needs `jq`:

```bash
sudo jq -r 'select(.kind == "offender_started") | "\(.source) \(.meter)"' \
  /var/lib/watchtower/turret/flood-events.jsonl | sort | uniq -c | sort -rn
```

Without `jq`, `sudo grep offender_started /var/lib/watchtower/turret/flood-events.jsonl` shows the same events, one JSON object per line. Older events are in `flood-events.jsonl.1`. Each file holds 10 MiB, so after a flood from very many addresses the oldest events are gone. Look for addresses you know: a reverse proxy, a monitoring or backup host, or an address shared by many users. Containers appear only if they flood the host itself or a published port: the connections they open to other machines are not metered. Add trusted addresses to `whitelist_file` (Turret then never bans them either), or raise the thresholds under `flood_guard`. Then change `mode` in the existing `flood_guard` block (a second block keeps the config from loading) and restart Turret. Bans survive the restart:

```yaml
flood_guard:
  mode: enforce    # was: audit
  # leave the other keys as they are
```

A blocked source is released `block_for` (default 60 seconds) after its flood ends.

### Turret emergency rollback

`wt-turret` bans through its own nftables table and re-applies the persisted bans (`<state_dir>/bans.json`) on every start. If a ban ever locks you out (no config needed):

```bash
sudo systemctl stop wt-turret            # or stop the process
sudo /usr/local/sbin/wt-turret panic-flush --clear-state    # the absolute path always works
# fix the cause of the lockout, then start wt-turret again
sudo systemctl start wt-turret
```

`--clear-state` also renames `bans.json` to `bans.json.flushed-<unix seconds>`, with `-2`, `-3` and so on if that name is taken (kept for forensics; `--state-dir DIR` overrides the default `/var/lib/watchtower/turret`). Without it the table is removed but the bans come back on the next start. Stop the daemon first: a running daemon writes `bans.json` again. If you do run `panic-flush` beside it, the daemon enforces nothing until it is restarted. Do not use `nft delete table` instead: a running daemon restores a table that disappears without `panic-flush`.

---

## Project Structure

```
WatchTower/
├── cmd/
│   ├── wt-core/         # Central server
│   ├── wt-sentry/       # Monitoring agent
│   ├── wt-turret/       # Enforcement daemon (root)
│   └── wt-cli/          # Management CLI (stub)
├── proto/               # Protobuf sources (watchtower/synapse/v1)
├── internal/
│   ├── config/          # Configuration loading
│   ├── core/store/      # SQL migrator and database bootstrap
│   ├── rules/           # Rule layout and WES mapping validation
│   ├── sentry/          # Log watcher, pattern matcher, metrics
│   ├── testenv/         # Test helper for environment-dependent skips
│   └── turret/          # Safety layer, signatures, nftables, Flood Guard, doctor
├── pkg/
│   └── synapse/v1/      # Generated protobuf/gRPC code and IPC framing
├── deployments/
│   └── sql/             # Embedded SQL bootstrap and migrations
├── rules/               # Detection rules and WES field mapping
├── configs/             # Example configuration files
├── test/
│   └── integration/     # End-to-end integration tests
└── docs/                # Architecture (v3.5), CI guide and archived revisions
```

The target layout and the plan for each existing package are in [§8 of the architecture document](docs/architecture.md#8-migration-from-the-current-codebase).

---

## Development

See [docs/architecture.md](docs/architecture.md) for full architecture documentation.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, branch naming, and commit conventions.

---

## Roadmap

- [x] v0.2.0 prototype: gRPC communication, heartbeat, log watcher
- [x] Phase 0: Contracts (protobuf schemas, SQL migrations, rule layout) (v0.3.0)
- [x] Phase 1: `wt-turret` safety-first enforcement (v0.4.0)
- [x] Phase 1.5: Core-only decisions and kernel Flood Guard (v0.5.0)
- [ ] Phase 2: `wt-sentry` normalized telemetry and local detection (v0.6.0)
- [ ] Phase 3: `wt-core` correlation, fleet immunity and installation (v0.7.0)
- [ ] Phase 4: `wt-cli`, approvals, remote access and backup (v0.8.0)
- [ ] Phase 5: Web Console (v0.9.0)
- [ ] Phase 6: IoT and other agentless devices (v0.10.0)
- [ ] Phase 7: Process telemetry with auditd (v0.11.0)
- [ ] Phase 8: Hardening and v1.0.0 release
- [ ] v1.1+: Router integrations, Kubernetes, eBPF, baselines, CTI feeds, optional AI analyst

Details and verification gates for each phase: [docs/architecture.md §7](docs/architecture.md#7-development-roadmap).

---

## Contributing

WatchTower is an open project. Contributions, bug reports, and feature requests are welcome.
Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

---

## Security

If you discover a security vulnerability, **do not open a public issue.**
Please follow the responsible disclosure process described in [SECURITY.md](SECURITY.md).

---

## License

WatchTower XDR is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License v3.0](LICENSE) as published by the Free Software Foundation.

---

## Author

**Emir Furkan Ulu**
GitHub: [@EForce11](https://github.com/EForce11)

---

<div align="center">
<sub>WatchTower XDR — Security you can trust, infrastructure you control.</sub>
</div>
