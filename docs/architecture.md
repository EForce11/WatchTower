# 🏛️ WatchTower XDR — System Design Document v3.5

**Project Status:** Pre-Alpha, Single-Maintainer, Active Development ⚠️ | Code: Pre-Release (`v0.5.0`, Phase 1.5 complete)
**Last Updated:** 2027-01-01
**Architect & Developer:** Emir Furkan Ulu
**Vision:** "Simple setup, bounded and reversible self-inflicted risk, explainable detection and response for everything you run at home and in the cloud, powered by deterministic rules — with AI as an optional, advisory analyst."

> **Documentation rule (carried over from v2.2):** a ✅ in this document means *verified in code and CI*, not *designed*. Everything in this document is a design target unless explicitly marked ✅.

Previous revisions live in [`docs/archive/`](archive/).

---

## 🔍 Version History

### v3.4 → v3.5 (The Sensor) ⭐ CURRENT

The trust model is unchanged. v3.5 fixes how `wt-sentry` reads a host, as designed for Phase 2 ([design](superpowers/specs/2027-01-01-phase2-sentry-design.md)).

1. **journald first** (§3.3.1). Sentry runs one program, `journalctl`. Who wrote an entry, as journald records it, decides whether it counts. `auth.log` is a fallback that is marked as forgeable.
2. **Container logs** (§3.3.1, §6.3). They come through Docker's journald log driver or a shared folder. Sentry is never in the `docker` group.
3. **Container isolation** (§3.4.5). `ISOLATE_CONTAINER` is a new requirement for v0.8.0.
4. **File integrity** (§3.3.2). pacman is added, a host without a package database reports `medium`, and a mismatch is checked again after a package installation.
5. **IOC matching** (§3.3.4, §7) moves from Phase 2 to Phase 3.
6. **Contracts** (§4.1). The classes `host_inventory` and `agent_health`, the `Container` entity, and `StreamEvents` in both directions.
7. **Agent key** (§5.1). It is in Sentry's own directory, `/var/lib/watchtower-sentry/`.
8. **Known limitations** (§9) of the sensor are listed.

### v3.3 → v3.4 (Homelab, IoT and Small Cloud)

The trust model of v3.3 is unchanged. v3.4 widens what WatchTower can protect and makes installation part of the design.

1. **Agentless devices** (§3.7). Cameras, plugs, TVs and other devices that cannot run an agent become first-class entities. An optional network sensor role in Sentry discovers them; DNS, DHCP, router and Home Assistant data describe what they do.
2. **Device response** (§3.7.4). WatchTower first blocks the device's DNS through Pi-hole or AdGuard Home. If that is not enough, it cuts the device's access to every host with an agent.
3. **Services behind a proxy** (§3.3.7). The real client address is read from logs, only through proxies the operator trusts. A trusted proxy is never banned, and WatchTower says so when it cannot block an attacker at the host.
4. **Per-group enforcement** (§3.1.3). `audit`/`enforce` can be set per agent or group, and the console summarises what enforcement would have done.
5. **Installation and connectivity** (§6.1–§6.3). Core ships as a Docker Compose stack for a dedicated machine or VM; agents ship as signed packages. Tailscale or WireGuard is optional, and `doctor` explains connection and permission problems.
6. **Console access corrected** (§3.6.3). Passkeys need a domain name and a trusted certificate, so they could not have worked on `https://10.8.0.1:8443` as v3.3 described.
7. **Resilience** (§3.1.7, §3.3.6, §5.6). Protection against banning your own home, a bounded event spool while Core is unreachable, and encrypted backup and restore.
8. **Flood Guard corrected** (§3.4.2, §3.4.3). The packet meter ignores established connections, and a block is extended only while the flood continues, not by every dropped packet. In the `forward` chain the Flood Guard applies only to published container ports, so a container that opens many connections is not cut off; bans still cover all forwarded traffic.
9. **Roadmap** (§7). A usable single-server release comes at v0.7.0. eBPF, baselines, CTI feeds, decoys and the AI analyst move after v1.0.

### v3.2 → v3.3 (Core Decides, Kernel Flood Guard, Audit by Default)

Response decisions move to Core. Agents become sensors and executors; the only local, automatic response left is a kernel-level flood guard.

1. **Reflex Arc removed.** Sentry no longer sends `ReflexRequest`s and Turret no longer accepts them. The Reflex budget, the local prefix limiter and the `REFLEX` origin are gone. Sentry reports detections, including IOC matches in temp dirs, to Core, and Core decides.
2. **Flood Guard (§3.4.3).** Turret installs per-source rate meters in its nftables table:
   - new TCP connections per second
   - packets per second
   - concurrent connections per source

   Sources over a threshold enter a per-meter offenders set. The kernel enforces this without a userspace decision, an entry expires on its own once the source calms down, and Turret reports every offender to Core. The thresholds are policy: configured locally today, pushed by Core as signed policy in Phase 3. Payload similarity is deliberately not used.
3. **Audit mode is the default** (§3.1.3, §3.4.3):
   - **Core:** `enforcement_mode` defaults to `audit`. Core records what it *would* do and sends no commands.
   - **Turret:** the Flood Guard defaults to `audit`. Offenders are recorded and reported, but not dropped.
   - Enforcement starts only when an operator switches the mode to `enforce`.
4. **Per-source `RATE_LIMIT`.** A Core-signed `RATE_LIMIT` now throttles each listed source against its own meter instead of one shared bucket.
5. **Container traffic covered.** Bans and the Flood Guard are also installed in a `forward` base chain, so Docker/Podman-published services are protected (§3.4.2).
6. **Capabilities and degraded modes** (§3.4.6). Turret checks nf_tables, the Flood Guard expressions and pidfd itself. It degrades by name (observe-only, Flood Guard off, no kill) instead of failing or silently weakening, and `wt-turret doctor` shows the result.
7. **Roadmap.** Phase 1.5 (v0.5.0) delivers the above; later phases shift by one minor version.

### v3.1 → v3.2 (XDR Core & Trust-Model Corrections)

v3.1 got the direction right (scope cut, privilege split, CSR PKI, read-only FIM, signed commands). v3.2 fills in the part that actually makes this an XDR — the data model, detection language and cross-host correlation — and fixes trust-model and math errors found in the v3.1 review.

**XDR core (new):**
1. **Fleet Immunity** is now the headline feature (§3.1.4): one agent's confirmed detection becomes a fleet-wide block. This is the concrete value over per-host tools like Fail2Ban.
2. **WatchTower Event Schema (WES)** (§4.1): one normalized, OCSF-inspired event model with explicit entities (`host`, `user`, `process`, `src/dst endpoint`, `file`). Correlation is keyed on entities, not only `SourceIP`/`AgentID`.
3. **Detection-as-code** (§4.2): rules are Sigma-compatible YAML (detection + Sigma correlation rules), versioned in the repo and tested against a regression corpus.
4. **Process telemetry** (§3.3.3): exec/connect events via tiered collectors (eBPF → auditd log → `/proc` polling). v3.1's AI example ("suspicious curl under www-data") was undetectable without it.
5. **Deterministic scoring** (§3.1.3): the incident score and the allowed response tier come from rules, never from the LLM.

**Trust-model fixes:**
6. **Two signing keys** (§5.2): the online *Core Automation Key* can only sign reversible network actions and `KILL_TEMP_MALWARE` (§3.4.1); all other destructive actions (`KILL_PROCESS`, `ISOLATE_HOST`, `BAN_PERM`) require the *Administrator Approval Key*, which never lives on Core. In v3.1, a compromised Core could bypass Human-in-the-Loop because Core both received the approval click and signed the command.
7. **Replay protection** (§5.2): signed commands carry `command_id`, `agent_id`, `issued_at`, `expires_at`; Turret keeps a seen-ID cache. Signatures are over the exact serialized bytes (no "canonical string" re-serialization).
8. **Turret verifies, never trusts Sentry** (§3.4.1): for `KILL_TEMP_MALWARE`, Turret re-hashes `/proc/<pid>/exe` itself and checks it against a **Core-signed** IOC bundle. Sentry-originated bans have a per-agent budget to limit the DoS lever of a compromised Sentry.
9. **No automatic `BAN_PERM`** (§3.4.2): replaced by escalating TTL bans (15m → 1h → 24h → 7d). Permanent bans require the admin key.

**Correctness fixes:**
10. **Baseline math** (§3.1.2): v3.1's "7-day `dow:hour` baseline" has one sample per bucket, so `stddev` is undefined. v3.2 uses robust statistics (median/MAD), a minimum sample count, a 28-day cold start for seasonal buckets and an hour-of-day fallback.
11. **FIM package verification** (§3.3.2): changes are judged against package manifests (dpkg `md5sums` / rpmdb digests), not against the package-manager lock. A root attacker could hold the dpkg lock to downgrade alerts.
12. **Connection → process attribution** requires privileges an unprivileged Sentry does not have (reading other users' `/proc/<pid>/fd`). v3.2 states this and gets attribution from the eBPF tier instead.
13. **nftables instead of iptables/ipset** (§3.4.2): one atomic, self-owned `inet watchtower` table via the pure-Go `google/nftables` library; no shelling out. One-command rollback. "TARPIT" renamed to `RATE_LIMIT` (hashlimit is not a real tarpit).
14. **Audit log** (§4.3): tables are owned by a separate migration role (REVOKE on the owner is meaningless), and the hash-chain head is anchored outside the database.
15. **Prompt handling** (§3.2): hex-encoding telemetry is removed (the model either can't read it or decodes it and gets injected anyway). Frontal receives structured features and short, delimited, sanitized excerpts as JSON string fields.

**Simplification:**
16. **Fewer binaries**: `wt-midbrain` becomes a package inside `wt-core` (it is a feed poller). Shipped binaries: `wt-core`, `wt-sentry`, `wt-turret`, `wt-cli`, plus optional `wt-frontal`. `wt-interceptor` (WAF) is dropped.
17. **Naming**: biological names are kept as module codenames for documentation and package names; binaries keep functional names (§2.3). Mixed metaphors are no longer a headline item.
18. **Toolchain**: Go version tracks `go.mod` (currently 1.26), not a hardcoded 1.21.

**Operator experience:**
19. **Web Console (Visual Cortex)** (§3.6): an embedded Svelte SPA served by `wt-core` over WireGuard replaces "Grafana as the dashboard". It covers incidents, fleet, response, approvals and audit, with passkey login and passkey approvals. Grafana becomes optional. A demo stack with an attack simulator (§3.6.4) provides data for development, E2E tests and screenshots.

### Earlier revisions
- **v3.1 (draft, 2026-11-06):** Neuro-architecture naming, REFLEX/CORTEX_SIGNED split, CSR PKI, read-only FIM, Redis/CGo removal, adaptive subnet limiter. → [`archive/architecture-v3.1-draft.md`](archive/architecture-v3.1-draft.md)
- **v2.2 (2026-09-28):** Operational hardening, detection false-positive fixes, CI gates. → [`archive/architecture-v2.2-hardening.md`](archive/architecture-v2.2-hardening.md)
- **v2.2 "Universal" (2026-02-08):** AI SOC (WT-Advisor), Interceptor WAF, LSTM. → [`archive/architecture-v2.2-universal.md`](archive/architecture-v2.2-universal.md)

---

## 📋 Table of Contents

1. [Executive Summary & Global Invariants](#1-executive-summary--global-invariants)
2. [System Topology](#2-system-topology)
3. [Component Specifications](#3-component-specifications)
4. [Data Model, Detection & Storage](#4-data-model-detection--storage)
5. [Security, PKI & Trust Boundaries](#5-security-pki--trust-boundaries)
6. [Installation, Operations & CLI](#6-installation-operations--cli)
7. [Development Roadmap](#7-development-roadmap)
8. [Migration From the Current Codebase](#8-migration-from-the-current-codebase)
9. [Threat Model & Known Limitations](#9-threat-model--known-limitations)

---

## 1. Executive Summary & Global Invariants

### 1.1 Project Vision

WatchTower XDR is a self-hosted, open-source detection and response platform for homelabs and small fleets: home servers, the IoT devices around them, and the VPSes and containerised services that run in the cloud. It is useful on a single machine and designed for up to about 200 agents. It collects host, application and network telemetry into one normalized model, correlates weak signals **across layers and across hosts**, and responds with bounded, reversible actions — escalating to a human for anything destructive.

**What it covers in v1:**

| Asset | How it is seen | How WatchTower responds |
|---|---|---|
| Home server, VPS, Docker/Podman host | `wt-sentry` on the host | `wt-turret`: bans, rate limits, approved process kill |
| IoT and other agentless devices | Network sensor, DNS/DHCP/router logs, Home Assistant (§3.7) | DNS block, then no access to hosts with an agent (§3.7.4) |
| Service behind a proxy or tunnel | Real client address from logs (§3.3.7) | Detected and reported; not blockable at the host |

**Not in v1:** Kubernetes, router integrations and blocking through the proxy (planned after v1). **Not planned:** running WatchTower as an inline gateway (if it failed, the home would lose its network), a relay service of our own, and agents for services without host access (Fargate, Cloud Run).

**What makes it XDR rather than "Fail2Ban with a database":**

| Capability | Per-host tools (Fail2Ban, OSSEC-style) | WatchTower |
|---|---|---|
| Data model | Per-tool log lines | One normalized event schema with entities (§4.1) |
| Detection | Regex per log file | Sigma-compatible rules + correlation rules (§4.2) |
| Correlation scope | Single host, single log | Cross-layer (auth + web + process + FIM + network) **and** cross-host |
| Response scope | Local host | Core-decided response, fleet-wide immunity (§3.1.4), plus a kernel flood guard on each host (§3.4.3) |
| Explainability | Matched line | Incident timeline, matched rules, score breakdown, optional AI narrative |

### 1.2 Non-Negotiable Architectural Invariants

1. **Pure Go, static binaries.** `CGO_ENABLED=0` for every shipped binary. (eBPF programs are compiled to BPF bytecode at build time with `bpf2go` and embedded; the loader is pure Go `cilium/ebpf`. This needs `clang` on the build machine only. Likewise, the Web Console is built with Node.js in CI/release and embedded as static files; no Node.js runs in production.)
2. **Single data store.** PostgreSQL 14+ with TimescaleDB on Core. No Redis, no message brokers.
3. **Bounded self-inflicted risk.** Every automated action is reversible and has a TTL, except `KILL_TEMP_MALWARE`, which Turret checks itself (§3.4.1). Self-preservation rules (§3.4.1) cannot be overridden by any command, signed or not. A single command removes every WatchTower firewall rule (`wt-turret panic-flush`).
4. **No agent modifies system files.** Sentry is read-only: it changes only files in its own directory, `/var/lib/watchtower-sentry`, and runs no program except `/usr/bin/journalctl` (§3.3.1). Turret writes only its own files: its state directory, and in `/run/watchtower` its socket and the `panic-flush` marker. The only other file it changes is a verified malware binary inside a temp directory, by `chmod 0600` (§3.4.1), done through an open file and never by path.
5. **Deterministic authority.** Only the deterministic Policy Engine decides what may happen. The LLM (if enabled) explains and recommends from an allow-list; its "confidence" never gates an action.
6. **Least privilege per process.** The component that parses attacker-controlled input (Sentry) has the least privilege. The component with privilege (Turret) has no network listener and parses only signed or locally-authenticated messages.

### 1.3 Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Go (version per `go.mod`, currently 1.26), `CGO_ENABLED=0` | Single static binary, low memory, native concurrency |
| Remote IPC | gRPC + Protobuf (`pkg/synapse`), mTLS | Typed bi-directional streams |
| Local IPC | Unix domain socket `/run/watchtower/turret.sock` (`0660 root:watchtower`) + `SO_PEERCRED` | Zero network surface for the privileged daemon |
| Storage | PostgreSQL 14+ / TimescaleDB | Hypertables, compression, retention, ACID |
| Network enforcement | nftables via `github.com/google/nftables` | Atomic transactions, native sets with timeouts, no shell-out |
| Process telemetry | `cilium/ebpf` (Tier A), auditd log (Tier B), `/proc` (Tier C) | See §3.3.3 |
| Detection rules | Sigma-compatible YAML (subset) | Community format, reviewable, testable |
| AI (optional) | Any OpenAI-compatible HTTP API (OpenRouter, Bedrock gateway, Ollama, vLLM, llama-server) | Provider-agnostic, local-model friendly |
| Notifications | ntfy (self-hostable), generic webhook | Push notifications with deep links; the webhook reaches Telegram, Discord, Home Assistant and others |
| Web Console | Svelte 5 + TypeScript SPA, embedded in `wt-core` via `go:embed`; Connect RPC API | One binary to deploy; same API as `wt-cli`; Node.js only at build time |
| Metrics exploration (optional) | Grafana 10+ | Read-only PostgreSQL role, no hard dependency |
| Remote access (optional) | Tailscale or WireGuard | Connects agents and administrators outside the LAN (§6.2) |
| Core packaging | Docker Compose | Core and PostgreSQL + TimescaleDB start with one command (§6.1) |

---

## 2. System Topology

### 2.1 High-Level Architecture

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ PROTECTED HOST  (peripheral nervous system)                               │
│                                                                           │
│  ┌──────────────────────────────────────┐   user: watchtower              │
│  │ wt-sentry  (Sensory Nerves)          │   groups: adm, systemd-journal  │
│  │  • LogWatcher (journald, web, auth)  │   optional caps: CAP_BPF,       │
│  │  • Process telemetry (Tier A/B/C)    │                  CAP_PERFMON    │
│  │  • Read-only FIM + package verify    │                                 │
│  │  • /proc metrics, IOC matcher        │                                 │
│  │  • Local rules + sliding windows     │                                 │
│  └───────┬───────────────────────┬──────┘                                 │
│                                  │ forwards SignedCommand bytes           │
│                                  │ (unix socket, SO_PEERCRED;             │
│                                  ▼  opaque, cannot modify)                │
│  ┌──────────────────────────────────────┐   root, no network listener     │
│  │ wt-turret  (Motor Nerves)            │                                 │
│  │  • Safety layer (self-preservation)  │                                 │
│  │  • Signature + replay verification   │                                 │
│  │  • nftables table + Flood Guard      │                                 │
│  │  • Verified process kill             │                                 │
│  └──────────────────────────────────────┘                                 │
└───────────┬───────────────────────────────────────────────────────────────┘
            │ pkg/synapse — gRPC over mTLS (:50051), agent-initiated stream
┌───────────▼───────────────────────────────────────────────────────────────┐
│ CORE HOST  (central nervous system)                                       │
│                                                                           │
│  ┌─────────────────────────────────────────────────────────────────────┐  │
│  │ wt-core  (Brainstem)                                                │  │
│  │  • Enrollment CA (CSR), Ingest, Heartbeat, CommandStream            │  │
│  │  • Correlator: rule engine + Sigma correlation (entity-keyed)       │  │
│  │  • Hippocampus: robust seasonal baselines                           │  │
│  │  • Fleet Immunity: cross-host reputation & fleet-wide bans          │  │
│  │  • Midbrain: CTI feed poller → signed IOC bundles                   │  │
│  │  • Policy Engine + Core Automation Key (network actions only)       │  │
│  │  • Approval queue (destructive actions need admin signature)        │  │
│  │  • Visual Cortex: embedded Web Console (LAN or tunnel only)         │  │
│  └──────┬──────────────────────────┬───────────────────────────────────┘  │
│         │ pgx                      │ gRPC, loopback, optional             │
│         ▼                          ▼                                      │
│  ┌──────────────────────┐   ┌────────────────────────────┐                │
│  │ PostgreSQL+Timescale │   │ wt-frontal (Frontal Cortex)│ ──HTTPS──► LLM │
│  │ events, detections,  │   │  advisory only, stateless  │                │
│  │ incidents, actions,  │   └────────────────────────────┘                │
│  │ approvals, audit     │                                                 │
│  └──────────────────────┘                                                 │
└───────────┬───────────────────────────────────────────────────────────────┘
            │ LAN, Tailscale or WireGuard (never a public address by default)
┌───────────▼───────────────────────────────────────────────────────────────┐
│ ADMINISTRATOR PLANE  (conscious override)                                 │
│  • wt-cli with Administrator Approval Key (signs destructive actions)     │
│  • Web Console in browser (passkey login + passkey approvals)             │
│  • ntfy on mobile (notification + deep link to the console)               │
│  • Grafana (optional, ad-hoc metrics)                                     │
└───────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Communication Matrix (`pkg/synapse`)

| Source → Destination | Transport | Authentication | Purpose |
|---|---|---|---|
| `wt-sentry` → `wt-turret` | Unix socket | File mode `0660` + `SO_PEERCRED` UID check | Forwarding opaque `SignedCommand` bytes (Sentry cannot originate actions) |
| `wt-sentry` → `wt-core` | gRPC :50051 | mTLS (agent cert from CSR enrollment) | Event batches (`StreamEvents`, both directions: Core acknowledges while the stream is open), lost events (`ReportGaps`), heartbeat (incl. collector tier and source states), `CommandStream` and `ReportCommandResult`, IOC/rule bundle sync |
| `wt-core` → `wt-frontal` | gRPC 127.0.0.1:50052 | Loopback + shared secret (mTLS optional) | `IncidentContext` → `Assessment` |
| `wt-frontal` → LLM | HTTPS | API key | Schema-constrained inference |
| `wt-core` → ntfy / webhook | HTTPS | Access token | Notifications with deep links |
| `wt-cli` → `wt-core` | Connect/gRPC over LAN or tunnel | mTLS (admin cert) | Queries, approvals (carrying admin signatures) |
| Browser → `wt-core` console | Connect (HTTP/JSON) over HTTPS, LAN or tunnel | Session cookie (passkey, or password + TOTP) + CSRF header; per-approval passkey signature | Web Console (§3.6) |
| `wt-core` → Pi-hole / AdGuard Home | HTTP(S) API | API credential | DNS query log, device DNS block (§3.7) |
| `wt-core` → Home Assistant | HTTP(S)/WebSocket API | Token of a dedicated non-admin user | Device list, failed logins (§3.7.2) |
| Router and other devices → network sensor | Syslog | Source address allow-list | DHCP and firewall logs |

The agent always initiates the connection to Core. Agents need no inbound ports, except the syslog port on a host where the network sensor role receives router logs.

**Connection of Sentry to Core (`internal/sentry/link`):**

- There is one connection. Events, gaps, commands, results and heartbeats work on it independently: if one of them fails, the others go on. A new identity (`enroll --force`) is used within about 5 seconds, without a restart.
- After an error Sentry waits 1 s, then twice as long each time, up to 5 minutes (±20 %). After a minute of work the delay starts again at 1 s. If Core does not accept the sensor, also if it refuses the certificate in the handshake, Sentry waits 5 minutes at once, and the log says that the sensor must be enrolled again. The log says so too if the certificate has expired by the clock of the host.
- Sentry pings after 30 s without traffic and gives the connection up after another 20 s. Core must allow this (gRPC `EnforcementPolicy` with a `MinTime` of at most 20 s and `PermitWithoutStream`), because gRPC otherwise cuts clients that ping more than once in 5 minutes.
- A message of Core may have 1 MiB. What Core writes is logged only quoted and cut. Each kind of trouble is logged at most once per minute, with the number of entries that were left out, so Core cannot fill the log.
- Core must allow at least 5 streams at once. With fewer, a part of Sentry waits, and the log names it.
- Sentry talks to Core directly and ignores `HTTPS_PROXY`, in the enrollment too. The address can be an IPv6 address with a zone, like `[fe80::1%eth0]:50051`.
- **Commands:** Sentry gives each one to Turret once. There are two lanes: kills (`KILL_TEMP_MALWARE`, `KILL_PROCESS`) in one, everything else in the other. In each lane the commands go one at a time and in the order of arrival. Sentry reads only the `command_id` and the action, without checking them: a false action can at most choose the wrong lane. It sends nothing unless root listens on the socket. At most 64 commands wait in each lane; further ones are `FAILED` ("busy"). If Turret cannot be reached for 5 s, the result is `FAILED` and nothing was done. If Turret has the command but does not answer within 45 s, the result is `FAILED` with "the action may have been taken". Results wait for Core in memory, at most 256. One that Core refuses for good is dropped. One that fails in another way, or has no answer within 10 s, is tried again with a growing delay of its own, for at most 24 hours, and does not hold up the others. Results for an earlier `agent_id` are dropped. The log counts all that are lost.
- `AGENT_STATUS_DISABLED` stops events and gaps, which stay in the spool. Commands and heartbeats go on.

### 2.3 Module Codenames

Biological names are documentation and package codenames. Binaries keep functional names so operators don't need the metaphor.

| Codename | Binary / package | Function |
|---|---|---|
| Brainstem | `wt-core` | Ingest, storage, correlation, policy, signing |
| Hippocampus | `internal/core/hippocampus` | Baselines and anomaly scores |
| Midbrain | `internal/core/midbrain` | CTI feed ingestion, IOC bundles |
| Frontal Cortex | `wt-frontal` (optional) | AI triage and narrative |
| Visual Cortex | `internal/core/console` + `web/` | Web Console |
| Sensory Nerves | `wt-sentry` | Telemetry collection, local detection |
| Motor Nerves | `wt-turret` | Privileged enforcement |
| Flood Guard | nftables meters in `inet watchtower` | Kernel-level, per-source flood throttling; the only automatic local response |
| Peripheral Vision | `internal/sentry/netsensor`, `internal/core/devices` | Agentless device discovery, inventory and response |
| Synapse | `pkg/synapse` | Protobuf contracts (remote + local IPC) |
| Amygdala | `internal/sentry/decoy` (after v1.0) | Canary files / decoy credentials |

> **Note:** Synapse `.proto` sources live in `proto/watchtower/synapse/v1/`; the generated Go code is committed in `pkg/synapse/v1/` and kept current by `make proto-check`.

---

## 3. Component Specifications

### 3.1 `wt-core` (Brainstem)

**Resource target:** `wt-core` itself uses 512 MB–2 GB RAM and 1–2 cores for ~200 agents. The complete stack, including PostgreSQL + TimescaleDB, must run a homelab on a 64-bit machine with **4 GB RAM** (Raspberry Pi 4 or mini PC). This minimum has not been measured yet; it is a Phase 3 gate.

#### 3.1.1 Ingest & Correlator (`internal/core/ingest`, `internal/core/correlator`)

- Receives WES event batches (§4.1). Events are validated, enriched (GeoIP/ASN optional, IOC lookup, fleet reputation) and written to TimescaleDB with `COPY`.
- Runs **core-side rules** (§4.2) that need fleet-wide or cross-layer context. Agent-side rules handle single-host, single-source patterns.
- Correlation state is held per **entity key**: `src_ip`, `(agent_id, user)`, `(agent_id, process.exe)`, `file.sha256`. A detection may update several entity states.
- Window state is in memory with periodic snapshots to PostgreSQL (`correlation_state`) so a Core restart loses at most the snapshot interval (default 60 s).

#### 3.1.2 Hippocampus — Baselines (`internal/core/hippocampus`, after v1.0)

- Metrics: CPU, memory, network bytes in/out, outbound connection count, auth failures per hour, process spawn rate, per agent.
- **Buckets:** `agent:metric:dow:hour` (168 buckets) and a fallback `agent:metric:hour` (24 buckets).
- **Statistics:** median and MAD (median absolute deviation) per bucket, computed nightly from hourly continuous aggregates. Robust score: `z = 0.6745 × (x − median) / MAD`.
- **Cold start:** a seasonal bucket is used only once it has ≥ 4 samples (≈ 28 days). Before that, the hour-of-day bucket is used (≥ 7 samples). Before that, no anomaly signals are emitted at all — only rule-based detections.
- **Guards:** `MAD = 0` falls back to a configured absolute delta; anomalies contribute low weight (§3.1.3) and can never trigger a response on their own.
- The in-memory cache (`map[key]*Baseline` behind `sync.RWMutex`) refreshes every 10 minutes; lookups are O(1).

#### 3.1.3 Deterministic Scoring & Response Tiers (`internal/core/policy`)

Each rule declares a `level` (Sigma: `informational`, `low`, `medium`, `high`, `critical`) that maps to a weight. An **incident** groups detections that share an entity within a window (default 15 min, sliding).

```
incident_score = Σ weight(distinct rule hits, decayed by age)
               × cross_layer_multiplier   (1.0 for one layer, 1.5 for two, 2.0 for three or more)
               + fleet_bonus              (same src_ip active against ≥ 3 agents)
               + ioc_bonus                (any CTI match)
```

Weights, multipliers and thresholds live in `core.yaml` and are covered by table-driven tests. The score maps to a **response tier**, and the tier is the only thing that decides what is permitted:

| Tier | Score (default) | Permitted actions | Signer | Human? |
|---|---|---|---|---|
| T0 Observe | < 20 | none (log, dashboard) | — | — |
| T1 Contain-network | 20–49 | `RATE_LIMIT`, `BAN_TEMP` on the affected agent | Core Automation Key | No |
| T2 Fleet-contain | 50–79 | T1 + fleet-wide `BAN_TEMP` (escalating TTL) | Core Automation Key | No; notification sent |
| T3 Destructive | ≥ 80, or any critical host-level rule | `KILL_PROCESS`, `ISOLATE_HOST`, `BAN_PERM` | Admin Approval Key | **Yes, always** |

**Enforcement mode** (`core.yaml: enforcement_mode`, default **`audit`**):

| Mode | Behaviour |
|---|---|
| `off` | No response is computed; detections and incidents only. |
| `audit` | The policy engine runs and records every action it *would* take in `response_actions` (result `AUDIT`), but sends no command to any agent. Notifications say "would have …". |
| `enforce` | Permitted actions are signed and sent as described below. |

The mode has a global default and can be overridden per agent group and per agent; the most specific setting wins. A fleet-wide action is sent only to agents in `enforce` and is recorded as `AUDIT` for the others. Changing a mode is an audited operator action.

New installations start in `audit`. After 7 days, WatchTower summarises what enforcement would have done ("14 addresses would have been banned") and offers to switch it on. **It never switches itself on.**

Policy rules, applied in order:
1. **Immunity:** targets in the fleet whitelist, any self-preservation range, a trusted proxy (§3.3.7) or the dynamic protected set (§3.1.7) are rejected regardless of tier.
2. **Tier gate:** an action is permitted only if its tier ≤ the incident's tier.
3. **Forgeable sources:** events with `attrs.source_trust=forgeable` (§3.3.1) never lead to an automated ban on their own.
4. **AI is advisory:** a Frontal recommendation is accepted only if it is in the permitted set for the current tier. It can never raise the tier.
5. **Destructive actions** create a `pending_approvals` row and a notification. Core cannot sign them (§5.2). `KILL_TEMP_MALWARE` is not one of them.

#### 3.1.4 Fleet Immunity (`internal/core/fleet`)

The core XDR value proposition for small fleets:

1. A T1+ incident with a `src_ip` entity on any agent produces a **fleet reputation record** for that IP (`ip_reputation` table).
2. At T2 (or when the same IP is seen by ≥ 3 agents within the window), Core issues a **fleet-wide `BAN_TEMP`** to every agent, signed with the Core Automation Key.
3. **Escalating TTL** per IP across offenses: 15 min → 1 h → 24 h → 7 d. Offense history decays after 30 days without activity.
4. Prefix aggregation: ≥ 10 distinct banned IPs in one `/24` (IPv4) or `/64` (IPv6) within 10 minutes → ban the prefix with the same TTL ladder. This is the only prefix aggregation; Turret no longer has a local limiter (removed in v3.3).
5. Fleet whitelist (CIDRs, ASNs) is checked before any fleet action; agents' self-preservation is checked again on each host.

#### 3.1.5 Midbrain — CTI (`internal/core/midbrain`, after v1.0)

- Polls abuse.ch Feodo Tracker, ThreatFox and MalwareBazaar (recent hashes) on a schedule; normalizes into `ioc_indicators`.
- Builds a compact **IOC bundle** (SHA-256 set + IP/CIDR set + version) and **signs it with the Core Automation Key**. Sentry uses it for matching (from Phase 3); Turret uses it to independently verify `KILL_TEMP_MALWARE` (§3.4.1).
- **Until the feeds exist (after v1.0)**, the bundle contains only indicators the operator adds, so IOC matching and `KILL_TEMP_MALWARE` have little to work with in v1.
- Expired indicators are pruned; each bundle has a monotonic version reported in heartbeats.

#### 3.1.6 Agent Liveness

Heartbeat every 30 s with agent version, rule/IOC bundle versions, collector tier, the state of each source and self-health. Missing heartbeats: `STALE` after 2 min, `DEAD` after 10 min → high-severity detection on that host. Stopping or killing Sentry is itself a signal.

#### 3.1.7 Not Banning Your Own Home

A few mistyped SSH passwords on a VPS must not ban the home's public address on every host. Core keeps a **dynamic protected set** that no automated action may target:

- **The home's public address.** Taken from a DDNS name if one is configured, otherwise from the address a remote agent sees Core or home agents connect from. Asking an external "what is my IP" service is opt-in. The set is refreshed when the address changes.
- **Administrator devices** that have an active console or `wt-cli` session.

The set is applied by the policy engine, so a command signed with the Administrator Approval Key can still ban these addresses. Behind CGNAT the public address is shared with other customers, and they are protected from automated bans too; the console says so.

---

### 3.2 `wt-frontal` (Frontal Cortex — Optional AI Analyst)

**Design principle:** stateless, advisory, no database or agent access. WatchTower must be fully functional with Frontal disabled.

**Input (`IncidentContext`)** — structured, minimized:
- Incident score breakdown, tier, permitted actions (the allow-list).
- Entities (IPs optionally masked, usernames, process exe/cmdline hashes and truncated cmdlines).
- Matched rules (IDs, titles, ATT&CK tags) and a timeline of normalized events.
- Up to N untrusted excerpts (e.g. log lines), each ≤ 256 bytes after stripping control/ANSI characters, passed as JSON string values inside a field named `untrusted_excerpts`. The system prompt states that these are data, not instructions.

**Output (`Assessment`)** — enforced with `response_format: json_schema` and validated again in Go:

```json
{
  "incident_id": "inc-01JD8Z…",
  "summary": "Three SSH failures from 45.x.x.x followed by a curl to a raw IP spawned by www-data.",
  "attack_techniques": ["T1110.001", "T1105"],
  "recommended_action": "KILL_PROCESS",
  "target": "pid:4412",
  "rationale": "…"
}
```

- `recommended_action` must be in the permitted set sent in the input, otherwise it becomes `NO_OP`.
- There is no `confidence` field that the policy reads. A model's self-reported confidence is not calibrated.
- Timeout (> 15 s), transport error or schema failure → `NO_OP`; the incident proceeds on deterministic policy alone.
- The output is shown to humans (approval notification, dashboard) and stored in `incidents.ai_assessment`. Text is rendered as plain text, never as Markdown/HTML.

---

### 3.3 `wt-sentry` (Sensory Nerves)

**Privileges:** user `watchtower`, groups `adm` (log files) and `systemd-journal` (journal). Never root, never in the `docker` group, which would amount to root. It starts one program, `/usr/bin/journalctl` (§3.3.1), and changes no file outside `/var/lib/watchtower-sentry/`. Optional ambient `CAP_BPF` + `CAP_PERFMON` for Tier A process telemetry, opt-in, documented as a privilege increase.
**Resource target:** at most 128 MB RAM for Sentry and `journalctl` together, ≤ 0.2 CPU on a quiet host.

#### 3.3.1 LogWatcher (`internal/sentry/source`, `internal/sentry/parse`)

**journald is the primary source.** Sentry runs `/usr/bin/journalctl` with the fixed arguments `--output=export --follow --no-pager --quiet` and a start position: `--lines=0` at the first start, later the stored cursor (`--cursor=`). It uses no shell and an empty environment except `LC_ALL=C`. The only arguments that come from data are the cursor, which is checked against a strict pattern first, the time taken from it, and the boot ID of the kernel. If the program ends, Sentry starts it again at the last cursor with a growing delay (1 s to 60 s).

journalctl does not say when something is missing, so Sentry checks it:

- **The entry of the position is gone.** Sentry compares the first entry with the stored one. If none comes, it starts at the time inside the cursor (`--since=@SECONDS`).
- **Another boot.** journalctl orders the entries of different boots by time, so with a clock that went back (a Raspberry Pi has no battery clock) new entries would never come. Sentry first reads the rest of the older boots without `--follow`, and then follows the current boot alone (`_BOOT_ID=`) from its start. Damage in older boots cannot keep it from that: after a limited number of failures it leaves them with a gap.
- **Missing numbers.** journald numbers the entries of all its files together. Numbers that are left out are reported as a gap, at most one per minute, after 5 s in which a late entry can still come. A journal file that Sentry may not read looks the same, and the reason of repeated gaps says so. A change to numbers that do not fit within one boot is reported as a possible loss without a number, except in the first 5 minutes, in which journald opens its files and goes on after the highest number in them. A user who logs in for the first time later than that can cause such a report without a loss. If the clock was set back in between, a gap has no times.
- **A damaged entry**, at which journalctl ends each time. After three starts without a new entry, and a check that journalctl still works and that there is more to read, Sentry reports a gap and goes on one second later, then in growing steps (2, 4, 8, 15 and 30 seconds, 1, 5 and 15 minutes, one hour), and at last with new entries only. The steps count from the damaged entry, or from the last readable one where journalctl does not print the time of the other (seen in Ubuntu 24.04), so readable entries behind it can be lost too, for about as long as the way to it.

**Who wrote an entry decides what it can mean.** journald sets the fields that start with `_` from kernel data, and a program cannot choose them. An entry becomes an `authentication` event only in these cases:

| Entry | Becomes |
|---|---|
| `_UID=0`, `_COMM` is `sshd`, `sshd-session`, `sshd-auth`, `login` or `systemd-logind`, the name of `_EXE` (if it is there) matches, and `_SYSTEMD_CGROUP` is a place of the host (see below) | `authentication` event |
| `_COMM` is `sudo` or `su`, and `_EXE` is a file of theirs (`/usr/bin/sudo`, `/usr/bin/su`, `/bin/su`, or those of sudo-rs and `sudo.ws` on Ubuntu) or absent (journald records these with the calling user) | `authentication` event with `source_trust=forgeable`, because a user can imitate the path in a namespace of their own. It has no source address, so it cannot lead to a ban |
| Carries `CONTAINER_ID` (forwarded by the container runtime) | Never an event of the host |
| Written from inside a container to the log socket of the host | Never an event of the host. It is marked `source_trust=forgeable`, its program name is dropped, and it carries the container ID from the cgroup |
| `_UID=0`, but `_COMM`, `_EXE` and the cgroup are missing, and `SYSLOG_IDENTIFIER` is one of the five names | `authentication` event with `source_trust=forgeable` (see below) |
| Any other entry (for example `_UID=999`, `_COMM=logger`), whatever its syslog identifier says | Never an `authentication` event |

`_UID=0` alone proves nothing: without user namespaces, root in a container is UID 0 too, and a container that mounts `/dev/log` could call itself `sshd`. A place of the host is a service in `system.slice`, a login session (`session-*.scope` in `user.slice`) or `init.scope`, with no part of the path that belongs to a container (Docker, Podman, CRI-O, containerd, Kubernetes, LXC, systemd-nspawn), and no service, scope, slice or `payload` below the service. A container ID from the path counts only from where a runtime puts it: every parent is a slice of the host or a parent that a runtime makes (`docker`, `kubepods*`, `pod*`, `libpod_parent`, `machine.slice`), or it is `libpod-payload-<id>` directly below a service of `system.slice` (Quadlet). The cgroup of a pod of Podman (`…libpod_pod_<id>.slice`, or the bare ID below `libpod_parent`) holds the ID of the pod and is passed over. Root in a guest, the owner of a delegated service and a user below `user@N.service` name their own cgroups and could use the ID of another container. Without `_SYSTEMD_CGROUP` an entry is not trusted.

**Missing fields.** If a process ends right after it wrote, journald misses `_EXE`, and sometimes `_COMM` and the cgroup too (seen with `sudo` and `sshd` on Debian 13). So an absent `_EXE` counts like a matching one. If `_COMM`, `_EXE` and `_SYSTEMD_CGROUP` are all absent, `SYSLOG_IDENTIFIER` names the program: `sudo` and `su` always, `sshd`, `sshd-session`, `sshd-auth`, `login` and `systemd-logind` only with `_UID=0`. Such an entry is `source_trust=forgeable`, because the writer chose the identifier. In every other forgeable entry of the journal these five names are dropped, so a program of a user that calls itself `sshd` has no name. An identifier does not count if `_SYSTEMD_UNIT` is that of a container. A process in a container with the log socket of the host that ends at once can appear without any field of its origin; it then has the program name of its identifier, `sshd` too, and stays `forgeable`.

**Files.**
- `auth.log` and `secure` are read only if journald is not available. Their events carry `attrs.source_trust=forgeable`, because any local user can write such a line. `doctor` warns, and Core must not ban on them alone.
- Web server logs: the default paths of nginx, Apache and Caddy, plus paths from the configuration.
- The tail follows rename, create and copy-truncate, stores inode, offset, a short hash of the bytes before it and the time at which the file was made (a new file can get the inode of a removed one), and opens with `O_NOFOLLOW|O_NONBLOCK`. Only regular files are read. A line is at most 16 KiB; the rest is discarded and counted. In the path of a container log no part may be a symbolic link.
- After a rename, the old file is still read until the next rotation, for 1 hour at most. Uncompressed rotated files in between are read too; a compressed one that was not seen being read is a gap, although it may have been read before a restart. A rotated file is one with the name of the log plus a number, a date or `old` (after the name; before its extension only a date or `.N`); numbers and dates in the names give the order. Whether numbers grow or fall with time is seen from which files lay beside the log and, after a restart, from their times of change if at least three files agree; otherwise they fall, as with logrotate. More than 1 GiB behind the end of a file is skipped, and a rotated file that is not finished after 10 minutes of reading is given up; both are gaps.

**Container logs** reach Sentry in one of two ways, neither of which needs more rights:

1. **journald log driver (recommended).** `"log-driver": "journald"` in `/etc/docker/daemon.json`, or per service in Compose. It applies to containers created afterwards. `docker logs` keeps working. Podman normally logs to journald already.
2. **Shared folder**, for applications that write log files themselves, such as Nginx Proxy Manager. The operator names the path and the container in `sentry.yaml`.

- The `CONTAINER_*` fields have no underscore, so any program can write them. They count only from `dockerd` (`_UID=0`, `_SYSTEMD_UNIT=docker.service`, a place of the host) or from `conmon` with `_UID=0` in a service of the host or in its own scope `libpod-conmon-<id>.scope`, where the ID must be that of the entry. From rootless Podman they are accepted with `source_trust=forgeable`.
- The text of a container log belongs to the container. It can produce `http_activity` events, never `authentication` events of the host.
- A logger cuts a long line and sends each piece as an entry of its own, and a later piece begins with text of a client, which could name any address. What is surely a later piece is no record: dockerd numbers them. conmon and journald do not say whether an entry is the rest of a line, and conmon reads a priority at the beginning of a piece that the client chooses, which hides whether it is from stdout or stderr. So such an entry is passed on as **uncertain**. Of a container of conmon only one priority is pending, that of the first piece of a cut line, and an entry is certain only while none is, its priority has been seen since the start or the last gap, and either a line of stdout (priority 6) has been seen or 10 s have passed, because the state can begin inside a line of stdout. A pending priority whose rest does not come within 10 s is given up with all that was known. A stream of stdout or stderr of systemd is certain after a whole line, while it is not broken. An uncertain line gives no address and no `X-Forwarded-For`, carries `attrs.uncertain=true`, and becomes an event only if it holds a whole request.
- An access log line that is cut still gives an event with what stands before the cut: `attrs.cut=true`, and status 0 if it is not there.
- An `http_activity` event from a line that a container runtime of the host handed on carries `attrs.source_trust=container`, because a compromised container can write any address into its own log and Core must be able to weigh that (Core's policy for it is decided in v0.7).
- Parsers are chosen by the format of the lines, not by the name of the container.
- Sentry never changes the Docker configuration.

**Naming a container.** Every event from a container carries a `Container` entity:

| Field | Source |
|---|---|
| `id` | `CONTAINER_ID_FULL` (64 characters) from journald, or the cgroup of the process (`docker-<id>.scope`, `docker/<id>`, `libpod-<id>.scope`) |
| `name`, `image` | journald fields, or the configuration for a shared folder |
| `main_process` | `comm` of the first process in the cgroup |

Sentry remembers ID → name, so process, file and network findings get the name once the container has logged through journald. For a container that never did, the name stays empty and the ID identifies it.

**Correlation** (`internal/rules`):
- **A rule that a correlation references gives no finding of its own**, unless it has `custom.generate: true`. One mistyped SSH password is not a detection. A correlation that another one references must say `true` or `false`, so that no detection goes silent by surprise.
- **Trust splits the group.** `attrs.source_trust` is always part of the group, and the finding carries it. So lines that a local user forged neither complete nor taint the count of real events. For the trust `container`, the ID of the container is part of the group and of the finding too, or its name if there is no ID.
- **The times of the events decide, not when Sentry reads them.** Events count together if they all lie in one window by their own times, and the one that arrives is among them, so a backlog after a restart or a flood is judged like live events. Their arrivals, on a monotonic clock, may be twice the window apart. So a clock that jumps does not join what is hours apart. `temporal_ordered` takes the order from the own times too, and for equal times from the arrival, because many logs have whole seconds.
- **Once, then each hour.** A correlation gives a finding when its condition becomes true. It gives the next one after the group had no event for a whole window, or when the condition is still true an hour after the last finding.
- **A correlation can reference a correlation.** While the condition of the inner one is true, each of its events counts for the outer one, although the inner one gives few findings. So "a login after many failures" (`temporal_ordered`) is also found after an attack of hours.
- **State is bounded:** 50,000 groups over all rules, and one million events over all groups, which is 20 for each. If there are too many, the rule and trust that have the most lose the group used least recently. So a flood of forged lines pushes out mostly its own groups, but it can also take a part of the room of real events (§9). Evictions are counted. Groups hold hashes of the values, never their text. A full engine uses about 50 MB.
- **Expressions are bounded:** one that compiles to more than 100 instructions, such as `.{0,100}`, is an error, because a client can send 16 KiB to match. This keeps out the worst, and is no bound on the time (§9).
- **A rule that needs what the machine does not have is inactive**, with the reason, and so is a correlation that references it. A rule without findings of its own is also inactive if no correlation that references it works there.

**Events and detections.** Lines are parsed into WES events (`authentication`, `http_activity`) **before** rule evaluation, so rules match fields rather than raw lines. Parsers are pure functions with a fuzz test each; the sshd parser reads the address from the **end** of the line, because the attacker chooses the user name. Agent-side rules with Sigma correlation (`event_count` over a `timespan`) turn noisy single events into detections (e.g. 5 failed SSH logins in 60 s → `ssh_brute_force`). Detections go to Core; Sentry never triggers an action itself.

#### 3.3.2 Read-only FIM + Package Verification (`internal/sentry/fim`)

- `fsnotify` watches on an explicit path list (`/etc/passwd`, `/etc/shadow` metadata, `/etc/sudoers*`, `/etc/ssh/`, `/etc/cron*`, `/usr/bin`, `/usr/sbin`, `/tmp`, `/var/tmp`, `/dev/shm`, systemd unit dirs). Symlinked paths (`/bin` → `/usr/bin` on usr-merged systems) are deduplicated after `EvalSymlinks`. No full-disk scanning. Events for one file within 2 s are merged; SHA-256 is computed up to 64 MB. If the kernel loses events or the watch limit is reached, Sentry reports it and compares the watched directories again.
- **Package verification** for changes under system directories:
  - Debian/Ubuntu (dpkg): compare against `/var/lib/dpkg/info/*.md5sums` (MD5 is used only as a consistency check, not as a security primitive).
  - RHEL/Fedora (rpm): read file digests from the rpm database with a pure-Go reader (e.g. `knqyf263/go-rpmdb`).
  - Arch (pacman): read the recorded digests from the local package database.
  - CI tests dpkg; rpm and pacman are tested with recorded databases.

  | Result | Severity |
  |---|---|
  | Same as the package manifest | `low` (`package_consistent_change`) |
  | Different from the manifest, binary or unit file | `high` |
  | Owned by no package, in a system binary directory | `high` |
  | Changed package configuration file under `/etc` | `medium` |
  | No readable package database | `medium`, `package_status = UNKNOWN` |

- While packages are being installed, files change before the manifest does. A mismatch is therefore checked again after the package lock is free, at most 10 minutes later. The event says that it waited; only the result of the check sets the severity. The lock alone never lowers it.
- Sentry never moves, deletes, `chattr`s or rewrites any file.

#### 3.3.3 Process Telemetry — Tiered Collectors (`internal/sentry/proc`)

| Tier | Mechanism | Needs | Sees | Gaps |
|---|---|---|---|---|
| **A** | eBPF (`sched_process_exec`, `tcp_connect`/`inet_sock_set_state` tracepoints) via `cilium/ebpf` | Kernel ≥ 5.8 with BTF, `CAP_BPF` + `CAP_PERFMON` | Every exec (incl. short-lived), connect → PID/exe attribution, `memfd` executions | Requires opt-in caps |
| **B** | Tail `/var/log/audit/audit.log` (auditd with `log_group = watchtower` and WatchTower's `execve`/`connect` rule set) | auditd installed, config change | Every exec, connect syscalls | Depends on auditd rules being present; noisier |
| **C** | Poll `/proc` every 2 s | Nothing | Long-running processes, own-UID fd mapping | Misses short-lived processes; **no connection→process attribution for other users** |

Tier C arrives in Phase 2, Tier B in Phase 7 and Tier A after v1.0. The active tier is reported in every heartbeat and shown in the Web Console, so operators know their real visibility. Rules that need Tier A/B data declare it (`requires: process_exec`) and are reported as inactive on Tier C agents rather than silently never firing.

#### 3.3.4 Metrics, Inventory & IOC Matching (`internal/sentry/metrics`, `internal/sentry/inventory`, `internal/sentry/ioc`)

- Parses `/proc/stat`, `/proc/meminfo`, `/proc/net/dev`, `/proc/net/tcp{,6}` directly; never spawns `ps`/`netstat`.
- **Host inventory:** distribution, kernel, init system, package manager, listening ports with their user, services (from the cgroup tree and the unit directories, without D-Bus), container runtime and running containers. A snapshot is sent at start and every 24 hours, and a change when a check every 5 minutes finds a difference.
- **IOC matching (Phase 3**, because only Core can sign a bundle and Phase 3 delivers it):
  - Verifies the Core signature on IOC bundles before loading them.
  - SHA-256 of new executables in watched temp directories (size-capped, default 64 MB) is checked against the IOC set. Any match → `critical` detection to Core with the process entity. Core decides; a `KILL_TEMP_MALWARE` comes back as a signed command, and Turret re-verifies it. Sentry takes no local action.
  - Outbound connections to IOC IPs → `high` detection; with Tier A attribution the process entity is included.

#### 3.3.5 Amygdala — Decoys (after v1.0)

Canary files (fake `.env`, fake SSH private key, fake cloud credentials) watched with `IN_OPEN` / `IN_ACCESS`. Any access by a non-WatchTower process is a `critical`, near-zero-false-positive detection. Decoys are created by the installer, never by Sentry at runtime.

#### 3.3.6 Event Spool (`internal/sentry/spool`)

While Core is unreachable, Sentry writes events to a bounded spool on disk (default 256 MB) and sends them in order after reconnecting. Events keep their original time, and Core does not start an automated response from events older than the incident window.

- **Files:** segments of at most 1 MiB in one folder per severity, and a checksum per event. One sequence number over all severities gives the order, whatever the clock says. A number is never used for two events, because Core drops a number that it has seen.
- **Full spool:** the oldest segment of the lowest severity is removed first. An event never removes one of a higher severity; if there is no room without that, the new event is dropped.
- **Gaps:** Sentry counts what was removed, dropped or damaged, and reports it with the reason, the class, the time range and the number, so missing data is never mistaken for a quiet period. Gaps are kept on disk until they are reported. A number of 0 means that it is not known. Otherwise at most this many are missing: events that Core got, but had not acknowledged, count too. A gap that Core refuses for good is dropped, and only the log of Sentry has its number.
- **Delivery:** at least once. Batches have at most 500 events, and at most 4 are sent without an acknowledgement. Each stream begins with batches of 32 KiB. They double up to 1 MiB while Core answers within 1.5 s, and are halved when an answer takes more than 10 s. So events also arrive at 5 KB/s, and do not hold up the heartbeats for long: about 12 s, or up to 26 s at 5 KB/s. Core acknowledges a sequence number; what was sent without an answer is sent again on the next stream, maybe in other batches, so Core recognizes events by `event_id`. If nothing moves for 60 s (no acknowledgement, and no further batch could be sent), or if Core acknowledges a number that was never sent, Sentry starts a new stream. Gaps have no sequence number and go by a call of their own, `ReportGaps`; a gap is forgotten only after Core has answered.
- **Crash and power failure:** the spool is synced to disk once a second, and storing an event does not wait for that. If only Sentry is killed, no stored event is lost. A power failure can take about a second, or as long as the disk needs for a sync; on a slow disk that can be several seconds. The next start reports that something may be missing, but not how much. Half-written events are cut off.
- **Full or broken disk:** if the disk is full, an event can take the place of the oldest segment of a lower severity, which is counted as a gap; one event removes at most one segment. Otherwise new events are dropped and counted. It goes on by itself when the disk works again. What is stored can still be sent if it can be read.

#### 3.3.7 Services Behind a Proxy

Behind Cloudflare Tunnel, a remote reverse proxy or a load balancer, the connection comes from the proxy, not from the attacker.

- The operator lists **trusted proxies** (CIDRs, with a preset for Cloudflare's published ranges) per agent or group. For a local tunnel client or reverse proxy, the peer is a loopback or container address, and it must be listed too.
- The client address is taken from the forwarding header `X-Forwarded-For` **only if the peer is a trusted proxy**. `CF-Connecting-IP` is not read, because the access log formats do not carry it; Cloudflare sets both. `X-Forwarded-For` is read from right to left, skipping trusted proxies. Headers from any other peer are ignored, because the client can forge them.
- Only the end of the header is written by proxies. The first address from the right that is no trusted proxy is the client. What is left of it is never looked at, so a long or broken header from a client cannot hide the client. If there is no such address among the last 32 entries, or an entry that is reached is no address, the client is unknown: the event has no `src`, only `via`.
- The ranges of Cloudflare also hold clients, such as Workers. Only one proxy of a chain is trusted for being in the preset, and the address of the Workers never is. A second address from these ranges is a client, but the event calls the client unknown and does not name it. An address that the operator lists is trusted any number of times, so do not list the ranges of Cloudflare by hand.
- The event records the client as `src` and the proxy as `via`.
- **A trusted proxy is never banned.** Blocking it would cut off every visitor.
- A host-level ban of the client has no effect on proxied traffic. The incident therefore says "**cannot be blocked at this host**", names the proxy, and records the action as `NOT_ENFORCEABLE`. The ban can still be applied on hosts that the address reaches directly.
- Blocking through the proxy (for example Cloudflare rules) is planned after v1.

---

### 3.4 `wt-turret` (Motor Nerves)

**Privileges:** root (or `CAP_NET_ADMIN` + `CAP_KILL` + `CAP_SYS_PTRACE` (to read `/proc/<pid>/exe` of other users) + `CAP_DAC_READ_SEARCH` + `CAP_FOWNER`). `CAP_CHOWN` is needed as well unless `socket_group` is a group of the process: only then may the owner of a file give it to that group. **For now `serve` works only as root:** as another user it cannot use a `/run/watchtower` that belongs to root, as it must (see "Runtime directory"), and ends with an error, and it does not give the socket to `socket_group`. The list is meant for a service unit that takes all other capabilities away from root (`CapabilityBoundingSet=`); that has not been tested with systemd yet. `CAP_SYS_ADMIN` is optional: with it Turret has an instance of procfs of its own (see "File system access").
**Socket:** `/run/watchtower/turret.sock`, `0660 root:watchtower`. Peer UID verified with `SO_PEERCRED`. **No network listeners.**
**Runtime directory:** `/run/watchtower`, `0710 root:watchtower`. It must belong to root, because the `panic-flush` marker (§3.4.2) is in it: whoever can write there could remove the marker, or put anything in its place. The group may only pass through to the socket, not list the directory (see "File system access"). Turret creates it that way at every start and corrects owner, group and mode if it exists. If `socket_path` is in another directory that exists, Turret does not change that one; it should have the same mode. A future service unit must therefore not create it for another user, for example with `RuntimeDirectory=watchtower` together with `User=watchtower` in the unit of Sentry.
**State directory:** `/var/lib/watchtower` must belong to root and be writable only for root. `bans.json` and the replay record are in its subdirectory `turret`, so whoever can write to `/var/lib/watchtower` could replace that subdirectory. With a new `bans.json` or replay record they could lift bans at the next start or make old commands valid again. The installer must create it that way, and Sentry needs a directory of its own elsewhere. Only root may read the state directory: Turret sets its mode to `0700`, or refuses to start if there are files in it but no `turret.lock`, because then it may be there for something else. `/var/lib/watchtower` itself should be `0700` as well; Turret does not change it. **Turret refuses to start** unless the whole way to the state directory is safe, because whoever can rename a directory on it can put another one in its place. The state directory and the one above it must belong to root and must not be writable by their group or by others. Every other directory on the way, up to `/` and including each one that holds a symbolic link, must belong to root and must not be writable by group or others either; a directory with the sticky bit, like `/tmp`, is accepted there if the next name in it belongs to root, since nobody else can rename that. If the state directory does not exist, the nearest one above it that does is treated like it, and the check is repeated after Turret has created the rest. A state directory that is not a directory is refused, and `state_dir` must be an absolute path. The error names every directory at fault, the outermost first, with the remedy; for a directory higher up it names another `state_dir` before `chown` or `chmod`, and it asks to look at the owner and content of `bans.json` and `replay.json` before the next start. `panic-flush` does its work all the same. `wt-turret doctor` reports the problem as a `✖` line and exits with `1`, for the default state directory only (it reads no configuration). A unit file must therefore not create the directories for the user `watchtower`, as `StateDirectory=` together with `User=watchtower` would.
**Mount namespace:** Turret must see the `/tmp`, `/var/tmp` and `/dev/shm` of the host. Its service unit must therefore not set `PrivateTmp=`, or `KILL_TEMP_MALWARE` refuses everything.
**Shutdown:** on `SIGTERM`, Turret waits up to 5 seconds for commands that still run and then up to 30 seconds for its background jobs and for saving its state, and up to 2 seconds for its log. `TimeoutStopSec=` in its service unit must be above the sum, for example 45 seconds; the default of systemd (90 seconds) is enough. A system call that hangs in the kernel (§9) can keep the ended process in the process table for longer. Normally that does not stop a new Turret from starting, but systemd may wait for the old process until its timeouts are over; this was not tested with systemd.
**Restart by systemd:** with `Restart=on-failure`, systemd also restarts Turret after an error in the configuration, which ends it with exit code 2. It gives up after 5 starts within 10 seconds (its default `StartLimitBurst=`); with a `RestartSec=` of more than about 2 seconds that limit is never reached, and it goes on until the error is corrected. A table from an earlier run enforces meanwhile. `RestartPreventExitStatus=2` ends this at the first error, but `another wt-turret is running` is exit code 2 as well: if an old process keeps the lock for a while, Turret then stays off until somebody starts it, although the next try might have worked. So prefer a `RestartSec=` of some seconds without that setting: the repeated start costs little and its reason is in the journal. The binary must have the right SELinux label (install it with `install`, not `mv`), or systemd fails with `203/EXEC`.
**Single instance:** a running Turret holds a lock (`flock`) on `turret.lock` in its state directory, and a second one refuses to start. The kernel releases the lock when the process dies. Kills, and the other calls that can hang while Turret holds the lock, run on threads with a descriptor table of their own that has neither the lock nor the socket, so a call that hangs in the kernel does not keep them after the process was killed. This needs the right to call `unshare(CLONE_FILES)` (§3.4.6). Each of these calls gets a new thread, which ends with the call. Such a thread finds the files of the process by trying every descriptor number below 1024, not in `/proc`, which others can lock (see "File system access"). Turret therefore limits itself to 1024 open files at its start.
**Socket after the end:** Turret leaves the socket file in place when it ends. Nobody listens on it then, and the next start replaces it. Removing it at the end could hang, and then hit the socket of the next Turret.
**Task limit:** the Go runtime ends the process if it cannot create a thread. A `TasksMax=` in the service unit must therefore leave room, for example 100 more than the machine has CPU cores. The calls that can hang need few of these: at most one thread per purpose and one per kill.
**File system access:** whoever may open a directory for reading can keep the lock of its inode for as long as they want, for example with `getdents` into memory from a FUSE file that never answers. Whoever then changes the directory, or looks for a name in it that is not in the kernel's cache, hangs until the FUSE connection ends; on many kernels not even `SIGKILL` helps. Any local user can do this to `/run`, `/etc`, `/tmp` and `/proc`. The same trick works on the lock of the network configuration (`rtnl_mutex`), which is one for the whole machine: the ioctl `SIOCGIFCONF` writes to the memory of its caller while it has that lock. Requests for addresses and routes (rtnetlink) wait for it, and so does loading `nf_tables`; requests to an `nf_tables` that is loaded do not. Three rules follow:

- **R1:** no call that others can make hang is done while Turret holds a lock that a command, the shutdown or `panic-flush` needs.
- **R2:** at start, stop and refresh, in the check of the firewall table and in `panic-flush`, each such call has a time limit and a defined, safe result when it is over. At most one call per purpose hangs, and no new one is made until it has returned.
- **R3:** nobody but root can open Turret's own directories for reading, provided that they belong to root (see "State directory" above).

| Call | Limit | Result without an answer |
|---|---|---|
| Start: configuration, socket group, runtime directory with the marker, lock, capability checks (§3.4.6), keys, socket | 10 s each | Turret says which and exits (2 for the configuration, else 1). A firewall table that is there stays and goes on enforcing. Without the marker nobody knows whether `panic-flush` was used, so the firewall is not touched before it was read. |
| Each file with protected addresses (§3.4.1) | 2 s | The addresses it gave last stay protected, and it is read again at the next refresh. |
| The addresses of the interfaces, and the default gateways, from the kernel (§3.4.1) | 2 s for each time it asks: twice per refresh, up to 5 times while nothing is known | The same. The files are read and applied all the same. |
| IOC bundle | 2 s | The last verified one counts. If there is none, the kill is `FAILED` and its `command_id` is not used up. |
| Marker in `panic-flush` | 2 s | The table is deleted, with a warning that a running Turret may restore it. |
| Deleting the table in `panic-flush` | 30 s | An error. This waits for others only if `nf_tables` has to be loaded first, and then there is no table. |
| Moving `bans.json` in `panic-flush --clear-state`, after the table is gone | 5 s | An error, which says that the file may still be moved later. |

While Turret runs, it sees the marker in a file that it keeps open, and the check of the firewall table does not wait for anything in this table. `/proc` is read through an instance of procfs of its own that is mounted nowhere, so that nobody else can lock its directories (needs `CAP_SYS_ADMIN` and Linux ≥ 5.8, otherwise Turret uses `/proc`, and `doctor` says so, §3.4.6). What can still hang is in §9.

**Log:** whoever may connect to the socket can send anything as fast as it wants, also signed commands that it has seen. journald drops entries of a service that writes too many (by default more than 10,000 in 30 s), and so could drop those about commands that were carried out. Therefore every entry that does not follow the record of a `command_id` has a limit, and the entries of one line of the table cannot use up those of another. When a limit is reached, Turret logs at the end of the minute how many entries it left out.

| Entries about | Limit per minute |
|---|---|
| Connections (foreign uid, bad frame, too many, answer not taken) | 20 |
| Failed accepts | 20 |
| Panics of connection handlers, and of the request handler | 20 each |
| Requests without a valid signature | 20 |
| Commands with a valid signature that are not valid otherwise: expired, not valid yet, for another agent, malformed | 20 different commands, each once |
| Commands that were already processed (`REFUSED_REPLAY`) | 1000 different commands, each once |
| Commands that are refused, or that fail, before their `command_id` is recorded | 100 different commands of each, each once |
| The IOC bundle not answering in time | 1 |

Together that is below 1,400 entries per minute. `APPLIED`, and every result of a command whose `command_id` was recorded, has no limit: each `command_id` gets that far only once, so these entries are as many as the signed commands. Entries about the state of the firewall are written when the state changes, not for each request.

**Enforcement goes before the log.** Nothing in `serve` waits for whoever reads its output. Every entry, with the time of its event, goes into a queue in memory, and one goroutine writes the queue in order. The queue holds at most 8192 entries and 8 MiB, which is several times what the limits above allow in a minute, so nobody can fill it with the entries in the table while journald reads. If it is full because nobody reads, new entries are dropped and counted, whatever they are about, and the next line that can be written says how many are missing. An entry that cannot be written, for example on a full disk, counts as missing too. However `serve` ends, also by a panic of its own or of a background job, it waits at most 2 seconds until the queue is written, and its exit code does not depend on that. So "every result of a recorded command is logged" means that Turret hands it to the log; what can be lost on the way is in §9. When the Go runtime itself reports a crash, it writes directly to the standard error. If that is a pipe or a socket, like the one to journald, Turret sets it not to block, so that the crashed process ends. `panic-flush` writes its first output after the table is gone; only an error in its arguments, or an unexpected end, comes earlier.

**Design goal:** small, boring, heavily tested. Turret parses one message type, `SignedCommand` (cryptographically authenticated). Apart from the kernel Flood Guard (§3.4.3), Turret never acts without a valid signed command.

> **Phase 1 scope note:** `ISOLATE_HOST` / `RELEASE_HOST` and the WebAuthn signature scheme are deferred to a later phase. Phase 1 Turret verifies Ed25519 signatures only and answers the isolation actions with `FAILED` ("not implemented").

#### 3.4.1 Safety Layer (`internal/turret/safety`) — runs before every action

1. **Self-preservation (hardcoded, unoverridable):** `127.0.0.0/8`, `::1`, link-local, the unspecified addresses `0.0.0.0` and `::`, all local interface addresses, default gateway(s), configured DNS resolvers (from `/etc/resolv.conf` and, behind systemd-resolved, `/run/systemd/resolve/resolv.conf`), the Core endpoint, the management tunnel subnet (WireGuard or Tailscale, if used; `wireguard_cidr`, which is `10.8.0.0/24` unless it is set to `""`), and the local whitelist file. A host that has no address yet sends from the unspecified ones: for DHCP, and when it checks whether an IPv6 address is taken. With a ban on `::` this host would not notice such a conflict. A ban of a wide prefix that contains one of them, like `0.0.0.0/16`, is refused as well. The interface addresses and the default gateways come from the kernel by rtnetlink: every next hop of every default route (destination `/0`), IPv4 and IPv6, in all routing tables, with multipath routes, gateways of the other address family and nexthop objects and groups. A list that changed while the kernel wrote it is asked for again, up to 5 times; an error, or an attribute that Turret does not know in a default route, counts as no answer. The kernel does not always say that a list changed: for routes it never does, and a gateway that is there all the time can then be missing in the list. So Turret asks twice per refresh for the addresses and for the routes, and takes everything that either list has. While it has no complete answer yet, at the start for example, it asks until a list has nothing new, up to 5 times. **What is gone is held:** an own address, a default gateway or a resolver loses its protection only when at least two usable answers in a row lack it and at least 60 seconds have passed since the first of them. So a link that is down for less than that, or a resolver manager that empties its file meanwhile, costs no protection, however often Turret refreshes in that time. One that is really removed stays protected for about 60 to 120 seconds, and longer while there is no usable answer. Entries of the whitelist file are not held: who removes one means it. Held at most are 1024 own addresses and 256 gateways, on top of those that are there now, and as many resolvers as the others leave of the 32 places of each file; what is there now always goes first, then what disappeared last. Link-local addresses are always protected, so they need no place. At most 256 gateways that the routes have now are protected, not counting link-local ones. If the routes have more, the ones known for longest are protected, and new bans are refused as if the kernel had not answered. A file, or the kernel, that does not answer in time (§3.4) keeps the addresses it gave last. The same holds on a refresh if `/etc/resolv.conf` or the whitelist file cannot be read or parsed: what it gave last stays protected, that is logged once per reason and once when it is good again, and the other sources still refresh and apply; at the start a damaged file is an error and Turret does not start. An `/etc/resolv.conf` that leads into the directory of systemd-resolved, over any links, is treated like the file of systemd-resolved, see §9. If one has not given a usable answer since Turret started, some protected addresses may be unknown: until it does, new bans and rate limits are refused (`REFUSED_SAFETY`, which names what is missing), and Turret tries again after 1 second, then at growing intervals of up to a minute. Recorded bans are enforced meanwhile, because each was checked when it was made, and the Flood Guard works with the addresses that are known. **Refresh:** Turret reads all of these sources again every 60 seconds, and every 5 seconds while the kernel knows no default gateway. It also listens to the kernel's messages about interfaces, addresses, routes and nexthop objects, on a netlink socket that only receives, and refreshes after a change: at once, but at least 1 second after the end of the refresh before, so that many changes together cause few refreshes, and always once more after the last one. If the refresh before took long, for example with a very large routing table, this wait is 10 times as long as that took, but never more than 60 seconds; the same goes for the 5 seconds without a gateway. This does not apply after a refresh in which the kernel or a file did not answer in time (§3.4): waiting took the time then, so the wait is 1 second again, and a source that never answers causes at most one refresh per second, while changes arrive. Messages that were lost because there were too many count as a change; messages that are not from the kernel do not count. If the socket fails, Turret logs that once and opens it again after 1 second, then at growing intervals of up to a minute. A change does not put off or use up the retries above. On a tmpfs like `/run` the kernel knows every name, so a missing `/run/systemd/resolve` cannot be made to look like no answer by keeping `/run/systemd` locked (Linux ≥ 5.12; see "Looks into the cache" in §3.4.4).
2. **Origin rules:**

| Action | `SignedCommand` with Automation Key | `SignedCommand` with Admin Key |
|---|---|---|
| `RATE_LIMIT` (≤ 15 min) | ✔ | ✔ |
| `BAN_TEMP` | ✔ TTL ≤ 7 d | ✔ |
| `KILL_TEMP_MALWARE` | ✔ after re-verification | ✔ after re-verification |
| `UNBAN` | ✔ (not of a permanent ban) | ✔ |
| `BAN_PERM` | ✗ | ✔ |
| `KILL_PROCESS` | ✗ | ✔ |
| `ISOLATE_HOST` / `RELEASE_HOST` | ✗ | ✔ |

   - **Minimum prefix:** a ban target must be at least a `/16` (IPv4) or a `/32` (IPv6); anything wider is refused. `UNBAN` has no such limit: a ban imported from the kernel can be wider.
   - **Overlap rule:** any target that overlaps a protected range is refused, whether it is wider than, equal to or inside that range.
   - **Name-based immunity** of a process (§3.4.4) needs all of the following, so that an ordinary user's process cannot claim it:
     - Its executable has a protected name under a fixed system prefix (`/usr/bin/`, `/usr/sbin/`, `/usr/local/bin/`, `/usr/local/sbin/`, `/bin/`, `/sbin/`, `/opt/watchtower/`).
     - Its real uid is 0 as Turret sees it. For `wt-sentry` and `wt-core` a uid in `allowed_uids` will do as well. Anybody can start the installed programs and make them run other code, for example with `LD_PRELOAD` or a debugger.
     - Its executable is the installed one: the same file (device and inode) that Turret finds at that path, or the process is in the mount namespace of Turret or PID 1. The path alone proves nothing, because in a mount namespace of their own, users can put anything at it. The second case is for a program that an upgrade has replaced and that still runs. A program that has its own mount namespace, like a hardened systemd unit, is not immune between the upgrade and its restart.
3. **`KILL_TEMP_MALWARE` re-verification:** Turret decides from what it finds itself; any hash in the command is ignored. In this order:
   - It opens `/proc/<pid>/exe`. `memfd:` or `(deleted)` executables are refused locally and raised as `critical` for human decision.
   - The path of the executable must be inside `/tmp/`, `/var/tmp/` or `/dev/shm/`. If one of these is itself a symbolic link on the host, the directory behind it counts.
   - The path comes from the mount namespace of the process, where any user can bind-mount a system program at `/tmp/x`. So Turret opens the same path in its own view, without following symbolic links or mounts below the temp directory, and it must be the same file (device and inode) as the running one. It looks only in the kernel's cache of names (`RESOLVE_CACHED`, Linux ≥ 5.12), where the path of a running file always is, so a path into a locked directory cannot make it hang. Otherwise the answer is `REFUSED_SAFETY`, and nothing is killed or changed. This also refuses a process with a private `/tmp` (§9).
   - Turret computes the SHA-256 of that open file, which may have at most 512 MiB (else `FAILED`), and requires it to be in the **Core-signed** IOC bundle on disk. It stops reading just beyond that limit, even if the file grows meanwhile, and it does not wait for another process that has a lease on the file (`FAILED`).
   - Just before the signal, the process must still be the same and still run that file.

#### 3.4.2 Enforcement (`internal/turret/nft`)

Turret owns a single nftables table and never touches other tables or chains:

```
table inet watchtower {
  set ban4      { type ipv4_addr; flags interval, timeout; }
  set ban6      { type ipv6_addr; flags interval, timeout; }
  set perm4     { type ipv4_addr; flags interval; }
  set perm6     { type ipv6_addr; flags interval; }
  set ratelim4  { type ipv4_addr; flags timeout; }   # Core-signed RATE_LIMIT targets
  set ratelim6  { type ipv6_addr; flags timeout; }
  set allow4    { type ipv4_addr; flags interval; }   # self-preservation, mirrored
  set allow6    { type ipv6_addr; flags interval; }
  # Per-source meters (dynamic: the kernel adds and expires entries itself)
  set rlmeter4  { type ipv4_addr; flags dynamic, timeout; timeout 60s; }
  set rlmeter6  { type ipv6_addr; flags dynamic, timeout; timeout 60s; }
  set fgsyn4    { type ipv4_addr; flags dynamic, timeout; timeout 60s; }
  set fgsyn6    { type ipv6_addr; flags dynamic, timeout; timeout 60s; }
  set fgpkt4    { type ipv4_addr; flags dynamic, timeout; timeout 60s; }
  set fgpkt6    { type ipv6_addr; flags dynamic, timeout; timeout 60s; }
  set fgconn4   { type ipv4_addr; flags dynamic; }
  set fgconn6   { type ipv6_addr; flags dynamic; }
  # Offenders, one set per meter so every event names what was exceeded
  set offsyn4   { type ipv4_addr; flags dynamic, timeout; timeout <block_for>; }
  set offpkt4   { type ipv4_addr; flags dynamic, timeout; timeout <block_for>; }
  set offconn4  { type ipv4_addr; flags dynamic, timeout; timeout <block_for>; }
  set offsyn6 / offpkt6 / offconn6   (same, ipv6_addr)

  chain input {
    type filter hook input priority -10; policy accept;
    ip  saddr @allow4 accept
    ip6 saddr @allow6 accept
    ip  saddr @perm4 drop
    ip6 saddr @perm6 drop
    ip  saddr @ban4  drop
    ip6 saddr @ban6  drop
    ip  saddr @ratelim4 update @rlmeter4 { ip  saddr limit rate over 2/second burst 4 packets } drop
    ip6 saddr @ratelim6 update @rlmeter6 { ip6 saddr limit rate over 2/second burst 4 packets } drop
    # Flood Guard meters (§3.4.3): record offenders, never drop by themselves
    tcp flags syn ct state new update @fgsyn4 { ip saddr limit rate over <syn_rate>/second burst <syn_burst> packets } update @offsyn4 { ip saddr }
    ct state != { established, related } update @fgpkt4 { ip saddr limit rate over <pkt_rate>/second burst <pkt_burst> packets } update @offpkt4 { ip saddr }
    ip saddr @offsyn4  drop                            # enforce mode only
    ip saddr @offpkt4  drop                            # enforce mode only
    ct state new ip saddr != @offconn4 limit rate 250/second burst 250 packets add @fgconn4 { ip saddr ct count over <conn_limit> } update @offconn4 { ip saddr }
    ip saddr @offconn4 drop                            # enforce mode only
    …the same six rules for ip6
  }

  chain forward {
    type filter hook forward priority -10; policy accept;
    …the same allow, perm, ban and ratelim rules
    …the same Flood Guard rules in the same order, the meters starting with
    "ct status dnat" and the drops with "ct status dnat ct direction original":
    ct status dnat tcp flags syn ct state new update @fgsyn4 { … } update @offsyn4 { ip saddr }
    ct status dnat ct direction original ip saddr @offsyn4 drop   # enforce mode only
  }
}
```

- **Bans never shorten.** Every mutation is recorded as (span, absolute deadline) and the affected set is rewritten from a sweep over all records, so overlapping records keep the later deadline and a narrower or shorter ban cannot cut a longer one.
- `RATE_LIMIT` is **per source**: each address in `ratelim4/6` has its own 2 pps bucket in `rlmeter4/6`.
- Changes are applied as nftables transactions through `google/nftables` (atomic; no shelling out).
- **Capacity.** 50 000 separate bans per address family are tested; adding one more then takes a few tenths of a second, because the whole set is rewritten. The limit is the netlink send buffer: 64 MiB for root in the initial user namespace, `2 × net.core.wmem_max` elsewhere (with the usual default about 8 000 IPv4 or 5 500 IPv6 bans). A ban that does not fit returns `FAILED` and changes nothing. That includes a longer ban on an address that is already banned, if it would need room that other enforced bans have. Bans hidden under a wider one count as well, so everything still fits when the wider one is lifted.
- **When recorded bans do not fit** (for example after a move to a container with a smaller limit), each set gets its own transaction. A set that is still too large holds the bans that last longest. All bans stay in `bans.json`, and the others are enforced as room appears. An error log states how many are not enforced, and another entry says when all of them are. This never stops the daemon.
- **A failed allow list update** leaves the kernel without an address that is protected now. Until an update succeeds, no recorded ban that the kernel does not enforce yet is put there, because it may cover that address. A ban hidden under a wider enforced ban counts as enforced: it keeps blocking when the wider one is lifted, as the `UNBAN` answer states. New bans are still accepted: they are checked against the current protected addresses. `UNBAN` keeps working.
- **`UNBAN` lifts exactly the given prefix, and `APPLIED` means that no recorded ban covers all of it any more.**
  - If a wider ban covers the target, nothing changes. The answer is `FAILED`, names the widest such ban with its kind and expiry, and says to unban that prefix instead. For the automation key it is `REFUSED_SAFETY` if a permanent ban covers the target.
  - Ranges are never split.
  - Narrower bans inside an unbanned range stay recorded and have to be unbanned too. The `APPLIED` answer says how many there are, and how many recorded bans are not enforced now.
  - **Every ban can be lifted:** following these answers with an admin key always leads to `APPLIED`, also when the bans do not fit.
- **Lost answers.** If the kernel's answer to a change is lost, the change may be in effect. The command is `FAILED`, Turret reads the sets again, and within a minute it makes them match `bans.json`.
- **Expired bans are removed at most once per second**, together. A ban can therefore last up to a second longer than requested, or about 5 seconds if Turret is not running.
- **Bans survive a table rebuild.** At startup a table that differs from the wanted layout in any way (older version, changed policy, tampering, `dormant` flag) is replaced in one transaction that carries its bans, rate limits and allow entries over. A set that cannot be read is named in an error log, and so are entries that do not fit into that transaction; the new table is then installed without them. `bans.json` still wins afterwards.
- **Without `bans.json`** (not merely an empty one) the bans and rate limits found in the kernel are imported and saved, except on addresses that are protected now. The kernel merges neighboring bans with the same deadline, so an imported ban can cover a range where there were several.
- **Bans follow the clock.** Deadlines are times of day, and Turret checks its timers against the clock at least once a minute. After the clock is set forward, or after suspend, a ban whose time has passed ends within a minute. The kernel counts its own timeouts down from the moment an element was written, so when the clock is set back it would end bans early. When the clock has gone back by more than a second since a timed set was written, measured against the clock that is never set, Turret therefore writes the set again. This happens before the kernel's countdown, which has a margin of 5 seconds, can end one of its bans.
- An element without a timeout in a `ban` or `ratelim` set, which Turret never writes, is logged and limited to the longest automatic ban (7 days). Like every other entry it is dropped if a `bans.json` exists that does not contain it.
- **A table that another program removes or changes while Turret runs is restored.** `nft flush ruleset` and a reload of `nftables.service` do that. Turret checks every 60 seconds, and when an operation on the table fails because the table or a part of it is missing; with the Flood Guard on, the poll of the offenders notices a missing table within about a second; after a slow poll it waits ten times as long as that took, at most 30 s (§3.4.3). The table must be the one Turret installed, not a copy from a saved ruleset, and must have the wanted layout. Otherwise Turret logs an error and replaces it in one transaction that holds the current allow list and the recorded bans; bans that do not fit follow as described above. The Flood Guard starts with empty meters. If this fails, the error is logged at most once per minute and Turret keeps trying. A ban command is `FAILED` as long as the table is missing. `UNBAN` works on the recorded bans, also after a lost answer, and with the table missing `APPLIED` is still true, because nothing is blocked. Changes to the content of a set alone are not detected.
- Priority `-10` runs before the default filter chains (priority 0), including the iptables-nft compatibility tables, so bans apply regardless of existing `ESTABLISHED,RELATED` accepts.
- `allow4/allow6` are evaluated first, so even a bug that inserts a self-preservation address into a ban set cannot cut management access.
- **Rollback:** `wt-turret panic-flush` deletes `table inet watchtower`. This is the documented emergency procedure and is tested in CI. Before it deletes the table it writes the marker into `/run/watchtower/panic-flush`, a file that Turret creates empty at its start and keeps open: while there is something in it, a running Turret does not restore the table and logs once that enforcement is off. The next start of `serve` empties the file and enforces again, also if `/run` survived a reboot, as it can in a container: only a marker from the time between the creation of the process and now stays. A `panic-flush` while Turret is starting wins too: the start removes only a marker from before its process was created (the kernel records that time rounded down to 10 ms, so a marker from that moment stays), looks again once the firewall is set up, and then removes the table and goes on running with enforcement off. So that a script can start Turret at once after `panic-flush`, that command ends only 20 ms after it wrote the marker. This does not help a shell that runs `panic-flush` and then becomes `serve` itself, with `exec` or because `serve` is the last command of `sh -c` in some shells (zsh for example): its process was created before the marker was written, so enforcement stays off until the next start, and the log says so. If the marker cannot be written, or not within 2 seconds, `panic-flush` still deletes the table and says that a running Turret may restore it. If somebody removes or replaces the file while Turret runs, Turret can no longer tell whether `panic-flush` was used: a table that is there stays and goes on enforcing, one that disappears is not restored, and an error that asks for a restart is logged once a minute. A second name for the file, which others can give it where `fs.protected_hardlinks` is off, changes nothing: `panic-flush` writes into the same file. Bans are persisted in `<state_dir>/bans.json` and re-applied on start (it is authoritative after a restart), so the full procedure is: stop `wt-turret`, run `wt-turret panic-flush --clear-state` (which also renames `bans.json` to `bans.json.flushed-<unix>` for forensics and never overwrites an earlier copy), fix the cause, start again. Without `--clear-state` the bans, including the one that caused the lockout, return on the next start. `--clear-state` beside a running Turret does not last, because Turret writes `bans.json` again; `panic-flush` then prints a warning.
- **Forwarded traffic (containers) is covered too.** A second base chain, `forward` (hook forward, priority `-10`, policy accept), has the same allow, perm, ban and ratelim rules for all forwarded traffic, in both directions. Its Flood Guard rules, meters and drops alike, apply only to connections whose destination was translated (`ct status dnat`), which means connections to published container ports. What containers send out is not metered, so a container that opens many connections, such as a torrent client, is not cut off from the network. The drops also require `ct direction original`: they stop what a listed source sends to a published port, not what a listed container answers on its own. Traffic to Docker/Podman-published ports is DNAT-ed in prerouting and then forwarded, not delivered to `input`, so without this chain a banned address would still reach every containerised service. The `forward` chain is always installed; on a host without containers it matches nothing. It runs before the container runtime's own filter rules (priority 0), and the source address it sees is the real client address.
- Hosts whose kernel has no nf_tables support are out of scope for v1 (see §3.4.6).

#### 3.4.3 Flood Guard (`internal/turret/flood`)

The one automatic local response. It exists because waiting for Core during a flood is too slow. It is constrained so that it cannot become a general-purpose local decision-maker:

- **Kernel only, rate only.** It counts per-source rates in nftables meters. Turret's userspace never inspects packets and payload is never compared. Three meters, each per source address:
  - new TCP connections per second (`syn_rate`/`syn_burst`)
  - packets per second outside established connections (`pkt_rate`/`pkt_burst`). Packets of established and related connections are not counted: 5000 full-size packets per second is only about 60 Mbit/s, so a large download or a fast copy to a NAS would otherwise look like a flood
  - concurrent connections (`conn_limit`)
- **Containers: published ports only.** The Flood Guard meters and blocks forwarded traffic only if it belongs to a connection to a published port (§3.4.2). The meters and offenders sets are shared by both chains: a source listed for flooding the host is also blocked at published ports, while a container listed for that can still open connections to other machines and answer on its own published ports.
- **Allow set first.** Protected addresses (§3.4.1) are accepted before any meter, so self-preservation still holds.
- **Self-expiring.** A source over a threshold enters that meter's offenders set (`offsyn`, `offpkt`, `offconn`; IPv4 and IPv6) with timeout `block_for` (default 60 s). In `enforce` mode its packets are dropped. The `syn` and `pkt` meters keep running for a blocked source, and only exceeding a threshold refreshes the entry, so the block lasts while the flood lasts plus `block_for`. A wrongly blocked client that merely retries is released after `block_for`. Nothing is permanent and nothing is written to `bans.json`.
- **The connection meter does not count a listed source.** To count, the kernel walks the list of the source's connections for every new one. In `audit` nothing is dropped, so without this limit one source could make that list as long as the conntrack table and keep a CPU core busy. An `offconn` entry is therefore not refreshed: it ends `block_for` after it began, and the next new connection is counted again. In `enforce`, a source that is still over `conn_limit` is then listed again at once, and that connection is dropped too. In `audit`, the connections it opened while it was listed were let through and are not counted later either, unless conntrack still sees them as new. It is listed again only when the counted ones exceed `conn_limit`, so after the first entry it can hold more connections than that without being listed. A long connection flood is thus reported as a series of `offender_started` and `offender_ended` events, or as one long entry if a poll does not see the gap.
- **The connection meter has a total limit.** Many sources that each stay below `conn_limit` are never listed, so their list walks could together keep a CPU core busy; one host with an IPv6 `/64` has enough addresses for that. Each of the four connection rules (two chains, two address families) therefore counts at most 250 new connections per second, with a burst of 250, over all sources that are not listed. What is beyond that passes uncounted and is not counted later unless conntrack still sees it as new (a repeated SYN, or another packet of an unanswered UDP flow). During a flood of new connections this one meter can therefore miss sources that are over `conn_limit`; the SYN and packet meters have no such limit and keep working. In `enforce`, sources that those two meters block are dropped before the connection meter, so a blocked flooder does not use up the limit.
- **Bounded memory.** Every dynamic set holds at most 65535 addresses. When a set is full, further sources are not metered and their packets are accepted.
- **Modes:** `off` (meters not installed), `audit` (**default**: offenders are recorded and reported, nothing is dropped), `enforce`.
- **Reporting.** Turret polls the offenders sets every second. Listing very large sets takes long (about a second with 65,000 entries in the sets of two meters), so after a slow poll it waits ten times as long as that took, at most 30 s; a source whose entry appears and expires in between is not reported. It emits an `offender_started` event when a source appears and an `offender_ended` event when its entry expires. Both carry the source, the meter, the mode and the first and last time seen. Until Phase 3 these go to the log and a bounded `<state_dir>/flood-events.jsonl` (rotated to `flood-events.jsonl.1` at 10 MiB; if it cannot be opened, Turret logs an error, starts anyway and reports only to the log); from Phase 3 they are forwarded to Core as `detection_finding` events. Core may then decide a longer ban.
- **Policy, not judgement.** Thresholds and mode are configuration today. In Phase 3, Core pushes them as a signed policy. Defaults are deliberately high:

  | Setting | Default |
  |---|---|
  | `syn_rate` / `syn_burst` | 100 / 200 per second |
  | `pkt_rate` / `pkt_burst` | 5000 / 10000 per second |
  | `conn_limit` | 512 |
  | `block_for` | 60 s |

  These are high so that a busy NAT/CGNAT address serving many real users is not throttled in normal use.

#### 3.4.4 Process Termination

- `KILL_PROCESS` carries `pid`, expected `exe` path and expected `start_time` (field 22 of `/proc/<pid>/stat`). Turret verifies both on a `pidfd` immediately before `SIGKILL` and signals through it, so a PID that is reused in between is not hit. One case is left: the kernel counts `start_time` in steps of 10 ms, so a process with the same PID and the same executable that started in the same step as the one named cannot be told from it. PIDs come around that fast only if somebody with special rights forces it.
- PID 1, kernel threads and the running Turret itself are always immune. Kernel threads are recognized by a flag that the kernel sets (`PF_KTHREAD`), not by a missing executable: a process whose first thread has ended has none either.
- `wt-turret`, `wt-core`, `wt-sentry`, the `sshd` that listens (its parent is PID 1), `wg` and `wireguard-go` are immune under the conditions in §3.4.1. `wg-quick` is normally a shell script, so its process is the shell and is not recognized.
- If Turret cannot inspect a process or tell whether it is immune, it does not kill it and answers `FAILED` with the reason.
- **Looks into the cache:** to find the installed program, the marker file (§3.4.2) and a missing file of systemd-resolved (§3.4.1) without a call that can hang, Turret looks only in the kernel's cache of names. The kernel gives the same answer (`EAGAIN`) if it does not have a name and if somebody changed mounts at that moment, which any user can do all the time. So one such answer, or many, prove nothing. Turret mixes looks for the name at random with looks for the directory that it would be in, which take the kernel at least as long. The name counts as missing only when 64 looks for the directory have succeeded and none for the name has. If the name were there, the chance of that would be at most 2⁻⁶⁴. The proof holds only where the kernel answers `EAGAIN` for a name it has by nothing but chance. NFS, FUSE, virtiofs and other file systems ask the server again before they use a name, which such a look cannot do, so it answers `EAGAIN` every time while looks for the directory succeed. A missing name therefore counts only on ext2, ext3, ext4, XFS, btrfs, F2FS, tmpfs, ramfs and squashfs. overlayfs is not one of them, because it asks again if a file system below it does. Elsewhere, and after 5000 looks without a result, about 20 ms, it is unknown: the marker file counts as still in place, and the resolvers stay as they were or count as not answered. For an installed program Turret then asks the file system, on a thread of its own, and waits at most 2 seconds; without an answer the process is not killed. It also does so if the process runs a file whose path was removed: the kernel keeps only the old name in its cache, so if the file has got its path back by another hard link, that the cache does not have the name proves nothing.
- **Time limit of a kill:** a process that has not got its signal after 30 seconds is not killed any more, and the answer is `FAILED`. This is enough to hash 512 MiB from an SD card that reads 40 MB/s (about 14 seconds), also for two such files at once. The limit also holds when a system call hangs, which an attacker may bring about. The call then stays in the background.
- **Number of kills:** at most 2 `KILL_TEMP_MALWARE` and 2 `KILL_PROCESS` run at once, those that hang included. Neither can take the places of the other, so commands from Core cannot keep an administrator from killing. A further one is answered at once with `FAILED` and "busy". It has done nothing and has not used its `command_id`, so the same signed command can be sent again. A command that was already processed is answered with `REFUSED_REPLAY`, busy or not. Turret takes 16 connections, more than all commands that can wait for a kill, and no command for the firewall waits for a lock that a kill holds. Commands on one connection are answered one after the other, so a client that sends a ban behind a kill on the same connection waits for the kill.
- `KILL_TEMP_MALWARE` additionally sets the binary to `0600` (no execute) for forensics; it is not deleted. It does so only if the file has a single hard link and its path was still there just before the signal. Where `fs.protected_hardlinks` is off, users can link a system program into `/tmp`, and the mode belongs to the file, not to the link. In that case the process is killed, the mode stays, and the answer says why.
- **`APPLIED` means that the process got `SIGKILL`**, after which it runs none of its code, whatever happens to the mode of the file. An attacker can make the `chmod` hang by keeping the inode of the file locked. Turret waits for it for at most 2 seconds, and then the answer says that the mode may still change: the `chmod` stays in the kernel and takes effect when the lock is released, or never if Turret ends before that and the kernel is Linux 6.16 or newer, where `SIGKILL` ends the wait. While 4 of them hang, no other is tried. Then, and when the `chmod` fails, the answer says that the mode was not changed. The answers are logged as well.

#### 3.4.5 Isolation (`ISOLATE_HOST`, `ISOLATE_CONTAINER`)

Adds an `isolate` chain to the same table: drop all input/output except the self-preservation set, the tunnel interface (if used) and the Core endpoint. Isolation persists across Turret restarts (state file) until `RELEASE_HOST`, which also requires the admin key. Because isolation is the most outage-prone action, it is admin-signed only and has its own network-namespace CI test.

**`ISOLATE_CONTAINER`** is a requirement for v0.8.0. Its target is the full container ID, because a name can be given to another container later. Turret resolves the ID itself and does not trust the name that Sentry reports. The reverse action, the time limit and which key may sign it are decided in the v0.8 design. From v0.6.0 on, events from the journald log driver and findings about a process carry the ID (§3.3.1). Events from a shared log folder may carry only the configured name, so they cannot be used as a target directly; how Turret or Core gets from such a name to an ID is decided in the v0.8 design.

---

#### 3.4.6 Capabilities and Degraded Modes

Turret checks what it can actually do itself, at startup and on demand. It does not rely on Sentry for this: Sentry is unprivileged and cannot measure it, and Sentry is not trusted.

| Check | How | If it fails |
|---|---|---|
| nf_tables usable, with permission | create a probe table without hooks, then delete it; each step must be accepted by the kernel | **observe-only**: no table is installed; every network action returns `FAILED "enforcement unavailable: <reason>"` |
| Flood Guard expressions (dynamic set, `limit`, `ct state`, `ct status`, `ct direction`, `ct count`) | install the probe table with one rule of each kind | Flood Guard forced to `off`, with the reason; the per-source rate limit rules are not installed and `RATE_LIMIT` returns `FAILED "rate limiting unavailable: <reason>"`; bans still work, and stored rate limits are kept for a later start |
| `pidfd_open` / `pidfd_send_signal` (Linux ≥ 5.3) | `pidfd_open(getpid())` | `KILL_PROCESS` / `KILL_TEMP_MALWARE` return `REFUSED_SAFETY "unsupported on this kernel"`. There is no fallback to `kill(2)`, because that would reintroduce PID reuse. |
| A descriptor table of its own for a thread (`thread_isolation`) | `unshare(CLONE_FILES)` on a thread made for the check | Kills work without it. But if a call hangs in the kernel (§9) when Turret ends, what is left of the process keeps the lock and the socket, and no new Turret can start until the call returns. The default seccomp profile of Docker does not allow `unshare` without `CAP_SYS_ADMIN`. |
| An instance of procfs of its own (`private_procfs`) | mount one without a place in the file system; it must not share the directories of `/proc`, as it does before Linux 5.8 | Turret uses `/proc`. Everything works, but every user can lock directories there, and then kills hang until their time limit and a start can fail (§9). |
| The rights to kill processes of other users (`kill_rights`) | read the effective capabilities of Turret | `doctor` names each missing one with its effect. Without `CAP_KILL` or `CAP_SYS_PTRACE` such kills fail; without `CAP_DAC_READ_SEARCH` (or `CAP_DAC_OVERRIDE`) malware that others cannot read is not killed; without `CAP_FOWNER` the file of killed malware stays executable. Bans are not affected. |

`KILL_TEMP_MALWARE` opens the executable with `openat2` (Linux ≥ 5.6). Without it, Turret opens the path one component at a time with `O_NOFOLLOW` and compares the mount number after each step, which is as strict. Before Linux 5.12 it cannot restrict itself to the cache of names, so such a kill can hang (§9). So this is not a degraded mode, and `doctor` has no check for it.

The result is logged at startup and printed by `wt-turret doctor`, which runs every check and exits `0` (full), `1` (degraded) or `2` (cannot run). It also checks the default state directory, and only that one: a directory that `serve` would refuse (§3.4) is a `✖` line and makes the exit code at least `1`. If the checks do not end within 10 seconds, `doctor` says so and exits with `2`, and `serve` ends with an error instead of going on in observe-only mode: no answer does not mean that the kernel cannot enforce. With `--socket PATH` (for another `socket_path`) `doctor` says if no Turret listens there (`! no wt-turret listens on PATH`, which does not change the exit code). If a Turret listens on the default socket, or on the one given, while its table is missing or the `panic-flush` marker exists, `doctor` says so in an extra line (`!`), which does not change the exit code. If it cannot read the table or the marker, that is a `✖` line with the reason, and the exit code is at least `1`. From Phase 3 it is also reported to Core with the heartbeat. Turret never fails silently into a weaker mode: every degraded capability is named.

**Platform expectations for Turret** (kernel features, not distributions):
- **Full support:** Linux ≥ 5.3 with nf_tables; before 5.8 `doctor` reports `private_procfs` as missing, and before 5.12 local users can block some actions (§9). That covers Debian 11+, Ubuntu 20.04+, RHEL/Rocky 9, current Fedora and Arch.
- **Bans only, no kill:** Linux 4.18–5.2 (Debian 10, RHEL/Rocky 8).
- **Observe-only:** containers without `CAP_NET_ADMIN` in their own network namespace. Turret cannot enforce there; Sentry still works. This depends on the container's configuration, not on its type: an unprivileged LXC container normally has that capability in a network namespace of its own, and Turret works there, with the lower ban limit of §3.4.2. `wt-turret doctor`, run inside the container, tells.

The binary is static (`CGO_ENABLED=0`) and needs no `nft` userland tool, so the C library and the firewall front-end in use (iptables, nft, firewalld, ufw) do not matter.

### 3.5 `wt-cli`

Single binary for operators: PKI initialization, setup wizard, enrollment tokens, fleet/event/incident queries, approvals (signs with the Administrator Approval Key locally), audit-chain verification, rule testing (`wt-cli rules test`).

---

### 3.6 Web Console (Visual Cortex)

**Package:** `internal/core/console` (Go API + static asset server), frontend source in `web/`. It is served by `wt-core`; there is no separate binary.
**Purpose:** the day-to-day operator interface, and the face of the project. Screenshots and the demo GIF in the README come from it. It sits on the same API as `wt-cli`, so anything the console does can also be done from the CLI.

#### 3.6.1 Screens

| Screen | Content |
|---|---|
| **Overview** | Fleet health (alive/stale/dead), open incidents by tier, bans in the last 24 h (local vs fleet-wide), live attack feed, world map of attack sources, top attacked services |
| **Incidents** | Filterable list; detail view with event timeline, entity graph (IP → host → user → process → file), score breakdown, matched rules with ATT&CK tags, AI narrative (if enabled), response actions taken |
| **Fleet** | "Add host" button that prints the one-line install command; agents with status, version, collector tier (A/B/C), rule and IOC bundle versions, last heartbeat; per-agent event volume sparkline |
| **Devices** | Agentless devices with vendor, addresses, first/last seen, approval state, recent DNS activity and current restrictions; per-device monitoring switch (§3.7) |
| **Response** | Active bans fleet-wide with TTL countdown and offense ladder, isolated hosts, unban/release (release needs approval), the audit-mode summary with the switch to `enforce` (§3.1.3) |
| **Approvals** | Pending T3 actions showing the **decoded command payload** next to the narrative; approve/reject with a passkey |
| **Detections** | Loaded rules, hit counts, false-positive markings, rules inactive because of collector tier |
| **Audit** | Audit log with chain-verification status and the latest anchored head hash |

#### 3.6.2 Technology

- **Frontend:** Svelte 5 + TypeScript + Vite, built as a static SPA. Charts use uPlot (small, fast time series). The world map is a bundled SVG/TopoJSON, with no tile servers and no external requests.
- **Embedding:** the built assets are embedded into `wt-core` with `go:embed`. Node.js is needed **only to build the UI** (in CI and release), like `clang` for eBPF. A `go build` without built assets embeds a placeholder page saying "console not built, run `make ui`", so the pure-Go build keeps working.
- **API:** Connect RPC (`connectrpc.com/connect`, pure Go). The same `.proto` service definitions serve gRPC to `wt-cli` and HTTP/JSON to the browser, so there is one API surface, not two. The live feed uses Connect server streaming.
- **GeoIP (optional):** DB-IP Lite country database (CC BY 4.0), downloaded by the installer. Without it the map is hidden; nothing breaks.

#### 3.6.3 Security

The console renders attacker-controlled strings (log excerpts, user agents, URLs, command lines), so it is an XSS target by design.

- **Exposure:** listens on the addresses chosen at setup: LAN, Tailscale or WireGuard. Wildcard and publicly routable addresses are refused unless the operator sets `allow_public_listen: true`.
- **Name and certificate:** the console is opened by name, not by IP address, because WebAuthn does not accept an IP address and browsers require a trusted certificate:

  | Setup | Certificate | Login | Approving T3 actions |
  |---|---|---|---|
  | Tailscale with HTTPS enabled | `*.ts.net` certificate | Passkey | Passkey or `wt-cli` |
  | Own domain | Let's Encrypt, DNS-01 challenge (nothing is exposed) | Passkey | Passkey or `wt-cli` |
  | Neither | Core CA (browser warning unless the CA is installed) | Password (Argon2id) + TOTP, rate-limited | **`wt-cli` only** |

  Certificates from public CAs appear in public certificate transparency logs, so the chosen host name becomes public; setup says this.
- **Sessions** are 8 h, `HttpOnly; Secure; SameSite=Strict` cookies. State-changing requests also require a custom header (CSRF).
- **Roles:** `viewer` (read-only) and `approver`. Approving a T3 action needs a **fresh passkey signature over that action's payload** (§5.3); a logged-in session alone can never approve, whichever login method was used.
- **Output encoding:** all telemetry is rendered as text. Svelte's `{@html}` is banned by a lint rule in CI. URLs from telemetry are never rendered as clickable links.
- **CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`. No inline scripts, no third-party origins.

#### 3.6.4 Demo Stack

`deployments/demo/` is a docker-compose stack: Core, PostgreSQL, three Sentry+Turret agents and an **attack simulator** container. The simulator replays SSH brute force, web scanning, an exploit followed by a payload download into `/tmp`, and a C2 beacon to a test IOC. It serves three purposes:
1. the Phase 3 end-to-end test environment,
2. realistic data for UI development and the Phase 5 UI tests,
3. README screenshots and the demo GIF (`make demo`).

The IoT part of the simulator (a fake device, a DNS resolver with an AdGuard Home API) is added in Phase 6.

#### 3.6.5 Grafana

Grafana is **optional**. It is for ad-hoc metric exploration through the read-only `wt_grafana` role. Provisioned dashboards may be shipped later, but nothing in WatchTower depends on Grafana.

---

### 3.7 Agentless Devices (Peripheral Vision)

**Packages:** `internal/sentry/netsensor` (discovery), `internal/core/devices` (inventory, integrations, response).

#### 3.7.1 Network Sensor

An optional role of `wt-sentry`, off by default, that runs on one host per network segment.

- **Approved subnets only.** It works on subnets the operator confirmed at setup, up to 1024 addresses per sensor. It never scans anything else.
- **Discovery:** it sends light, rate-limited UDP probes so that the kernel resolves neighbours, then reads the neighbour table. It also listens to mDNS and SSDP announcements. No port scan, no packet capture, and no extra capabilities.
- **Limits:** it sees one layer-2 segment, so every VLAN needs its own sensor. It does not see traffic between two other devices.
- **Router logs:** the role can receive syslog (DHCP leases, firewall logs) from an allow-list of source addresses.

#### 3.7.2 Data Sources

| Source | Provides | Notes |
|---|---|---|
| Network sensor | Devices, addresses, vendor, mDNS name | §3.7.1 |
| Pi-hole / AdGuard Home | DNS queries per device | Read by Core through the API |
| Router syslog | DHCP leases, firewall events | Generic parser first; formats added as needed |
| Home Assistant | Device list, failed logins | **Dedicated non-admin user.** An HA token carries all rights of its user, so an administrator token would hand the house to anyone who compromises Core. Setup refuses an administrator token. Phase 6 must confirm that a non-admin user can read both; failed logins otherwise come from the HA log. |
| openHAB, Homebridge and others | Generic log events | Through syslog in v1 |
| Agents | Connections from a device to a protected host | Already collected |

#### 3.7.3 Device Identity and Detection

- A device is identified by MAC address when a sensor sees it, and by DHCP host name and address otherwise. A device can have several IPv4 and IPv6 addresses. Randomised MAC addresses can make one phone look like several devices; the operator can merge them.
- For the first 24 hours the sensor only builds the inventory. After that, an unknown device raises a `new_device` detection until the operator approves it.
- Initial rules: new device, a device that connects to SSH or many ports on protected hosts, bursts of blocked or failing DNS queries, and failed logins to Home Assistant or a protected host from a device.

#### 3.7.4 Device Response

Device response is permitted from tier T2, has a TTL like every automated action, and follows `enforcement_mode`: in `audit` it is only recorded. `device_response` selects the behaviour:

| Setting | Behaviour |
|---|---|
| `dns_then_hosts` (**default**) | Step 1, then step 2 if needed |
| `dns_only` | Step 1 only |
| `off` | Detect and notify only |

1. **DNS block.** Core adds a rule for that client in Pi-hole or AdGuard Home that blocks its queries, except for names the operator allowed.
2. **No access to protected hosts.** Core sends a signed `BAN_TEMP` for the device's known addresses to every agent in `enforce` mode, and repeats it if the device gets a new address.

Step 2 follows when no DNS integration is configured, when the integration fails, or when the device causes another detection 5 minutes or more after step 1. DNS comes first because step 2 is more disruptive: a camera, for example, loses its recorder and Home Assistant.

**Never a target:** the gateway, DNS resolvers, the Home Assistant host, hosts with an agent, and administrator devices.

**What this does not stop:** a device that uses hard-coded addresses or its own DNS (including DNS over HTTPS) can still reach the internet, and it can still reach other devices without an agent. The console shows this next to the action. Router integrations (OPNsense, OpenWrt) close this gap after v1.

#### 3.7.5 Privacy

DNS queries show what the people in a home do.

- Raw DNS events are kept for **7 days** by default; detections follow the normal retention.
- Monitoring can be switched off per device. Core then discards that device's DNS events on receipt.
- Nothing is sent outside. If the optional AI analyst uses a remote model, DNS names are excluded unless the operator allows them.

---

## 4. Data Model, Detection & Storage

### 4.1 WatchTower Event Schema (WES)

OCSF-inspired: class names and core field names follow OCSF where practical, without claiming full OCSF compliance. Defined in `proto/watchtower/synapse/v1/event.proto` (generated into `pkg/synapse/v1`).

| WES class | OCSF analogue (class_uid) | Produced by |
|---|---|---|
| `authentication` | Authentication (3002) | LogWatcher (sshd, sudo, su, login, systemd-logind) |
| `http_activity` | HTTP Activity (4002) | LogWatcher (nginx, Apache, Caddy; hosts and containers) |
| `process_activity` | Process Activity (1007) | Process collectors (Tier A/B/C) |
| `network_activity` | Network Activity (4001) | Tier A connect events, `/proc/net/tcp` |
| `file_activity` | File System Activity (1001) | FIM |
| `metric_sample` | (WatchTower-specific) | Metrics collector |
| `host_inventory` | (WatchTower-specific) | Host inventory (§3.3.4) |
| `agent_health` | (WatchTower-specific) | Sentry: gaps and source errors |
| `dns_activity` | DNS Activity (4003) | Pi-hole / AdGuard Home integration |
| `device_inventory` | Device Inventory Info (5001) | Network sensor, DHCP logs, Home Assistant |
| `detection_finding` | Detection Finding (2004) | Rule engines (agent and core) |

Common envelope and entities:

```protobuf
message Event {
  string   event_id   = 1;   // UUIDv7, generated on the agent
  google.protobuf.Timestamp time = 2;
  string   agent_id   = 3;
  EventClass class    = 4;
  Severity severity   = 5;   // INFO, LOW, MEDIUM, HIGH, CRITICAL
  Endpoint src        = 6;   // ip, port
  Endpoint dst        = 7;
  User     user       = 8;   // name, uid (only if it is known: 0 is root)
  Process  process    = 9;   // pid, ppid, exe, cmdline (truncated), uid, start_time, parent_exe
  File     file       = 10;  // path, sha256, owner, mode, package_status
  Http     http       = 11;  // method, path (without the query, which is never sent), status, user_agent (truncated)
  Auth     auth       = 12;  // outcome, method, service
  map<string, string> attrs = 13;  // bounded: ≤ 16 keys, ≤ 64 bytes per key, ≤ 256 bytes per value
  string   raw_excerpt = 14; // sanitized, ≤ 512 bytes, optional
  Endpoint via        = 15;  // trusted proxy the client came through (§3.3.7)
  Device   device     = 16;  // agentless device (§3.7): id, mac, vendor, name, addresses
  Container     container = 17;  // id, name, image, main_process (§3.3.1)
  HostInventory host      = 18;  // OS, listeners, services, containers; ≤ 1000 entries per list
  Health        health    = 19;  // source, reason, time range, number and class of lost entries
}
```

`via`, `device`, the two device-related classes (`dns_activity`, `device_inventory`), `host_inventory`, `agent_health`, `Container` and `package_status = UNKNOWN` are added in Phase 2, before events are stored in volume, even though some of their producers arrive later. The additions to messages are backward compatible. `StreamEvents` became bidirectional, so that Core can acknowledge while the stream is open; no release had used it. The heartbeat carries the state of each source. `ReportGaps` is new too, because the sequence numbers belong to the spool and a gap has none (§3.3.6).

### 4.2 Detection-as-Code

- Rules live in `rules/` in the repository, one YAML file per rule, using the **Sigma** format (detection blocks) plus **Sigma correlation rules** (`event_count`, `value_count`, `temporal`, `temporal_ordered`) for thresholds and sequences.
- WatchTower supports a documented subset of Sigma modifiers (`contains`, `startswith`, `endswith`, `re`, `cidr`, `all`). Unsupported features, unknown keys, unused selections and values that no event can have fail the rule at load time, never silently. `rules/README.md` describes the subset.
- Field names in rules map to WES fields through a single mapping file (`rules/wes-mapping.yaml`). `http.query` is the exception: it exists only inside Sentry, where rules match it in memory; it is not part of an event and is never sent. Sentry decodes it once for the rules, in one place: a plus is a space, `%XX` is a byte, and other control characters than a line break are replaced. The path is decoded once too.
- Each rule carries WatchTower extensions under `custom`: `scope: agent | core`, `requires: [process_exec]`, `generate: true`, optional `response: {action: BAN_TEMP, ttl: 900s}`. This is only a *recommendation* carried in the detection; Core's policy engine decides whether, and how, to act.
- **Every rule ships with test events**: positive samples that must match and negative samples (the false-positive regression corpus) that must not. `make test-rules` runs them in CI.
- Core distributes agent rule bundles signed with the Core Automation Key (after v1.0); in v1, agent rules are embedded in the Sentry binary.

Example (agent-side, with correlation):

```yaml
title: SSH authentication failure
id: 8f0c6c1e-1f6b-4c3e-9a3e-0b5f8e6b2a11
logsource: { product: linux, service: sshd }
detection:
  sel: { class: authentication, auth.service: sshd, auth.outcome: failure }
  condition: sel
level: low
---
title: SSH brute force
id: 3a2d7e5b-8a8b-4b0e-9a77-6d4f5e1c9b02
correlation:
  type: event_count
  rules: [8f0c6c1e-1f6b-4c3e-9a3e-0b5f8e6b2a11]
  group-by: [src.ip]
  timespan: 60s
  condition: { gte: 5 }
level: medium
custom:
  scope: agent
  response: { action: BAN_TEMP, ttl: 900s }
```

### 4.3 PostgreSQL / TimescaleDB Schema (`deployments/sql/`)

Migrations are applied by role `wt_owner` (owns all objects). The runtime role `wt_core` gets only the privileges listed. Optional Grafana uses read-only `wt_grafana`.

```sql
CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Roles (created by the installer; passwords set out of band)
-- CREATE ROLE wt_owner  LOGIN;      -- no password; see note below
-- CREATE ROLE wt_core   LOGIN;
-- CREATE ROLE wt_grafana LOGIN;
--
-- wt_owner needs LOGIN because TimescaleDB policy jobs (compression, retention)
-- run as the table owner. It has no password, so pg_hba.conf must not allow any
-- passwordless method (trust, peer, ident, cert) for it. Add explicit
-- first-match lines:
--   host  all  wt_owner  0.0.0.0/0  reject
--   host  all  wt_owner  ::/0       reject
--   local all  wt_owner             reject
-- Background workers do not go through pg_hba, so policy jobs keep working.
-- Migrations reach it via SET ROLE from an administrative connection, never by
-- logging in as wt_owner. bootstrap.sql also revokes CREATE on schema public
-- from PUBLIC (PostgreSQL <= 14 default) so other roles cannot plant objects
-- that migrations would resolve and run as wt_owner.

-- 1. AGENTS
CREATE TYPE agent_status AS ENUM ('PENDING', 'ALIVE', 'STALE', 'DEAD', 'ISOLATED', 'REVOKED');

CREATE TABLE agents (
    id              TEXT PRIMARY KEY,                -- e.g. UUIDv7
    hostname        TEXT NOT NULL,
    ip_address      INET,
    version         TEXT NOT NULL,
    collector_tier  CHAR(1) NOT NULL DEFAULT 'C',    -- 'A' | 'B' | 'C'
    rule_version    BIGINT NOT NULL DEFAULT 0,
    ioc_version     BIGINT NOT NULL DEFAULT 0,
    status          agent_status NOT NULL DEFAULT 'PENDING',
    last_seen       TIMESTAMPTZ,
    registered_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. ENROLLMENT TOKENS (only hashes stored)
CREATE TABLE enrollment_tokens (
    token_sha256    BYTEA PRIMARY KEY,
    name            TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    used_by_agent   TEXT REFERENCES agents(id)
);

-- 3. CERTIFICATES (public material only; private keys never leave the agent)
CREATE TABLE certificates (
    serial_number      TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    cert_pem           TEXT NOT NULL,
    fingerprint_sha256 BYTEA NOT NULL,
    issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    revocation_reason  TEXT
);
CREATE INDEX idx_certs_agent ON certificates(agent_id);   -- multiple certs per agent across renewals

-- 4. EVENTS (hypertable, WES flattened)
CREATE TABLE events (
    time          TIMESTAMPTZ NOT NULL,
    event_id      UUID NOT NULL,
    agent_id      TEXT NOT NULL,
    class         TEXT NOT NULL,
    severity      SMALLINT NOT NULL,
    src_ip        INET,
    dst_ip        INET,
    dst_port      INTEGER,
    user_name     TEXT,
    process_pid   INTEGER,
    process_exe   TEXT,
    process_cmdline TEXT,
    file_path     TEXT,
    file_sha256   BYTEA,
    attrs         JSONB,
    raw_excerpt   TEXT,
    PRIMARY KEY (time, event_id)
);
SELECT create_hypertable('events', 'time', chunk_time_interval => INTERVAL '1 day');
ALTER TABLE events SET (timescaledb.compress, timescaledb.compress_segmentby = 'agent_id');
SELECT add_compression_policy('events', INTERVAL '7 days');
SELECT add_retention_policy('events', INTERVAL '90 days');
CREATE INDEX idx_events_agent_time ON events(agent_id, time DESC);
CREATE INDEX idx_events_src_time   ON events(src_ip, time DESC) WHERE src_ip IS NOT NULL;

-- 5. DETECTIONS (rule hits; kept longer than raw events)
CREATE TABLE detections (
    time          TIMESTAMPTZ NOT NULL,
    detection_id  UUID NOT NULL,
    agent_id      TEXT,                              -- NULL for fleet-level detections
    rule_id       UUID NOT NULL,
    rule_title    TEXT NOT NULL,
    level         SMALLINT NOT NULL,
    entity_keys   TEXT[] NOT NULL,                   -- e.g. {'ip:45.1.2.3','user:web-1/www-data'}
    event_ids     UUID[] NOT NULL,
    incident_id   UUID,
    PRIMARY KEY (time, detection_id)
);
SELECT create_hypertable('detections', 'time');
SELECT add_retention_policy('detections', INTERVAL '365 days');

-- 6. INCIDENTS
CREATE TABLE incidents (
    id             UUID PRIMARY KEY,
    opened_at      TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL,
    closed_at      TIMESTAMPTZ,
    score          NUMERIC(8,2) NOT NULL,
    tier           SMALLINT NOT NULL,                -- 0..3
    score_breakdown JSONB NOT NULL,
    entity_keys    TEXT[] NOT NULL,
    agent_ids      TEXT[] NOT NULL,
    ai_assessment  JSONB,
    status         TEXT NOT NULL DEFAULT 'OPEN'      -- OPEN, CONTAINED, CLOSED, FALSE_POSITIVE
);

-- 7. RESPONSE ACTIONS (every action, automated or approved)
CREATE TABLE response_actions (
    command_id     UUID PRIMARY KEY,
    incident_id    UUID REFERENCES incidents(id),
    agent_id       TEXT NOT NULL REFERENCES agents(id),
    action         TEXT NOT NULL,
    target         TEXT NOT NULL,
    ttl_seconds    INTEGER,
    origin         TEXT NOT NULL,                    -- AUTOMATION, ADMIN
    signer_key_id  TEXT,
    issued_at      TIMESTAMPTZ NOT NULL,
    acked_at       TIMESTAMPTZ,
    result         TEXT                              -- APPLIED, AUDIT, NOT_ENFORCEABLE, REFUSED_SAFETY, REFUSED_SIGNATURE, FAILED
);

-- 8. PENDING APPROVALS (destructive actions)
CREATE TABLE pending_approvals (
    id             UUID PRIMARY KEY,
    incident_id    UUID NOT NULL REFERENCES incidents(id),
    agent_id       TEXT NOT NULL REFERENCES agents(id),
    action         TEXT NOT NULL,                    -- KILL_PROCESS, ISOLATE_HOST, RELEASE_HOST, BAN_PERM
    target         TEXT NOT NULL,
    target_exec    TEXT,
    target_start_time BIGINT,
    command_payload BYTEA NOT NULL,                  -- exact bytes the admin will sign
    status         TEXT NOT NULL DEFAULT 'PENDING',  -- PENDING, APPROVED, REJECTED, EXPIRED
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    decided_by_key TEXT,
    decided_at     TIMESTAMPTZ
);

-- 9. ADMIN APPROVAL KEYS (public keys only)
CREATE TABLE admin_keys (
    key_id         TEXT PRIMARY KEY,                 -- SHA-256 of the public key, hex
    owner          TEXT NOT NULL,
    algorithm      TEXT NOT NULL,                    -- 'ed25519' | 'webauthn-es256'
    public_key     BYTEA NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at     TIMESTAMPTZ
);

-- 10. BASELINES (Hippocampus)
CREATE TABLE baselines (
    agent_id       TEXT NOT NULL,
    metric_name    TEXT NOT NULL,
    bucket         TEXT NOT NULL,                    -- 'dow:hour:1:14' or 'hour:14'
    median_value   DOUBLE PRECISION NOT NULL,
    mad_value      DOUBLE PRECISION NOT NULL,
    sample_count   INTEGER NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, metric_name, bucket)
);

-- 11. FLEET IP REPUTATION
CREATE TABLE ip_reputation (
    ip             INET PRIMARY KEY,
    offense_count  INTEGER NOT NULL DEFAULT 0,
    agents_seen    TEXT[] NOT NULL DEFAULT '{}',
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    current_ban_until TIMESTAMPTZ
);

-- 12. CTI INDICATORS (Midbrain)
CREATE TABLE ioc_indicators (
    id             BIGSERIAL PRIMARY KEY,
    indicator_type TEXT NOT NULL,                    -- SHA256, IPV4, IPV6, CIDR
    value          TEXT NOT NULL,
    threat_family  TEXT,
    source_feed    TEXT NOT NULL,
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    UNIQUE (indicator_type, value)
);

-- 13. CORRELATION STATE SNAPSHOTS
CREATE TABLE correlation_state (
    entity_key     TEXT PRIMARY KEY,
    state          JSONB NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL
);

-- 14. AUDIT LOG (append-only, hash-chained)
CREATE TABLE audit_logs (
    id             BIGSERIAL PRIMARY KEY,
    time           TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor          TEXT NOT NULL,                    -- 'core', 'admin:<key_id>', 'agent:<id>'
    action_type    TEXT NOT NULL,
    target         TEXT,
    detail         JSONB,
    prev_hash      BYTEA NOT NULL,
    entry_hash     BYTEA NOT NULL                    -- SHA-256(prev_hash || canonical(entry))
);

-- Privileges: everything is owned by wt_owner, so these grants actually bind.
GRANT SELECT, INSERT, UPDATE ON agents, enrollment_tokens, certificates, incidents,
      response_actions, pending_approvals, baselines, ip_reputation, ioc_indicators,
      correlation_state TO wt_core;
GRANT SELECT, INSERT ON events, detections TO wt_core;
GRANT SELECT ON admin_keys TO wt_core;                -- admin keys are added via wt_owner only
GRANT SELECT, INSERT ON audit_logs TO wt_core;        -- no UPDATE/DELETE/TRUNCATE
GRANT USAGE ON SEQUENCE audit_logs_id_seq, ioc_indicators_id_seq TO wt_core;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO wt_grafana;
```

**Schema additions in v3.4** (each arrives as a migration in the phase that needs it):

| Object | Purpose | Phase |
|---|---|---|
| `agent_groups`, `agents.group_id`, enforcement overrides | Per-group and per-agent mode (§3.1.3) | 3 |
| `trusted_proxies` | Proxies per agent or group (§3.3.7) | 3 |
| `devices`, `device_addresses` | Device inventory and address history (§3.7.3) | 6 |
| `dns_events` hypertable | Raw DNS queries with their own 7-day retention (§3.7.5) | 6 |
| `integrations` | Pi-hole, AdGuard Home and Home Assistant endpoints; credentials are stored in files, not in the database | 6 |
| `response_actions.device_id`, nullable `agent_id` | Actions that Core performs through an integration, without an agent | 6 |

**Audit anchoring.** A hash chain inside the same database only detects tampering if its head is stored elsewhere. Core publishes the current head hash daily (and on every destructive action) to the admin's ntfy topic, and `wt-cli audit verify --anchor <hash>` re-walks the chain. This detects tampering by anyone who can write to PostgreSQL, including a compromised `wt_owner`, as long as the admin keeps the notifications.

**Retention defaults:** raw events 90 days (compressed after 7; setup proposes a shorter period on small disks), raw DNS events 7 days, detections 365 days, incidents/actions/audit indefinitely. Optional IP masking for exports and AI calls (`/24` for IPv4, `/48` for IPv6).

---

## 5. Security, PKI & Trust Boundaries

### 5.1 Keys and Where They Live

| Key | Location | Signs | Compromise impact |
|---|---|---|---|
| Enrollment CA | Core, `/etc/watchtower/pki/ca.key` (`0600 wt-core`) | Agent and admin client certificates | Attacker can enroll rogue agents (inject fake telemetry) |
| Core Automation Key (Ed25519) | Core, `/etc/watchtower/pki/automation.key` | T1/T2 commands, IOC bundles, rule bundles | Attacker can issue bans (≤ 7 d) on any agent, lift temporary bans, and kill programs that run from `/tmp`, `/var/tmp` or `/dev/shm`, because this key also signs the IOC bundle that `KILL_TEMP_MALWARE` is checked against; **cannot** kill other processes, isolate hosts or ban permanently; self-preservation still applies |
| Administrator Approval Key(s) | Admin workstation (`~/.config/watchtower/admin.key`, passphrase-encrypted) or a passkey (Web Console, Phase 5) | T3 commands, `RELEASE_HOST`, `UNBAN` of permanent bans | Full response authority — protect accordingly |
| Agent key | Agent, `/var/lib/watchtower-sentry/identity/agent.key` (`0600 watchtower`). Sentry creates it, so it is not in `/etc/watchtower/`, where Sentry must not be able to write next to Turret's keys | mTLS client auth | Impersonate that one agent |

Turret holds only public keys: `/etc/watchtower/automation.pub` and `/etc/watchtower/admin_keys.d/*.pub`, written by the installer (root-owned, `0644`). Whoever can change one can sign commands. So Turret does not start if a key, its directory or `admin_keys.d` does not belong to root or can be written by others (group included), and names the file and the command that corrects it. It checks the file that a symbolic link leads to, but not the directory of that file. Adding an admin key to a host is a root operation on that host, not something Core can push.

### 5.2 Signed Commands (`proto/watchtower/synapse/v1/command.proto`)

```protobuf
message CommandPayload {
  string command_id  = 1;  // UUIDv7
  string agent_id    = 2;  // must equal the local agent ID
  int64  issued_at   = 3;  // unix seconds
  int64  expires_at  = 4;  // ≤ issued_at + 120 s (automation), ≤ + 1 h (admin approval window)
  Action action      = 5;
  string target      = 6;  // ip, cidr, "pid:<n>"
  string target_exec = 7;
  int64  target_start_time = 8;
  int64  ttl_seconds = 9;
}

message SignedCommand {
  bytes  payload   = 1;  // serialized CommandPayload — the signature covers these exact bytes
  bytes  signature = 2;
  string key_id    = 3;
  SignatureScheme scheme = 4;  // SIGNATURE_SCHEME_ED25519 | SIGNATURE_SCHEME_WEBAUTHN_ES256
  WebAuthnAssertion webauthn = 5;  // set only for SIGNATURE_SCHEME_WEBAUTHN_ES256
}

message WebAuthnAssertion {
  bytes authenticator_data = 1;
  bytes client_data_json   = 2;
}
```

Turret verification order: (1) `key_id` known and allowed for this action (§3.4.1 table); (2) signature over `payload` bytes; (3) parse payload; (4) `agent_id` matches; (5) `now` within `[issued_at − 30 s, expires_at]`; (6) `command_id` not in the seen-ID cache (kept until `expires_at`, persisted across restarts); (7) Safety Layer. Every refusal is reported back to Core and audited.

The checks of the Safety Layer run before the replay record is written, except those that look at the target process. So a command they refuse does not burn its `command_id` and may be retried within its lifetime. This is intentional: a refusal has no side effect. The checks of the process (immunity, identity, path, hash; §3.4.1, §3.4.4) run after that record. A kill that they refuse has used its `command_id`, although the answer is `REFUSED_SAFETY` too: another attempt needs a new command. A kill that is `FAILED` because Turret is busy with others has not used it.

A `command_id` or `target` longer than 64 bytes is refused (`REFUSED_SIGNATURE`) before anything of the command is recorded, and the log says only why, without the ID or the target: every ID is written to the disk again with each later command until it expires.

Because Sentry only forwards `SignedCommand` bytes, a compromised Sentry can drop or delay commands but cannot alter or forge them.

#### 5.2.1 Replay cache

`replay.Cache.Record` is atomic: the duplicate check, the insert and the atomic file write happen under one lock, and `Record` returns only after the cache is persisted. If persisting fails the cache is rolled back and the command is refused, so a restart can never forget an ID that was accepted. Entries are kept until the command's `expires_at`. A command can wait after its time was checked, so `Record` checks `expires_at` again and refuses an expired one (`REFUSED_SIGNATURE`): otherwise a copy of an applied command could run once its ID is forgotten.

#### 5.2.2 Signed IOC bundle (`proto/watchtower/synapse/v1/ioc.proto`)

```protobuf
message IocBundle {
  uint64 version   = 1;  // monotonically increasing
  int64  issued_at = 2;  // unix seconds
  repeated bytes  sha256 = 3;  // raw 32-byte digests of known-bad files
  repeated string cidrs  = 4;  // known-bad ranges, CIDR notation
}

message SignedIocBundle {
  bytes  payload   = 1;  // serialized IocBundle — the signature covers these exact bytes
  bytes  signature = 2;
  string key_id    = 3;  // the Core key that signed it
}
```

Turret reads the bundle from disk (`ioc_bundle`, default `/var/lib/watchtower/ioc.bundle`) at the first `KILL_TEMP_MALWARE` and verifies it against the automation key before trusting any hash. It keeps the verified hashes in memory. At every further `KILL_TEMP_MALWARE` it checks the modification time, size and inode of the file, and reads and verifies it again if one of them has changed.

### 5.3 Human-in-the-Loop Flow

1. Policy Engine creates a `pending_approvals` row containing the exact `CommandPayload` bytes, and sends a notification (ntfy or webhook): summary, score breakdown, AI narrative (if any), and a deep link.
2. **v1 (wt-cli):** `wt-cli approvals show <id>` displays the decoded payload; `wt-cli approvals approve <id>` signs the bytes locally with the admin key and uploads the signature. Core cannot produce this signature.
3. **Web Console (passkey, Phase 5):** the deep link opens the console's Approvals screen (§3.6) over the LAN or tunnel. This needs a trusted certificate (§3.6.3); without one, approvals go through `wt-cli`. The admin's phone signs the payload hash as a WebAuthn challenge (ES256). Turret verifies the WebAuthn assertion (`authenticatorData`, `clientDataJSON`, challenge = SHA-256(payload)) against the registered public key. Pure Go (`crypto/ecdsa`, `encoding/json`).
4. Rejection or expiry is audited; nothing is sent to the agent.

A compromised Core can show the admin a misleading summary, but the admin signs the actual payload bytes — the CLI and the console always render the decoded payload (action, agent, target, exec) next to the narrative.

### 5.4 CSR-Based Enrollment

1. `wt-cli agent token-create --name web-1 --ttl 15m` → random 32-byte token; Core stores only its SHA-256.
2. Sentry generates its private key locally (`0600`), builds a CSR and calls `EnrollAgent(token, csr)` over TLS. On first contact Sentry pins Core's CA by the fingerprint printed by `token-create` (passed to the installer), preventing a MITM on enrollment: TLS 1.3, no system roots. Core sends its CA certificate in the chain; the one whose SHA-256 (DER) is the fingerprint is the only root. The server certificate must verify against it for the server name and must name the usage server authentication. All of this is checked in the handshake, so a server that fails it never gets the token. Sentry first reads the chain over a connection that trusts nobody and sends nothing, and then connects again with the pinned CA as the root, so the usual verification of TLS is never turned off.
3. Core checks the token (unused, unexpired), signs the CSR (90-day certificate, agent ID in SAN URI), marks the token used. Sentry saves nothing unless the certificate is for its key, is a client certificate signed by the pinned CA itself (no intermediate) that is valid now, the agent ID matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, and `ca_chain_der` holds the pinned CA. Core therefore dates the start of the certificate back far enough for clocks that differ. The identity is the folder `/var/lib/watchtower-sentry/identity-<number>/` (`agent.key`, `agent.crt`, `ca.crt`, `agent.id`, `server.name`) that the symbolic link `identity` names; the link is replaced in one step, so a crash leaves the old identity or the new one.
4. Renewal: Sentry re-enrolls with a new CSR over its existing mTLS session when < 30 days remain. **This is not in v0.6:** it comes with Core in v0.7. Until then a sensor must be enrolled again (`wt-sentry enroll --force`) before its 90 days are over. Revocation: `wt-cli agent revoke` → Core refuses that serial at the TLS layer (in-memory revocation set, loaded from `certificates`).

### 5.5 Network Exposure

- Core: gRPC `:50051`, the Web Console and the wt-cli API listen only on the LAN or tunnel addresses chosen at setup. Wildcard and publicly routable addresses, including global IPv6 addresses, are refused unless `allow_public_listen: true` is set. PostgreSQL is reachable only inside the Compose network.
- Agents: no inbound ports for WatchTower, except syslog on a host with the network sensor role (allow-listed sources).
- Frontal: loopback only; outbound HTTPS to the configured LLM endpoint (or none, with a local model).

### 5.6 Backup, Restore and Key Loss

- `wt-cli backup` writes **one encrypted file** (passphrase-based): Enrollment CA, Core Automation Key, configuration, integration credentials, agents, incidents, response actions and the audit log. Raw events are optional.
- `wt-cli restore` rebuilds Core on a new machine. Agents reconnect without being enrolled again, because the CA and the Core name stay the same. The restore is tested in CI, including audit-chain verification.
- The file contains the Core Automation Key, so whoever can decrypt it can sign temporary bans. Store it off the Core machine.
- The **Administrator Approval Key is not in the backup**, because it never lives on Core. Register at least two admin keys; setup recommends this.
- **Replacing the Core Automation Key** is a root operation on each agent, like adding an admin key: the new public key is installed, then the old one is removed. The exact procedure is designed in Phase 4.

---

## 6. Installation, Operations & CLI

### 6.1 Installation

**Core.** Setup recommends, in this order:
1. A **dedicated machine**: 64-bit, 4 GB RAM (Raspberry Pi 4 or mini PC).
2. If that is not possible, a **separate VM**, not a container next to other services. Whoever takes over a shared Docker host would also take over Core and its keys. With a VM, the hypervisor remains part of the trust base, so it should be protected by an agent as well.

Core and PostgreSQL + TimescaleDB run as a Docker Compose stack on that machine. Core can run at home (default) or on a VPS.

**Agents** (`wt-sentry` + `wt-turret`) are native packages, not containers, because they protect the host itself. `wt-cli agent token-create`, and later the console's "Add host" button, prints a one-line command that installs the signed `.deb` from the project's repository, checks its signature and enrolls the agent.

**Updates.** WatchTower reports new versions, and the operator starts the update. There are no automatic updates, because Turret runs as root.

**Platforms:**

| Level | Platforms |
|---|---|
| Supported, tested in CI | Debian, Ubuntu, Raspberry Pi OS (64-bit), Proxmox VE host |
| Expected to work | Fedora, Rocky, Arch |
| Later | Unraid, TrueNAS, Synology |
| No agent in v1 | Windows, macOS (visible as devices through the network sensor) |

### 6.2 Connecting Agents and Administrators

A LAN is enough for a home. For hosts and administrators outside it, `wt-cli tunnel setup` does one of these:

1. **Tailscale is installed:** use it.
2. **Otherwise:** generate a WireGuard configuration, with a one-line command for a server and a QR code for a phone.

If the home is behind CGNAT and there is no Tailscale, WireGuard needs a machine with a public address, such as a VPS, as the meeting point. If there is none, setup says so before changing anything.

### 6.3 `doctor`: Explaining What Is Blocked

Setup and `doctor` (`wt-cli`, `wt-sentry`, `wt-turret`) test every connection and permission WatchTower needs, and explain failures from their symptoms. WatchTower does not ask for access to the cloud account, so it names the **likely** cause and what to check, not a certain one.

| Area | Problems it recognises |
|---|---|
| Cloud and firewall | Timeout (likely a security group or firewall rule), connection refused (nothing is listening), blocked outbound traffic |
| Tailscale | Not logged in, expired key, device waiting for approval, peer online but blocked by an ACL, HTTPS certificates not enabled |
| WireGuard | No handshake (blocked UDP port, wrong endpoint or key), handshake but no traffic (`AllowedIPs`, routing), large packets lost (MTU), CGNAT |
| Host | Unreadable log sources, a fallback to the forgeable `auth.log`, containers whose log Sentry does not see, missing capabilities (§3.4.6), wrong clock |
| Integrations | Invalid or over-privileged token, unreachable API |

**Container logs.** `wt-sentry doctor` counts the running containers from the cgroup tree, says for how many it sees no log, and what to do: set the journald log driver (for the host or per Compose service, then recreate the containers) or name a shared log folder in `sentry.yaml` (§3.3.1).

Every result is ✔ or ✖ with a reason and a next step. Exit codes: `0` ok, `1` degraded, `2` cannot run.

### 6.4 Commands

```bash
# Core host
wt-cli pki init --output /etc/watchtower/pki/          # CA + Core Automation Key
wt-cli setup-wizard                                    # addresses, certificate, DB roles/migrations, notifications

wt-cli doctor                                          # connections, permissions, certificates
wt-cli tunnel setup                                    # Tailscale or WireGuard (§6.2)
wt-cli backup --output watchtower.backup               # encrypted; see §5.6
wt-cli restore watchtower.backup

# Administrator workstation
wt-cli admin keygen                                    # Admin Approval Key (passphrase-protected)
wt-cli admin register --pub ~/.config/watchtower/admin.pub   # records public key; prints install line for agents
wt-cli admin passkey-invite --role approver           # one-time link to register a passkey in the Web Console

# New agent
wt-cli agent token-create --name web-1 --ttl 15m       # prints token + CA fingerprint + install command

# Day to day
wt-cli agents list
wt-cli incidents list --open
wt-cli incidents show <id>                             # timeline, rules, score breakdown, AI narrative
wt-cli events tail --agent web-1 --min-severity high
wt-cli approvals list
wt-cli approvals approve <id> --reason "Confirmed miner in /tmp"
wt-cli bans list --fleet
wt-cli unban 203.0.113.7 --fleet
wt-cli enforcement set enforce --group home            # or --agent <id>
wt-cli devices list
wt-cli devices approve <id>

# Detection engineering
wt-cli rules test rules/                               # runs positive/negative samples
wt-cli rules lint rules/

# Web Console & demo
make ui                                               # build the console and embed it into wt-core
make demo                                             # docker-compose demo stack with attack simulator

# Integrity & emergencies
wt-cli audit verify --anchor <hash>
wt-turret panic-flush --clear-state                    # on an agent (stop wt-turret first): remove every WatchTower firewall rule and set bans.json aside
```

---

## 7. Development Roadmap

Ordering principle: **ship something usable on a single server first** (v0.7.0, including installation), then make it **visible** (Web Console), then widen it to the whole home (IoT), then add depth. There are no dates; a release is made when its gate passes.

| Phase | Version | Focus | Deliverables | Verification gate |
|---|---|---|---|---|
| **0** | v0.3.0 | Contracts | `pkg/synapse` (`event.proto`, `command.proto`, `agent.proto`, `ipc.proto`), `deployments/sql/` migrations with roles, `rules/` layout + `wes-mapping.yaml`, Makefile targets | `buf lint` / `buf generate` run cleanly; `CGO_ENABLED=0 go build ./...`; migrations apply on a fresh TimescaleDB in CI |
| **1** | v0.4.0 ✅ | `wt-turret` safety first | Safety layer, origin table, reflex budget (removed in 1.5), signature + replay verification, nftables table, `panic-flush`, verified kill | `go test -race ./internal/turret/...` 100% pass, including netns tests: self-ban refusal, path traversal refusal, forged/replayed/expired command refusal, `panic-flush` restores connectivity |
| **1.5** | v0.5.0 ✅ | Core decides, Flood Guard | Reflex path removed (proto, engine, safety, config); Flood Guard meters + offenders sets with `off`/`audit`/`enforce` (default `audit`); per-source `RATE_LIMIT`; `forward` chain for container traffic; capability checks, degraded modes and `wt-turret doctor`; offender events (log + bounded JSONL) | netns: a SYN/packet/connection flood from one peer is recorded but not dropped in `audit`, dropped in `enforce` while a second peer and protected addresses are unaffected; entries expire after `block_for`; per-source `RATE_LIMIT` throttles one peer without the other; a ban blocks a peer reaching a forwarded (DNAT) service; `doctor` reports observe-only when nf_tables is unavailable |
| **2** | v0.6.0 | `wt-sentry` | LogWatcher → WES with journald as the primary source, container logs (journald driver or shared folder), trusted proxies (§3.3.7), Sigma subset engine + correlation, FIM + package verification, host inventory, `/proc` metrics, Tier C process collector, event spool, enrollment client, `wt-sentry doctor` (sensor only: no local actions, no IOC matching). Contract additions of §4.1 | A forged `logger` line gives no event; rule regression corpus (WordPress `.php`, `;` query strings, single SSH typo) passes; FIM ignores package-consistent upgrades in a Debian container test; a forged `X-Forwarded-For` from an untrusted peer is ignored; the spool survives a restart, respects its limit and reports dropped events |
| **3** | v0.7.0 | `wt-core` + installation: **first usable release** | CSR enrollment, ingest, core rules, entity correlator, scoring/tiers, **Fleet Immunity**, Policy Engine with per-group enforcement, dynamic protected set (§3.1.7), Automation Key signing, IOC bundle delivery and matching in Sentry (§3.3.4), audit chain, notifications (ntfy, webhook), Docker Compose stack, signed `.deb` packages, systemd units, a minimal `wt-cli` (setup, `token-create`, `doctor`, enforcement, lists), `deployments/demo/` with attack simulator (§3.6.4) | E2E on the demo stack (3 agents): brute force on agent 1 → fleet ban on agents 2–3 within 10 s, and nothing on an agent in `audit`; whitelisted IP, trusted proxy and home address never banned; Core cannot produce a valid T3 command; fresh install to first detection < 15 min on a supported platform; the stack runs within 4 GB RAM on arm64 |
| **4** | v0.8.0 | `wt-cli`, approvals, remote access, backup | Full Connect API and CLI, admin keys, approvals, audit anchoring, `tunnel setup` (Tailscale, WireGuard), connection diagnosis (§6.3), backup and restore, automation key replacement, `ISOLATE_CONTAINER` (§3.4.5: target is the full container ID, Turret resolves it itself; signing and time limit are decided in the v0.8 design) | Approval E2E: `KILL_PROCESS` executes only with admin signature; tampered payload refused; restore on a clean machine reconnects the agents and verifies the audit chain; `doctor` names each injected fault (blocked UDP, wrong `AllowedIPs`, closed port) |
| **5** | v0.9.0 | **Web Console** (Visual Cortex) | Svelte SPA embedded in `wt-core`: Overview, Incidents, Fleet with "Add host", Response with the audit-mode summary, Approvals, Detections, Audit; certificate modes of §3.6.3; passkey and password + TOTP login; passkey approvals (WebAuthn verification in Turret); live feed; `make ui`, `make demo` | Playwright E2E on the demo stack with a virtual authenticator: login, approve a `KILL_PROCESS`, reject a tampered payload; without a trusted certificate the console cannot approve; XSS corpus (`<script>`, `javascript:` URLs, ANSI codes in log lines) renders as inert text; zero CSP violations; README screenshots and demo GIF regenerated from the demo stack |
| **6** | v0.10.0 | **Agentless devices** (§3.7) | Network sensor role, device inventory and Devices screen, Pi-hole and AdGuard Home integration, router syslog, Home Assistant integration, device response, DNS privacy controls | Demo stack with a simulated device: a new device is reported; the DNS block is applied, expires and is removed; the fallback to host bans works when the DNS API fails; protected targets are refused; the sensor sends nothing outside the approved subnet; an administrator HA token is refused |
| **7** | v0.11.0 | Process telemetry depth | Tier B collector (auditd) | Short-lived process (`sh -c 'curl …'`) detected on Tier B; tier reported in heartbeat |
| **8** | v1.0.0 | Hardening & release | systemd sandboxing review, upgrade path, complete documentation, threat model review | Upgrade from v0.7.0 keeps data and enrollment; fresh-install test on every supported platform |
| **9** | v1.1+ | After v1.0 (not ordered) | Router integrations (OPNsense, OpenWrt), Kubernetes (one agent per node), blocking through the proxy, operator-initiated ASN blocks (admin-signed; refused if they contain a trusted proxy or a protected address), Tier A (eBPF), Hippocampus baselines, Midbrain CTI feeds, Amygdala decoys, optional AI analyst, optional cloud read access for `doctor`, evaluation of the operator's own security policy, more platforms | Defined per feature. Carried over: prompt-injection corpus → never an action outside the allow-list; synthetic 6-week baseline dataset; 100k-IOC lookup benchmark < 1 µs |

---

## 8. Migration From the Current Codebase

The current repository (`v0.2.0`, ~2.3k lines of Go) is small enough to restructure in place.

| Current | Decision | Target |
|---|---|---|
| `pkg/protocol/agent.proto` (+ generated) | Replace | `proto/watchtower/synapse/v1/*.proto` → `pkg/synapse/v1` (new WES and command contracts) |
| `internal/config` | Keep, extend | `internal/config` (per-binary sections) |
| `internal/sentry/logwatcher.go` (+ tests) | Rewrite | `internal/sentry/source` and `internal/sentry/parse`: WES events instead of matched lines |
| `internal/sentry/patterns.go` (+ tests) | Replace | `rules/*.yml` (Sigma); useful test cases become rule samples |
| `internal/sentry/metrics.go` (+ tests) | Rewrite, without `gopsutil` | `internal/sentry/metrics` |
| `cmd/wt-interceptor` | Delete | — (WAF dropped from scope) |
| `cmd/wt-core`, `cmd/wt-sentry`, `cmd/wt-cli` | Keep | same |
| — | Add | `cmd/wt-turret`, `cmd/wt-frontal` (Phase 9) |
| — | Add | `web/` (console frontend), `internal/core/console`, `deployments/demo/` |
| `test/integration/phase0_test.go`, `scripts/verify-phase0.sh` | Replace | New Phase 0 gate per §7 |
| `.github/workflows`, `.golangci.yml`, `.goreleaser.yml`, `Makefile` | Keep, update | Add `test-rules`, netns tests (privileged runner), migration test |
| `WatchTower-XDR-Architecture-v2_2.md`, old `docs/architecture.md` | Archived | `docs/archive/` |
| `configs/*.yaml` | Update | Add `turret.yaml`, tiers/weights in `core.yaml` |

README roadmap and CHANGELOG must be updated in the same change that starts Phase 0 (documentation consistency is a phase-close requirement since v2.2).

---

## 9. Threat Model & Known Limitations

**In scope:**
- Internet attackers against exposed services (SSH, web): brute force, scanning, exploitation followed by payload download/execution, C2 beacons to known infrastructure.
- A compromised or unknown device on the home network that attacks protected hosts or behaves suspiciously in DNS.
- Compromise of an unprivileged service account (e.g. `www-data`) on a protected host.
- Compromise of `wt-sentry` (it parses attacker-controlled input): it can send fake telemetry from that host and drop or delay signed commands it forwards, but it cannot cause any action. Turret no longer accepts unsigned requests.
- Compromise of Core: bounded to reversible network actions, misleading dashboards, and killing programs that run from a temp directory. For the last one it signs both the command and the IOC bundle with the hash, so the check of the hash does not stop it; the check of the path does, and protected programs stay protected. All other destructive actions need the admin signature.

**Out of scope / known limitations:**
- **Addresses in access logs depend on the format of the server.** Sentry takes the address from the place where nginx, Apache, Caddy, Nginx Proxy Manager and Traefik write the peer. It cannot see more than the line says (§3.3.1):
  - A format that puts any text of the client in front of the address, such as `X-Forwarded-For` or `$http_host`, can look exactly like the common format, so the client chooses the address.
  - Traefik's common format writes `X-Forwarded-For` in the place of the address if it trusts the sender (`forwardedHeaders`), and escapes nothing in the user name of basic authentication. A forged header of one address, or a user name with a line break, cannot be told from a real line.
  - Nginx Proxy Manager replaces the address by the header `X-Real-IP` if the sender is in a private network or in the ranges of Cloudflare or CloudFront. A client that reaches it from there, or through them, can choose the address.
  - Apache with `HostnameLookups` writes the name from the reverse DNS of the client, which its owner can make look like an address.
  - The filter `ip_mask` of Caddy's log writes the network instead of the address of the client, and Sentry takes what is written.
- **The Cloudflare preset trusts more than your zone** (§3.3.7). Whoever has a Cloudflare account can send requests with any header from Cloudflare's addresses, for example with Workers. A web server that the internet can reach directly then believes a forged client. Use Cloudflare Tunnel, or accept only requests of your own zone (Authenticated Origin Pulls with a certificate of your own; the shared certificate of Cloudflare is the same for all accounts). With a Tunnel, list the address of `cloudflared` and leave the preset off: with it, a client whose own address is in these ranges could still forge another one.
- **Lines over 16 KiB are cut.** A client can cause that with a long request or large headers. The event then has only what stands before the cut.
- **Pieces of cut lines** (§3.3.1). The price of not guessing: after a start or a gap the first entry of each priority of a container of conmon, and of each stream, gives no address, and a container that writes only to stderr, such as one with Caddy, none for 10 s. A client can take the address, not the event, from the next line of its container with each request over 8 KiB. In these cases the rest of a line passes as a line of its own, so a client can choose its address; all but the last are about a container of conmon (Podman) or a piece that was never stored:
  - The container writes cut lines to stdout and stderr at the same moment, both with text of a client. nginx limits its error lines to 2048 bytes, so this needs an unusual program.
  - The same without the same moment: the last piece of a line claims another priority, which leaves its own pending, then another cut line begins, of either stream, and a whole line with the pending priority comes before its rest.
  - The state begins inside a cut line of stderr (a start, a gap), a line of stdout follows, and the rest claims a priority that is known.
  - A line takes more than 10 s from its first piece to its last.
  - The journal never stored a piece, also of a stream of stdout or stderr.
  - **Several processes that write to one pipe**, such as the workers of nginx in a container, with Docker as well as Podman. The kernel keeps a write whole only up to 4096 bytes. While the pipe is full, a line of one worker can land inside a longer line of another, and the rest of that one begins with text of its client. Nothing marks it. In a test with four processes and a full pipe, 389 of 6001 lines began with a forged address; it was not tried with a real nginx. Log files are not affected. So one event with `source_trust=container` must not be enough for an automated ban (§3.1.3, policy decided in v0.7).
- **Rootless containers have no ID** from the cgroup, because their user names the cgroups; `doctor` says so.
- **Other layouts without an ID** from the cgroup (§3.3.1): a custom cgroup parent with the cgroupfs driver, nerdctl with cgroupfs, a kubelet with its own `--cgroup-root`, mixed cgroup drivers, and a Proxmox host that looks at containers inside a guest. Their processes count as being in a container, but no ID is taken, as the parents could have been named by someone who is not the runtime.
- **`auth.log` can be forged:** where journald is not available, any local user can write a line that looks like an SSH failure. Such events are marked `source_trust=forgeable` (§3.3.1).
- **Losses in log files that Sentry cannot see:** lines written to a rotated file after it was given up (§3.3.1); a rotated file that was removed or renamed to another form of name before it was read; a file refilled so that the bytes before the saved offset are the same. A file in the log directory with the name of a rotated one is taken for one, unless it is a copy of the file read just before. If the file of a saved position is lost, rotated files can be read twice (there is a gap then). If numbers grow with time (log4j2 by default) and fewer than three rotated files are there after a restart, one can be read again or skipped without a gap.
- **Limits of counting** (§4.2). These are ways to stay below a correlation rule, or to weaken it:
  - **Many addresses:** whoever has an IPv6 `/64` can use a new address for each try, so counting per address does not see it. The same is true for a botnet over IPv4.
  - **One finding per hour for a long attack:** while an attack goes on without a pause of a whole window, its rule gives a finding only once per hour. A second login from the same address in that hour gives none.
  - **Eviction:** more than 50,000 groups of one rule and trust within twice the window push out each other, the one used least recently first. Whoever has an IPv6 `/64` can hide another attack from the same rule in this way, and a container can hide those of other containers. Forged lines make a group in every correlation that counts them, so with K of these a rule for real events keeps only about 50,000 / (K+1) groups. That matters only if thousands of real addresses are active at once. Evictions are counted.
  - **Slow reading:** if Sentry reads events more than twice as slowly as they happen, for the length of a window, they do not count together.
  - **Large disorder:** if a log is out of order by more than a window, the engine is exact only for the newest events of a group. Of older ones it can miss some.
  - **Long requests cost time:** on a query of 16 KiB that is made for it, each ordinary expression of a rule takes 1 to 6 ms on a fast machine, the worst that the loader accepts about 30 ms, and both more on a Raspberry Pi. A flood of such requests can keep Sentry busy and delay its findings.
- **Limits of the first rules** (`rules/agent`). Where closing a gap would cause false alarms, the gap was left open:
  - **Web rules read the path and the query, no more.** Attacks in the body of a request (most logins and forms), in headers and in cookies are not seen, and neither is SQL or a command in the path. There is no rule for cross-site scripting.
  - **Long requests:** a line of a log is cut at 16 KiB. nginx writes one unusual byte as four characters, so a request of 4.2 KB can be enough. Its status is lost, so the web path scan does not count it, and a path traversal in it is never high. What stands behind the cut is seen by no rule.
  - **Encodings:** a request is decoded once. What is encoded twice is seen only for `..`; `%u0027`, overlong UTF-8 and HTML entities are not decoded.
  - **SQL injection** is seen as `union select`, as a comparison of two literals after `or` or `and`, as a delay, and as a comment behind a quote or `or 1`. Other forms (`or 2>1`, `between`, `extractvalue(`, a bare `id=sleep(5)`, a comment with a star in it) are not. A query with `sql_query=` is never one if the path has `phpmyadmin` or `/pma/` in it. An attacker can use this where the server ignores the end of a path (`/p.php/phpmyadmin/`). If phpMyAdmin has a host name of its own and no such path, the queries of its owner can be findings.
  - **Command injection** knows some commands that scanners often try, written plainly, and the first tests of commix. `c''at`, `$0`, variables, other commands (`busybox`), `|id` behind a word, `sleep` behind a line break or a space, and a plain `echo` behind a line break are not seen.
  - **Path traversal:** one step up in a query (`page=../config.php`) is no finding, because the address of a next page can look like that. Two steps up are one, also in an ordinary `next=../../x`. Of files named without `..`, only `/etc/passwd`, `/etc/shadow` and `/proc/self/` are known.
  - **Searches:** a file name, `..` or a command in the query is no finding if the path ends with `/search` or `/explore/code` and the query has the parameter `q`. File names and `..` are none either in the log search of Grafana (Explore, `/api/ds/query`), of Loki (`/loki/api/`) and in the search of Nextcloud. Except for Nextcloud, this does not hold if the path has `.php/` in it. An attacker can use these exclusions where a server accepts such a path. A search in Grafana for the text of an SQL or command injection can still be a finding.
  - **Files that somebody keeps:** `/etc/passwd` at the end of a path is no finding if the path looks like one of a repository or of WebDAV. Such parts of a path are, for example, `/raw/`, `/media/`, `/contents/` and `/dav/`.
  - **An answer of 200** to a path traversal does not prove that a file was sent: an application can answer every path with its start page. The finding is high all the same.
  - **Web path scan** counts 404 only. A server that answers unknown paths with 200, 301 or 403 hides a scan, and so do fewer than 20 paths in a minute. Paths of pictures, scripts, packages and previews do not count, so a scanner that gives its paths such an end or middle (`/admin.php/x.png`) is not seen. Requests with OPTIONS or a method that only WebDAV has do not count, and neither do HEAD, PUT and DELETE on a path with `/dav/` in it. So a scan with OPTIONS is not seen. If a proxy is not listed as trusted (§3.3.7), all its clients are one address, and together they can look like a scan.
  - **A web path scan can be a false alarm:** a foreign page with 20 pictures that have addresses of this server makes its visitor send such requests. A crawler after a site was rebuilt, and an application that asks for 20 things that are gone, look the same. So no web rule recommends a ban in v0.6.
  - **Request for a known hole** is a list of examples, such as `/.env`, `/.git/config` and `${jndi:`. It is not a scanner of vulnerabilities: a request that is not in the list gives no finding, and a finding does not say that the hole exists. Files of these names in a repository, in WebDAV or in File Browser, and searches for such a text, are left out. The web pages of some routers use `/boaform/` and `/HNAP1` themselves.
  - **SSH:** failures with a key do not count, and a login with a key after failures is no finding. With `LogLevel VERBOSE`, attempts that only try keys are therefore not seen. Fewer than 20 failures in an hour are not seen either. A phone or program with an old saved password can look like an attack: if it tries two methods per connection, three connections in a minute are an "SSH brute force", and the finding recommends a ban. One try every three minutes is an "SSH slow brute force".
  - **sudo:** where PAM logs the failure (the default of Debian and Ubuntu), the event does not say how many passwords were wrong. So three failed runs in 10 minutes count there, and two if the number is known. A local user can forge both, and the finding says so (`forgeable`).
- **Some failed logins have no address:** sshd cuts a line at 500 bytes, and a client can send a certificate, name or principal that reads like an address. If the address in a line is not certain, and no earlier line of the connection gave it, the event has none, so such an attempt cannot lead to a ban by itself (§3.3.1).
- **`sudo` and `su` entries can be forged** by a user with a namespace of their own. They are marked `forgeable` and carry no address. The same mark applies to container fields from rootless Podman.
- **Containers without a journald log driver have no name** unless the configuration names them for a shared folder: other events about them carry only the ID, and Sentry sees their logs only through such a folder (§3.3.1).
- **Events from a shared log folder may name a container without its ID.** They cannot be used as a target of `ISOLATE_CONTAINER` directly; the way from the name to an ID is decided in the v0.8 design (§3.4.5).
- **Labels can change the container fields of Docker.** With the option `labels`, `labels-regex` or `env` of Docker's journald driver, a label or variable of the container can override `CONTAINER_` fields, so such an image could name another container.
- **Losses in the journal that Sentry cannot see:** entries that journald never stored; entries at the change of boots, or a whole boot that was removed or ran with an earlier clock, if journald started a new sequence of numbers, as it does when the clock went back (then neither the sequence nor the boot is the same, and nothing can be compared); losses in an older boot if Sentry is stopped while it reads boots with overlapping clocks; and up to a minute of reports about missing entries if Sentry is killed (§3.3.1).
- **Unusual unit layouts:** SSH events count only if `sshd` runs in `system.slice` or in a login session. A host that starts it elsewhere gives none (§3.3.1).
- **Podman with `--cgroups=disabled`** gives a container no cgroup of its own. Seen on Debian 13: with the log socket of the host mounted, root in such a container appears with `_UID=0` in the login session of its caller, so it passes for a program of the host. Only someone who may start rootful containers, and so is root already, can set this up (§3.3.1).
- **Containers share one journald rate limit** (that of `docker.service`, by default 10,000 entries in 30 s). A noisy container can push out entries of others. journald reports it, and Sentry reports the gap.
- **The spool can lose about a second** at a power failure, or as long as the disk needs for a sync; on a slow disk that can be several seconds (§3.3.6). The gap says so, but not which events or how many. If the spool was full at that moment, the older events that it removed in this time are not counted either.
- **Many events of one severity push out others:** who can cause many events of one severity, for example with failed logins or web requests, fills the spool while Core is unreachable. Then the oldest events of this severity and of all lower ones are removed, so an attacker can remove earlier traces of the same or a lower severity. Events of a higher severity stay. The gap shows the class, the time range and the number of what was removed, but not its content (§3.3.6).
- **A local user can fill the disk:** then new events are dropped and counted. Before that, an event removes stored events of a lower severity to make room, so critical events are lost only when nothing lower is stored, or when the user takes the freed space faster than Sentry. Such a user can therefore make the spool give up its lower events (§3.3.6).
- **A broken disk can hide losses:** if the disk takes no writes at all and Sentry ends before it works again, the gaps since then are lost too. The log of Sentry says that the disk failed (§3.3.6).
- **The result of a command can be missing:** if Sentry ends while Turret works on a command or before Core has the result, if more than 256 results wait, if Core does not take it for 24 hours, or if the sensor gets a new `agent_id` meanwhile, Core never gets it. Commands that still wait in Sentry are then not carried out. So Core must treat a command without a result as unknown. It may send it again: Turret answers `REFUSED_REPLAY` if the `command_id` was used (§2.2, §5.2).
- **A slow kill delays the kills behind it:** in each of its two lanes Sentry waits for an answer before it sends the next command, so a kill that hangs for 30 s holds back other kills for that time, but no ban (§2.2). Who can make kills hang (§3.4.4) can delay kills that way, and a command of an automation is valid for 120 s only.
- **A very slow uplink:** below about 5 KB/s an event of the largest size (256 KiB) needs more than the 60 s without progress after which Sentry starts again, so it may never arrive and holds up those behind it. Usual events are far smaller. At such rates a heartbeat or a result can also wait longer than its time limit while there is a backlog (§3.3.6).
- **A Core that acknowledges events without storing them** makes Sentry delete them. Sentry can only notice a number that it never sent (§3.3.6).
- **Root on a protected host** can stop Sentry and Turret, edit their config and remove the nftables table for good. WatchTower turns this into a signal (heartbeat loss, FIM on `/etc/watchtower`, `DEAD` agent alert) but cannot prevent it.
- **Clock jumps:** a backward wall-clock jump past a command's `expires_at` can revive already-pruned replay ids, so an old signed command could be accepted again if it is still within its (clock-relative) validity window.
- **Clock set back while Turret is stopped:** the kernel still counts down the old timeouts and can end a ban early. The next start puts it back from `bans.json`. While Turret runs this does not happen, unless rewriting the set fails (§3.4.2).
- **Large forward clock jump:** bans that look expired at the wrong time are deleted from `bans.json` for good. They do not come back when the clock is corrected.
- **The automation key can fill the ban capacity:** whoever has it can add `BAN_TEMP` entries until no more fit (§3.4.2). Further temporary bans for that address family then fail until some end or are lifted. `UNBAN` and `BAN_PERM` with an admin key still work, because permanent bans have sets of their own.
- **Tunnel endpoint:** the public address of the management tunnel's other end is not protected automatically, only the subnet inside the tunnel. A ban on it cuts the tunnel. Put it in `whitelist_file`. Automatic protection is planned with the tunnel setup (v0.8.0).
- **Unwritable state dir at runtime:** the Flood Guard keeps working (it lives in the kernel), but every signed command fails (`FAILED`) because the replay record cannot be persisted. This fails closed; use `wt-turret panic-flush` to recover. A start with a full disk works the same way: the recorded bans are enforced, and commands fail until there is room. If there is room for the small replay record, but not for the larger `bans.json`, the ban is enforced and answered with `APPLIED` and "state not persisted". Turret then tries again to save it with every check of the firewall table (60 s) and at its end, and logs the failure and the first success once each. In between only the running Turret and the kernel's table have the change: if Turret dies before a save succeeds, the next start applies the old `bans.json`, and the ban is lost. On file systems that keep no space in reserve for root (btrfs and XFS, for example) a local user can fill the disk and bring this about: then every signed command fails, while the bans and the Flood Guard stay.
- **A process can dodge `KILL_PROCESS` by its path:** the command names the executable's path, and Turret refuses when it does not match. A process that keeps renaming its own executable, or whose path is longer than the 4096 bytes that `/proc` can show, is therefore not killed. The answer says so (`REFUSED_SAFETY` or `FAILED`), and it has to be stopped by hand. The same goes for a path that is not valid UTF-8, because no command can name it.
- **What a compromised Sentry can still do to the log (§3.4):** it sees every command that it forwards, and can send it again. With 100 different commands that are refused before they are recorded, for example bans of protected addresses, it can keep others of that kind out of the log, except for their number; with 100 that fail, or 20 expired ones, the same for those kinds. It cannot keep out a result of a command whose `command_id` was recorded, and so not of one that is carried out.
- **Log entries can be lost (§3.4):** Turret goes on without a log rather than wait for it. While journald does not read, first its socket buffer and then the queue in Turret fill up (8192 entries, 8 MiB). After that all new entries are dropped, also those about commands that were carried out (`APPLIED`); the log says later how many, but not which. The answers to the commands, `bans.json` and the replay record are not affected. What is still in the queue is lost at a `SIGKILL`, at a power failure, at a crash that the Go runtime reports, and at an ordinary end if journald does not take it within 2 seconds. Whether a local user can make journald stop reading was not examined; Turret assumes that it can happen. While journald reads, neither a local user nor whoever may use the socket can fill the queue, because of the limits in §3.4; journald's own limit for a service still applies.
- **What a compromised Core can do to the log (§3.4):** it can sign as many reversible commands as it wants, and each one that Turret carries out, or that fails after its `command_id` was recorded, is an entry without a limit. Turret does not limit how often signed commands come. What bounds them is that there are at most 16 connections, each of which waits for its answer before the next command, that commands for the firewall are done one at a time, and that each writes the replay record to disk. That record holds the commands of up to the last 150 seconds (an automation command is valid for at most 120 s, plus 30 s of clock difference), so the writes get slower the more there are. Whether this stays below journald's default of 10,000 entries in 30 s, about 330 per second, depends on the machine and was not measured. Such a Core may come close to it, and then journald can drop entries, also about commands that were carried out.
- **What a compromised Core can do to the disk:** every signed command that is carried out writes the replay record, also an `UNBAN` that changes nothing. In a test on a tmpfs such commands wrote 6.1 GB in 75 seconds. A disk is slower, because each write waits for it, but an SSD wears out sooner. Turret does not limit this.
- **A compromised Core can use up the `command_id` of an administrator's command:** Core carries that command, so it can put its id into a command of its own first. The administrator's is then answered with `REFUSED_REPLAY`. Core gains nothing by that, because it could just as well not deliver the command.
- **Renaming in a loop also helps against `KILL_TEMP_MALWARE`:** if the file is renamed between the moment Turret reads its path and the moment it opens it there, the answer is `REFUSED_SAFETY`. A process that does this all the time is refused in part of the attempts. Later renames do not matter.
- **`KILL_TEMP_MALWARE` does not apply to scripts:** the executable of a running script is its interpreter, for example `/usr/bin/python3`, which is not in a temp directory. The answer is `REFUSED_SAFETY`. An admin-signed `KILL_PROCESS` that names the interpreter works.
- **An attacker can keep the malware file executable:** any user can keep the inode of a file they can read locked (§3.4). The `chmod` of `KILL_TEMP_MALWARE` then hangs. The malware is killed and the answer is `APPLIED`, but it says that the mode may still change, or, while 4 others hang, that it was not changed (§3.4.4). Other kills and commands for the firewall are not affected.
  - **Remedy:** end the FUSE connection with `echo 1 > /sys/fs/fuse/connections/<n>/abort`; restarting the machine should help too. Ending the process that holds the lock is not enough if it serves the FUSE file system itself. The hanging `chmod`s then take effect; a file for which none was tried has to be changed or deleted by hand.
  - **Restart:** if Turret ends or is killed meanwhile, a new one can start. Before Linux 6.16 the old process stays in the process table until the lock is released; since then it ends, and the mode stays as it was. A new Turret cannot start if the old one is v0.4.0, if `doctor` reports `thread_isolation` as missing, or if a call hangs that runs with the files of the process, for example writing to a broken disk. Then it refuses (`another wt-turret is running`) until the call returns, because it cannot tell a dead Turret from a living one.
- **On some file systems hashing may hang as well:** where reading a file takes the lock of its inode, the same attack makes `KILL_TEMP_MALWARE` hang before the signal. We believe that XFS is one of them, but have not tested it; on btrfs only the `chmod` hung. Such a kill is `FAILED` after 30 seconds and the malware lives on. While 2 of them hang, every other `KILL_TEMP_MALWARE` is answered with "busy". The remedy is the same. `KILL_PROCESS` does not read the file and has places of its own, so an administrator can still kill the process.
- **Directories that others keep locked (§3.4):** the remedy is the same as for files. A running Turret goes on: commands for the firewall, its shutdown and `panic-flush` do not wait for a directory. What is left:
  - **`/etc`, or the directory of the configuration or the keys:** if a name in it is not in the kernel's cache, a start gives up after 10 seconds. A table from an earlier run goes on enforcing; after a reboot there is none. A running Turret keeps the last known resolvers and whitelist.
  - **`/etc/watchtower` at a start that finds its configuration and keys, but not the whitelist:** recorded bans are enforced, but new bans and rate limits are refused as long as the directory is held (§3.4.1). A whitelist file that does not exist is enough for that, because the kernel need not know that it is missing. The installer must therefore create `/etc/watchtower` so that others cannot read it (`0710 root:watchtower`) and put a whitelist file there, even an empty one. Until there is an installer, do that by hand.
  - **The directory of the IOC bundle, if others can read it:** `KILL_TEMP_MALWARE` works with the bundle that was read last. After a start there is none, and the answer is `FAILED`.
  - **`/run` while `/run/watchtower` does not exist, normally only right after a reboot:** a start gives up in the same way, and `panic-flush` works but cannot leave its marker. Create the directory early, with systemd-tmpfiles for example.
  - **`/run/watchtower` by a process that opened it before it had mode `0710`:** v0.4.0 gave the group `watchtower` the right to read it. A running Turret is not affected, but the next start cannot replace the socket and gives up. Stop Sentry when you upgrade.
  - **A start that gave up** can stay in the process table until the lock is released. It keeps neither the lock on the state directory nor the socket, but systemd may wait for it.
  - **`/proc`, if Turret has no instance of its own** (no `CAP_SYS_ADMIN`, or before Linux 5.8): kills can hang and use up their places. A start can give up after 10 seconds. Bans on a running Turret, its shutdown and reading the IOC bundle do not need `/proc`, and what hangs does not keep the next Turret from starting.
  - **Protected names on overlayfs, ZFS, NFS or FUSE, or of a removed file (Linux ≥ 5.12):** Turret cannot tell there from the kernel's cache that a name is missing (§3.4.4), so it asks the file system. While somebody keeps the directory locked, or the server does not answer, `KILL_PROCESS` fails for a process with the name, path and user of a protected program (§3.4.1) if no file at its path is known to the kernel, also if it runs in a mount namespace of its own. On every file system the same goes for such a process whose file was removed from its path but has another hard link. It then has to be stopped by hand. That takes a process of root or of a WatchTower service; other users cannot make their processes immune. The bans are not affected.
  - **Temp directories on NFS, FUSE or virtiofs, or on overlayfs above one of them (Linux ≥ 5.12):** the cache does not answer there for a file that runs either, once the time is over for which the file system trusts it. `KILL_TEMP_MALWARE` is then refused (`REFUSED_SAFETY`); use `KILL_PROCESS`.
  - **Mounts that change all the time (Linux ≥ 5.12):** any user can do that in a mount namespace of their own, and thereby make some of the looks into the kernel's cache of names fail. A look for a path of many names would fail every time, so Turret looks for one name at a time and tries each up to 5,000 times, for at most 5 seconds in all; a file 1,500 directories below `/tmp` was found every time while 16 processes changed mounts. Should that not be enough, `KILL_TEMP_MALWARE` is refused (`REFUSED_SAFETY`), and `KILL_PROCESS` on a program with a protected name can fail; another attempt needs a new command (§5.2). Nothing is killed by mistake, and enforcement goes on.
  - **`/run/systemd` at a start before Linux 5.12, without systemd-resolved:** Turret cannot prove there that `/run/systemd/resolve` is missing. While a local user keeps `/run/systemd` locked, new bans and rate limits are refused; recorded bans are enforced (§3.4.1). A running Turret is not affected. The same goes for the directory of any other missing file that `/etc/resolv.conf` links to.
  - **Temp directories before Linux 5.12:** two processes with a path that exists only in their own mount namespace can use up both places for `KILL_TEMP_MALWARE`, on any file system. `KILL_PROCESS` works.
  - **`/` or `/var`:** if `/tmp`, `/var/tmp` or `/dev/shm` is not in the kernel's cache, `KILL_TEMP_MALWARE` can hang until its limit.
- **Gateways of routes that only add up to a default route are not protected (§3.4.1):** some VPN clients, like OpenVPN with `redirect-gateway def1`, set `0.0.0.0/1` and `128.0.0.0/1` instead of replacing the default route. The gateway of such routes can be banned. Put it into the whitelist file.
- **The lock of the network configuration can be held by any user (§3.4):** `rtnl_mutex` is one lock for the whole machine, containers and namespaces included.
  - **Turret:** commands, the firewall, the check of its table and the shutdown go on. Turret keeps the interface addresses and gateways it knew last, so it does not notice new ones, and logs that once. A start with the lock held enforces the recorded bans, but refuses new bans and rate limits until the kernel answers (§3.4.1). If `nf_tables` is not loaded yet, normally only right after a reboot, a start gives up after 10 seconds, and nothing is enforced until one succeeds.
  - **The rest of the host:** existing connections and firewall rules go on. Whatever changes the network configuration hangs, for example a DHCP client or the start of a container, and on many kernels also what only reads it, such as `ip` or a program that looks up a name. WatchTower cannot prevent this.
  - **Remedy:** kill the process that holds the lock. If it does not end, or serves the FUSE file system itself, end the FUSE connection with `echo 1 > /sys/fs/fuse/connections/<n>/abort`.
- **`KILL_TEMP_MALWARE` does not reach private temp directories:** a process whose `/tmp` is not the host's (systemd `PrivateTmp=`, containers, a mount namespace that a user created), or whose executable is on a mount below a temp directory, is refused with `REFUSED_SAFETY`, because Turret cannot tell its file from a system file by the path. Malware can bring this about on purpose. An admin-signed `KILL_PROCESS` works. A later phase will design an automatic answer.
- **Kernel rootkits** and eBPF-aware evasion.
- **Tier C visibility** misses short-lived processes and cannot attribute other users' connections to processes; operators should be told this, which is why the tier is shown everywhere.
- **Encrypted application traffic** is visible only through application logs; there is no TLS interception or packet capture.
- **Fake telemetry** from a compromised agent can raise fleet reputation for an IP. It is bounded by T2 actions (temporary bans with TTL) and by the fleet whitelist; destructive actions always involve a human, except `KILL_TEMP_MALWARE`, which needs a hash from the signed IOC bundle.
- **LLM output** is untrusted text; it can be wrong or manipulated, which is why it is advisory-only and allow-listed.
- **Stale allow list after a failed nftables update:** if the kernel rejects an allow-list update, an address newly added to the protected set can still match an existing ban until a retry succeeds. Turret retries after 1 s with backoff up to 60 s, and it applies the new set to every new ban in the meantime. The same goes for the Flood Guard in `enforce`: it can drop what the new address sends above the limits, or go on blocking it if it is blocked already, until a retry succeeds. `panic-flush` is the manual override.
- **Firewall table changed by another program:** root can remove or change the table at any time. Turret restores it (§3.4.2), but until it notices, which can take a minute, nothing or not everything is enforced, and a ban can be answered with `APPLIED` although the changed table does not enforce it. A program that keeps removing the table wins.
- **Volumetric DDoS** that saturates the uplink cannot be stopped on the host; it must be handled upstream (provider scrubbing, a CDN/DDoS service). The Flood Guard targets SYN, packet and connection floods that reach the host, and brute-force style repetition.
- **Flood Guard collateral:** one source address can be shared by many real users (NAT, CGNAT, corporate proxies). The defaults are high to avoid throttling them, and `audit` mode shows what `enforce` would do before it is switched on.
- **Flood Guard blind spots:** packets sent inside an established connection are not counted by the packet meter. The connection meter counts at most 250 new connections per second and rule, over all sources (§3.4.3). A flood of new connections, or a steady stream of UDP packets that nobody answers, can use that up, and other sources can then exceed `conn_limit` unnoticed; the SYN and packet meters are not affected. In `enforce` this takes sources that no meter blocks, for example many that each stay below the thresholds. Source addresses can be forged, so in `enforce` mode an attacker can get an innocent address blocked for `block_for`, or fill the meters with forged addresses.
- **Flood Guard and containers:** in forwarded traffic the meters see only connections to published ports (DNAT). A flood toward a container that is reached without DNAT (directly routed, as in some IPv6 setups) is not noticed, and neither is an attack that a compromised container sends out. Bans apply to both. A container that reaches a published port through the host's address counts like any other client. A container that is itself listed, for example because it flooded the host, is blocked in `enforce` only toward the host and toward published ports; it still answers on its own published ports and reaches other machines.
- **A new address is protected only after the next refresh:** when the kernel reports a change of its interfaces, addresses or routes, Turret reads them again within about a second (§3.4.1, "Refresh"). Until then a new gateway or own address can be banned, and the Flood Guard can meter it or, in `enforce`, drop its packets. An address that comes back within 60 seconds was protected all the time. It takes longer, up to 60 seconds, if changes follow each other and a refresh is slow although every source answered, as with a very large routing table: Turret then waits 10 times as long as the last one took. It also takes longer if another process holds the lock of the network configuration, or if Turret cannot listen to the kernel, which it logs: then only the regular refresh is left, every 60 seconds, or every 5 without a default gateway. An address that is gone for longer than the 60 seconds can be banned until the refresh after it is back. A change of `/etc/resolv.conf` or of the file of systemd-resolved is no change of the network for the kernel. If none comes with it, a new resolver is protected only at the regular refresh. "No default route" is a complete answer of the kernel, so new bans are not refused meanwhile. From the refresh on the address is accepted before every ban and meter, and Turret logs a warning if it has a recorded ban. The unit file should start Turret after `network-online.target`, and a fixed gateway can be put into the whitelist file.
- **An empty or missing whitelist file is a valid one:** Turret cannot tell a file that somebody emptied on purpose from one that was cut off while it was saved, for example by an editor that writes in place or on a full disk. The addresses that are no longer in it lose their protection at the next refresh, and recorded bans on them take effect. Turret then logs one warning with the number of these entries and the first 20 of them, but it does not prevent the loss. Entries that are still protected for another reason, for example because one is also the gateway, are not in the warning, also not when that reason ends later. Entries that were removed while Turret was not running are not reported. Write a new file next to it and rename it over the old one, and look for that warning after a change.
- **Resolvers and gateways named by the network are protected:** DNS resolvers and default gateways are protected (§3.4.1), and with DHCP or IPv6 router advertisements (RDNSS) the local network names them. A rogue DHCP server or router on the LAN can thus make itself, or any other address, a protected "DNS resolver", which is then neither banned nor metered. When an address that becomes protected has a recorded ban, Turret logs a warning that names both. Of the file of systemd-resolved it uses at most 64 KiB and 32 servers; those it knew before and that are still in the file come first. Servers that are no longer in it are held for a while, as are gateways (§3.4.1), so a wrong one also stays protected for that long. If the file is damaged or larger, all that it knew before keep their place, and only what is left of the 32 goes to others. If it is damaged already at the start, Turret logs an error and protects only the servers it can read: the file belongs to the account of systemd-resolved, which could otherwise turn off all new bans. The same goes for `/etc/resolv.conf` where it leads to a file in the directory of systemd-resolved, over one link or several, as usual there. If that file does not answer, new bans are not refused either, and that is logged. The exception is a link to `resolv.conf` there, which is the file above: until it has answered once, or is proven to be missing, new bans are refused (§3.4.1). Usually it names only systemd-resolved itself (`127.0.0.53`), but where that is turned off it can have the real servers. A link in its place is not followed. Any other `/etc/resolv.conf` of more than 64 KiB or 32 servers counts as damaged.
- **Connections in a flowtable survive a ban:** if the host offloads forwarded connections with an nftables flowtable (some router setups do), packets of an offloaded connection do not pass the `forward` hook. A ban blocks new connections at once, but an offloaded one goes on until it ends or leaves the flowtable.
- **Containers on macvlan or ipvlan networks** have their own address on the LAN, and their traffic normally does not pass the host's hooks. Neither bans nor the Flood Guard cover them.
- **Connection meter on older kernels:** with older versions of the kernel's `nf_conncount`, packets of one UDP flow that nobody answers may be counted as several connections. This was reported upstream; it was not reproduced here. Watch the reports in `audit` before switching to `enforce`.
- **Forged protected sources:** protected addresses are never metered or banned, also in `enforce`, and among them are `169.254.0.0/16`, `fe80::/10` and the host's own addresses. A flood with such forged source addresses can therefore fill the connection tracking table (observed with 16,000 SYNs, of which 15,999 got an entry), and then new connections fail for everybody. Filter such packets where they enter the network.
- **Many sources can push older offenders out of `flood-events.jsonl`:** the file and its one predecessor hold 10 MiB each, about 90,000 events together. A flood from very many addresses, forged ones or those of an IPv6 `/64`, can fill both within minutes. Earlier offenders are then only in the log, which names at most 20 events per poll.
- **Link-local and rotating IPv6 sources:** link-local addresses are always protected, so a device on the same link that uses one can be neither banned nor metered. The meters work per single IPv6 address, so a host can avoid them by changing its address within its `/64`.
- **Connection tracking is switched on:** the Flood Guard rules need it, in `audit` as well as in `enforce`, so installing them enables connection tracking (conntrack) in the host's network namespace if nothing else has. The capability probe (at startup and in `wt-turret doctor`) does the same for a moment, also with mode `off`. A host that deliberately runs without conntrack then pays for the tracking, and its table (`nf_conntrack_max`) can fill up under load.
- **In `audit` a flood can lock out protected addresses too:** nothing is dropped, so a flood from outside can fill the connection tracking table. The kernel then drops packets of new connections from everybody, before any rule of Turret could accept them, so protected and whitelisted addresses lose new connections as well; existing ones go on. In a test 41 of 60 attempts from a protected address succeeded during such a flood, against 20 of 20 each with `off` and `enforce`. `enforce` prevents it for a flood from sources that exceed a threshold, because dropped packets leave no entry in the table; many sources that each stay below it can still fill it. Raise `net.netfilter.nf_conntrack_max` on a host that is reachable from the internet (an entry takes a few hundred bytes of memory), and switch to `enforce` once the reports in `audit` look right. `audit` stays the default, because `enforce` can block a legitimate source.
- **Bans on on-link IPv6 sources** also drop their neighbor discovery, which is ordinary ICMPv6 from the banned address. Once the neighbor entry expires the host can no longer resolve that address, so even traffic it only sends there stops. The Flood Guard in `enforce` has the same effect for `block_for`.
- **No Core, no new response:** while Core is unreachable, existing bans stay until they expire and the Flood Guard keeps working, but no new action is taken. Core high availability is a later-phase concern.
- **Agentless devices:** WatchTower sees their DNS queries and their contact with protected hosts, not their other traffic. Device response is limited as described in §3.7.4.
- **DNS blocks outlive Core:** the rule lives in Pi-hole or AdGuard Home. If Core stops, the rule stays until Core returns and removes expired rules; it can also be deleted there by hand.
- **Integration credentials on Core:** a compromised Core can change DNS filtering and read what the Home Assistant user can read. They are stored as `0600` files, with the least privilege each product allows.
- **Proxied attackers** can be detected but not blocked at the host (§3.3.7).
- **Diagnosis is inference:** `doctor` works from symptoms and can name the wrong cause (§6.3).
- **Scale:** designed for ~200 agents on one Core. Horizontal Core scaling is not planned for v1.
