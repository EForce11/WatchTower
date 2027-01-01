# Phase 2 (`wt-sentry`, v0.6.0): Design

**Status:** proposed, waiting for approval. The implementation plan follows after that.
**Date:** 2027-01-01
**Spec:** `docs/architecture.md` v3.4, §3.3, §4.1, §4.2, §6.3, §7 Phase 2. Where this document changes the spec, §9 below lists the change; the spec is updated in the first pull request of the phase.
**Input:** `2026-11-27-phase2-sentry-inputs.md` (questions Q1 to Q6).

## 1. Intent

Sentry tells Core accurately what happens on a host and what the host is. It reads data that attackers write, so it has the least privilege of all components, decides nothing and changes nothing.

**Goals**

- An agent on Debian or Ubuntu sees SSH, sudo and web attacks without tuning per host, including web services in Docker containers.
- A line that a local user or a container forged is not mistaken for a real event of the system.
- Nothing is missing silently: an unreadable source, a dropped event or a switched-off check is reported, by `doctor` and to Core.

**Non-goals in v0.6:** the Core side (v0.7), installer and packages (v0.7), network sensor (v0.10), auditd (v0.11), eBPF (after v1.0), Alpine and NixOS package verification.

**It would be a failure if** Sentry needed root or the `docker` group, if a log line could make it crash, hang or use memory without limit, or if normal use of a home server produced a stream of detections.

## 2. Decisions of the operator

| Question | Options | Decision |
|---|---|---|
| Q1: reading journald | (a) run `journalctl`; (b) write a journal file reader; (c) require rsyslog | **(a).** Each distribution's own `journalctl` reads its own format. (b) means maintaining a binary format with several compressions. (c) needs extra setup and keeps the forgery problem of §3.1 |
| Q3: Docker container logs | (a) journald log driver or shared folder; (b) privileged helper; (c) not in v0.6; (d) a separate group with read access to the log files only, set up at installation | **(d)**, proposed by the operator, with (a) where it is not possible |

Both were tested on Debian 13 in a throwaway VM (Docker 26.1.5, OpenSSH 10.0); §3.1 and §3.3 give the results.

## 3. Log sources (`internal/sentry/source`)

### 3.1 journald (primary)

Sentry runs one child process: `/usr/bin/journalctl` with the fixed arguments `--output=export --follow --no-pager --quiet` and a start position (the stored cursor, or `--lines=0` at the first start). It uses no shell and an empty environment, and nothing from configuration or from a log becomes an argument except the cursor, which is checked against a strict pattern first. If the child ends, Sentry starts it again at the last cursor with a growing delay (1 s to 60 s).

**Who wrote an entry decides what it can mean.** Fields that start with `_` are set by journald from kernel data, and a program cannot choose them. An entry becomes an `authentication` event only if `_UID` is 0 and `_COMM` is one of the expected programs (`sshd`, `sshd-session`, `sshd-auth`, `sudo`, `su`, `login`, `systemd-logind`). Entries that the container runtime forwards carry `CONTAINER_ID`; they never count as events of the host.

*Tested:* as an unprivileged user, `logger -t 'sshd[4242]' 'Failed password for root from 203.0.113.9 …'` produces a line in `auth.log` that looks real. In the journal, the same entry has `_UID=999` and `_COMM=logger`.

### 3.2 Files (fallback and web logs)

- `auth.log` and `secure` are read only if journald is not available. Their events carry `attrs.source_trust=forgeable`, `doctor` warns about it, and Core must not ban on them alone (input for v0.7).
- Web server logs: autodetected default paths of nginx, Apache and Caddy, plus paths from the configuration (for example the log folder of Nginx Proxy Manager).
- The tail follows a file across rename, create and copy-truncate, stores inode and offset, and opens with `O_NOFOLLOW|O_NONBLOCK`; only regular files are read.
- A line is at most 16 KiB. The rest is discarded up to the next newline and counted.

### 3.3 Docker containers

At installation the operator can let Sentry read container logs. A new group `watchtower-docker-logs` then gets access control list (ACL) entries:

| Path | Group gets |
|---|---|
| `/var/lib/docker` | `--x` |
| `/var/lib/docker/containers` | `r-x`, and the default entry `r-X` for everything created later |
| existing container directories and `*-json.log*` | `r-x` and `r--` |

*Tested:* the log stays readable after rotation, for containers created later, after a container restart and after a restart of Docker. `config.v2.json` and `hostconfig.json`, which hold environment variables and thus passwords, stay unreadable. Writing is refused. Not tested: other Docker versions, `userns-remap`, SELinux hosts.

What follows from the test:

- After a restart of Docker the group can no longer **list** `containers/`. Sentry therefore takes container IDs from the cgroup tree (`docker-<id>.scope`, or `docker/<id>` with the cgroupfs driver), which needs no rights.
- Container **names** are only in the unreadable file. Events carry the container ID and the name of its main process, for example `nginx`. With the journald driver they carry the name too.
- The text of a container log belongs to the container. It can produce `http_activity` events, never `authentication` events of the host.
- Parsers are chosen by the format of the lines (common and combined access log), not by name.

Until v0.7 brings the installer, `scripts/docker-log-access.sh` does this. It supports `--remove` and prints what it changes. Sentry itself never changes permissions. `doctor` reports each container whose log it cannot read, and the next step: run the script, use the journald driver, or share the log folder. Rootless Docker and a different `data-root` are reported as unsupported in v0.6. Podman normally logs to journald, and its containers are seen there.

The group reads the logs of **all** containers, and applications sometimes log secrets. Sentry sends parsed fields and no raw lines of containers.

## 4. From line to detection

```text
source → parser → WES event → rules → detection
                      └────────────────┴→ spool → Core (or log, without Core)
```

- **Parsers** (`internal/sentry/parse`) are pure functions with a fuzz test each. The sshd parser reads the address from the **end** of the line, because the attacker chooses the user name (`root from 198.51.100.1 port 22` is a possible name). IPv6 is supported; the old patterns accept only IPv4.
- **Trusted proxies** (`internal/sentry/proxy`) implement §3.3.7. The Cloudflare ranges are a list in the repository with its date, never downloaded at runtime.
- **Rule engine** (`internal/rules`): the Sigma subset of §4.2 with `event_count`, `value_count` and `temporal`. Regular expressions are RE2, so none can hang. Correlation state is bounded: at most 50,000 groups, the least recently used goes first, and evictions are counted. Rules are embedded in the binary.
- **First rules:** SSH brute force, SSH user enumeration, a successful SSH login after failures, sudo failures, web path scan, path traversal, SQL injection and command injection in the **request path and query**. The query is matched in memory and not sent. Old patterns that match ordinary requests (`.php`, `;`, `--`, `#`) are not converted; they stay as `no_match` samples.
- **Volume:** all `authentication` events are sent. Of `http_activity`, Sentry sends those with a status of 400 or more and those that a rule matched; `http.forward: all` sends every one.

## 5. Host observation

- **FIM** (`internal/sentry/fim`): the path list of §3.3.2. Events for one file within 2 s are merged. SHA-256 up to 64 MB. If the kernel reports a lost queue or the watch limit is reached, Sentry reports it and compares the watched directories again.

  | Result | Severity |
  |---|---|
  | Same as the package manifest | `low` |
  | Different from the manifest, binary or unit file | `high` |
  | Owned by no package, in a system binary directory | `high` |
  | Changed package configuration file under `/etc` | `medium` |
  | No readable package database | `medium`, `package_status = UNKNOWN` |

  While packages are being installed, files change before the manifest does. A mismatch is therefore checked again after the package lock is free, at most 10 minutes later. The event says that it waited; the result of the check alone sets the severity.
- **Package managers:** dpkg, rpm (`go-rpmdb` with a pure-Go SQLite; builds with `CGO_ENABLED=0`) and pacman. CI tests dpkg; rpm and pacman are tested with recorded databases and count as "expected to work" (§6.1).
- **Processes:** Tier C of §3.3.3, polling `/proc` every 2 s.
- **Metrics:** own parser for `/proc`, which removes `gopsutil` and its dependencies. One sample per minute.
- **Inventory** (`internal/sentry/inventory`, Q5): distribution, kernel, init system, package manager, listening ports with their user, running services, container runtime and container count. A snapshot is sent at start and every 24 hours, and a change event when a check every 5 minutes finds a difference.
- **Services** (Q2): from the cgroup tree and the unit directories, without D-Bus. This needs no new dependency and shows what runs and what is enabled.

## 6. Connection to Core

- **Enrollment client:** creates an ECDSA P-256 key (`/var/lib/watchtower-sentry/agent.key`, `0600`), sends a CSR with the one-time token and checks Core by the CA fingerprint that comes with the token. Without a matching fingerprint it does not send the token.
- **mTLS only** (TLS 1.3). The unencrypted connection of today is removed, also as an option.
- **Spool** (`internal/sentry/spool`): segment files of 1 MiB with a checksum per record, one queue per severity, and one sequence number over all. Sending merges the queues by sequence. When 256 MB are reached, the oldest segment of the lowest severity is removed, and time range, class and count are kept and reported. A damaged tail after a crash is cut off and counted. Data is synced every second, so a power failure can lose the last second.
- **Delivery** is at least once; Core removes duplicates by `event_id`. Reconnection waits 1 s to 5 min with jitter.
- **Commands:** Sentry passes the bytes of a `SignedCommand` to the Turret socket unread and returns the result.
- **Without Core** (`core.address` empty) Sentry logs detections locally and keeps no spool. This makes v0.6 usable for a trial before v0.7.

Every queue in the process is bounded. If a source is faster than the parser, it waits for journald and files, because both keep their data.

## 7. Contract additions (`proto/`)

- `Event.via`, `Event.device`, and the classes `dns_activity` and `device_inventory` (spec §4.1).
- New: class `host_inventory` with a message `HostInventory`; message `Container` (ID, name, image, main process); `PACKAGE_STATUS_UNKNOWN`; class `agent_health` for gaps and source errors.
- `StreamEvents` becomes bidirectional. Today Core can acknowledge only when the stream ends, so the spool could not delete what was sent. No release has used this call yet.
- `HeartbeatRequest` gets the state of each source.

## 8. Turret changes carried over from Phase 1.5

They form a pull request of their own, before the Sentry work:

1. Refresh the protected addresses right after a network change (rtnetlink events), and every 5 s while there is no default gateway.
2. Warn when entries disappear from the whitelist file.
3. Refuse the start if the state directory or its parent does not belong to root.
4. `moveAside` reports and removes the extra link; clear the error state of the resolver file together with its servers.
5. `doctor` shows errors of marker and table, and accepts a socket path.
6. Small items: `block_for` error with the key name, the two weak tests, and the guard and leak of `heldlock`.

## 9. Changes to the spec

| Place | Change |
|---|---|
| §1.2, §3.3 | Sentry may run exactly one program, `journalctl`, as §3.1 describes |
| §3.3.1 | journald becomes the primary source; who wrote an entry decides whether it counts; `auth.log` is a fallback marked as forgeable |
| §3.3.1, §6.1, §6.3 | Docker logs through the group `watchtower-docker-logs` |
| §3.3.2 | pacman; `medium` if there is no package database; second check after the package lock |
| §3.3.4, §7 | **IOC matching moves from Phase 2 to Phase 3.** The Phase 2 row of the roadmap does not name it, no call delivers a bundle yet, and only Core can sign one |
| §4.1 | `host_inventory`, `agent_health`, `Container` |
| §5.1 | The agent key is in `/var/lib/watchtower-sentry/`, not `/etc/watchtower/`: Sentry creates it and must not be able to write next to Turret's keys |
| §9 | Forgeable `auth.log`; container names; secrets in container logs; spool loss of up to one second |

**Q4** (Flood Guard events to Core) stays in Phase 3, as §3.4.3 says.

## 10. Existing code

| File | Finding | Decision |
|---|---|---|
| `logwatcher.go` | Loses data on rotation, can panic because `Close` closes a channel that is still written to, stops at a line over 64 KiB, stores half lines as complete | Rewrite |
| `patterns.go` | IPv4 only; `--`, `#`, `;` and `.php` match ordinary traffic; works on raw lines | Replace with rules |
| `metrics.go` | Works, but through `gopsutil`, against §3.3.4 | Rewrite, small |
| `cmd/wt-sentry` | Unencrypted connection; continues with defaults if the configuration is broken | Rewrite; a broken configuration stops the start |

Useful test cases of the old files are moved into the rule samples.

## 11. Order of work

Each step is one pull request with fewer than 100 commits and leaves `master` working.

| # | Pull request | Done when |
|---|---|---|
| 1 | Spec and contracts | `make proto-check` passes |
| 2 | Turret follow-ups (§8) | netns tests, including a new gateway that is protected within 2 s |
| 3 | Sources and parsers | a forged `logger` line gives no event; rotation loses no line; fuzz tests run clean |
| 4 | Trusted proxies, rule engine, first rules | regression corpus of §7 passes; a forged `X-Forwarded-For` is ignored |
| 5 | Spool, connection, enrollment | spool survives `SIGKILL`, keeps its limit and reports gaps, tested against a fake Core |
| 6 | FIM, packages, inventory, processes, metrics | a package upgrade in a Debian container gives only `low` |
| 7 | Binary, `doctor`, Docker log script, docs | VM test on Debian 13, Ubuntu 24.04 and AlmaLinux 9 with real SSH and web attacks; then release v0.6.0 |

Code that reads attacker data (3, 4, 6) gets a separate review that tries to break it. Target on a quiet host: at most 128 MB of memory for Sentry and `journalctl` together, and 0.2 CPU; measured in step 7.

## 12. Left to the implementer

Package boundaries below `internal/sentry`, the exact segment format, test layout, and the thresholds of the first rules within the limits of the regression corpus.
