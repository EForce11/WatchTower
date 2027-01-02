# Phase 2 (`wt-sentry`, v0.6.0): Design

**Status:** approved on 2027-01-01 with one change: container logs come through journald or a shared folder, not through a group (§3.3). Plan: `docs/superpowers/plans/2027-01-01-phase2-sentry.md`.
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
| Q3: Docker container logs | (a) journald log driver or shared folder; (b) privileged helper; (c) not in v0.6; (d) a separate group with read access to the log files only | **(a).** (d) works technically, but Sentry cannot learn the container's **name** that way: the name is only in a file that also holds passwords. A threat inside a container must be named, and it must be possible to isolate that container (§3.4) |

Both were tested on Debian 13 in a throwaway VM (Docker 26.1.5, OpenSSH 10.0); §3.1 and §3.3 give the results.

## 3. Log sources (`internal/sentry/source`)

### 3.1 journald (primary)

Sentry runs one child process: `/usr/bin/journalctl` with the fixed arguments `--output=export --follow --no-pager --quiet` and a start position: `--lines=0` at the first start, later the stored cursor (`--cursor=`). It uses no shell and an environment that contains only `LC_ALL=C`, and nothing from configuration or from a log becomes an argument except the cursor, which is checked against a strict pattern first, the time taken from it, and the boot ID of the kernel. If the child ends, Sentry starts it again at the last cursor with a growing delay (1 s to 60 s).

journalctl does not say when something is missing, so Sentry checks it:

- **The entry of the position is gone.** Sentry compares the first entry with the stored one. If none comes, it starts at the time inside the cursor (`--since=@SECONDS`).
- **Another boot.** journalctl orders the entries of different boots by time, so with a clock that went back (a Raspberry Pi has no battery clock) new entries would never come. Sentry first reads the rest of the older boots without `--follow`, and then follows the current boot alone (`_BOOT_ID=`) from its start. Damage in older boots cannot keep it from that: after a limited number of failures it leaves them with a gap.
- **Missing numbers.** journald numbers the entries of all its files together. Numbers that are left out are reported as a gap, at most one per minute, after 5 s in which a late entry can still come. A journal file that Sentry may not read looks the same, and the reason of repeated gaps says so. A change to numbers that do not fit within one boot is reported as a possible loss without a number, except in the first 5 minutes, in which journald opens its files and goes on after the highest number in them. A user who logs in for the first time later than that can cause such a report without a loss. If the clock was set back in between, a gap has no times.
- **A damaged entry**, at which journalctl ends each time. After three starts without a new entry, and a check that journalctl still works and that there is more to read, Sentry reports a gap and goes on one second later, then in growing steps (2, 4, 8, 15 and 30 seconds, 1, 5 and 15 minutes, one hour), and at last with new entries only. The steps count from the damaged entry, or from the last readable one where journalctl does not print the time of the other (seen in Ubuntu 24.04), so readable entries behind it can be lost too, for about as long as the way to it.

**Who wrote an entry decides what it can mean.** Fields that start with `_` are set by journald from kernel data, and a program cannot choose them. An entry becomes an `authentication` event only if `_UID` is 0 and `_COMM` is one of the expected programs (`sshd`, `sshd-session`, `sshd-auth`, `login`, `systemd-logind`), the name of `_EXE` matches if it is there, and `_SYSTEMD_CGROUP` is a place of the host. `sudo` and `su` are the exception: journald records them with the user who called them (seen in the test). They count if `_EXE` is a file of theirs (`/usr/bin/sudo`, `/usr/bin/su`, `/bin/su`, or those of sudo-rs and `sudo.ws` on Ubuntu) or absent, and are marked `source_trust=forgeable`, because a user can imitate that path in a namespace of their own. They carry no source address, so a forged one cannot lead to a ban. Entries that the container runtime forwards carry `CONTAINER_ID`; they never count as events of the host.

**`_UID=0` is not enough** (changed after the review of Task 4). Without user namespaces, root in a container is UID 0, and a container that mounts the log socket of the host (`/dev/log`) chooses its `_COMM`. So the cgroup decides:

- A place of the host is a `*.service` in `system.slice`, a `session-*.scope` in `user.slice`, or `init.scope`, and no part of the path belongs to a container: `docker-<id>`, a part with 64 hex characters, `libpod-<id>`, `libpod-payload-<id>`, `crio-` or `cri-containerd-<id>`, `kubepods*`, `lxc*`, `machine-*`, `machine.slice`. Below the service or session there is no `payload` and nothing that ends in `.service`, `.scope` or `.slice`, as `systemd-nspawn` creates it.
- Without `_SYSTEMD_CGROUP` there is no trust.
- The cgroup does not show a container that Podman started with `--cgroups=disabled`: it appears in the login session of its caller (seen on Debian 13). This limit is accepted, because whoever starts a rootful container is root.
- An entry from inside a container is `forgeable`, has no program name, and carries the container ID from the cgroup, because it is useful to know which container does this. Root in a guest, the owner of a delegated service and a user below `user@N.service` name the cgroups below their own, and can create `docker-<ID of another container>.scope`. So an ID counts only from where a runtime puts it: every parent is a slice of the host or a parent that a runtime makes (`docker`, `kubepods*`, `pod*`, `libpod_parent`, `machine.slice`), and below `lxc*`, `machine-*`, a service or a session there is none, except `libpod-payload-<id>` directly below a service of `system.slice` (Quadlet). The cgroup of a pod of Podman (`…libpod_pod_<id>.slice`, or the bare ID below `libpod_parent`) holds the ID of the pod and is passed over.

**Missing fields.** If a process ends right after it wrote, journald misses `_EXE`, and sometimes `_COMM` and the cgroup too (seen with `sudo` and `sshd` on Debian 13). So an absent `_EXE` counts like a matching one. If `_COMM`, `_EXE` and `_SYSTEMD_CGROUP` are all absent, `SYSLOG_IDENTIFIER` names the program: `sudo` and `su` always, `sshd`, `sshd-session`, `sshd-auth`, `login` and `systemd-logind` only with `_UID=0`. Such an entry is `source_trust=forgeable`, because the writer chose the identifier. In every other forgeable entry of the journal these five names are dropped, so a program of a user that calls itself `sshd` has no name. An identifier does not count if `_SYSTEMD_UNIT` is that of a container. A process in a container with the log socket of the host that ends at once can appear without any field of its origin; it then has the program name of its identifier, `sshd` too, and stays `forgeable`.

*Tested:* as an unprivileged user, `logger -t 'sshd[4242]' 'Failed password for root from 203.0.113.9 …'` produces a line in `auth.log` that looks real. In the journal, the same entry has `_UID=999` and `_COMM=logger`.

### 3.2 Files (fallback and web logs)

- `auth.log` and `secure` are read only if journald is not available. Their events carry `attrs.source_trust=forgeable`, `doctor` warns about it, and Core must not ban on them alone (input for v0.7).
- Web server logs: autodetected default paths of nginx, Apache and Caddy, plus paths from the configuration (for example the log folder of Nginx Proxy Manager).
- The tail follows a file across rename, create and copy-truncate, stores inode, offset, a short hash of the bytes before it and the time at which the file was made (a new file can get the inode of a removed one), and opens with `O_NOFOLLOW|O_NONBLOCK`; only regular files are read. In the path of a container log no part may be a symbolic link.
- After a rename, the old file is still read until the next rotation, for 1 hour at most. Uncompressed rotated files in between are read too. A compressed one that was not seen being read is a gap, also if it may have been read before a restart.
- A rotated file has the name of the log plus a number, a date or `old` after it (before its extension only a date or `.N`), and optionally a compression ending. Numbers and dates in the names give the order, else the time of change. Numbers may grow or fall with time: what lay beside the log while it was read is older; after a restart at least three files must show by their times of change that numbers grow, otherwise they fall as with logrotate.
- More than 1 GiB behind the end of a file is skipped, and a rotated file that is not finished after 10 minutes of reading is given up; both are gaps.
- Not seen: lines written to a file after it was given up; a rotated file that was removed or renamed to another form of name before it was read; a file refilled so that the bytes before the offset are the same.
- A file with such a name that somebody else made is read as a rotated one, unless it is a copy of the file read just before. If the file of the saved position is lost, rotated files that were read before may be read again; there is a gap then.
- A line is at most 16 KiB. The rest is discarded up to the next newline and counted.

### 3.3 Container logs

Two ways, neither of which needs more rights for Sentry:

1. **journald log driver (recommended).** One setting for the whole host, `"log-driver": "journald"` in `/etc/docker/daemon.json`, or `logging: {driver: journald}` per service in Compose. It applies to containers that are created afterwards, so existing ones must be recreated. `docker logs` keeps working. Podman normally logs to journald already.
2. **Shared folder**, for applications that write log files themselves, such as Nginx Proxy Manager. The operator names the path and the container in `sentry.yaml`.

*Tested:* with the journald driver an entry carries `CONTAINER_NAME`, `CONTAINER_ID` and `IMAGE_NAME`, with `_UID=0` and `_COMM=dockerd`.

Rules:

- The `CONTAINER_*` fields have no underscore, so any program can write them. Sentry accepts them only from `dockerd` (`_UID=0`, `_SYSTEMD_UNIT=docker.service`) or `conmon` with `_UID=0`, both only from a place of the host (§3.1); `conmon` also from its own scope `libpod-conmon-<id>.scope`, if the ID is that of `CONTAINER_ID_FULL`. From rootless Podman they are accepted with `source_trust=forgeable`.
- The text of a container log belongs to the container. It can produce `http_activity` events, never `authentication` events of the host.
- A logger cuts a long line and sends each piece as an entry of its own, and a later piece begins with text of a client, which could name any address. What is surely a later piece is no record: dockerd numbers them. conmon and journald do not say whether an entry is the rest of a line, and conmon reads a priority at the beginning of a piece that the client chooses, which hides whether it is from stdout or stderr. So such an entry is passed on as **uncertain**. Of a container of conmon only one priority is pending, that of the first piece of a cut line, and an entry is certain only while none is, its priority has been seen since the start or the last gap, and either a line of stdout (priority 6) has been seen or 10 s have passed, because the state can begin inside a line of stdout. A pending priority whose rest does not come within 10 s is given up with all that was known. A stream of stdout or stderr of systemd is certain after a whole line, while it is not broken. An uncertain line gives no address and no `X-Forwarded-For`, carries `attrs.uncertain=true`, and becomes an event only if it holds a whole request.
- An access log line that is cut still gives an event with what stands before the cut: `attrs.cut=true`, and status 0 if it is not there.
- An `http_activity` event from a line that a container runtime of the host handed on carries `attrs.source_trust=container`, because a compromised container can write any address into its own log and Core must be able to weigh that (Core's policy for it is decided in v0.7).
- Parsers are chosen by the format of the lines (common and combined access log), not by name.
- All containers share journald's rate limit for `docker.service` (by default 10,000 entries in 30 s). A noisy container can therefore push out entries of others. journald reports this ("Suppressed … messages"), and Sentry turns it into a reported gap.
- Sentry never changes the Docker configuration and is never in the `docker` group, which would amount to root.
- `doctor` counts the running containers from the cgroup tree, and says for how many it sees no log and what to do.

### 3.4 Naming and isolating a container

Every event that comes from a container carries a `Container` entity:

| Field | Source |
|---|---|
| `id` | journald field `CONTAINER_ID_FULL` (64 characters), or the cgroup of the process (`docker-<id>.scope`, `docker/<id>`, `libpod-<id>.scope`) |
| `name`, `image` | journald fields, or the configuration for a shared folder |
| `main_process` | `comm` of the first process in the cgroup |

Sentry remembers ID → name, so process, file and network findings in a container get its name once the container has logged through journald. For a container that never did, the name stays empty and the event has its ID, which is unique and sufficient for a response. Events from a shared folder may carry only the configured name, so they cannot be used as a target of isolation directly; how Turret or Core gets from such a name to an ID is decided in the v0.8 design.

**Isolation** is a response and thus belongs to Turret, decided by Core or an administrator. It is a requirement for v0.8, next to `ISOLATE_HOST`: an action `ISOLATE_CONTAINER` with the full container ID as its target (a name can be given to another container later). Turret, which runs as root, resolves the ID itself and does not trust the name that Sentry reports. The reverse action, the time limit and which key may sign it are decided in the v0.8 design. v0.6 makes sure that events carry what this needs.

## 4. From line to detection

```text
source → parser → WES event → rules → detection
                      └────────────────┴→ spool → Core (or log, without Core)
```

- **Parsers** (`internal/sentry/parse`) are pure functions with a fuzz test each. The sshd parser reads the address from the **end** of the line, because the attacker chooses the user name (`root from 198.51.100.1 port 22` is a possible name). IPv6 is supported; the old patterns accept only IPv4. sshd cuts a line at 500 bytes, and some lines have text of the client after the address or are escaped twice, so the end of a line is not always the address. A line in which the address is not certain gives an event without one, or with the address that an earlier line of the same connection gave.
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
- **Inventory** (`internal/sentry/inventory`, Q5): distribution, kernel, init system, package manager, listening ports with their user, running services, container runtime, and the running containers (ID, name if known, main process). A snapshot is sent at start and every 24 hours, and a change event when a check every 5 minutes finds a difference.
- **Services** (Q2): from the cgroup tree and the unit directories, without D-Bus. This needs no new dependency and shows what runs and what is enabled.

## 6. Connection to Core

- **Enrollment client:** creates an ECDSA P-256 key, sends a CSR with the one-time token and checks Core by the CA fingerprint that comes with the token. Without a matching fingerprint it does not send the token. The token comes from standard input or a file, never from an argument. The identity is a folder `identity-<number>/` (`0700`) in `/var/lib/watchtower-sentry` with `agent.key`, `agent.crt`, `ca.crt`, `agent.id` and `server.name` (`0600`); the symbolic link `identity` names the current one and is replaced in one step. The enrollment runs only as the owner of the state folder.
- **mTLS only** (TLS 1.3). The unencrypted connection of today is removed, also as an option.
- **Spool** (`internal/sentry/spool`): segment files of 1 MiB with a checksum per record, one queue per severity, and one sequence number over all. Sending merges the queues by sequence. When 256 MB are reached, the oldest segment of the lowest severity is removed, and time range, class and count are kept and reported. A damaged tail after a crash is cut off and counted. Data is synced every second, so a power failure can lose the last second.
- **Delivery** is at least once; Core removes duplicates by `event_id`. Reconnection waits 1 s to 5 min with jitter.
- **Commands:** Sentry passes the bytes of a `SignedCommand` to the Turret socket unread and returns the result.
- **Without Core** (`core.address` empty) Sentry logs detections locally and keeps no spool. This makes v0.6 usable for a trial before v0.7.

Every queue in the process is bounded. If a source is faster than the parser, it waits for journald and files, because both keep their data.

## 7. Contract additions (`proto/`)

- `Event.via`, `Event.device`, and the classes `dns_activity` and `device_inventory` (spec §4.1).
- New: class `host_inventory` with a message `HostInventory`; message `Container` (ID, name, image, main process) and `Event.container`; `PACKAGE_STATUS_UNKNOWN`; class `agent_health` for gaps and source errors.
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
| §3.3.1, §6.3 | Container logs through the journald driver or a shared folder; when `CONTAINER_*` fields count |
| §3.4.5, §7 Phase 4 | New requirement `ISOLATE_CONTAINER` for v0.8 |
| §3.3.2 | pacman; `medium` if there is no package database; second check after the package lock |
| §3.3.4, §7 | **IOC matching moves from Phase 2 to Phase 3.** The Phase 2 row of the roadmap does not name it, no call delivers a bundle yet, and only Core can sign one |
| §4.1 | `host_inventory`, `agent_health`, `Container` |
| §5.1 | The agent key is in `/var/lib/watchtower-sentry/`, not `/etc/watchtower/`: Sentry creates it and must not be able to write next to Turret's keys |
| §9 | Forgeable `auth.log`; containers without a journald driver have no name; containers share one journald rate limit; spool loss of up to one second |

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
| 7 | Binary, `doctor`, docs | VM test on Debian 13, Ubuntu 24.04 and AlmaLinux 9 with real SSH and web attacks; then release v0.6.0 |

Code that reads attacker data (3, 4, 6) gets a separate review that tries to break it. Target on a quiet host: at most 128 MB of memory for Sentry and `journalctl` together, and 0.2 CPU; measured in step 7.

## 12. Left to the implementer

Package boundaries below `internal/sentry`, the exact segment format, test layout, and the thresholds of the first rules within the limits of the regression corpus.
