# Phase 2: `wt-sentry` (v0.6.0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An unprivileged sensor that turns journald, log files, file changes, processes and host facts into WES events and detections, and delivers them to Core without silent loss.

**Architecture:** Sources emit `source.Record`s that say who wrote them. Pure parsers turn records into `synapsev1.Event`s, the rule engine adds detections, and a spool on disk feeds one mTLS connection to Core. Without a Core address, detections go to the log. Seven pull requests (A to G) follow each other; each leaves `master` working.

**Tech Stack:** Go 1.26 (`CGO_ENABLED=0`), `fsnotify`, gRPC with mTLS, `yaml.v3`, `knqyf263/go-rpmdb` with `glebarez/go-sqlite`; `gopsutil` is removed.

**Spec:** `docs/superpowers/specs/2027-01-01-phase2-sentry-design.md` (the design) and `docs/architecture.md`, which Task 1 brings into line with it.

## Global Constraints

- `CGO_ENABLED=0 go build ./...` works after every task. `make verify` passes before every pull request. golangci-lint v1.64.8 is clean.
- Each pull request has fewer than 100 commits. Conventional Commits with a lowercase description. Code, comments and docs in English.
- Sentry never runs as root, is never in the `docker` group, changes no file outside `/var/lib/watchtower-sentry`, and starts no program except `/usr/bin/journalctl`.
- Every buffer, map and queue that outside data can fill has a limit, and every discarded item is counted and reported.
- Limits: line 16 KiB; correlation groups 50,000; hash size 64 MB; spool 256 MB, segments 1 MiB; `raw_excerpt` 512 bytes; attributes 16 keys, 64-byte keys, 256-byte values.
- Every parser of outside data has a `Fuzz…` test with a seed corpus, run for 60 s before its pull request.
- Tests that depend on the environment skip with `testenv.Skip`. Netns tests keep `-p 1`.
- `_UID` and `_COMM` decide whether a journal entry counts as a host event. `CONTAINER_*` counts only from `dockerd` or `conmon`.
- Text from a log is never written to a terminal or log without `strconv.Quote` or a structured log field.
- Broken configuration stops the start; unknown keys are an error.

## Review Focus

1. **An SSH user name that looks like a log line** (`root from 198.51.100.1 port 22`): the real address is reported, never the one in the name (Task 6).
2. **journald removed the stored position** (vacuum, or a machine that was off for long): Sentry goes on with the oldest entry it has and reports a gap, instead of stopping or looping (Task 4).
3. **Log rotation with `copytruncate` while lines are written:** nothing is read twice as new, and what was lost is not hidden (Task 5).
4. **The clock jumps back or forward:** correlation windows and spool order keep working, and no window stays open for hours (Tasks 9 and 11).
5. **A normal day on a home server** (package upgrade, monitoring requests every few seconds, a family member who mistypes a password twice): no detection above `low` (Tasks 10, 15 and 20).

## File Structure

```text
proto/watchtower/synapse/v1/{event,agent}.proto   contract additions
internal/sentry/config/      strict configuration of Sentry
internal/sentry/source/      Record, Trust, journald, file tail, positions
internal/sentry/container/   cgroup → container, ID → name
internal/sentry/parse/       sshd, sudo/su, access logs → events
internal/sentry/proxy/       trusted proxies, Cloudflare ranges
internal/rules/              compile.go, match.go, correlate.go, samples.go (next to spec.go)
internal/sentry/spool/       segments, limits, gaps
internal/sentry/enroll/      key, CSR, CA fingerprint
internal/sentry/link/        mTLS stream, heartbeat, commands to Turret
internal/sentry/pkgdb/       dpkg, rpm, pacman
internal/sentry/fim/         watches, verification, severity
internal/sentry/proc/        Tier C processes, metrics
internal/sentry/inventory/   host facts
internal/sentry/agent/       wires everything together
internal/sentry/doctor/      checks and output
internal/testenv/fakecore/   a Core for tests: CA, enrollment, stream
cmd/wt-sentry/main.go        run | enroll | doctor | version
```

`internal/sentry/{logwatcher,metrics,patterns}*.go` are deleted when their replacement is in place (Tasks 5, 16, 10).

---

## Pull request A: spec and contracts

### Task 1: Architecture v3.5 and protobuf contracts

**Files:** Modify `docs/architecture.md`, `proto/watchtower/synapse/v1/event.proto`, `proto/watchtower/synapse/v1/agent.proto`, `pkg/synapse/v1/validate.go`, `rules/wes-mapping.yaml`, `CHANGELOG.md`; regenerate `pkg/synapse/v1/*.pb.go`. Test `pkg/synapse/v1/validate_test.go`.

**Interfaces, produces:**

```protobuf
// Event
Endpoint via = 15;  Device device = 16;  Container container = 17;  HostInventory host = 18;  Health health = 19;
// EventClass: DNS_ACTIVITY = 8, DEVICE_INVENTORY = 9, HOST_INVENTORY = 10, AGENT_HEALTH = 11
// PackageStatus: UNKNOWN = 4
message Container { string id = 1; string name = 2; string image = 3; string main_process = 4; }
message Device { string id = 1; string mac = 2; string vendor = 3; string name = 4; repeated string addresses = 5; }
message HostInventory {
  string os_id = 1; string os_version = 2; string kernel = 3; string init_system = 4; string package_manager = 5;
  repeated Listener listeners = 6; repeated Service services = 7; repeated Container containers = 8;
  string container_runtime = 9; bool snapshot = 10;  // false: only what changed
}
message Listener { string proto = 1; string ip = 2; uint32 port = 3; uint32 uid = 4; }
message Service { string name = 1; bool running = 2; bool enabled = 3; }
message Health { string source = 1; string reason = 2; google.protobuf.Timestamp from = 3; google.protobuf.Timestamp to = 4; uint64 lost = 5; EventClass lost_class = 6; }
// agent.proto
rpc StreamEvents(stream StreamEventsRequest) returns (stream StreamEventsResponse);
message SourceState { string name = 1; bool ok = 2; string reason = 3; }
// HeartbeatRequest: repeated SourceState sources = 7;
```

- [ ] **Step 1:** Write `TestValidateEventLimits` cases: 1001 listeners, 1001 services or 1001 containers → `ErrInventoryTooLong`; a `container.id` that is neither empty nor 64 lowercase hex characters → `ErrContainerID`; a container with only a name (shared folder) → valid.
- [ ] **Step 2:** `go test ./pkg/synapse/v1/` → FAIL (undefined).
- [ ] **Step 3:** Change the `.proto` files, run `make proto`, extend `ValidateEvent`, and add `container.id`, `container.name`, `container.image`, `via.ip`, `http.method`, `http.user_agent`, `http.query` and `source_trust` (from `attrs.source_trust`) to the mapping. `http.query` exists only inside Sentry and has no protobuf field.
- [ ] **Step 4:** `make proto-check && go test ./pkg/... ./internal/rules/` → PASS.
- [ ] **Step 5:** Apply every row of design §9 to `docs/architecture.md`, as v3.5 with an entry in the version history. Add `ISOLATE_CONTAINER` as a requirement to §3.4.5 and to the Phase 4 row: target is the full container ID, Turret resolves it itself, signing and time limit are decided in the v0.8 design.
- [ ] **Step 6:** Commit as `feat(synapse): add container, device and inventory contracts` and `docs: update the architecture to v3.5`. Open pull request A.

---

## Pull request B: Turret follow-ups

### Task 2: Protected addresses follow the network

**Files:** Create `internal/turret/safety/netchange.go` and its test (`netns` tag). Modify `internal/turret/safety/protected.go`, `cmd/wt-turret/main.go` (`refreshProtected`, `runDaemon`). Test `cmd/wt-turret/refresh_netns_test.go`.

**Interfaces, produces:** `func WatchNetwork(ctx context.Context, log *slog.Logger) <-chan struct{}` (capacity 1, signals are merged); `func (p *Protected) HasGateway() bool`; `func (p *Protected) WhitelistRemoved(old *Protected) []netip.Prefix`. `refreshProtected` gets a further argument `changed <-chan struct{}`.

- [ ] **Step 1:** Write `TestNewGatewayProtectedSoon`: start the daemon without a default route, add one, and expect the gateway in the allow set within 2 s. Write `TestNetworkEventStorm`: 1,000 address changes cause at most 1 refresh per second. Write `TestWhitelistShrinkWarns`: remove one line, and expect exactly one warning that names the prefix.
- [ ] **Step 2:** `make test-netns` → the new tests FAIL.
- [ ] **Step 3:** Implement with an rtnetlink socket for the groups link, IPv4/IPv6 address and route. The socket is read only; an overrun (`ENOBUFS`) counts as a change. If it cannot be opened, log it once and keep the 60 s interval. Without a gateway, refresh every 5 s. Never hold a lock while asking the kernel; use the existing bounded calls.
- [ ] **Step 4:** `make test-netns` → PASS. Commit `feat(turret): refresh protected addresses on network changes`.

### Task 3: Deferred minor items

**Files:** Modify `cmd/wt-turret/main.go` (`moveAside`, `acquireLock`, `doctor`), `internal/turret/safety/protected.go` (`fileStub`), `internal/turret/config/config.go` (`explainBlockFor`), `internal/testenv/heldlock/heldlock.go`, `internal/turret/engine/engine_test.go`, `cmd/wt-turret/capability_test.go`, and the README section on Turret.

- [ ] **Step 1:** Write the failing tests:

| Test | Expectation |
|---|---|
| `TestStateDirOwner` | state directory or its parent not owned by root, or writable by others → start refused; the message names the directory and the `chown`/`chmod` command. In the test the expected owner is a parameter |
| `TestMoveAsideRemovesLink` | if removing the source fails, the new link is gone and the error names the file |
| `TestStubTroubleLoggedAgain` | link → plain file → broken link logs the trouble twice |
| `TestBlockForNamesKey` | `block_for: 60` → the error contains `flood_guard.block_for` and `60s` |
| `TestDoctorShowsTableError` | an unreadable marker or table → a `✖` line and exit code 1 |
| `TestDoctorSocketFlag` | `doctor --socket PATH` checks PATH |
| `TestMayHoldOnlyTempDir` | heldlock refuses a path outside `t.TempDir()`, and a failed start leaves no goroutine or open file |

- [ ] **Step 2:** Run them → FAIL. Implement. Make `TestBanNotAppliedAfterProtectedRefresh` fail when the check is moved outside the lock (verify by moving it once), and give `TestDoctor` and `TestDoctorNamesDisabledDaemon` their own paths, so that a Turret on the machine or `-count=5` does not matter.
- [ ] **Step 3:** `make verify` and `go test -count=5 ./cmd/wt-turret/` → PASS. One commit per row. Open pull request B.

---

## Pull request C: sources and parsers

### Task 4: Configuration, records and journald

**Files:** Create `internal/sentry/config/config.go`, `internal/sentry/source/{record,positions,export,journald}.go`, each with a test.

**Interfaces, produces:**

```go
package source
type Trust uint8
const ( TrustForgeable Trust = iota; TrustContainer; TrustSystem )
type Record struct {
    Time time.Time; Program, Text, Source string  // Program: _COMM, or the syslog tag of a file
    PID int                                       // 0: unknown
    Trust Trust; Container *synapsev1.Container
    Pos string                                    // journal cursor, or "inode:offset"
}
type Gap struct { Source, Reason string; From, To time.Time; Lost uint64 }
type Sink interface { Record(context.Context, Record) error; Gap(Gap) }  // Record blocks: back-pressure
func ReadExport(r io.Reader, emit func(fields map[string][]byte) error) error
type Journald struct { Command []string; Positions *Positions; Log *slog.Logger }
func (j *Journald) Run(ctx context.Context, out Sink) error
func OpenPositions(path string) (*Positions, error)
func (p *Positions) Get(source string) string
func (p *Positions) Set(source, pos string)       // written once per second and at Close, by rename

package config
func Load(path string) (Config, error)            // strict
```

`Config` keys with defaults: `state_dir: /var/lib/watchtower-sentry`; `core.address: ""`; `core.server_name`; `logs.journald: auto` (`auto|on|off`); `logs.files: []` of `{path, container}`; `http.forward: notable` (`notable|all`); `proxies.trusted: []`; `proxies.cloudflare: false`; `fim.paths` (spec §3.3.2); `fim.extra_paths: []`; `spool.max_mb: 256` (16 to 4096); `turret_socket: /run/watchtower/turret.sock`. The agent ID comes from enrollment, and without one it is `local`.

- [ ] **Step 1:** Write the tests:

| Test | Expectation |
|---|---|
| `TestReadExport` | text fields, binary fields (name, newline, 64-bit little-endian length, data), several entries |
| `TestReadExportLimits` | a field over 16 KiB is cut and counted; over 64 fields per entry the rest is skipped; a declared length of 2^63 allocates nothing |
| `TestTrustOfEntry` | `_UID=0,_COMM=sshd-session` → `TrustSystem`; `_UID=999,_COMM=logger,SYSLOG_IDENTIFIER=sshd` → `TrustForgeable`; `_UID=1000,_COMM=sudo,_EXE=/usr/bin/sudo` → `TrustForgeable` with `Program=sudo`; the same with `_EXE=/home/a/sudo` or none → `Program` empty; `_UID=0,_COMM=dockerd,_SYSTEMD_UNIT=docker.service,CONTAINER_NAME=web,CONTAINER_ID_FULL=…` → `TrustContainer` with name and full ID; any other program with `CONTAINER_NAME` → `TrustForgeable` and no container; `conmon` with `_UID=0` → `TrustContainer`; `conmon` with `_UID=1000` (rootless Podman) → `TrustForgeable` with the container |
| `TestCursorPattern` | only `^[A-Za-z0-9=;]{1,512}$` becomes an argument; anything else starts with `--lines=0` and gives a gap |
| `TestJournaldRestart` | a fake command that exits after 3 entries is started again with the last cursor; the delay grows from 1 s to 60 s (injected clock) |
| `TestCursorGone` | the command rejects the cursor → Sentry goes on with the oldest entry after the saved time and sends one gap (Review Focus 2) |
| `TestSuppressedMessages` | a journald message `Suppressed 4711 messages from docker.service` → `Gap{Lost: 4711}` |
| `TestConfigStrict` | unknown key, `spool.max_mb: 5`, `proxies.trusted: [0.0.0.0/0]` → error that names the key |

- [ ] **Step 2:** Run → FAIL. Implement. The child gets an empty environment except `LC_ALL=C`, `Pdeathsig: SIGKILL` (started from a goroutine that holds its OS thread until the child ends, because the signal follows the thread), its own process group, and stderr limited to 4 KiB for the error report. `auto` means on if `/usr/bin/journalctl` exists and reading one entry works.
- [ ] **Step 3:** `go test -race ./internal/sentry/...` → PASS; `go test -fuzz=FuzzReadExport -fuzztime=60s ./internal/sentry/source/` → no crash. Commit.

### Task 5: File tail

**Files:** Create `internal/sentry/source/file.go`, `discover.go` and tests. Delete `internal/sentry/logwatcher.go` and its test.

**Interfaces, produces:** `type File struct { Path string; Trust Trust; Container *synapsev1.Container; Positions *Positions; Log *slog.Logger }` with `Run(ctx, Sink) error`; `func Discover(journald bool) []File`, which returns existing default logs of nginx, Apache (`apache2`, `httpd`) and Caddy, and `auth.log` or `secure` only if `journald` is false.

- [ ] **Step 1:** Write the tests: rename plus create loses none of 10,000 lines written during it; `copytruncate` during writing gives no line twice, and a detected truncation gives a gap with an unknown number (Review Focus 3); a half line is emitted only after its newline; a 1 MiB line gives one record of 16 KiB and a count; a restart goes on at the stored offset; another inode starts at 0; a FIFO, a device and a symbolic link are refused with a reason; a missing file is picked up when it appears; an unreadable file is a reported state, not an exit.
- [ ] **Step 2:** Run → FAIL. Implement with inotify on the directory and a check every 2 s, because inotify is missing on some file systems. Read the old file to its end before switching.
- [ ] **Step 3:** `go test -race -count=20 ./internal/sentry/source/` → PASS. Commit `feat(sentry): follow log files across rotation`.

### Task 6: Authentication parsers

**Files:** Create `internal/sentry/parse/{parse,auth}.go`, `testdata/auth/*.txt` and tests.

**Interfaces, produces:** `func NewAuth() *Auth` and `func (a *Auth) Parse(r *source.Record) *synapsev1.Event` (nil if it is not an authentication event, or if it repeats an attempt that was already reported). Parsers leave `event_id` and `agent_id` empty; the agent (Task 18) fills them in. `func NewID(t time.Time, agentID, source, pos string, n int) string` gives a UUIDv7 whose random bits come from SHA-256 over the arguments, so a record that is read again after a crash keeps its ID and Core can remove the duplicate.

- [ ] **Step 1:** Write `TestAuth` with real lines of OpenSSH 8.4, 9.2 and 10.0, sudo and su: failed and accepted password, accepted key, invalid user, `Connection closed by invalid user … [preauth]`, `maximum authentication attempts exceeded`, PAM failure, `sudo: 3 incorrect password attempts`. IPv4, IPv6 and IPv6 with zone. One failed attempt that OpenSSH logs in several lines gives **one** failure event, decided per PID (at most 4096 PIDs are remembered, each for 10 min): `Invalid user` reports a failure, and the first `Failed … for invalid user` of the same PID does not; every further `Failed …` line does; `Connection closed by invalid user` or `… authenticating user` reports one only if that PID had none yet, which covers hosts that allow only keys.

```go
// Review Focus 1
{"Failed password for invalid user root from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 4711 ssh2", "203.0.113.9"},
{"Invalid user a from 198.51.100.1 port 22 from 203.0.113.9 port 4711", "203.0.113.9"},
```

  `TestAuthTrust`: a record with `TrustContainer` gives nil; with `TrustForgeable` from a file, `attrs["source_trust"]` is `forgeable`; with `TrustForgeable` from journald it gives nil for `sshd`, and for `sudo` and `su` an event with `source_trust=forgeable`. `TestNewID`: same arguments → same ID; the version and variant bits are right.
- [ ] **Step 2:** Run → FAIL. Implement by matching from the end of the line with anchored patterns. User names are cut to 64 bytes, and control characters are replaced.
- [ ] **Step 3:** PASS, plus `FuzzAuth` for 60 s with the property: a reported address always stands in the last `from … port …` of the line. Commit.

### Task 7: Containers and access logs

**Files:** Create `internal/sentry/container/container.go`, `internal/sentry/parse/access.go` and tests.

**Interfaces, produces:**

```go
package container
type Registry struct{ … }                                     // at most 4096 entries
func New(cgroupRoot, procRoot string) *Registry
func (r *Registry) Learn(c *synapsev1.Container)               // from journald
func (r *Registry) OfPID(pid int) *synapsev1.Container         // nil: not in a container
func (r *Registry) Running() ([]*synapsev1.Container, error)

package parse
type Request struct { Event *synapsev1.Event; Query, ForwardedFor string }  // Query never leaves Sentry
func Access(r *source.Record) *Request
```

- [ ] **Step 1:** Tests for the registry with a fake tree: cgroup v2 with the systemd driver (`docker-<id>.scope`), cgroupfs (`/docker/<id>`), Podman (`libpod-<id>.scope`), cgroup v1 and nested paths; a folder whose name only resembles an ID gives nil; `Learn` adds the name to a later `OfPID`; an ID that ends is removed after 1 h.
- [ ] **Step 2:** Tests for access logs: common, combined, combined with a trailing `"$http_x_forwarded_for"`, IPv6, escaped quotes in the user agent, a request line that is no HTTP (`\x16\x03\x01`), an absolute URL, a 16 KiB path (cut to 1024 bytes). Caddy's JSON access log (`logger` begins with `http.log.access`) is the third format, read with a strict size limit; it can come from a file or from the journal of `caddy.service`. A line in another format gives nil. A record with `TrustForgeable` carries `attrs["source_trust"]=forgeable`. The path is decoded once for matching, and the sent path has no query.
- [ ] **Step 3:** Run → FAIL, implement, → PASS. `FuzzAccess` for 60 s: no crash, and every event passes `ValidateEvent`. Commit. Review that tries to break Tasks 4 to 7, then open pull request C.

---

## Pull request D: proxies and detection

### Task 8: Trusted proxies

**Files:** Create `internal/sentry/proxy/{proxy.go,cloudflare.go}` and a test.

**Interfaces, produces:** `func New(trusted []netip.Prefix, cloudflare bool) *Set`; `func (s *Set) Resolve(ev *synapsev1.Event, forwarded string)`, which sets `src` and `via`.

- [ ] **Step 1:** Write `TestResolve`:

| Peer | Header | `src` | `via` |
|---|---|---|---|
| untrusted 203.0.113.5 | `198.51.100.1` | 203.0.113.5 | none |
| trusted 172.18.0.2 | `198.51.100.1, 203.0.113.9` | 203.0.113.9 | 172.18.0.2 |
| trusted, two trusted hops | `203.0.113.9, 172.18.0.3` | 203.0.113.9 | 172.18.0.2 |
| trusted | `garbage` or more than 32 entries | empty, `attrs.client=unknown` | 172.18.0.2 |
| trusted | empty | empty, `attrs.client=unknown` | 172.18.0.2 |

  The last two rows matter: a proxy must never appear as the attacker.
- [ ] **Step 2:** Implement. The Cloudflare list carries its date and source. Run → PASS. Commit.

### Task 9: Rule engine

**Files:** Create `internal/rules/{compile,match,correlate,samples}.go` and tests. Modify `internal/rules/spec.go`, `rules/README.md`. Create `rules/embed.go` (`package rulepack`, `embed.FS`).

**Interfaces, produces:**

```go
type Fields map[string]string                              // WES path → value
func FieldsOf(ev *synapsev1.Event, query string) Fields
func Compile(fsys fs.FS, tier synapsev1.CollectorTier) (*Engine, []Inactive, error)
type Inactive struct{ Title, Reason string }               // e.g. requires: process_exec on Tier C
type Finding struct { RuleID, Title string; Level synapsev1.Severity; Group map[string]string; Count int; First, Last time.Time; Response *Response; EventIDs []string }
func (e *Engine) Eval(now time.Time, id string, f Fields) []Finding
func (e *Engine) Evicted() uint64
```

- [ ] **Step 1:** Tests for matching: equality without regard to case, lists (OR), maps (AND), `*` and `?`, the modifiers `contains`, `startswith`, `endswith`, `re`, `cidr`, `all`; conditions with `and`, `or`, `not`, brackets, `1 of sel*`, `all of them`; unknown modifier, field or condition → error that names file and rule. A missing field never matches, also under `not` only if the selection itself needs it.
- [ ] **Step 2:** Tests for correlation: `event_count` of 5 in 60 s fires once, and again only after the window emptied; 5 in 61 s do not fire; `value_count` counts distinct values (at most 1,000 per group); `temporal` needs all rules, in any order; an event without the `group-by` field is not counted; group 50,001 removes the one used least recently and increases `Evicted`. Windows use the time of arrival on a monotonic clock, and events older than the window by their own time do not count (Review Focus 4).
- [ ] **Step 3:** Run → FAIL, implement, → PASS with `-race`. `BenchmarkEval` with 30 rules: at most 50 µs per event. `FuzzCompile` for 60 s. Commit.

### Task 10: First rule pack and regression corpus

**Files:** Create rules and samples under `rules/agent/linux/{sshd,sudo}/` and `rules/agent/web/`. Modify `internal/rules/spec_test.go`, `rules/README.md`, `Makefile` (`test-rules`). Delete `internal/sentry/patterns.go` and its test.

A sample may be a sequence: `{ repeat: 5, every: 2s, event: {…} }`. Every sample runs through `Compile` and `Eval`.

| Rule | Condition | Level |
|---|---|---|
| SSH brute force | 5 failures in 60 s per `src.ip` | medium |
| SSH slow brute force | 20 failures in 1 h per `src.ip` | medium |
| SSH user enumeration | 5 different users in 5 min per `src.ip` | medium |
| SSH login after failures | 5 failures, then a success in 10 min, per `src.ip` | high |
| sudo failures | 2 reports of 3 wrong passwords in 10 min per `user.name` | medium |
| Web path scan | 20 different paths with 404 in 60 s per `src.ip` | medium |
| Path traversal | `../` after decoding, or `/etc/passwd` in path or query | medium; high with status 200 |
| SQL injection | `union … select`, tautology, `sleep(`/`benchmark(` in the query | medium |
| Command injection | `;`, `\|`, `&&`, `$(` or a backtick directly before a known command in the query | medium |

- [ ] **Step 1:** Write the corpus as `no_match` samples: `/wp-login.php`, `/index.php?a=1;b=2`, `/search?q=union+of+select+committees`, `/c%23--intro`, `/a#b`, one and two wrong SSH passwords followed by a success, a monitoring request every 5 s, a browser that gets ten 404 for icons, a Nextcloud sync with many `PROPFIND` and some 404 (Review Focus 5).
- [ ] **Step 2:** `make test-rules` → FAIL, write the rules, → PASS. Commit. Review that tries to avoid and to abuse the rules, then open pull request D.

---

## Pull request E: delivery

### Task 11: Spool

**Files:** Create `internal/sentry/spool/{segment,spool}.go` and tests.

**Interfaces, produces:** `func Open(dir string, maxBytes int64, log *slog.Logger) (*Spool, error)`; `Append(ev *synapsev1.Event) error`; `Next(ctx context.Context, max int) (*synapsev1.EventBatch, error)`, which blocks until something is there; `Ack(batchSeq uint64) error`; `Gaps() []*synapsev1.Health`; `Close() error`.

Record: length (4 bytes), CRC-32C (4), sequence (8), protobuf. Folders `1` to `5` by severity. `batch_seq` is the highest sequence in the batch and goes on rising after a restart.

- [ ] **Step 1:** Write the tests: order across severities; a restart without `Ack` delivers again, after `Ack` it does not; `Ack` of a sequence that was never sent is an error; at the limit the oldest `info` segment goes first, `critical` last, and the gap names class, time range and count; the folder never exceeds `maxBytes` plus one segment; a record cut at every possible byte position loses only that record; a changed byte is detected and counted; a full disk makes `Append` drop, count and log once, never block; `SIGKILL` of a child process during writing loses at most the last second; a clock jump does not change the order (Review Focus 4); a second process is refused by `flock`.
- [ ] **Step 2:** Run → FAIL, implement, → PASS with `-race`. `FuzzOpenSegment` for 60 s. Commit.

### Task 12: Enrollment

**Files:** Create `internal/sentry/enroll/enroll.go`, `internal/testenv/fakecore/fakecore.go` and tests.

**Interfaces, produces:** `func Enroll(ctx context.Context, o Options) (Identity, error)` with `Options{Address, ServerName, Token string; CAFingerprint [32]byte; StateDir, Version string}`; `func LoadIdentity(stateDir string) (Identity, error)`; `Identity{AgentID string; TLS *tls.Config}`. The fingerprint is the SHA-256 of the DER form of the CA certificate. `fakecore.Start(t, fakecore.Options) *fakecore.Core` offers a CA, tokens, received events, a switch that stops acknowledgements, and sending of commands.

- [ ] **Step 1:** Write the tests: success stores `agent.key` and `agent.crt` with `0600` and `ca.crt`; a wrong fingerprint ends before the token is sent (the fake Core saw no call); a token used twice, an expired certificate and a certificate for another key are refused; a crash between two files leaves the old or the new identity, never a mixture; an existing identity is replaced only with `Force`; TLS 1.2 is refused. The token is read from standard input or a file, never from an argument, which every user of the host could see.
- [ ] **Step 2:** Run → FAIL, implement (ECDSA P-256), → PASS. Commit.

### Task 13: Connection to Core

**Files:** Create `internal/sentry/link/{link,commands}.go` and tests. Rewrite `test/integration/heartbeat_test.go` as `delivery_test.go` against `fakecore`, because `wt-core` learns mTLS only in v0.7. Until then this Sentry cannot talk to the placeholder `wt-core`; the release notes say so.

**Interfaces, produces:** `type Link struct { Address string; Identity enroll.Identity; Spool *spool.Spool; Turret string; Sources func() []*synapsev1.SourceState; Log *slog.Logger }` with `Run(ctx context.Context) error`.

- [ ] **Step 1:** Write the tests: 10,000 events arrive in order; Core is gone for a while and nothing is lost; Core never acknowledges → at most 4 batches are open; the delay grows from 1 s to 5 min with ±20 % jitter and starts again after 1 min of connection; a command reaches a fake Turret socket byte for byte, and the result goes back; a command over `MaxFrameBytes` is refused and reported; Turret not there → `FAILED` with a reason within 5 s; commands do not wait for events; certificate files that were replaced (by a new `enroll --force`) are used without a restart; `AGENT_STATUS_DISABLED` stops events but keeps commands and heartbeat.
- [ ] **Step 2:** Run → FAIL, implement, → PASS with `-race -count=10`. `go test ./test/integration/` → PASS. Commit. Open pull request E.

---

## Pull request F: host observation

### Task 14: Package databases

**Files:** Create `internal/sentry/pkgdb/{pkgdb,dpkg,rpm,pacman}.go`, `testdata/` and tests. Modify `go.mod`.

**Interfaces, produces:**

```go
type Verdict struct { Status synapsev1.PackageStatus; Package string; Config bool }
type DB interface { Verify(path string, f *os.File) (Verdict, error); Busy() (bool, error); Name() string }
func Detect(root string) DB                                // never nil; unknown: PACKAGE_STATUS_UNKNOWN for every file
```

- [ ] **Step 1:** Write the tests: dpkg consistent, changed, unowned, configuration file (from `status`), diversion, `/bin/ls` and `/usr/bin/ls` on a merged `/usr`, a package with architecture suffix, a broken `md5sums` line; rpm with recorded SQLite, NDB and BerkeleyDB files; pacman with `mtree` (gzip, limited to 64 MB unpacked); no database → `UNKNOWN`; `Busy` while another process holds the dpkg lock.
- [ ] **Step 2:** Run → FAIL. Implement: an index from path to package, read again when the database changes; for pacman and dpkg read only the manifest of the package concerned. An error of the rpm library, panics included, becomes `UNKNOWN` and is reported.
- [ ] **Step 3:** PASS. `CGO_ENABLED=0 go build ./...`; the binary grows by less than 8 MB. `FuzzDpkg` and `FuzzMtree` for 60 s. Commit.

### Task 15: File integrity monitoring

**Files:** Create `internal/sentry/fim/{watch,verify}.go` and tests, and `test/integration/fim_dpkg_test.go`.

**Interfaces, produces:** `type Monitor struct { Paths []string; DB pkgdb.DB; Containers *container.Registry; Emit func(*synapsev1.Event); Gap func(source.Gap); Log *slog.Logger }` with `Run(ctx context.Context) error`.

- [ ] **Step 1:** Write `TestSeverity` with one case per row of the table in design §5, and tests for: 100 writes within 2 s give one event; a new executable in `/tmp` gets a hash, one over 64 MB has no hash and `attrs.hash=too_large`; a file that is replaced while it is hashed is hashed again, at most 3 times; a file that Sentry may not read, such as `/etc/shadow`, is reported from its metadata alone with `attrs.content=unreadable`; a symbolic link is not followed out of the watched folder; a FIFO blocks nothing; a lost queue (`IN_Q_OVERFLOW`) gives a gap and a new comparison; too few watches gives a reported state, and the other paths are still watched; a mismatch while the package lock is held is checked again afterwards, and after 10 minutes at the latest it is reported as it is; 10,000 new files in `/tmp` keep memory below the limit.
- [ ] **Step 2:** Run → FAIL, implement, → PASS with `-race`.
- [ ] **Step 3:** Write the container test for CI: in `debian:12` install an older version of a package from a local `.deb`, start the monitor, upgrade → only `low`; then change a byte of a binary → `high` (Review Focus 5). It skips with `testenv.Skip` without Docker. Add it to the CI job **Test**, and describe it in `docs/ci.md`. Commit.

### Task 16: Processes and metrics

**Files:** Create `internal/sentry/proc/{collector,metrics}.go` and tests. Delete `internal/sentry/metrics.go` and its test. `go mod tidy` removes `gopsutil`.

**Interfaces, produces:** `type Collector struct { ProcRoot string; Containers *container.Registry; Emit func(*synapsev1.Event) }` with `Run(ctx)`; `func Sample(procRoot string, prev *Counters) (*synapsev1.Event, *Counters, error)`.

- [ ] **Step 1:** Write the tests: the first pass is a baseline and sends nothing; a new process gives one event with parent, user and container; a reused PID with another start time is a new process; a process that ends during reading is no error; `comm` with `) (` is parsed correctly; the command line is cut to 1024 bytes, and the values of `--password`, `--token` and `-p` with attached text are replaced by `***`; with `hidepid` a state is reported; metrics for CPU, memory, root file system and network from recorded files; counters that go back give no negative value.
- [ ] **Step 2:** Run → FAIL, implement with an interval of 2 s, → PASS. `BenchmarkPoll` with 500 processes: at most 20 ms. Commit.

### Task 17: Host inventory

**Files:** Create `internal/sentry/inventory/inventory.go` and a test.

**Interfaces, produces:** `func Collect(root string, c *container.Registry, db pkgdb.DB) *synapsev1.HostInventory`; `func Diff(old, cur *synapsev1.HostInventory) *synapsev1.HostInventory` (nil if equal).

- [ ] **Step 1:** Write the tests with recorded trees of Debian 13, Ubuntu 24.04, AlmaLinux 9 and Arch: `os-release` with and without quotes; init system; listeners for IPv4 and IPv6 with user ID, UDP included; running services from `system.slice`, enabled ones from `*.wants`; a container starts or stops → a change with its ID and name; over 1,000 entries the list is cut and the health event says so.
- [ ] **Step 2:** Run → FAIL, implement: snapshot at start and every 24 h, comparison every 5 min, → PASS. Commit. Review that tries to break Tasks 14 to 17, then open pull request F.

---

## Pull request G: the program

### Task 18: Agent and command line

**Files:** Create `internal/sentry/agent/agent.go` and a test. Rewrite `cmd/wt-sentry/main.go` and `configs/sentry.yaml`. Create `deployments/systemd/wt-sentry.service`. Modify `internal/config/config.go` (remove the Sentry part), `.goreleaser.yml`, `Makefile`.

**Interfaces:** consumes all packages above. Produces `func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error` and the commands `run --config`, `enroll --core --ca-fingerprint [--token-file]`, `doctor [--config] [--json]`, `version`.

- [ ] **Step 1:** Write the tests: a recorded journal goes in, and the fake Core gets 5 `authentication` events and one `detection_finding` with the recommendation `BAN_TEMP`; the detection of a request from a container names the container; without `core.address` the detection is one JSON log line, and no spool folder exists; positions are saved only after the event is in the spool, so that `SIGKILL` loses nothing; a source that fails does not stop the others; a panic in one source is caught, reported and the source starts again; the start as root is refused; the end takes at most 5 s. Sentry ignores journal entries of its own unit, so its output cannot feed itself.
- [ ] **Step 2:** Run → FAIL, implement, → PASS. The unit uses `User=watchtower`, `SupplementaryGroups=adm systemd-journal`, `ProtectSystem=strict`, `StateDirectory=watchtower-sentry`, `NoNewPrivileges=yes`, `MemoryMax=256M`, an empty `CapabilityBoundingSet=` and `SystemCallFilter=@system-service`. Commit.

### Task 19: `wt-sentry doctor`

**Files:** Create `internal/sentry/doctor/doctor.go` and a test.

**Interfaces, produces:** `func Run(ctx context.Context, cfg *config.Config, w io.Writer, jsonOut bool) int` with the exit codes 0, 1 and 2 of spec §6.3.

- [ ] **Step 1:** Write one test per line: platform; journald readable, otherwise the group to add; each log file; `auth.log` in use → `✖` with the reason that its lines can be forged; containers: `3 running, 1 without readable log: 4f2a… (main process nginx)` and the two ways of design §3.3; package database; inotify limit against the number of folders, with the `sysctl` line; collector tier; identity and its end date; Core: timeout, refused, wrong name, wrong clock (over 30 s); Turret socket. Every `✖` has a next step. Names from containers are printed quoted.
- [ ] **Step 2:** Run → FAIL, implement, → PASS. Commit.

### Task 20: Documentation, machines, release

**Files:** Modify `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/architecture.md` (✅ for Phase 2, §9). Create `docs/sentry.md` (setup, log drivers for Docker and Compose, Nginx Proxy Manager as an example, trusted proxies, limits).

- [ ] **Step 1:** In own throwaway VMs with Debian 13, Ubuntu 24.04 and AlmaLinux 9 (SELinux enforcing), with the release build:
  - real SSH attacks from a second address, over IPv4 and IPv6, are detected with the right address; a forged `logger` line gives nothing;
  - a web scan against nginx on the host, and one against nginx in Docker with the journald driver, are detected, the second with the container's name;
  - a container with the default driver appears in `doctor`, and its processes have an ID;
  - a package upgrade gives only `low`; a changed binary gives `high`;
  - reboot, `SIGKILL`, rotation, restart of journald and of Docker lose nothing without a report;
  - 24 h of normal use: no detection above `low` (Review Focus 5), Sentry and `journalctl` together at most 128 MB, at most 0.2 CPU.
- [ ] **Step 2:** Fix what was found, each with a test. Write down in the release notes what was not tested.
- [ ] **Step 3:** Whole-branch review until no Critical or Important finding is left. `make verify`, pull request G, merge when all required checks are green, tag and publish `v0.6.0`, and check the CI of `master`.
