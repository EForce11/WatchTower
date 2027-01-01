package source

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// maxComm is the length to which the kernel cuts _COMM.
const maxComm = 15

// trustOf decides who wrote an entry (design §3.1 and §3.3). journald sets the
// fields that start with an underscore from kernel data; all others are up to
// the writer. A UID of 0 is not enough: without user namespaces, root in a
// container is UID 0 too, and chooses its _COMM.
func trustOf(f map[string][]byte) (trust Trust, program string, container *synapsev1.Container) {
	for _, name := range []string{"_UID", "_COMM", "_EXE", "_SYSTEMD_UNIT", "_SYSTEMD_CGROUP"} {
		if bytes.IndexByte(f[name], '\n') >= 0 { // repeated, see ReadExport
			return TrustForgeable, "", nil
		}
	}
	w := writerOf(string(f["_SYSTEMD_CGROUP"]))
	if w.kind == inContainer {
		// A container that reaches the log socket of the host. Its name and
		// program would be its own claim; its cgroup is not.
		if w.id != "" {
			container = &synapsev1.Container{Id: w.id}
		}
		return TrustForgeable, "", container
	}
	if f["CONTAINER_NAME"] != nil || f["CONTAINER_ID"] != nil || f["CONTAINER_ID_FULL"] != nil {
		trust, container = trustOfRuntime(f, w)
		if program = cleanText(f["_COMM"], maxName); program == "sudo" || program == "su" || isLoginProgram(program) {
			program = "" // never an event of the host
		}
		return trust, program, container
	}
	if string(f["_UID"]) == "0" && w.onHost() && isSystemProgram(f) {
		return TrustSystem, cleanText(f["_COMM"], maxName), nil
	}
	return TrustForgeable, forgeableProgram(f), nil
}

// isSystemProgram is false for sudo and su: they run for the user who called
// them, and a user can imitate their path in a namespace.
func isSystemProgram(f map[string][]byte) bool {
	comm := string(f["_COMM"])
	return comm != "" && comm != "sudo" && comm != "su" && exeMatches(f)
}

// The files of sudo and su. Ubuntu since 25.10 has sudo-rs in /usr/lib/cargo/bin
// and the classic sudo as sudo.ws, behind links.
var (
	sudoFiles = []string{"/usr/bin/sudo", "/usr/bin/sudo.ws", "/usr/bin/sudo-rs", "/usr/lib/cargo/bin/sudo"}
	suFiles   = []string{"/usr/bin/su", "/bin/su", "/usr/bin/su-rs", "/usr/lib/cargo/bin/su"}
)

// isLoginProgram reports whether name is a program whose entries become
// authentication events with an address or a session.
func isLoginProgram(name string) bool {
	switch name {
	case "sshd", "sshd-session", "sshd-auth", "login", "systemd-logind":
		return true
	}
	return false
}

// forgeableProgram returns the program of an entry that is not trusted. sudo, su
// and the login programs are named only if that is plausible, so a parser can
// rely on it. If a process ends right after it wrote, journald can miss _EXE, or
// even _COMM and the cgroup; then the identifier that the writer chose is all
// there is.
func forgeableProgram(f map[string][]byte) string {
	comm, exe, identifier := string(f["_COMM"]), string(f["_EXE"]), string(f["SYSLOG_IDENTIFIER"])
	if comm == "" && exe == "" && len(f["_SYSTEMD_CGROUP"]) == 0 {
		if identifier == "sudo" || identifier == "su" || (isLoginProgram(identifier) && string(f["_UID"]) == "0") {
			return identifier
		}
		return ""
	}
	switch {
	case comm == "sudo" && (exe == "" || slices.Contains(sudoFiles, exe)),
		comm == "su" && (exe == "" || slices.Contains(suFiles, exe)):
		return comm
	case comm == "sudo", comm == "su", isLoginProgram(comm), isLoginProgram(identifier):
		return ""
	}
	return cleanText(f["_COMM"], maxName)
}

// exeMatches reports whether _COMM is the name of the program file, as far as
// journald knows the file. A process can change _COMM, but not _EXE.
func exeMatches(f map[string][]byte) bool {
	if len(f["_EXE"]) == 0 {
		return true
	}
	// The kernel adds this when an upgrade replaced the file.
	name := path.Base(strings.TrimSuffix(string(f["_EXE"]), " (deleted)"))
	return name[:min(len(name), maxComm)] == string(f["_COMM"])
}

// trustOfRuntime decides about an entry with CONTAINER_* fields, which any
// program can write. They count only from a container runtime.
func trustOfRuntime(f map[string][]byte, w writer) (Trust, *synapsev1.Container) {
	uid, err := strconv.ParseUint(string(f["_UID"]), 10, 32)
	root := string(f["_UID"]) == "0" && exeMatches(f)
	switch comm := string(f["_COMM"]); {
	case root && comm == "dockerd" && w.kind == inService && string(f["_SYSTEMD_UNIT"]) == "docker.service",
		root && comm == "conmon" && w.kind == inService,
		root && comm == "conmon" && w.kind == inConmon && w.id == string(f["CONTAINER_ID_FULL"]):
		return TrustContainer, containerOf(f)
	case comm == "conmon" && err == nil && uid != 0: // rootless Podman
		return TrustForgeable, containerOf(f)
	}
	return TrustForgeable, nil
}

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func containerOf(f map[string][]byte) *synapsev1.Container {
	c := &synapsev1.Container{
		Name:  cleanText(f["CONTAINER_NAME"], maxName),
		Image: cleanText(f["IMAGE_NAME"], maxName),
	}
	if containerID.Match(f["CONTAINER_ID_FULL"]) {
		c.Id = string(f["CONTAINER_ID_FULL"])
	}
	return c
}

// writerKind says where in the system a process runs.
type writerKind uint8

const (
	elsewhere   writerKind = iota // unknown, or a program of a user
	inService                     // a service of the host
	inSession                     // a login session of the host
	inInit                        // PID 1
	inConmon                      // the process with which Podman watches a container
	inContainer                   // inside a container
)

type writer struct {
	kind writerKind
	id   string // ID of the container, if it is known
}

func (w writer) onHost() bool {
	return w.kind == inService || w.kind == inSession || w.kind == inInit
}

var (
	anyID = regexp.MustCompile(`(?:^|[^0-9a-f])([0-9a-f]{64})(?:[^0-9a-f]|$)`)
	// Docker, Podman, CRI-O, containerd, Kubernetes, LXC and systemd-nspawn.
	containerPart = regexp.MustCompile(`^(docker-.*\.scope|docker|libpod.*|(crio|cri-containerd)-.*|kubepods.*|lxc.*|machine-.*|machine\.slice)$`)
	conmonScope   = regexp.MustCompile(`^libpod-conmon-([0-9a-f]{64})\.scope$`)
	userManager   = regexp.MustCompile(`^user@\d+\.service$`)
	innerSystem   = regexp.MustCompile(`^payload$|\.(service|scope|slice)$`)
	sessionScope  = regexp.MustCompile(`^session-[^/]+\.scope$`)
)

// writerOf reads the cgroup path of a process (_SYSTEMD_CGROUP). Everything
// below the cgroup of a container belongs to the container, whatever it is
// called. An ID is taken only from outside user@N.service: below it the cgroups
// belong to the user, who can give them any name.
func writerOf(cgroup string) writer {
	if !strings.HasPrefix(cgroup, "/") {
		return writer{}
	}
	parts := strings.Split(cgroup[1:], "/")
	ofUser := slices.ContainsFunc(parts, userManager.MatchString)
	// Podman puts conmon next to the container, below the same slice.
	if m := conmonScope.FindStringSubmatch(parts[len(parts)-1]); m != nil && conmonParents(parts[:len(parts)-1]) {
		if ofUser {
			return writer{kind: inConmon}
		}
		return writer{kind: inConmon, id: m[1]}
	}
	if anyContainer(parts) {
		if m := anyID.FindStringSubmatch(cgroup); m != nil && !ofUser {
			return writer{kind: inContainer, id: m[1]}
		}
		return writer{kind: inContainer}
	}
	return writer{kind: hostKind(parts)}
}

// hostKind returns the kind of a path that belongs to no container.
func hostKind(parts []string) writerKind {
	i := 0
	for i < len(parts)-1 && strings.HasSuffix(parts[i], ".slice") {
		i++
	}
	// A service can contain a system of its own, as systemd-nspawn does.
	if slices.ContainsFunc(parts[i+1:], innerSystem.MatchString) {
		return elsewhere
	}
	switch first := parts[i]; {
	case first == "init.scope" && len(parts) == 1:
		return inInit
	case parts[0] == "system.slice" && strings.HasSuffix(first, ".service"):
		return inService
	case parts[0] == "user.slice" && sessionScope.MatchString(first):
		return inSession
	}
	return elsewhere
}

// conmonParents reports whether a scope of conmon can be there: below slices,
// or below the service manager of a user, but not inside a container.
func conmonParents(parts []string) bool {
	for i, p := range parts {
		switch {
		case i == 0 && p == "machine.slice":
		case containerPart.MatchString(p), anyID.MatchString(p):
			return false
		case !strings.HasSuffix(p, ".slice") && !userManager.MatchString(p):
			return false
		}
	}
	return true
}

func anyContainer(parts []string) bool {
	for _, p := range parts {
		if containerPart.MatchString(p) || anyID.MatchString(p) {
			return true
		}
	}
	return false
}

// systemd: src/journal/journald-server.c, server_dispatch_message.
var suppressedPattern = regexp.MustCompile(`^Suppressed (\d{1,20}) messages from (.+)$`)

// suppressed recognizes the message with which journald reports that its rate
// limit dropped messages of a unit. Its other reports are no loss for Sentry:
// kernel messages ("Missed … kernel messages") carry no user and no program, so
// no parser uses them, and what was not forwarded to syslog is in the journal.
func suppressed(f map[string][]byte) (lost uint64, unit string, ok bool) {
	comm := string(f["_COMM"])
	// Only journald itself can write with the transport "driver".
	if string(f["_TRANSPORT"]) != "driver" || string(f["_UID"]) != "0" || (comm != "systemd-journald"[:maxComm] && comm != "systemd-journald") {
		return 0, "", false
	}
	m := suppressedPattern.FindSubmatch(f["MESSAGE"])
	if m == nil {
		return 0, "", false
	}
	lost, _ = strconv.ParseUint(string(m[1]), 10, 64) // too large: 0, unknown
	return lost, string(m[2]), true
}
