// Package container says which container a process belongs to. It reads only
// /proc and the cgroup tree.
package container

import (
	"regexp"
	"slices"
	"strings"
)

var (
	anyID = regexp.MustCompile(`(?:^|[^0-9a-f])([0-9a-f]{64})(?:[^0-9a-f]|$)`)
	// Docker, Podman, CRI-O, containerd, Kubernetes, LXC and systemd-nspawn.
	containerPart = regexp.MustCompile(`^(docker-.*\.scope|docker|libpod.*|(crio|cri-containerd)-.*|kubepods.*|lxc.*|machine-.*|machine\.slice)$`)
	conmonScope   = regexp.MustCompile(`^libpod-conmon-([0-9a-f]{64})\.scope$`)
	userManager   = regexp.MustCompile(`^user@\d+\.service$`)
	podSlice      = regexp.MustCompile(`libpod_pod_[0-9a-f]{64}\.slice$`)
	bareID        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// IDFromCgroup returns the ID of the container in which a process with this
// cgroup path runs, or "" if it runs in none or the ID is not known. A conmon
// that watches a container does not run in it.
//
// An ID is taken only from where a container runtime of the host puts it. Root
// in a guest, the owner of a delegated service and a user below
// user@N.service name the cgroups below their own as they like, and could give
// them the ID of another container.
func IDFromCgroup(path string) string {
	if !InContainer(path) {
		return ""
	}
	if _, ok := Conmon(path); ok {
		return ""
	}
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		if m := anyID.FindStringSubmatch(p); m != nil && !isPod(parts, i) {
			if !placedByRuntime(parts[:i], p) {
				return ""
			}
			return m[1]
		}
	}
	return ""
}

// placedByRuntime reports whether a runtime of the host made the cgroup name
// below these parents: slices and the parents that runtimes make.
func placedByRuntime(parents []string, name string) bool {
	// Quadlet of Podman puts the container below the service.
	if n := len(parents); n > 1 && strings.HasPrefix(name, "libpod-payload-") &&
		strings.HasSuffix(parents[n-1], ".service") {
		return parents[0] == "system.slice" && !slices.ContainsFunc(parents[:n-1], func(p string) bool { return !isSlice(p) })
	}
	kubernetes := len(parents) > 0 && strings.HasPrefix(parents[0], "kubepods")
	for i, p := range parents {
		if !isPod(parents, i) && !runtimeParent(p, kubernetes) {
			return false
		}
	}
	return true
}

// isPod reports whether parts[i] is the cgroup of a pod of Podman, whose name
// holds the ID of the pod, which is that of no container: a slice of the
// systemd driver, or the ID alone below libpod_parent with cgroupfs, where a
// container is "libpod-ID" (libpod: pod_internal_linux.go).
func isPod(parts []string, i int) bool {
	return podSlice.MatchString(parts[i]) || i > 0 && parts[i-1] == "libpod_parent" && bareID.MatchString(parts[i])
}

// runtimeParent reports whether a runtime of the host can have a cgroup below p.
func runtimeParent(p string, kubernetes bool) bool {
	plain := !strings.Contains(p, ".")
	switch {
	case isSlice(p), p == "docker", p == "libpod_parent":
		return true
	case plain && (strings.HasPrefix(p, "kubepods") || strings.HasPrefix(p, "pod")):
		return true
	}
	return kubernetes && (p == "besteffort" || p == "burstable")
}

// isSlice reports whether p is a slice of the host: not one of a guest.
func isSlice(p string) bool {
	return strings.HasSuffix(p, ".slice") && !strings.HasPrefix(p, "lxc") && !strings.HasPrefix(p, "machine-")
}

// InContainer reports whether a part of the cgroup path belongs to a container.
// This is so for the scope of a conmon too, so ask Conmon first.
func InContainer(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	return slices.ContainsFunc(strings.Split(path[1:], "/"), ofContainer)
}

// Conmon reports whether path is the scope of the process with which Podman
// watches a container, and of which container. The ID is "" below
// user@N.service. Podman puts conmon next to the container, below the same
// slice, so a scope inside a container is none.
func Conmon(path string) (id string, ok bool) {
	if !strings.HasPrefix(path, "/") {
		return "", false
	}
	parts := strings.Split(path[1:], "/")
	m := conmonScope.FindStringSubmatch(parts[len(parts)-1])
	if m == nil || !conmonParents(parts[:len(parts)-1]) {
		return "", false
	}
	if slices.ContainsFunc(parts, userManager.MatchString) {
		return "", true
	}
	return m[1], true
}

// conmonParents reports whether a scope of conmon can be there: below slices,
// or below the service manager of a user, but not inside a container.
func conmonParents(parts []string) bool {
	for i, p := range parts {
		switch {
		case i == 0 && p == "machine.slice", isPod(parts, i):
		case ofContainer(p):
			return false
		case !strings.HasSuffix(p, ".slice") && !userManager.MatchString(p):
			return false
		}
	}
	return true
}

func ofContainer(part string) bool {
	return containerPart.MatchString(part) || anyID.MatchString(part)
}
