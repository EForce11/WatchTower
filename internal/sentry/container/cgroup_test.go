package container

import (
	"strings"
	"testing"
)

var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
)

func TestIDFromCgroup(t *testing.T) {
	for path, want := range map[string]string{
		"/system.slice/docker-" + idA + ".scope":            idA,
		"/system.slice/docker-" + idA + ".scope/init.scope": idA,
		"/docker/" + idA: idA,
		"/machine.slice/libpod-" + idA + ".scope/container":                       idA,
		"/docker/" + idA + "/system.slice/docker-" + idB + ".scope":               idA,
		"/system.slice/docker-" + idA + "0.scope":                                 "",
		"/docker/" + idA[1:]:                                                      "",
		"/docker/" + strings.ToUpper(idA):                                         "",
		"/system.slice/ssh.service":                                               "",
		"/user.slice/user-1000.slice/user@1000.service/docker-" + idA + ".scope":  "",
		"/machine.slice/libpod-conmon-" + idA + ".scope":                          "",
		"/machine.slice/libpod-" + idB + ".scope/libpod-conmon-" + idA + ".scope": idB,
		"docker/" + idA: "",
		"":              "",
	} {
		if got := IDFromCgroup(path); got != want {
			t.Errorf("IDFromCgroup(%q) = %q, want %q", path, got, want)
		}
	}
}

// Root in a guest, and the owner of a delegated service, name cgroups as they
// like, also with the ID of another container.
func TestIDOnlyFromWhereTheRuntimePutsIt(t *testing.T) {
	scope := "docker-" + idA + ".scope"
	for path, want := range map[string]string{
		"/lxc.payload.guest/system.slice/" + scope:                       "",
		"/lxc/101/ns/" + scope:                                           "",
		"/lxc.payload.a.slice/" + scope:                                  "",
		"/machine.slice/machine-g.scope/payload/system.slice/" + scope:   "",
		"/machine.slice/systemd-nspawn@g.service/payload/" + scope:       "",
		"/system.slice/foo.service/" + scope:                             "",
		"/system.slice/foo.service/libpod-" + idA + ".scope":             "",
		"/user.slice/user-1000.slice/session-1.scope/" + scope:           "",
		"/init.scope/" + scope:                                           "",
		"/some/dir/" + scope:                                             "",
		"/besteffort/" + idA:                                             "",
		"/lxc/101/libpod-payload-" + idA:                                 "",
		"/user.slice/x.service/libpod-payload-" + idA:                    "",
		"/system.slice/x.service/sub/libpod-payload-" + idA:              "",
		"/system.slice/x.service/libpod-payload-" + idA:                  idA,
		"/system.slice/system-x.slice/x@1.service/libpod-payload-" + idA: idA,
		"/system.slice/" + scope:                                         idA,
		"/libpod_parent/libpod-" + idA:                                   idA,
		"/kubepods/besteffort/pod1/" + idA:                               idA,
		"/kubepods/burstable/pod1/crio-" + idA + ".scope":                idA,
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-" + idA + ".scope": idA,
		"/machine.slice/libpod-" + idA + ".scope/container":                                                       idA,
		"/docker/" + idB + "/docker/" + idA:                                                                       idB,
	} {
		if got := IDFromCgroup(path); got != want {
			t.Errorf("IDFromCgroup(%q) = %q, want %q", path, got, want)
		}
	}
}
