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

// A pod of Podman has a cgroup of its own, above those of its containers and of
// their conmon. Its name holds the ID of the pod, which is none of a container.
// The forms are those of Podman 5 and Docker 26 on Debian 13, with invented
// IDs.
func TestPodsAndOtherRealLayouts(t *testing.T) {
	pod := "/machine.slice/machine-libpod_pod_" + idB + ".slice"
	const session = "/user.slice/user-1000.slice/session-4.scope"
	for path, want := range map[string]string{
		pod + "/libpod-" + idA + ".scope":           idA,
		pod + "/libpod-" + idA + ".scope/container": idA,
		pod:                                      "",
		pod + "/libpod-conmon-" + idA + ".scope": "",
		"/libpod_parent/" + idB + "/libpod-" + idA:         idA, // cgroupfs
		"/libpod_parent/" + idB:                            "",
		"/libpod_parent/conmon":                            "",
		"/system.slice/quad.service/libpod-payload-" + idA: idA,
		"/system.slice/quad.service/runtime":               "",
		session:                                            "",
		"/my.slice/docker-" + idA + ".scope":               idA,
		// Not a pod: a guest can have such a name only below its own prefix.
		"/lxc/101/machine-libpod_pod_" + idB + ".slice/libpod-" + idA + ".scope": "",
	} {
		if got := IDFromCgroup(path); got != want {
			t.Errorf("IDFromCgroup(%q) = %q, want %q", path, got, want)
		}
	}
	if id, ok := Conmon(pod + "/libpod-conmon-" + idA + ".scope"); !ok || id != idA {
		t.Errorf("conmon of a container in a pod: %q, %v", id, ok)
	}
}
