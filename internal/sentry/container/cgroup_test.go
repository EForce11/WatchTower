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
