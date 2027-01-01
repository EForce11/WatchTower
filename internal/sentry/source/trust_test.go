package source

import (
	"strings"
	"testing"
)

func TestWriterOf(t *testing.T) {
	id, other := strings.Repeat("0123456789abcdef", 4), strings.Repeat("b", 64)
	for _, tc := range []struct {
		cgroup string
		kind   writerKind
		id     string
	}{
		{"", elsewhere, ""},
		{"/", elsewhere, ""},
		{"e", elsewhere, ""},
		{"/init.scope", inInit, ""},
		{"/init.scope/x", elsewhere, ""},
		{"/system.slice/ssh.service", inService, ""},
		{"/system.slice/system-getty.slice/getty@tty1.service", inService, ""},
		{"/system.slice/system-sshd.slice/sshd@3-192.0.2.1:22-198.51.100.7:4711.service", inService, ""},
		{"/system.slice/docker.service", inService, ""},
		{"/system.slice/systemd-udevd.service/udev", inService, ""},
		{"/system.slice", elsewhere, ""},
		{"/system.slice/web.service/payload/ssh", elsewhere, ""},
		{"/system.slice/web.service/supervisor", inService, ""},
		{"/system.slice/systemd-nspawn@a.service/payload/system.slice/ssh.service", elsewhere, ""},
		{"/system.slice/web.service/system.slice/ssh.service", elsewhere, ""},
		{"/system.slice/web.service/init.scope", elsewhere, ""},
		{"/user.slice/user-1000.slice/session-1.scope/a.slice", elsewhere, ""},
		{"/system.slice/foo.scope", elsewhere, ""},
		{"/foo.service", elsewhere, ""},
		{"/user.slice/user-1000.slice/session-12.scope", inSession, ""},
		{"/user.slice/user-0.slice/session-c2.scope", inSession, ""},
		{"/system.slice/session-1.scope", elsewhere, ""},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service", elsewhere, ""},
		{"/user.slice/user-1000.slice/user@1000.service/init.scope", elsewhere, ""},
		{"/user.slice/user-1000.slice/user@1000.service/session-1.scope", elsewhere, ""},
		// Docker: systemd and cgroupfs driver, v1 and v2, other parents
		{"/system.slice/docker-" + id + ".scope", inContainer, id},
		{"/docker/" + id, inContainer, id},
		{"/docker/" + id + "/system.slice/ssh.service", inContainer, id},
		{"/docker/" + id + "/docker/" + other, inContainer, id},
		{"/system.slice/docker-" + id + ".scope/init.scope", inContainer, id},
		{"/system.slice/web.service/" + id, inContainer, id},
		{"/system.slice:docker:" + id, inContainer, id},
		{"/user.slice/user-1000.slice/session-1.scope/" + id, inContainer, id},
		{"/system.slice/docker-short.scope", inContainer, ""},
		// Podman
		{"/machine.slice/libpod-" + id + ".scope", inContainer, id},
		{"/machine.slice/libpod-" + id + ".scope/container/system.slice/ssh.service", inContainer, id},
		{"/system.slice/web.service/libpod-payload-" + id, inContainer, id},
		{"/libpod_parent/libpod-" + id, inContainer, id},
		{"/machine.slice/libpod-conmon-" + id + ".scope", inConmon, id},
		{"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-" + id + ".scope", inConmon, ""},
		// The user chooses these names.
		{"/user.slice/user-1000.slice/user@1000.service/docker-" + id + ".scope", inContainer, ""},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/" + id, inContainer, ""},
		{"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-" + id + ".scope/container", inContainer, ""},
		{"/machine.slice/libpod-" + id + ".scope/libpod-conmon-" + other + ".scope", inContainer, id},
		{"/machine.slice/systemd-nspawn@a.service/payload/libpod-conmon-" + id + ".scope", inContainer, id},
		{"/lxc/101/libpod-conmon-" + id + ".scope", inContainer, id},
		{"/machine.slice/libpod-conmon-" + id + ".scope/x", inContainer, id},
		// Kubernetes, CRI-O, containerd
		{"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-" + id + ".scope", inContainer, id},
		{"/kubepods/besteffort/pod1/" + id, inContainer, id},
		{"/kubepods.slice/crio-" + id + ".scope", inContainer, id},
		{"/system.slice/crio-conmon-" + id + ".scope", inContainer, id},
		// LXC, Proxmox, systemd-nspawn
		{"/lxc/101/system.slice/ssh.service", inContainer, ""},
		{"/lxc.payload.web/system.slice/ssh.service", inContainer, ""},
		{"/machine.slice/systemd-nspawn@web.service/payload/system.slice/ssh.service", inContainer, ""},
		{"/machine.slice/machine-web.scope", inContainer, ""},
	} {
		if w := writerOf(tc.cgroup); w.kind != tc.kind || w.id != tc.id {
			t.Errorf("%s: got %+v, want %d %q", tc.cgroup, w, tc.kind, tc.id)
		}
	}
}

// A container with the log socket of the host mounted, as root without a user
// namespace, chooses _COMM and every CONTAINER_ field.
func TestContainerAtHostSocket(t *testing.T) {
	id, victim := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, comm := range []string{"sshd", "dockerd", "conmon", "sudo", "systemd-journal"} {
		f := fields("_UID", "0", "_COMM", comm, "_EXE", "/usr/bin/"+comm, "_SYSTEMD_UNIT", "docker.service",
			"_SYSTEMD_CGROUP", "/system.slice/docker-"+id+".scope",
			"CONTAINER_NAME", "victim", "CONTAINER_ID_FULL", victim,
			"_TRANSPORT", "syslog", "MESSAGE", "Suppressed 5 messages from ssh.service")
		trust, program, c := trustOf(f)
		if trust != TrustForgeable || program != "" || c.GetId() != id || c.GetName() != "" {
			t.Errorf("%s: got %d, %q, %v", comm, trust, program, c)
		}
		if _, _, ok := suppressed(f); ok {
			t.Errorf("%s: a container can report a gap", comm)
		}
	}
	if _, _, c := trustOf(fields("_UID", "0", "_COMM", "sshd", "_SYSTEMD_CGROUP", "/lxc/101")); c != nil {
		t.Errorf("container without an ID: %v", c)
	}
}
