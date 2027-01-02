package config

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func load(t *testing.T, text string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sentry.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestDefaults(t *testing.T) {
	for name, text := range map[string]string{"empty": "", "comments": "# nothing\n", "marker": "---\n", "empty section": "core:\n"} {
		c, err := load(t, text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(c, defaults()) {
			t.Errorf("%s: got %+v, want the defaults", name, c)
		}
	}
	d := defaults()
	if d.StateDir != "/var/lib/watchtower-sentry" || d.Logs.Journald != "auto" || d.HTTP.Forward != "notable" ||
		d.Spool.MaxMB != 256 || d.TurretSocket != "/run/watchtower/turret.sock" || d.Proxies.Cloudflare || d.Core.Address != "" {
		t.Errorf("unexpected defaults: %+v", d)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, want fs.ErrNotExist", err)
	}
}

func TestLoad(t *testing.T) {
	c, err := load(t, `
state_dir: /srv/sentry
core: {address: "core.example:8443", server_name: core}
logs:
  journald: "on"
  files: [{path: /srv/npm/logs/proxy.log, container: npm}]
http: {forward: all}
proxies: {trusted: [172.18.0.0/16, 10.0.0.1, "2001:db8::/32"], cloudflare: true}
fim: {paths: [/etc], extra_paths: ["/opt/*/bin"]}
spool: {max_mb: 4096}
turret_socket: /run/t.sock
`)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		StateDir: "/srv/sentry",
		Core:     Core{Address: "core.example:8443", ServerName: "core"},
		Logs:     Logs{Journald: JournaldOn, Files: []LogFile{{Path: "/srv/npm/logs/proxy.log", Container: "npm"}}},
		HTTP:     HTTP{Forward: ForwardAll},
		Proxies: Proxies{Cloudflare: true, Trusted: []netip.Prefix{
			netip.MustParsePrefix("172.18.0.0/16"), netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("2001:db8::/32"),
		}},
		FIM:          FIM{Paths: []string{"/etc"}, ExtraPaths: []string{"/opt/*/bin"}},
		Spool:        Spool{MaxMB: 4096},
		TurretSocket: "/run/t.sock",
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got  %+v\nwant %+v", c, want)
	}
}

func TestConfigStrict(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"spol: {max_mb: 256}", "spol"},
		{"core: {host: x}", "host"},
		{"spool: {max_mb: 5}", "spool.max_mb"},
		{"spool: {max_mb: 4097}", "spool.max_mb"},
		{"spool: {max_mb: 64}\nspool: {max_mb: 32}", "spool"},
		{"spool: {max_mb: 64}\n---\nspool: {max_mb: 32}", "one YAML document"},
		{"proxies: {trusted: [0.0.0.0/0]}", "proxies.trusted[0]"},
		{"proxies: {trusted: [10.0.0.0/8, 0.0.0.0/7]}", "proxies.trusted[1]"},
		{"proxies: {trusted: ['2000::/18']}", "proxies.trusted[0]"},
		{"proxies: {trusted: ['::ffff:10.0.0.0/104']}", "proxies.trusted[0]"},
		{"proxies: {trusted: [10.0.0.1/24]}", "10.0.0.0/24"},
		{"proxies: {trusted: [proxy.example]}", "proxies.trusted[0]"},
		{"proxies: {trusted: ['fe80::1%eth0']}", "proxies.trusted[0]"},
		{"proxies: {trusted: 10.0.0.1}", "proxies.trusted"},
		{"proxies: {trusted: [10.0.0.1, ]}\nspool: {max_mb: many}", "line 2: spool.max_mb"},
		{"proxies: {trusted: [~]}", "proxies.trusted[0]"},
		{"proxies: {trusted: [[10.0.0.1]]}", "proxies.trusted[0]"},
		{"proxies: {cloudflare: perhaps}", "proxies.cloudflare"},
		{"spool: {max_mb: 1.5}", "spool.max_mb"},
		{"spool: 256", "spool: want"},
		{"[a, b]", "want keys"},
		{"text", "want keys"},
		{"state_dir: [/a]", "state_dir"},
		{"logs: {files: [/a]}", "logs.files[0]"},
		{"logs: {files: [{path: /a}, null]}", "logs.files[1]"},
		{"logs: {files: [{path: /a, name: b}]}", "logs.files[0].name"},
		{"fim:\n  paths:\n    - /etc\n    -\n", "line 4: fim.paths[1]"},
		{"fim: {paths: &a [/etc], extra_paths: *a}", "fim.extra_paths"},
		{"state_dir: var/lib", "state_dir"},
		{"state_dir: ''", "state_dir"},
		{"turret_socket: turret.sock", "turret_socket"},
		{"logs: {journald: maybe}", "logs.journald"},
		{"logs: {files: [{path: access.log}]}", "logs.files[0].path"},
		{"logs: {files: [{container: web}]}", "logs.files[0].path"},
		{"logs: {files: [{path: /a/b}, {path: /a//b}]}", "logs.files[1].path"},
		{"logs: {files: [{path: /a, container: \"a\\nb\"}]}", "logs.files[0].container"},
		{"http: {forward: some}", "http.forward"},
		{"core: {address: core}", "core.address"},
		{"core: {address: 'core:0'}", "core.address"},
		{"core: {address: ':443'}", "core.address"},
		{"fim: {paths: [etc]}", "fim.paths[0]"},
		{"fim: {paths: []}", "fim.paths"},
		{"fim: {extra_paths: ['/a[']}", "fim.extra_paths[0]"},
	} {
		if _, err := load(t, tc.text); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got error %v, want one that names %q", tc.text, err, tc.want)
		}
	}
}

func TestAddressWithZone(t *testing.T) {
	c, err := load(t, "core: {address: '[fe80::1%eth0]:50051'}")
	if err != nil || c.Core.Address != "[fe80::1%eth0]:50051" {
		t.Fatalf("%q, %v", c.Core.Address, err)
	}
}

func TestWidestTrustedRanges(t *testing.T) {
	if _, err := load(t, "proxies: {trusted: [10.0.0.0/8, '2001:0000::/19']}"); err != nil {
		t.Fatal(err)
	}
}
