package config

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const required = "agent_id: a1\ncore_endpoint: \"10.8.0.1:50051\"\n"

func defaultFloodGuard() FloodGuard {
	return FloodGuard{
		Mode:      FloodAudit,
		SynRate:   100,
		SynBurst:  200,
		PktRate:   5000,
		PktBurst:  10000,
		ConnLimit: 512,
		BlockFor:  60 * time.Second,
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "turret.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaults(t *testing.T) {
	old := lookupUser
	lookupUser = func(name string) (*user.User, error) {
		if name != "watchtower" {
			t.Fatalf("unexpected lookup %q", name)
		}
		return &user.User{Uid: "998"}, nil
	}
	defer func() { lookupUser = old }()

	c, err := Load(writeFile(t, "agent_id: a1\ncore_endpoint: \"10.8.0.1:50051\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		AgentID:       "a1",
		SocketPath:    "/run/watchtower/turret.sock",
		SocketGroup:   "watchtower",
		AllowedUIDs:   []int{998},
		AutomationKey: "/etc/watchtower/automation.pub",
		AdminKeysDir:  "/etc/watchtower/admin_keys.d",
		IOCBundlePath: "/var/lib/watchtower/ioc.bundle",
		StateDir:      "/var/lib/watchtower/turret",
		WhitelistFile: "/etc/watchtower/whitelist.txt",
		CoreEndpoint:  "10.8.0.1:50051",
		WireGuardCIDR: "10.8.0.0/24",
		FloodGuard:    defaultFloodGuard(),
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got %+v\nwant %+v", c, want)
	}
}

func TestLoadNoWatchtowerUser(t *testing.T) {
	old := lookupUser
	lookupUser = func(string) (*user.User, error) { return nil, user.UnknownUserError("watchtower") }
	defer func() { lookupUser = old }()
	c, err := Load(writeFile(t, "agent_id: a1\ncore_endpoint: \"10.8.0.1:50051\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AllowedUIDs) != 0 {
		t.Fatalf("want empty AllowedUIDs, got %v", c.AllowedUIDs)
	}
}

func TestLoadExplicitValues(t *testing.T) {
	c, err := Load(writeFile(t, `agent_id: a1
core_endpoint: "10.8.0.1:50051"
allowed_uids: [1000]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.AllowedUIDs, []int{1000}) {
		t.Fatalf("unexpected %+v", c)
	}
}

func TestLoadUnknownKey(t *testing.T) {
	if _, err := Load(writeFile(t, "agent_id: a1\ncore_endpoint: \"10.8.0.1:1\"\nbogus: 1\n")); err == nil {
		t.Fatal("want error for unknown key")
	}
}

// The Reflex keys are gone; a config that still has them must not load.
func TestLoadRemovedReflexKeys(t *testing.T) {
	for _, key := range []string{"reflex_budget", "prefix_limiter"} {
		_, err := Load(writeFile(t, "agent_id: a1\ncore_endpoint: \"10.8.0.1:1\"\n"+key+": {}\n"))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: err = %v, want unknown-field error", key, err)
		}
	}
}

// Keys omitted from a flood_guard block keep their defaults.
func TestLoadFloodGuardPartial(t *testing.T) {
	cases := []struct {
		name, block string
		mut         func(*FloodGuard)
	}{
		{"mode only", "{mode: enforce}", func(f *FloodGuard) { f.Mode = FloodEnforce }},
		// Unquoted off is a YAML 1.1 boolean; it must still read as the mode.
		{"unquoted off", "{mode: off}", func(f *FloodGuard) { f.Mode = FloodOff }},
		{"block_for only", "{block_for: 5m}", func(f *FloodGuard) { f.BlockFor = 5 * time.Minute }},
		{"all keys", "{mode: enforce, syn_rate: 1, syn_burst: 2, pkt_rate: 3, pkt_burst: 4, conn_limit: 5, block_for: 6s}",
			func(f *FloodGuard) {
				*f = FloodGuard{Mode: FloodEnforce, SynRate: 1, SynBurst: 2, PktRate: 3, PktBurst: 4, ConnLimit: 5, BlockFor: 6 * time.Second}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(writeFile(t, required+"flood_guard: "+tc.block+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			want := defaultFloodGuard()
			tc.mut(&want)
			if c.FloodGuard != want {
				t.Fatalf("got %+v, want %+v", c.FloodGuard, want)
			}
		})
	}
}

func TestLoadFloodGuardRejected(t *testing.T) {
	cases := []struct{ name, block, want string }{
		{"unknown nested key", "{synrate: 5}", "synrate"},
		{"explicit zero", "{syn_rate: 0}", "flood_guard.syn_rate"},
		{"empty mode", `{mode: ""}`, "flood_guard.mode"},
		// A unitless number must not be read as nanoseconds.
		{"bare integer block_for", "{block_for: 60}", `flood_guard.block_for: "60" is not a duration with a unit, such as 60s`},
		{"bare nanosecond block_for", "{block_for: 60000000000}", "flood_guard.block_for"},
		{"quoted number block_for", `{block_for: "60"}`, "such as 60s"},
		{"block_for is a list", "{block_for: [60s]}", "flood_guard.block_for"},
		// The other mistake must not be hidden, nor blamed on block_for.
		{"block_for and unknown key", "{block_for: 60, synrate: 5}", "synrate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeFile(t, required+"flood_guard: "+tc.block+"\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadBlockForNotBlamed(t *testing.T) {
	for _, block := range []string{"{synrate: 5}", "{synrate: 5, block_for: 60s}", "5"} {
		_, err := Load(writeFile(t, required+"flood_guard: "+block+"\n"))
		if err == nil || strings.Contains(err.Error(), "block_for") {
			t.Errorf("%s: err = %v", block, err)
		}
	}
}

// The shipped example must list every key and match the built-in defaults.
func TestShippedConfig(t *testing.T) {
	old := lookupUser
	lookupUser = func(string) (*user.User, error) { return &user.User{Uid: "998"}, nil }
	defer func() { lookupUser = old }()

	const path = "../../../configs/turret.yaml"
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := defaults()
	want.AgentID = "agent-001"
	want.CoreEndpoint = "10.8.0.1:50051"
	want.AllowedUIDs = []int{998}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got %+v\nwant %+v", c, want)
	}

	// Comparing values cannot spot a missing key, so check presence too.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	flood, _ := doc["flood_guard"].(map[string]any)
	for _, s := range []struct {
		keys map[string]any
		typ  reflect.Type
	}{{doc, reflect.TypeOf(Config{})}, {flood, reflect.TypeOf(FloodGuard{})}} {
		for i := range s.typ.NumField() {
			key := s.typ.Field(i).Tag.Get("yaml")
			if _, ok := s.keys[key]; !ok {
				t.Errorf("configs/turret.yaml: %s key %q is missing", s.typ.Name(), key)
			}
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want ErrNotExist, got %v", err)
	}
}

func TestValidate(t *testing.T) {
	good := func() Config {
		return Config{
			AgentID:       "a1",
			SocketPath:    "/run/watchtower/turret.sock",
			StateDir:      "/var/lib/watchtower/turret",
			CoreEndpoint:  "10.8.0.1:50051",
			WireGuardCIDR: "10.8.0.0/24",
			FloodGuard:    defaultFloodGuard(),
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("good config: %v", err)
	}
	noTunnel := good()
	noTunnel.WireGuardCIDR = ""
	if err := noTunnel.Validate(); err != nil {
		t.Fatalf("no tunnel: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"empty agent_id", func(c *Config) { c.AgentID = "" }, "agent_id"},
		{"hostname endpoint", func(c *Config) { c.CoreEndpoint = "core.example:50051" }, "must be an IP"},
		{"endpoint no port", func(c *Config) { c.CoreEndpoint = "10.8.0.1" }, "core_endpoint"},
		{"bad cidr", func(c *Config) { c.WireGuardCIDR = "not-a-cidr" }, "wireguard_cidr"},
		{"mapped cidr", func(c *Config) { c.WireGuardCIDR = "::ffff:10.8.0.0/120" }, "IPv4 range"},
		{"relative socket", func(c *Config) { c.SocketPath = "turret.sock" }, "socket_path"},
		// They would leave out the parent from the check of the state directory.
		{"state_dir .", func(c *Config) { c.StateDir = "." }, "state_dir"},
		{"state_dir ..", func(c *Config) { c.StateDir = ".." }, "state_dir"},
		{"relative state_dir", func(c *Config) { c.StateDir = "state/turret" }, "state_dir"},
		{"empty state_dir", func(c *Config) { c.StateDir = "" }, "state_dir"},
		{"unknown flood mode", func(c *Config) { c.FloodGuard.Mode = "block" }, "flood_guard.mode"},
		{"zero syn_rate", func(c *Config) { c.FloodGuard.SynRate = 0 }, "flood_guard.syn_rate"},
		{"zero syn_burst", func(c *Config) { c.FloodGuard.SynBurst = 0 }, "flood_guard.syn_burst"},
		{"zero pkt_rate", func(c *Config) { c.FloodGuard.PktRate = 0 }, "flood_guard.pkt_rate"},
		{"zero pkt_burst", func(c *Config) { c.FloodGuard.PktBurst = 0 }, "flood_guard.pkt_burst"},
		{"zero conn_limit", func(c *Config) { c.FloodGuard.ConnLimit = 0 }, "flood_guard.conn_limit"},
		{"zero in enforce", func(c *Config) { c.FloodGuard.Mode, c.FloodGuard.ConnLimit = FloodEnforce, 0 }, "flood_guard.conn_limit"},
		{"syn_burst below rate", func(c *Config) { c.FloodGuard.SynBurst = 99 }, "flood_guard.syn_burst"},
		{"pkt_burst below rate", func(c *Config) { c.FloodGuard.PktBurst = 4999 }, "flood_guard.pkt_burst"},
		{"block_for too short", func(c *Config) { c.FloodGuard.BlockFor = time.Second - 1 }, "flood_guard.block_for"},
		{"block_for too long", func(c *Config) { c.FloodGuard.BlockFor = time.Hour + 1 }, "flood_guard.block_for"},
	}
	for name, mut := range map[string]func(*FloodGuard){
		// Thresholds are not checked when the meters are not installed.
		"off with zero values": func(f *FloodGuard) { *f = FloodGuard{Mode: FloodOff} },
		"burst equals rate":    func(f *FloodGuard) { f.SynBurst, f.PktBurst = f.SynRate, f.PktRate },
		"block_for minimum":    func(f *FloodGuard) { f.BlockFor = time.Second },
		"block_for maximum":    func(f *FloodGuard) { f.BlockFor = time.Hour },
	} {
		c := good()
		mut(&c.FloodGuard)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := good()
			tc.mut(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
