// Package config loads and validates the wt-turret daemon configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// lookupUser resolves the default socket peer; replaced in tests.
var lookupUser = user.Lookup

func strictUnmarshal(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// FloodMode selects what the Flood Guard does with offending sources.
type FloodMode string

// Flood Guard modes.
const (
	FloodOff     FloodMode = "off"     // meters are not installed
	FloodAudit   FloodMode = "audit"   // offenders are recorded, nothing is dropped
	FloodEnforce FloodMode = "enforce" // offenders are dropped
)

// FloodGuard configures the per-source kernel rate meters. Rates and bursts are
// per second.
type FloodGuard struct {
	Mode      FloodMode     `yaml:"mode"`
	SynRate   uint32        `yaml:"syn_rate"`
	SynBurst  uint32        `yaml:"syn_burst"`
	PktRate   uint32        `yaml:"pkt_rate"`
	PktBurst  uint32        `yaml:"pkt_burst"`
	ConnLimit uint32        `yaml:"conn_limit"`
	BlockFor  time.Duration `yaml:"block_for"`
}

const (
	minBlockFor = time.Second
	maxBlockFor = time.Hour
)

func (f FloodGuard) validate() error {
	switch f.Mode {
	case FloodOff:
		return nil
	case FloodAudit, FloodEnforce:
	default:
		return fmt.Errorf("turret config: flood_guard.mode %q must be off, audit or enforce", f.Mode)
	}
	for _, v := range []struct {
		key string
		val uint32
	}{
		{"syn_rate", f.SynRate},
		{"syn_burst", f.SynBurst},
		{"pkt_rate", f.PktRate},
		{"pkt_burst", f.PktBurst},
		{"conn_limit", f.ConnLimit},
	} {
		if v.val == 0 {
			return fmt.Errorf("turret config: flood_guard.%s must be greater than 0", v.key)
		}
	}
	if f.SynBurst < f.SynRate {
		return fmt.Errorf("turret config: flood_guard.syn_burst %d must be at least syn_rate %d", f.SynBurst, f.SynRate)
	}
	if f.PktBurst < f.PktRate {
		return fmt.Errorf("turret config: flood_guard.pkt_burst %d must be at least pkt_rate %d", f.PktBurst, f.PktRate)
	}
	if f.BlockFor < minBlockFor || f.BlockFor > maxBlockFor {
		return fmt.Errorf("turret config: flood_guard.block_for %s must be between %s and %s", f.BlockFor, minBlockFor, maxBlockFor)
	}
	return nil
}

// Config is the wt-turret configuration.
type Config struct {
	AgentID       string `yaml:"agent_id"`
	SocketPath    string `yaml:"socket_path"`
	SocketGroup   string `yaml:"socket_group"`
	AllowedUIDs   []int  `yaml:"allowed_uids"`
	AutomationKey string `yaml:"automation_key"`
	AdminKeysDir  string `yaml:"admin_keys_dir"`
	IOCBundlePath string `yaml:"ioc_bundle"`
	StateDir      string `yaml:"state_dir"`
	WhitelistFile string `yaml:"whitelist_file"`
	CoreEndpoint  string `yaml:"core_endpoint"`
	WireGuardCIDR string `yaml:"wireguard_cidr"`

	FloodGuard FloodGuard `yaml:"flood_guard"`
}

func defaults() Config {
	return Config{
		SocketPath:    "/run/watchtower/turret.sock",
		SocketGroup:   "watchtower",
		AutomationKey: "/etc/watchtower/automation.pub",
		AdminKeysDir:  "/etc/watchtower/admin_keys.d",
		IOCBundlePath: "/var/lib/watchtower/ioc.bundle",
		StateDir:      "/var/lib/watchtower/turret",
		WhitelistFile: "/etc/watchtower/whitelist.txt",
		WireGuardCIDR: "10.8.0.0/24",
		FloodGuard: FloodGuard{
			Mode:      FloodAudit,
			SynRate:   100,
			SynBurst:  200,
			PktRate:   5000,
			PktBurst:  10000,
			ConnLimit: 512,
			BlockFor:  60 * time.Second,
		},
	}
}

// Load reads path, applies defaults and validates. A missing file yields an
// error wrapping fs.ErrNotExist.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read turret config: %w", err)
	}
	c := defaults()
	if err := strictUnmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parse turret config %s: %w", path, explainBlockFor(data, err))
	}
	if len(c.AllowedUIDs) == 0 {
		if u, err := lookupUser("watchtower"); err == nil {
			if uid, err := strconv.Atoi(u.Uid); err == nil {
				c.AllowedUIDs = []int{uid}
			}
		}
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// explainBlockFor adds the key and the expected form to a decoding error if
// block_for is at fault: yaml names only the Go type, and a number without a
// unit is an easy mistake.
func explainBlockFor(data []byte, err error) error {
	var doc struct {
		FloodGuard struct {
			BlockFor yaml.Node `yaml:"block_for"`
		} `yaml:"flood_guard"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return err
	}
	v := &doc.FloodGuard.BlockFor
	var d time.Duration
	if v.IsZero() || v.Decode(&d) == nil {
		return err
	}
	return fmt.Errorf("flood_guard.block_for: %q is not a duration with a unit, such as 60s: %w", v.Value, err)
}

// Validate checks the configuration for usability.
func (c Config) Validate() error { //nolint:gocritic // value receiver is the specified API
	if c.AgentID == "" {
		return errors.New("turret config: agent_id is required")
	}
	if !filepath.IsAbs(c.SocketPath) {
		return fmt.Errorf("turret config: socket_path %q must be absolute", c.SocketPath)
	}
	if !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("turret config: state_dir %q must be absolute", c.StateDir)
	}
	host, _, err := net.SplitHostPort(c.CoreEndpoint)
	if err != nil {
		return fmt.Errorf("turret config: core_endpoint %q: %w", c.CoreEndpoint, err)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("turret config: core_endpoint host %q must be an IP literal", host)
	}
	if c.WireGuardCIDR != "" { // "": no tunnel
		p, err := netip.ParsePrefix(c.WireGuardCIDR)
		if err != nil {
			return fmt.Errorf("turret config: wireguard_cidr %q: %w", c.WireGuardCIDR, err)
		}
		if p.Addr().Is4In6() {
			return fmt.Errorf("turret config: wireguard_cidr %q: write it as an IPv4 range", c.WireGuardCIDR)
		}
	}
	return c.FloodGuard.validate()
}
