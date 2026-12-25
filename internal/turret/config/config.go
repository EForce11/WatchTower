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

	"gopkg.in/yaml.v3"
)

// lookupUser resolves the default socket peer; replaced in tests.
var lookupUser = user.Lookup

func strictUnmarshal(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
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
		return Config{}, fmt.Errorf("parse turret config %s: %w", path, err)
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

// Validate checks the configuration for usability.
func (c Config) Validate() error { //nolint:gocritic // value receiver is the specified API
	if c.AgentID == "" {
		return errors.New("turret config: agent_id is required")
	}
	if !filepath.IsAbs(c.SocketPath) {
		return fmt.Errorf("turret config: socket_path %q must be absolute", c.SocketPath)
	}
	host, _, err := net.SplitHostPort(c.CoreEndpoint)
	if err != nil {
		return fmt.Errorf("turret config: core_endpoint %q: %w", c.CoreEndpoint, err)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("turret config: core_endpoint host %q must be an IP literal", host)
	}
	if _, err := netip.ParsePrefix(c.WireGuardCIDR); err != nil {
		return fmt.Errorf("turret config: wireguard_cidr %q: %w", c.WireGuardCIDR, err)
	}
	return nil
}
