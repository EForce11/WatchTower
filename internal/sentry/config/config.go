// Package config loads and validates the configuration of wt-sentry. It holds
// no secrets: the key of the agent comes from enrollment.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// JournaldMode says whether Sentry reads the journal.
type JournaldMode string

// Journald modes.
const (
	JournaldAuto JournaldMode = "auto" // if journalctl exists and can read an entry
	JournaldOn   JournaldMode = "on"
	JournaldOff  JournaldMode = "off"
)

// ForwardMode says which web requests go to Core.
type ForwardMode string

// Forward modes.
const (
	ForwardNotable ForwardMode = "notable" // errors and requests that a rule matched
	ForwardAll     ForwardMode = "all"
)

const (
	minSpoolMB = 16
	maxSpoolMB = 4096

	// A wider range would let most of the internet choose the address that an
	// event blames.
	minTrustedBits4 = 8
	minTrustedBits6 = 19

	maxContainerName = 256
)

// Core is the connection to wt-core.
type Core struct {
	Address    string `yaml:"address"`     // host:port; empty: no Core, detections go to the log
	ServerName string `yaml:"server_name"` // name in Core's certificate, if it differs from the host
}

// LogFile is a log file that is read in addition to the detected ones.
type LogFile struct {
	Path      string `yaml:"path"`
	Container string `yaml:"container"` // name of the container that writes it, if any
}

// Logs selects the log sources.
type Logs struct {
	Journald JournaldMode `yaml:"journald"`
	Files    []LogFile    `yaml:"files"`
}

// HTTP configures events about web requests.
type HTTP struct {
	Forward ForwardMode `yaml:"forward"`
}

// Prefixes is a list of address ranges. A single address is a range of one.
type Prefixes []netip.Prefix

// UnmarshalYAML implements yaml.Unmarshaler, so that an error names the key.
func (p *Prefixes) UnmarshalYAML(n *yaml.Node) error {
	var list []string
	if err := n.Decode(&list); err != nil {
		return fmt.Errorf("proxies.trusted: %w", err)
	}
	out := make(Prefixes, 0, len(list))
	for i, s := range list {
		r, err := parseRange(s)
		if err != nil {
			return fmt.Errorf("proxies.trusted[%d]: %q is not an address or a range such as 172.18.0.0/16: %w", i, s, err)
		}
		out = append(out, r)
	}
	*p = out
	return nil
}

func parseRange(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, errors.New("a zone is not allowed")
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Proxies lists the reverse proxies whose X-Forwarded-For counts.
type Proxies struct {
	Trusted    Prefixes `yaml:"trusted"`
	Cloudflare bool     `yaml:"cloudflare"`
}

// FIM selects the watched files. A path may be a pattern of path/filepath.
type FIM struct {
	Paths      []string `yaml:"paths"`       // replaces the default list
	ExtraPaths []string `yaml:"extra_paths"` // added to it
}

// Spool limits what is kept on disk while Core cannot be reached.
type Spool struct {
	MaxMB int `yaml:"max_mb"`
}

// Config is the configuration of wt-sentry.
type Config struct {
	StateDir     string  `yaml:"state_dir"`
	Core         Core    `yaml:"core"`
	Logs         Logs    `yaml:"logs"`
	HTTP         HTTP    `yaml:"http"`
	Proxies      Proxies `yaml:"proxies"`
	FIM          FIM     `yaml:"fim"`
	Spool        Spool   `yaml:"spool"`
	TurretSocket string  `yaml:"turret_socket"`
}

func defaults() Config {
	return Config{
		StateDir: "/var/lib/watchtower-sentry",
		Logs:     Logs{Journald: JournaldAuto},
		HTTP:     HTTP{Forward: ForwardNotable},
		// docs/architecture.md §3.3.2
		FIM: FIM{Paths: []string{
			"/etc/passwd", "/etc/shadow", "/etc/sudoers*", "/etc/ssh", "/etc/cron*",
			"/usr/bin", "/usr/sbin",
			"/tmp", "/var/tmp", "/dev/shm",
			"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
		}},
		Spool:        Spool{MaxMB: 256},
		TurretSocket: "/run/watchtower/turret.sock",
	}
}

// Load reads path, applies the defaults and validates the result. A missing
// file yields an error wrapping fs.ErrNotExist; an empty one gives the defaults.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the administrator names the file
	if err != nil {
		return Config{}, fmt.Errorf("read sentry config: %w", err)
	}
	c := defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	switch err := dec.Decode(&c); {
	case errors.Is(err, io.EOF): // nothing but comments
	case err != nil:
		return Config{}, fmt.Errorf("parse sentry config %s: %w", path, err)
	default:
		if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parse sentry config %s: only one YAML document is allowed", path)
		}
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate checks the configuration for usability.
func (c Config) Validate() error { //nolint:gocritic // value receiver, like the configuration of Turret
	for _, p := range []struct{ key, path string }{
		{"state_dir", c.StateDir},
		{"turret_socket", c.TurretSocket},
	} {
		if err := checkPath(p.key, p.path); err != nil {
			return err
		}
	}
	if c.Spool.MaxMB < minSpoolMB || c.Spool.MaxMB > maxSpoolMB {
		return fmt.Errorf("sentry config: spool.max_mb %d must be between %d and %d", c.Spool.MaxMB, minSpoolMB, maxSpoolMB)
	}
	if c.HTTP.Forward != ForwardNotable && c.HTTP.Forward != ForwardAll {
		return fmt.Errorf("sentry config: http.forward %q must be notable or all", c.HTTP.Forward)
	}
	if err := c.Core.validate(); err != nil {
		return err
	}
	if err := c.Logs.validate(); err != nil {
		return err
	}
	if err := c.Proxies.validate(); err != nil {
		return err
	}
	return c.FIM.validate()
}

func (c Core) validate() error {
	if c.Address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(c.Address)
	if err != nil {
		return fmt.Errorf("sentry config: core.address %q must be host:port: %w", c.Address, err)
	}
	if n, err := strconv.ParseUint(port, 10, 16); host == "" || err != nil || n == 0 {
		return fmt.Errorf("sentry config: core.address %q must be host:port", c.Address)
	}
	return nil
}

func (l Logs) validate() error {
	switch l.Journald {
	case JournaldAuto, JournaldOn, JournaldOff:
	default:
		return fmt.Errorf("sentry config: logs.journald %q must be auto, on or off", l.Journald)
	}
	seen := make(map[string]bool, len(l.Files))
	for i, f := range l.Files {
		key := fmt.Sprintf("logs.files[%d]", i)
		if err := checkPath(key+".path", f.Path); err != nil {
			return err
		}
		if p := filepath.Clean(f.Path); seen[p] {
			return fmt.Errorf("sentry config: %s.path %q is listed twice", key, f.Path)
		} else {
			seen[p] = true
		}
		if len(f.Container) > maxContainerName || strings.ContainsFunc(f.Container, unicode.IsControl) {
			return fmt.Errorf("sentry config: %s.container must be at most %d bytes without control characters", key, maxContainerName)
		}
	}
	return nil
}

func (p Proxies) validate() error {
	for i, r := range p.Trusted {
		key := fmt.Sprintf("proxies.trusted[%d]", i)
		if !r.IsValid() {
			return fmt.Errorf("sentry config: %s is not a valid range", key)
		}
		if r.Addr().Is4In6() {
			return fmt.Errorf("sentry config: %s %q: write it as an IPv4 range", key, r)
		}
		if r != r.Masked() {
			return fmt.Errorf("sentry config: %s %q has bits after its length; did you mean %q?", key, r, r.Masked())
		}
		minBits := minTrustedBits6
		if r.Addr().Is4() {
			minBits = minTrustedBits4
		}
		if r.Bits() < minBits {
			return fmt.Errorf("sentry config: %s %q is too wide: at least /%d", key, r, minBits)
		}
	}
	return nil
}

func (f FIM) validate() error {
	if len(f.Paths) == 0 {
		return errors.New("sentry config: fim.paths must not be empty; leave the key out for the default list")
	}
	for _, l := range []struct {
		key   string
		paths []string
	}{{"fim.paths", f.Paths}, {"fim.extra_paths", f.ExtraPaths}} {
		for i, p := range l.paths {
			key := fmt.Sprintf("%s[%d]", l.key, i)
			if err := checkPath(key, p); err != nil {
				return err
			}
			if _, err := filepath.Match(p, ""); err != nil {
				return fmt.Errorf("sentry config: %s %q: %w", key, p, err)
			}
		}
	}
	return nil
}

func checkPath(key, path string) error {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return fmt.Errorf("sentry config: %s %q must be an absolute path", key, path)
	}
	return nil
}
