package source

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/EForce11/WatchTower/internal/testenv"
)

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	old := discoverRoot
	discoverRoot = root
	t.Cleanup(func() { discoverRoot = old })
	at := func(name string) string { return filepath.Join(root, filepath.FromSlash(name)) }
	add := func(names ...string) {
		for _, name := range names {
			path := at(name)
			must(t, os.MkdirAll(filepath.Dir(path), 0o700))
			write(t, path, "")
		}
	}
	check := func(journald bool, want ...string) {
		t.Helper()
		files := Discover(journald)
		got := make([]string, 0, len(files))
		for i := range files {
			f := &files[i]
			name, err := filepath.Rel(root, f.Path)
			must(t, err)
			got = append(got, name)
			auth := name == "var/log/auth.log" || name == "var/log/secure"
			if f.Syslog != auth || (auth && f.Trust != TrustForgeable) || (!auth && f.Trust != TrustSystem) {
				t.Errorf("%s: syslog %v, trust %v", name, f.Syslog, f.Trust)
			}
		}
		slices.Sort(want) // Discover sorts by path
		if !slices.Equal(got, want) {
			t.Errorf("Discover(%v) = %q, want %q", journald, got, want)
		}
	}
	check(false)
	add("var/log/auth.log", "var/log/nginx/access.log", "var/log/nginx/error.log", "var/log/apache2/other_vhosts_access.log",
		"var/log/apache2/access.log", "var/log/caddy/access.log")
	web := []string{"var/log/apache2/access.log", "var/log/apache2/other_vhosts_access.log", "var/log/caddy/access.log"}
	check(true, append(slices.Clone(web), "var/log/nginx/access.log")...)
	check(false, append(slices.Clone(web), "var/log/auth.log", "var/log/nginx/access.log")...)

	// What is there but is no file is returned, so that its state says so.
	must(t, os.MkdirAll(at("var/log/secure"), 0o700), os.MkdirAll(at("var/log/httpd"), 0o700),
		os.Symlink("/dev/null", at("var/log/httpd/access_log")))
	check(false, append(slices.Clone(web), "var/log/auth.log", "var/log/httpd/access_log", "var/log/nginx/access.log", "var/log/secure")...)
	// One file under two names is read once.
	must(t, os.Remove(at("var/log/secure")), os.Remove(at("var/log/httpd/access_log")),
		os.Link(at("var/log/auth.log"), at("var/log/secure")),
		os.Link(at("var/log/nginx/access.log"), at("var/log/httpd/access_log")))
	check(false, append(slices.Clone(web), "var/log/auth.log", "var/log/httpd/access_log")...)
}

// A log that may not be looked at is returned, so that its state names it.
func TestDiscoverDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root looks into every directory")
	}
	root := t.TempDir()
	old := discoverRoot
	discoverRoot = root
	t.Cleanup(func() { discoverRoot = old })
	dir := filepath.Join(root, "var", "log", "apache2")
	must(t, os.MkdirAll(dir, 0o700), os.Chmod(dir, 0))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // for the removal of the test
	files := Discover(true)
	if len(files) != 2 || files[0].Path != filepath.Join(dir, "access.log") {
		t.Errorf("%d files", len(files))
	}
}
