package source

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
		if !slices.Equal(got, want) {
			t.Errorf("Discover(%v) = %q, want %q", journald, got, want)
		}
	}
	check(false)
	add("var/log/auth.log", "var/log/nginx/access.log", "var/log/nginx/error.log", "var/log/apache2/other_vhosts_access.log",
		"var/log/apache2/access.log", "var/log/caddy/access.log")
	must(t, os.MkdirAll(at("var/log/secure"), 0o700), // not a file
		os.MkdirAll(at("var/log/httpd"), 0o700),
		os.Symlink("/dev/null", at("var/log/httpd/access_log")))
	web := []string{"var/log/apache2/access.log", "var/log/apache2/other_vhosts_access.log"}
	check(true, append(slices.Clone(web), "var/log/nginx/access.log")...)
	check(false, append(slices.Clone(web), "var/log/auth.log", "var/log/nginx/access.log")...)
	// One file under two names is read once.
	must(t, os.Remove(at("var/log/secure")), os.Remove(at("var/log/httpd/access_log")),
		os.Link(at("var/log/auth.log"), at("var/log/secure")),
		os.Link(at("var/log/nginx/access.log"), at("var/log/httpd/access_log")))
	check(false, append(slices.Clone(web), "var/log/auth.log", "var/log/httpd/access_log")...)
}
