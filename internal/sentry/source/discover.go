package source

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// discoverRoot is the root of the file system. Tests change it.
var discoverRoot = "/"

// webLogs are the default access logs of nginx, of Apache as Debian and as Red
// Hat name it, and the usual one of Caddy, which logs to the journal unless its
// configuration names a file.
var webLogs = []string{
	"var/log/apache2/access.log",
	"var/log/apache2/other_vhosts_access.log",
	"var/log/caddy/access.log",
	"var/log/httpd/access_log",
	"var/log/nginx/access.log",
}

// authLogs are read only without journald: any local user can write them.
var authLogs = []string{"var/log/auth.log", "var/log/secure"}

// Discover returns the default logs of this host, sorted by path: all whose
// path is not known to be missing. One that may not be looked at, or is no
// regular file, is among them, so that its State says so.
func Discover(journald bool) []File {
	names := slices.Clone(webLogs)
	if !journald {
		names = append(names, authLogs...)
	}
	slices.Sort(names)
	files := make([]File, 0, len(names))
	seen := make([]os.FileInfo, 0, len(names))
	for _, name := range names {
		path := filepath.Join(discoverRoot, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err == nil {
			if slices.ContainsFunc(seen, func(o os.FileInfo) bool { return os.SameFile(o, info) }) {
				continue
			}
			seen = append(seen, info)
		}
		auth := slices.Contains(authLogs, name)
		trust := TrustSystem
		if auth {
			trust = TrustForgeable
		}
		files = append(files, File{Path: path, Trust: trust, Syslog: auth})
	}
	return files
}
