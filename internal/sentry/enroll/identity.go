package enroll

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// The identity is a folder of its own, and the symbolic link identity names the
// current one. Replacing the link is one step, so a crash leaves the old
// identity or the new one, never a mixture.
const (
	linkName     = "identity"
	folderPrefix = "identity-"
	newLinkName  = "identity.tmp"
	lockName     = "enroll.lock"

	keyFile        = "agent.key"
	certFile       = "agent.crt"
	caFile         = "ca.crt"
	idFile         = "agent.id"
	serverNameFile = "server.name"

	maxFile   = 64 << 10
	loadTries = 3
)

var folderForm = regexp.MustCompile(`^` + folderPrefix + `\d+$`)

// ErrNotEnrolled means that the state folder has no identity.
var ErrNotEnrolled = fmt.Errorf("this sensor is not enrolled: %w", fs.ErrNotExist)

// Replaced by tests.
var (
	geteuid      = os.Geteuid
	beforeStep   = func(string) error { return nil } // before each step of an enrollment
	afterResolve = func() {}                         // between reading the link and the files
)

// Identity is what the sensor is towards Core.
type Identity struct {
	AgentID string
	// TLS is the configuration of a client: TLS 1.3, Core's CA as the only
	// root, its server name and the certificate of this sensor.
	TLS *tls.Config
	// Generation differs after every enrollment; see Generation.
	Generation string
}

// Generation names the current identity without reading it. When it changes, a
// new enrollment has replaced the identity and LoadIdentity gives the new one.
func Generation(stateDir string) (string, error) {
	name, err := os.Readlink(filepath.Join(stateDir, linkName))
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNotEnrolled
	}
	if err != nil {
		return "", fmt.Errorf("identity: %w", err)
	}
	if name != filepath.Base(name) || !strings.HasPrefix(name, folderPrefix) {
		return "", fmt.Errorf("identity: the link leads to %q, not to a folder of an identity", name)
	}
	return name, nil
}

// LoadIdentity reads the identity. It does not look at the clock: a sensor must
// start when the clock is still wrong, and the handshake checks the times.
func LoadIdentity(stateDir string) (Identity, error) {
	if info, err := os.Stat(stateDir); err == nil && info.Mode().Perm()&0o022 != 0 {
		return Identity{}, fmt.Errorf("identity: others can write to %s", stateDir)
	}
	for try := 1; ; try++ {
		name, err := Generation(stateDir)
		if err != nil {
			return Identity{}, err
		}
		afterResolve()
		id, err := readFolder(stateDir, name)
		if err == nil {
			return id, nil
		}
		// A new enrollment may have removed the folder while it was read.
		if now, _ := Generation(stateDir); now == name || try == loadTries {
			return Identity{}, fmt.Errorf("identity in %s: %v", filepath.Join(stateDir, name), err) //nolint:errorlint // damaged is not "not enrolled"
		}
	}
}

func readFolder(stateDir, name string) (Identity, error) {
	dir := filepath.Join(stateDir, name)
	info, err := os.Lstat(dir)
	if err != nil {
		return Identity{}, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return Identity{}, errors.New("want a folder that only its owner can use")
	}
	files := map[string][]byte{}
	for _, file := range []string{keyFile, certFile, caFile, idFile, serverNameFile} {
		if files[file], err = readPrivate(filepath.Join(dir, file)); err != nil {
			return Identity{}, err
		}
	}
	id := strings.TrimSuffix(string(files[idFile]), "\n")
	serverName := strings.TrimSuffix(string(files[serverNameFile]), "\n")
	if !agentIDForm.MatchString(id) || !serverNameForm.MatchString(serverName) {
		return Identity{}, fmt.Errorf("%s or %s is not valid", idFile, serverNameFile)
	}
	config, err := clientConfig(files[keyFile], files[certFile], files[caFile], serverName)
	if err != nil {
		return Identity{}, err
	}
	return Identity{AgentID: id, TLS: config, Generation: name}, nil
}

// clientConfig checks that key, certificate and CA belong together.
func clientConfig(keyPEM, certPEM, caPEM []byte, serverName string) (*tls.Config, error) {
	ca, err := parsePEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caFile, err)
	}
	cert, err := parsePEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certFile, err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s and %s: %w", certFile, keyFile, err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return nil, fmt.Errorf("%s is not signed by %s: %w", certFile, caFile, err)
	}
	if !isFor(cert, x509.ExtKeyUsageClientAuth) {
		return nil, fmt.Errorf("%s is not a client certificate", certFile)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		ServerName:   serverName,
		Certificates: []tls.Certificate{pair},
		// Besides the usual check: an agent certificate must not pass for Core.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkServerLeaf(cs.PeerCertificates[0])
		},
	}, nil
}

func parsePEM(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("want one certificate in PEM form")
	}
	return x509.ParseCertificate(block.Bytes)
}

// readPrivate reads a file that is no link and that only its owner can use.
func readPrivate(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // in the state folder
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: want a file that only its owner can read", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return data, err
}

// state is the state folder, locked for one enrollment.
type state struct {
	path      string
	dir, lock *os.File
}

func openState(path string) (*state, error) {
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY, 0) //nolint:gosec // the configuration names it
	if err != nil {
		return nil, fmt.Errorf("state folder: %w", err)
	}
	s := &state{path: path, dir: dir}
	if err := s.secure(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// secure checks the owner and the mode of the folder and takes the lock.
func (s *state) secure() error {
	info, err := s.dir.Stat()
	if err != nil {
		return fmt.Errorf("state folder: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("state folder %s: owner unknown", s.path)
	}
	// Files of another user, above all of root, would be unreadable for the service.
	if int(st.Uid) != geteuid() {
		return fmt.Errorf("state folder %s belongs to %s: run the enrollment as that user (sudo -u %[2]s ...)", s.path, userName(st.Uid))
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("state folder %s: others can write to it (chmod go-w %[1]s)", s.path)
	}
	// A file that only the owner can open, so that no other user can hold the lock.
	s.lock, err = os.OpenFile(filepath.Join(s.path, lockName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) //nolint:gosec // in the state folder
	if err != nil {
		return fmt.Errorf("state folder: %w", err)
	}
	// Two enrollments at once would remove each other's folder.
	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor
		return fmt.Errorf("state folder %s: is another enrollment running? lock: %w", s.path, err)
	}
	return nil
}

func userName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return "'#" + id + "'"
}

func (s *state) close() {
	if s.lock != nil {
		_ = s.lock.Close()
	}
	_ = s.dir.Close()
}

// mayEnroll refuses to replace an identity, even a damaged one, without force.
func (s *state) mayEnroll(force bool) error {
	path := filepath.Join(s.path, linkName)
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("identity: %w", err)
	case info.Mode()&fs.ModeSymlink == 0:
		return fmt.Errorf("%s is not a link; remove it", path)
	case !force:
		return errors.New("this sensor is enrolled already; --force replaces the identity")
	}
	return nil
}

// removeLeftovers removes every identity folder but the current one.
func (s *state) removeLeftovers() error {
	current, err := os.Readlink(filepath.Join(s.path, linkName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("identity: %w", err)
	}
	entries, err := os.ReadDir(s.path)
	if err != nil {
		return fmt.Errorf("state folder: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		// Only names that newFolder makes: an administrator's copy stays.
		if name == newLinkName || folderForm.MatchString(name) && name != filepath.Base(current) {
			// What stays does no harm; the next enrollment tries again.
			_ = os.RemoveAll(filepath.Join(s.path, name))
		}
	}
	return nil
}

// folder is the folder of the identity that is being made.
type folder struct {
	state     *state
	path      string
	installed bool
}

func (s *state) newFolder() (*folder, error) {
	if err := beforeStep("create folder"); err != nil {
		return nil, err
	}
	path, err := os.MkdirTemp(s.path, folderPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("create the identity folder: %w", err)
	}
	f := &folder{state: s, path: path}
	if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // a folder, whatever the umask is
		f.discard()
		return nil, fmt.Errorf("create the identity folder: %w", err)
	}
	return f, nil
}

// discard removes what an enrollment made that did not finish.
func (f *folder) discard() {
	if !f.installed {
		_ = os.Remove(filepath.Join(f.state.path, newLinkName))
		_ = os.RemoveAll(f.path)
	}
}

// newKey creates the key and saves it, so that a full or read-only disk is
// found before the token is used.
func (f *folder) newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, csr, err := newRequest()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode the key: %w", err)
	}
	return key, csr, f.write(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func (f *folder) write(name string, data []byte) error {
	if err := beforeStep("write " + name); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(f.path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // in the new folder
	if err != nil {
		return fmt.Errorf("save the identity: %w", err)
	}
	err = file.Chmod(0o600) // whatever the umask is
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("save the identity: %w", err)
	}
	return nil
}

// install checks Core's answer, saves it and makes the folder the identity.
func (f *folder) install(answer *synapsev1.EnrollAgentResponse, ca *x509.Certificate, key *ecdsa.PublicKey, serverName string) (Identity, error) {
	cert, err := checkAnswer(answer, ca, key)
	if err != nil {
		return Identity{}, err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})},
		{caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})},
		{idFile, []byte(answer.GetAgentId() + "\n")},
		{serverNameFile, []byte(serverName + "\n")},
	} {
		if err := f.write(file.name, file.data); err != nil {
			return Identity{}, err
		}
	}
	if err := syncFolder("sync folder", f.path); err != nil {
		return Identity{}, err
	}
	// What cannot be loaded must not replace the old identity.
	id, err := readFolder(f.state.path, filepath.Base(f.path))
	if err != nil {
		return Identity{}, fmt.Errorf("read the saved identity: %w", err)
	}
	return id, f.makeCurrent()
}

func syncFolder(step, path string) error {
	if err := beforeStep(step); err != nil {
		return err
	}
	dir, err := os.Open(path) //nolint:gosec // in the state folder
	if err == nil {
		err = dir.Sync()
		_ = dir.Close()
	}
	if err != nil {
		return fmt.Errorf("save the identity: %w", err)
	}
	return nil
}

// makeCurrent replaces the link and then removes the old folder.
func (f *folder) makeCurrent() error {
	dir := f.state.path
	// The new folder must be on the disk before the link names it.
	if err := syncFolder("sync state folder", dir); err != nil {
		return err
	}
	newLink := filepath.Join(dir, newLinkName)
	if err := beforeStep("make link"); err != nil {
		return err
	}
	if err := os.Symlink(filepath.Base(f.path), newLink); err != nil {
		return fmt.Errorf("save the identity: %w", err)
	}
	if err := beforeStep("rename link"); err != nil {
		return err
	}
	if err := os.Rename(newLink, filepath.Join(dir, linkName)); err != nil {
		return fmt.Errorf("save the identity: %w", err)
	}
	f.installed = true
	// The old folder goes only when the new link is on the disk.
	if err := syncFolder("sync link", dir); err != nil {
		return err
	}
	if err := beforeStep("remove old"); err != nil {
		return err
	}
	// What stays does no harm; the next enrollment tries again.
	_ = f.state.removeLeftovers()
	return nil
}
