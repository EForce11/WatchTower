// Package verify loads trusted public keys and verifies signed commands.
package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// KeyClass is the trust class of a key.
type KeyClass int

// Key classes.
const (
	KeyAutomation KeyClass = iota + 1
	KeyAdmin
)

type entry struct {
	pub   ed25519.PublicKey
	class KeyClass
}

// Keyring maps key ids to public keys and their class.
type Keyring struct {
	keys map[string]entry
}

// KeyID returns the lowercase hex SHA-256 of the raw public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ParsePublicKeyPEM parses a PKIX PEM-encoded Ed25519 public key.
func ParsePublicKeyPEM(b []byte) (ed25519.PublicKey, error) {
	blk, rest := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block found")
	}
	if blk.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unexpected PEM type %q", blk.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing data after PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T, want ed25519", k)
	}
	return pub, nil
}

// trustedOwner reports whether a key or key directory owned by uid is trusted
// by a process with effective user id euid: root, or this process's own user
// (for tests), never another user.
func trustedOwner(uid uint32, euid int) bool {
	return uid == 0 || (euid >= 0 && int64(uid) == int64(euid))
}

// onlyOwnerWrites returns an error unless path, which is a key or its directory,
// belongs to root or to this process's user and nobody else can write to it.
// Whoever can do that can sign commands.
func onlyOwnerWrites(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !trustedOwner(st.Uid, os.Geteuid()) {
		return fmt.Errorf("%s does not belong to root, so others could replace a key; check it, then: chown root %s", path, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has mode %v, so others than root could replace a key; check it, then: chmod go-w %s", path, fi.Mode().Perm(), path)
	}
	return nil
}

func checkKeyDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	return onlyOwnerWrites(dir, fi)
}

func loadKeyFile(path string) (ed25519.PublicKey, error) {
	b, err := readKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	pub, err := ParsePublicKeyPEM(b)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", path, err)
	}
	return pub, nil
}

func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // operator-configured key path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := onlyOwnerWrites(path, fi); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// LoadKeyring loads the automation key file and every *.pub file in
// adminDir (non-recursive). A missing adminDir yields no admin keys. A key that
// others can write, or put another one in place of, is an error.
func LoadKeyring(automationPEM, adminDir string) (*Keyring, error) {
	if err := checkKeyDir(filepath.Dir(automationPEM)); err != nil {
		return nil, fmt.Errorf("directory of the automation key: %w", err)
	}
	pub, err := loadKeyFile(automationPEM)
	if err != nil {
		return nil, err
	}
	k := &Keyring{keys: map[string]entry{KeyID(pub): {pub: pub, class: KeyAutomation}}}

	if err := checkKeyDir(adminDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return k, nil
		}
		return nil, fmt.Errorf("directory of the admin keys: %w", err)
	}
	des, err := os.ReadDir(adminDir)
	if err != nil {
		return nil, fmt.Errorf("read admin key dir %s: %w", adminDir, err)
	}
	for _, de := range des {
		if de.IsDir() || filepath.Ext(de.Name()) != ".pub" {
			continue
		}
		path := filepath.Join(adminDir, de.Name())
		ap, err := loadKeyFile(path)
		if err != nil {
			return nil, err
		}
		id := KeyID(ap)
		if _, dup := k.keys[id]; dup {
			return nil, fmt.Errorf("key %s duplicates an already loaded key", path)
		}
		k.keys[id] = entry{pub: ap, class: KeyAdmin}
	}
	return k, nil
}
