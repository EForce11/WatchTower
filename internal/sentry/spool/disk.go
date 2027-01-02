package spool

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// disk is what the spool needs of a file system. The tests let it fail.
// Names are relative to the folder of the spool.
type disk interface {
	// list returns the names of the files in a folder that are neither links
	// nor anything else special, and of the others.
	list(dir string) (files, others []string, err error)
	open(name string, flag int) (file, error)
	remove(name string) error
	syncDir(dir string) error
}

type file interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
	Truncate(size int64) error
	Sync() error
	info() (size int64, modified time.Time, err error)
}

type osDisk string

type osFile struct{ *os.File }

func (d osDisk) path(name string) string { return filepath.Join(string(d), name) }

func (d osDisk) list(dir string) (files, others []string, err error) {
	entries, err := os.ReadDir(d.path(dir))
	for _, e := range entries {
		if e.Type().IsRegular() {
			files = append(files, e.Name())
		} else {
			others = append(others, e.Name())
		}
	}
	return files, others, err
}

func (d osDisk) open(name string, flag int) (file, error) {
	f, err := os.OpenFile(d.path(name), flag|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("%s is no regular file", name)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return osFile{f}, nil
}

func (d osDisk) remove(name string) error { return os.Remove(d.path(name)) }

func (d osDisk) syncDir(dir string) error {
	f, err := os.Open(d.path(dir))
	if err != nil {
		return err
	}
	err = f.Sync()
	return errors.Join(err, f.Close())
}

func (f osFile) info() (size int64, modified time.Time, err error) {
	st, err := f.Stat()
	if err != nil {
		return 0, time.Time{}, err
	}
	return st.Size(), st.ModTime(), nil
}

// reader opens the file for each read, so that no file stays open for a spool
// that nobody reads, and a removed segment needs no care.
type reader struct {
	d    disk
	name string
}

func (r reader) ReadAt(p []byte, off int64) (int, error) {
	f, err := r.d.open(r.name, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, io.EOF // somebody removed it
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadAt(p, off)
}

// prepare makes the folders and takes the lock of the spool. The lock ends with
// the process.
func prepare(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := private(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0) //nolint:gosec // in the state directory
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // fd fits int
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s is in use by another process", dir)
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	for i := range queues {
		sub := filepath.Join(dir, folder(i))
		if err := os.Mkdir(sub, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if err := private(sub); err != nil {
			return nil, err
		}
	}
	return func() { _ = f.Close() }, nil
}

// private refuses a link, and takes the rights of others from a folder.
func private(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is no folder", dir)
	}
	if st.Mode().Perm() == 0o700 {
		return nil
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // a folder needs x
}
