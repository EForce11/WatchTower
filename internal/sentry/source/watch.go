package source

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/fsnotify/fsnotify"
)

// watcher wakes Run when the directory of the file changes. Without inotify,
// the check from time to time is all there is.
type watcher struct {
	file   *File
	dir    string
	n      *fsnotify.Watcher
	wake   chan struct{} // holds at most one event
	done   chan struct{}
	logged bool
}

func (f *File) watch() *watcher {
	w := &watcher{file: f, dir: filepath.Dir(f.Path), wake: make(chan struct{}, 1), done: make(chan struct{})}
	n, err := f.newWatcher()
	if err != nil {
		w.unavailable(err)
		close(w.done)
		return w
	}
	w.n = n
	base := filepath.Base(f.Path)
	// A rotated file can have its mark before the extension.
	go w.forward(strings.TrimSuffix(base, filepath.Ext(base)))
	return w
}

// forward merges the events of files whose name begins with base. It also
// takes the errors, such as a full queue of the kernel: then look as well.
func (w *watcher) forward(base string) {
	defer close(w.done)
	for {
		select {
		case e, ok := <-w.n.Events:
			if !ok {
				return
			}
			if e.Name != w.dir && !strings.HasPrefix(filepath.Base(e.Name), base) {
				continue
			}
		case _, ok := <-w.n.Errors:
			if !ok {
				return
			}
		}
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// add watches the directory. It is repeated, because the directory may appear
// or be replaced. An event only makes Run look, so it does no harm that the
// watch follows links.
func (w *watcher) add() {
	if w.n == nil {
		return
	}
	if err := w.n.Add(w.dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		w.unavailable(err)
	}
}

func (w *watcher) unavailable(err error) {
	if !w.logged {
		w.logged = true
		w.file.Log.Warn("inotify is not available; the log file is only checked from time to time", "path", w.file.Path, "err", err)
	}
}

func (w *watcher) stop() {
	if w.n != nil {
		_ = w.n.Close()
	}
	<-w.done
}
