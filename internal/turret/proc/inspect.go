// Package proc inspects and kills processes without falling to PID reuse.
package proc

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Info describes a process as seen through /proc.
type Info struct {
	PID, PPID int
	UID       int // the real one, in the user namespace of this process
	Exe       string
	StartTime uint64
	Deleted   bool
	Memfd     bool
	Kernel    bool // a kernel thread

	dir string // the /proc directory of the thread that Exe and UID are from
}

var (
	// ErrImmune means the process is protected from being killed.
	ErrImmune = errors.New("proc: process is immune")
	// ErrMismatch means the live process does not match the expected identity.
	ErrMismatch = errors.New("proc: process identity mismatch")
	// ErrNotTempPath means the executable does not live in a temp directory.
	ErrNotTempPath = errors.New("proc: executable not in a temp directory")
	// ErrNotInIOC means the executable hash is not a known indicator.
	ErrNotInIOC = errors.New("proc: executable hash not in IOC set")
	// ErrMemfdOrDeleted means the executable is memfd-backed or deleted.
	ErrMemfdOrDeleted = errors.New("proc: executable is memfd or deleted")
)

const deletedSuffix = " (deleted)"

// kernelThread is PF_KTHREAD in the flags of /proc/<pid>/stat. Nothing in user
// space can set it, unlike the other signs of a kernel thread: a process whose
// first thread has ended has no exe either, and in a container PID 2 is an
// ordinary process.
const kernelThread = 0x00200000

// Inspect reads what /proc says about pid.
func Inspect(pid int) (Info, error) {
	i, exe, err := inspect(nil, pid)
	if exe != nil {
		_ = exe.Close()
	}
	return i, err
}

// StartTime returns when pid was started, like Info.StartTime: in clock ticks,
// 100 per second, since the machine started, including suspend.
func StartTime(pid int) (uint64, error) {
	st, err := readStat(pid)
	return st.start, err
}

// inspect also returns the executable, opened with O_PATH, that Exe is the path
// of. There is none for a kernel thread. Nothing here waits for the file system
// of the executable, which can belong to the process: it could answer never. a is
// the kill that this is for, or nil.
func inspect(a *attempt, pid int) (Info, *os.File, error) {
	st, err := readStat(pid)
	if err != nil {
		return Info{}, nil, err
	}
	i := Info{PID: pid, PPID: st.ppid, StartTime: st.start, Kernel: st.flags&kernelThread != 0}
	if i.Kernel {
		return i, nil, nil
	}
	exe, dir, err := openExe(a, pid)
	if err != nil {
		return Info{}, nil, fmt.Errorf("proc: open exe: %w", err)
	}
	i.dir = dir
	if err := i.readExe(exe); err != nil {
		_ = exe.Close()
		return Info{}, nil, err
	}
	// After exe: a process that root starts and that then gives up its uid must
	// not count as root with what it runs later.
	if i.UID, err = realUID(dir); err != nil {
		_ = exe.Close()
		return Info{}, nil, err
	}
	return i, exe, nil
}

// openExeTries is how often openExe looks for a thread that lives long enough.
const openExeTries = 100

// openExe opens the executable of pid and returns the /proc directory it found
// it in. When the first thread has ended, only the others have an exe. All
// threads of a process have the same.
func openExe(a *attempt, pid int) (exe *os.File, dir string, err error) {
	dir = procDir(pid)
	if exe, err = openPath(dir + "/exe"); !errors.Is(err, unix.ENOENT) {
		return exe, dir, err
	}
	for range openExeTries {
		if err := a.err(); err != nil { // a process can have very many threads
			return nil, "", err
		}
		threads, err := os.ReadDir(procDir(pid) + "/task")
		if err != nil {
			return nil, "", err
		}
		for _, t := range threads {
			dir = procDir(pid) + "/task/" + t.Name()
			exe, err := openPath(dir + "/exe")
			if err == nil {
				return exe, dir, nil
			}
			if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				return nil, "", err
			}
		}
	}
	return nil, "", errors.New("the process has ended")
}

func openPath(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil //nolint:gosec // a valid descriptor
}

func procDir(pid int) string { return "/proc/" + strconv.Itoa(pid) }

// fdPath is a link to an open file: its target is the path of the file. It is
// valid only on the calling thread, because a kill has descriptors of its own
// (see leaveFiles).
func fdPath(f *os.File) string { return fmt.Sprintf("/proc/thread-self/fd/%d", f.Fd()) }

func (i *Info) readExe(exe *os.File) error {
	path, err := os.Readlink(fdPath(exe))
	if err != nil {
		return fmt.Errorf("proc: read exe: %w", err)
	}
	i.Memfd = strings.HasPrefix(path, "/memfd:")
	if strings.HasSuffix(path, deletedSuffix) {
		// A live file may legitimately be named "... (deleted)"; confirm
		// through the inode (fail closed on error).
		var st unix.Statx_t
		err := unix.Statx(int(exe.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_NLINK, &st) //nolint:gosec // fd fits int
		if err != nil || st.Nlink == 0 {
			i.Deleted = true
			path = strings.TrimSuffix(path, deletedSuffix)
		}
	}
	i.Exe = path
	return nil
}

// realUID reads the real uid of a thread. The effective one of a setuid program
// is not that of the user who controls it.
func realUID(dir string) (int, error) {
	b, err := os.ReadFile(dir + "/status") //nolint:gosec // under /proc
	if err != nil {
		return 0, fmt.Errorf("proc: read status: %w", err)
	}
	for line := range strings.Lines(string(b)) { // the kernel escapes a newline in the name
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) == 4 {
				return strconv.Atoi(f[0])
			}
			break
		}
	}
	return 0, errors.New("proc: malformed status")
}

type stat struct {
	ppid  int
	flags uint64
	start uint64
}

func readStat(pid int) (stat, error) {
	b, err := os.ReadFile(procDir(pid) + "/stat")
	if err != nil {
		return stat{}, fmt.Errorf("proc: read stat: %w", err)
	}
	return parseStat(string(b))
}

// parseStat extracts ppid (field 4), flags (field 9) and starttime (field 22).
// Parsing starts after the last ')' so command names with spaces or parentheses
// are safe.
func parseStat(s string) (st stat, err error) {
	end := strings.LastIndexByte(s, ')')
	if end < 0 {
		return stat{}, errors.New("proc: malformed stat")
	}
	// Fields after the comm start at field 3 (state).
	f := strings.Fields(s[end+1:])
	if len(f) < 20 {
		return stat{}, errors.New("proc: short stat")
	}
	if st.ppid, err = strconv.Atoi(f[1]); err != nil {
		return stat{}, fmt.Errorf("proc: parse ppid: %w", err)
	}
	if st.flags, err = strconv.ParseUint(f[6], 10, 64); err != nil {
		return stat{}, fmt.Errorf("proc: parse flags: %w", err)
	}
	if st.start, err = strconv.ParseUint(f[19], 10, 64); err != nil {
		return stat{}, fmt.Errorf("proc: parse starttime: %w", err)
	}
	return st, nil
}
