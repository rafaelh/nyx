package flock

import (
	"errors"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// runs are the cleaned paths of the run locks this process holds. Opening and closing any of
// them again would release the lock, so TryRun and RunHeld leave them alone.
var runs = struct {
	sync.Mutex
	held map[string]bool
}{held: map[string]bool{}}

// TryRun takes the run lock on path without waiting: a POSIX record lock (fcntl F_SETLK with
// F_WRLCK) over the whole file, creating the file (owner-only) when it is missing. The lock
// belongs to the process, so closing any other descriptor this process holds for path releases
// it: only the lock's holder may open the file. A second TryRun on a path this process holds
// returns ErrLocked without opening it.
func TryRun(path string) (*Lock, error) {
	clean := filepath.Clean(path)
	runs.Lock()
	defer runs.Unlock()
	if runs.held[clean] {
		return nil, ErrLocked
	}
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	lk := wholeFile(unix.F_WRLCK)
	if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lk); err != nil {
		f.Close()
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
			return nil, ErrLocked
		}
		return nil, err
	}
	runs.held[clean] = true
	return &Lock{f: f, run: clean}, nil
}

// forgetRun records that this process no longer holds the run lock on the cleaned path.
func forgetRun(clean string) {
	runs.Lock()
	defer runs.Unlock()
	delete(runs.held, clean)
}

// RunHeld reports whether another process holds the run lock on path. It opens path read-only
// without creating it, tests the lock with fcntl F_GETLK and closes the file, so
// it never takes the lock or waits for it. A missing file is not held. POSIX never reports a
// process's own locks to it, so a holder sees its own lock as free; RunHeld answers that without
// opening the file, which would release the lock.
func RunHeld(path string) (bool, error) {
	runs.Lock()
	own := runs.held[filepath.Clean(path)]
	runs.Unlock()
	if own {
		return false, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer f.Close()
	lk := wholeFile(unix.F_WRLCK)
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lk); err != nil {
		return false, err
	}
	return lk.Type != unix.F_UNLCK, nil
}

// wholeFile describes a lock of the given type over the whole file.
func wholeFile(typ int16) unix.Flock_t {
	return unix.Flock_t{Type: typ, Whence: 0, Start: 0, Len: 0}
}
