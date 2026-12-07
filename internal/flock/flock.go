// Package flock takes the exclusive advisory file locks that keep two nyx processes off the same
// files: an engagement's single-run lock and a threat-data source's update lock, with flock(2),
// and the run lock a query tests to see a run in progress, with a POSIX record lock (fcntl(2)).
// It is the one package that locks files; closing the lock's file, or the process ending,
// releases a lock. A POSIX record lock is also released when its process closes any other
// descriptor for the file.
package flock

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// ErrLocked means another holder has the lock.
var ErrLocked = errors.New("the lock is held")

// Lock is a held lock.
type Lock struct {
	f *os.File
	// run is the cleaned path of a run lock (a POSIX record lock), and "" for a flock lock.
	run string
}

// Release releases the lock. It unlocks a flock lock before it closes, because a child process
// forked while the lock was held shares the open file until it execs, and closing this descriptor
// alone would leave the lock held until then. A run lock is released by the close, as a forked
// child does not inherit POSIX record locks.
func (l *Lock) Release() error {
	if l.run != "" {
		forgetRun(l.run)
		return l.f.Close()
	}
	unlockErr := unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	if err := l.f.Close(); err != nil {
		return err
	}
	return unlockErr
}

// Try takes the lock on path without waiting, creating the file (owner-only) when it is missing.
// It returns ErrLocked when another holder has it.
func Try(path string) (*Lock, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	if err := try(f); err != nil {
		f.Close()
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Wait takes the lock on path as Try does, trying again every poll while another holder has it.
// When ctx ends first it returns ctx's error.
func Wait(ctx context.Context, path string, poll time.Duration) (*Lock, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	for {
		err := try(f)
		if err == nil {
			return &Lock{f: f}, nil
		}
		if !errors.Is(err, ErrLocked) {
			f.Close()
			return nil, err
		}
		wait := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			wait.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-wait.C:
		}
	}
}

func open(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

// try takes the lock on f without blocking.
func try(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}
