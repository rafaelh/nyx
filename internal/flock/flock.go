// Package flock takes the exclusive advisory file locks that keep two nyx processes off the same
// files: an engagement's single-run lock and a threat-data source's update lock. It is the one
// package that calls flock(2); closing the lock's file, or the process ending, releases it.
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
type Lock struct{ f *os.File }

// Release releases the lock.
func (l *Lock) Release() error { return l.f.Close() }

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
