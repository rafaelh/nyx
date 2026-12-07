package flock_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/flock"
)

// A held lock refuses Try at once and holds Wait off until it is released or the wait is
// cancelled.
func TestLock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "lock")
	held, err := flock.Try(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flock.Try(path); !errors.Is(err, flock.ErrLocked) {
		t.Fatalf("second Try: %v, want ErrLocked", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := flock.Wait(ctx, path, time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait on a held lock: %v, want the context's error", err)
	}

	got := make(chan error, 1)
	go func() {
		l, err := flock.Wait(context.Background(), path, time.Millisecond)
		if err == nil {
			err = l.Release()
		}
		got <- err
	}()
	time.Sleep(10 * time.Millisecond)
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatalf("Wait after release: %v", err)
	}
}

// A lock file that cannot be created is an error, not ErrLocked.
func TestTry_OpenFails(t *testing.T) {
	t.Parallel()
	_, err := flock.Try(filepath.Join(t.TempDir(), "missing", "lock"))
	if err == nil || errors.Is(err, flock.ErrLocked) {
		t.Fatalf("got %v, want an open error", err)
	}
}

// A process that holds a run lock reads it as free without reopening the file, which would release
// it, and a second TryRun on the same path is refused until the first is released.
func TestRunLock_HeldByThisProcess(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "running")
	lock, err := flock.TryRun(path)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := flock.RunHeld(path); err != nil || held {
		t.Errorf("RunHeld on this process's lock = %v, %v; want false without error", held, err)
	}
	if _, err := flock.TryRun(filepath.Join(filepath.Dir(path), ".", "running")); !errors.Is(err, flock.ErrLocked) {
		t.Errorf("a second TryRun = %v, want ErrLocked", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := flock.TryRun(path)
	if err != nil {
		t.Fatalf("TryRun after Release = %v", err)
	}
	if err := again.Release(); err != nil {
		t.Fatal(err)
	}
}
