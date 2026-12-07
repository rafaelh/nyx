package flock_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rafaelh/nyx/internal/flock"
)

// The run lock creates its file, and once it is released the file reads as free. A missing file
// is free too, and testing it creates nothing. (A lock another process holds is tested in
// internal/cli/integration/process, as POSIX never reports a process's own locks to it.)
func TestRunLock_FreeAndMissing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if held, err := flock.RunHeld(missing); err != nil || held {
		t.Errorf("RunHeld on a missing file = %v, %v; want false without error", held, err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RunHeld created the file it tested: %v", err)
	}
	if held, err := flock.RunHeld(filepath.Join(dir, "no-such-dir", "running")); err != nil || held {
		t.Errorf("RunHeld in a missing directory = %v, %v; want false without error", held, err)
	}

	path := filepath.Join(dir, "running")
	l, err := flock.TryRun(path)
	if err != nil {
		t.Fatal(err)
	}
	if l == nil {
		t.Fatal("TryRun returned no lock and no error")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("TryRun did not create the lock file: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if held, err := flock.RunHeld(path); err != nil || held {
		t.Errorf("RunHeld after Release = %v, %v; want false without error", held, err)
	}
	// The lock can be taken again once released.
	again, err := flock.TryRun(path)
	if err != nil || again == nil {
		t.Fatalf("TryRun after Release = %v, %v; want a lock", again, err)
	}
	if err := again.Release(); err != nil {
		t.Fatal(err)
	}
}

// A lock file that cannot be read is an error, not a free or held lock.
func TestRunHeld_UnreadableFile(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads a file whatever its mode")
	}
	path := filepath.Join(t.TempDir(), "running")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if held, err := flock.RunHeld(path); err == nil {
		t.Errorf("RunHeld on an unreadable file = %v without error, want an error", held)
	}
}

// A lock file that cannot be created is an error, not ErrLocked.
func TestTryRun_OpenFails(t *testing.T) {
	t.Parallel()
	l, err := flock.TryRun(filepath.Join(t.TempDir(), "missing", "running"))
	if err == nil || errors.Is(err, flock.ErrLocked) {
		t.Fatalf("got %v, %v; want an open error", l, err)
	}
}
