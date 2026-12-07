package engagement_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/engagement"
)

// nyxEntries lists the names in dir's .nyx directory.
func nyxEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, ".nyx"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Open creates .nyx/running for its run lock. With no run holding it, and in an engagement from
// before the lock file existed, no run is in progress, and asking creates nothing. (A run another
// process holds is tested in internal/cli/integration/process, as POSIX never reports a
// process's own locks to it.)
func TestRunning_NoRunInProgress(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "eng")
	if running, err := engagement.Running(dir); err != nil || running {
		t.Errorf("Running on a missing engagement = %v, %v; want false without error", running, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Running created the engagement directory: %v", err)
	}

	e, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	lockFile := filepath.Join(dir, ".nyx", "running")
	if _, err := os.Stat(lockFile); err != nil {
		t.Errorf("Open did not create .nyx/running: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if running, err := engagement.Running(dir); err != nil || running {
		t.Errorf("Running after Close = %v, %v; want false without error", running, err)
	}

	// An engagement from before this change has no lock file.
	if err := os.Remove(lockFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	before := nyxEntries(t, dir)
	if running, err := engagement.Running(dir); err != nil || running {
		t.Errorf("Running without .nyx/running = %v, %v; want false without error", running, err)
	}
	if after := nyxEntries(t, dir); !slices.Equal(before, after) {
		t.Errorf("Running changed .nyx: %v -> %v", before, after)
	}
}

// A lock file that cannot be read is an error, so a query does not report a run as stopped when
// it cannot tell.
func TestRunning_UnreadableLockFile(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads a file whatever its mode")
	}
	dir := filepath.Join(t.TempDir(), "eng")
	e, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	lockFile := filepath.Join(dir, ".nyx", "running")
	if err := os.WriteFile(lockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockFile, 0); err != nil {
		t.Fatal(err)
	}
	if running, err := engagement.Running(dir); err == nil {
		t.Errorf("Running with an unreadable .nyx/running = %v without error, want an error", running)
	}
}
