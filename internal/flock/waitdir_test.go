package flock_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/flock"
)

// waitDir takes the directory lock on dir, failing the test when it can't within a few seconds.
func waitDir(t *testing.T, dir string) *flock.Lock {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := flock.WaitDir(ctx, dir, time.Millisecond)
	if err != nil {
		t.Fatalf("WaitDir(%s): %v", dir, err)
	}
	if l == nil {
		t.Fatalf("WaitDir(%s) returned no lock and no error", dir)
	}
	return l
}

// names lists the entries of dir.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// A held directory lock holds a second WaitDir off until it is released, or until the second
// one's context ends, and taking it creates nothing in the directory.
func TestWaitDir_ContendsWithItself(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "results.csv"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := names(t, dir)
	held := waitDir(t, dir)
	if got := names(t, dir); !slices.Equal(got, before) {
		t.Errorf("the directory holds %q after WaitDir, want %q: the lock must create nothing", got, before)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if l, err := flock.WaitDir(ctx, dir, time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		if l != nil {
			_ = l.Release()
		}
		t.Fatalf("WaitDir on a held directory: %v, want the context's error", err)
	}

	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if l, err := flock.WaitDir(cancelled, dir, time.Millisecond); !errors.Is(err, context.Canceled) {
		if l != nil {
			_ = l.Release()
		}
		t.Fatalf("WaitDir on a held directory with a cancelled context: %v, want context.Canceled", err)
	}

	got := make(chan error, 1)
	go func() {
		l, err := flock.WaitDir(context.Background(), dir, time.Millisecond)
		switch {
		case err != nil:
		case l == nil:
			err = errors.New("no lock and no error")
		default:
			err = l.Release()
		}
		got <- err
	}()
	time.Sleep(10 * time.Millisecond)
	select {
	case err := <-got:
		t.Fatalf("WaitDir returned while the directory lock was held: %v", err)
	default:
	}
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("WaitDir after release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitDir did not take the lock after it was released")
	}
}

// A directory that can't be opened is an error at once, not a wait.
func TestWaitDir_OpenFails(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := flock.WaitDir(ctx, filepath.Join(t.TempDir(), "missing"), time.Millisecond)
	if l != nil {
		_ = l.Release()
	}
	if err == nil || errors.Is(err, flock.ErrLocked) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want an open error", err)
	}
}

// The directory lock and the engagement's locks on files inside the directory never contend,
// whichever is taken first.
func TestWaitDir_IndependentOfFileLocks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	marker := filepath.Join(dir, ".nyx")
	if err := os.Mkdir(marker, 0o755); err != nil {
		t.Fatal(err)
	}
	// The engagement's locks first, then the directory's.
	lock, err := flock.Try(filepath.Join(marker, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	running, err := flock.TryRun(filepath.Join(marker, "running"))
	if err != nil {
		t.Fatal(err)
	}
	d := waitDir(t, dir)
	for _, l := range []*flock.Lock{d, running, lock} {
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
	}

	// The directory's lock first, then the engagement's.
	d = waitDir(t, dir)
	lock, err = flock.Try(filepath.Join(marker, "lock"))
	if err != nil {
		t.Fatalf("Try inside a locked directory: %v", err)
	}
	running, err = flock.TryRun(filepath.Join(marker, "running"))
	if err != nil {
		t.Fatalf("TryRun inside a locked directory: %v", err)
	}
	for _, l := range []*flock.Lock{running, lock, d} {
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
	}
}
