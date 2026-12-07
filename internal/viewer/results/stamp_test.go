package results

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustStamp(t *testing.T, dir string) string {
	t.Helper()
	s, err := Stamp(context.Background(), dir)
	if err != nil {
		t.Fatalf("Stamp: %v", err)
	}
	return s
}

// The stamp changes when a file Read reads is written, appears or goes, and not for a file it
// does not read.
func TestStamp_ChangesWithTheFilesReadReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := write(t, dir, "subdomains.txt", "a.example.com\n")
	first := mustStamp(t, dir)
	if again := mustStamp(t, dir); again != first {
		t.Fatalf("the stamp of unchanged files changed: %s, then %s", first, again)
	}

	write(t, dir, "readme.md", "not read\n")
	mkdir(t, dir, "sub")
	write(t, dir, ".hidden.csv", "a\n")
	if got := mustStamp(t, dir); got != first {
		t.Errorf("files Read does not read changed the stamp")
	}

	write(t, dir, "subdomains.txt", "a.example.com\nb.example.com\n")
	grown := mustStamp(t, dir)
	if grown == first {
		t.Error("a file that grew left the stamp as it was")
	}

	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	touched := mustStamp(t, dir)
	if touched == grown {
		t.Error("a file written again at the same size left the stamp as it was")
	}

	write(t, dir, "candidates.csv", csvFile("type,value"))
	added := mustStamp(t, dir)
	if added == touched {
		t.Error("a new output file left the stamp as it was")
	}
	if err := os.Remove(filepath.Join(dir, "candidates.csv")); err != nil {
		t.Fatal(err)
	}
	if got := mustStamp(t, dir); got != touched {
		t.Error("removing the new file did not give the stamp from before it")
	}

	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustStamp(t, dir); got == touched {
		t.Error("a file whose mode changed, as one made readable again, left the stamp as it was")
	}
}

// A directory that cannot be listed, and a cancelled context, are errors.
func TestStamp_Errors(t *testing.T) {
	t.Parallel()
	if _, err := Stamp(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory has a stamp")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Stamp(ctx, t.TempDir()); err == nil {
		t.Error("a cancelled context has a stamp")
	}
}
