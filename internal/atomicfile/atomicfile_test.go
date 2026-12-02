package atomicfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/atomicfile"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func perm(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// A new file is owner-only by default and replaces nothing but its destination.
func TestWrite_New(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	if err := atomicfile.Write(path, []byte("new\n"), atomicfile.Options{NoFsync: true}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != "new\n" {
		t.Errorf("contents %q", got)
	}
	if got := perm(t, path); got != 0o600 {
		t.Errorf("mode %v, want 0600", got)
	}
	if got := entries(t, dir); len(got) != 1 {
		t.Errorf("directory holds %v, want only the file", got)
	}
}

// Perm is less the umask, so the result is at most Perm; KeepPerm keeps a replaced file's mode.
func TestWrite_Perm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fresh := filepath.Join(dir, "fresh")
	if err := atomicfile.Write(fresh, []byte("x"), atomicfile.Options{Perm: 0o644, NoFsync: true}); err != nil {
		t.Fatal(err)
	}
	if got := perm(t, fresh); got&^0o644 != 0 || got&0o600 != 0o600 {
		t.Errorf("new file mode %v, want 0644 less the umask", got)
	}

	kept := filepath.Join(dir, "kept")
	if err := os.WriteFile(kept, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kept, 0o640); err != nil { // past the umask
		t.Fatal(err)
	}
	if err := atomicfile.Write(kept, []byte("x"), atomicfile.Options{KeepPerm: true, NoFsync: true}); err != nil {
		t.Fatal(err)
	}
	if got := perm(t, kept); got != 0o640 {
		t.Errorf("replaced file mode %v, want 0640 kept", got)
	}
}

// A failed rename leaves the old file and no temporary file.
func TestWrite_RenameFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := atomicfile.Write(path, []byte("new"), atomicfile.Options{
		NoFsync: true, Rename: func(string, string) error { return boom },
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v, want the rename's", err)
	}
	if got := read(t, path); got != "old" {
		t.Errorf("contents %q, want the old file", got)
	}
	if got := entries(t, dir); len(got) != 1 {
		t.Errorf("directory holds %v, want only the old file", got)
	}
}

// The temporary file goes in TempDir under Pattern's name.
func TestWrite_TempDirAndPattern(t *testing.T) {
	t.Parallel()
	dir, tmp := t.TempDir(), t.TempDir()
	var from string
	err := atomicfile.Write(filepath.Join(dir, "a.txt"), []byte("x"), atomicfile.Options{
		TempDir: tmp, Pattern: ".src-*.tmp", NoFsync: true,
		Rename: func(oldpath, newpath string) error { from = oldpath; return os.Rename(oldpath, newpath) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(from) != tmp || !strings.HasPrefix(filepath.Base(from), ".src-") || !strings.HasSuffix(from, ".tmp") {
		t.Errorf("temporary file %s, want .src-*.tmp in %s", from, tmp)
	}
}

// A destination that cannot be written is an error, with nothing left behind.
func TestWrite_NoDirectory(t *testing.T) {
	t.Parallel()
	err := atomicfile.Write(filepath.Join(t.TempDir(), "missing", "a.txt"), []byte("x"), atomicfile.Options{NoFsync: true})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err %v, want not-exist", err)
	}
}
