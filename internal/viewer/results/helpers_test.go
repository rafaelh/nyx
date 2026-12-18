package results

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// NewTXT is the TXT section of file with lines, prepared as Read leaves it. The lines must already
// be sanitised.
func NewTXT(file string, lines ...string) Section {
	s := Section{File: file, Format: TXT}
	for _, l := range lines {
		s.Rows = append(s.Rows, []Cell{cell(l)})
	}
	return Prepare(s)
}

// write creates dir/name (and its parent directories) holding content.
func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// mkdir creates dir/name and returns its path.
func mkdir(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// stateDB creates dir/.nyx/state.db with a SQLite-like header.
func stateDB(t *testing.T, dir string) string {
	t.Helper()
	return write(t, dir, filepath.Join(".nyx", "state.db"), "SQLite format 3\x00 not a real database")
}

// csvFile is a CSV with the given header and rows, each line ended with a newline.
func csvFile(header string, rows ...string) string {
	return header + "\n" + strings.Join(append(rows, ""), "\n")
}

// sampleCSV is a small CSV with one row, ending in the three columns nyx adds.
const sampleCSV = "value,current,first_seen,last_seen\nexample.com,true,2026-10-01,2026-11-01\n"

// skipIfRoot skips a test that relies on file permissions, which root ignores.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
}

// chmod sets a path's mode and restores a mode that lets the test's directory be removed.
func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
}

// mustRead reads dir and fails the test on an error.
func mustRead(t *testing.T, dir string) Results {
	t.Helper()
	r, err := Read(context.Background(), dir)
	if err != nil {
		t.Fatalf("Read(%q): %v, want no error", dir, err)
	}
	return r
}

// mustFind finds dir and fails the test on an error.
func mustFind(t *testing.T, dir string) Found {
	t.Helper()
	f, err := Find(dir)
	if err != nil {
		t.Fatalf("Find(%q): %v, want no error", dir, err)
	}
	return f
}

// tabNames lists the names of r's tabs.
func tabNames(r Results) []string {
	var names []string
	for _, tab := range r.Tabs {
		names = append(names, tab.Name)
	}
	return names
}

// files lists the file names of a tab's sections.
func files(tab Tab) []string {
	var names []string
	for _, s := range tab.Sections {
		names = append(names, s.File)
	}
	return names
}

// section finds the section of file in r, failing the test when there is none.
func section(t *testing.T, r Results, file string) Section {
	t.Helper()
	for _, tab := range r.Tabs {
		for _, s := range tab.Sections {
			if s.File == file {
				return s
			}
		}
	}
	t.Fatalf("no section for %q in tabs %v", file, allFiles(r))
	return Section{}
}

// allFiles maps each tab to its section files, for failure messages.
func allFiles(r Results) map[string][]string {
	out := map[string][]string{}
	for _, tab := range r.Tabs {
		out[tab.Name] = files(tab)
	}
	return out
}

// texts is the text of each cell.
func texts(cells []Cell) []string {
	out := make([]string, 0, len(cells))
	for _, c := range cells {
		out = append(out, c.Text)
	}
	return out
}

// rowTexts is the text of each cell of each row.
func rowTexts(rows [][]Cell) [][]string {
	out := make([][]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, texts(r))
	}
	return out
}

// entry is one path of a recursive listing: its mode, size, modification time and content hash.
type entry struct {
	mode  fs.FileMode
	size  int64
	mtime time.Time
	sum   [sha256.Size]byte
}

// listing records every path under root (root included), with mode, size, mtime and, for a
// readable regular file, a hash of its contents.
func listing(t *testing.T, root string) map[string]entry {
	t.Helper()
	out := map[string]entry{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		e := entry{mode: info.Mode(), size: info.Size(), mtime: info.ModTime()}
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, fs.ErrPermission) {
				return err
			}
			e.sum = sha256.Sum256(b)
		}
		out[path] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// backdate sets the access and modification times of every path under root to a fixed past
// time, so that a rewrite within the same second still shows in a listing.
func backdate(t *testing.T, root string) {
	t.Helper()
	past := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	var paths []string
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(paths) // children before their directory
	for _, p := range paths {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
}

// Read reads dir once through a new Reader.
func Read(ctx context.Context, dir string) (Results, error) {
	return new(Reader).Read(ctx, dir)
}
