package notes_test

import (
	"errors"
	"os"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A folder with no notes.md has no notes and no error.
func TestRead_Missing(t *testing.T) {
	t.Parallel()
	f, err := notes.Read(t.TempDir())
	if err != nil || len(f.Entries) != 0 || len(f.Unknown) != 0 || len(f.Problems) != 0 {
		t.Errorf("Read with no notes.md = %+v, %v; want no notes and no error", f, err)
	}
}

// A notes.md that reads cleanly gives its notes and entries of unknown kind, and no error.
func TestRead_Clean(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, keptFile)
	f, err := notes.Read(dir)
	if err != nil {
		t.Fatalf("Read: %v, want no error", err)
	}
	if got, ok := f.Lookup(target); !ok || got.Text != keptText || !got.Changed.Equal(keptChanged) {
		t.Errorf("Read gave the note on %s as %q changed %v, %v; want %q changed %v", target.Text, got.Text, got.Changed, ok, keptText, keptChanged)
	}
	if len(f.Entries) != 3 || len(f.Unknown) != 2 {
		t.Errorf("Read gave %d notes and %d unknown entries, want 3 and 2: %+v", len(f.Entries), len(f.Unknown), f)
	}
}

// A notes.md with a problem gives the notes that could be read, and its first problem as the
// error.
func TestRead_Problem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, "# Notes\n\n## hostname www.example.com\n\nfine\n\n## IP 999.1.1.1\n\nbad\n\n## IP 999.2.2.2\n\nworse\n")
	f, err := notes.Read(dir)
	p, ok := errors.AsType[notes.Problem](err)
	if !ok {
		t.Fatalf("Read of a file with a problem: %v (%T), want the notes.Problem", err, err)
	}
	if p.Line != 7 {
		t.Errorf("the error %v is on line %d, want 7, the first problem's", p, p.Line)
	}
	if len(f.Problems) != 2 {
		t.Errorf("Read gave the problems %v, want both", f.Problems)
	}
	if got, ok := f.Lookup(host("www.example.com")); !ok || got.Text != "fine" || len(f.Entries) != 1 {
		t.Errorf("Read gave the notes %+v, want the readable note fine", f.Entries)
	}
}

// A notes.md that isn't a regular file, or can't be opened, gives an error that says why and is
// not a problem in its text, and no notes.
func TestRead_CannotRead(t *testing.T) {
	t.Parallel()
	t.Run("a folder", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.Mkdir(notesPath(dir), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := notes.Read(dir)
		if err == nil || err.Error() != "cannot read notes.md: not a regular file" {
			t.Errorf("Read of a folder called notes.md: %v, want cannot read notes.md: not a regular file", err)
		}
		if len(f.Entries) != 0 {
			t.Errorf("Read of a folder called notes.md gave %+v, want no notes", f)
		}
	})

	t.Run("no permission", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		if err := os.Chmod(notesPath(dir), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(notesPath(dir), 0o644) })
		f, err := notes.Read(dir)
		if err == nil || err.Error() != "cannot read notes.md: permission denied" {
			t.Errorf("Read of a notes.md that can't be opened: %v, want cannot read notes.md: permission denied", err)
		}
		if _, ok := errors.AsType[notes.Problem](err); ok {
			t.Errorf("Read of a notes.md that can't be opened gave the problem %v, want the error that it can't be read", err)
		}
		if len(f.Entries) != 0 {
			t.Errorf("Read of a notes.md that can't be opened gave %+v, want no notes", f)
		}
	})
}
