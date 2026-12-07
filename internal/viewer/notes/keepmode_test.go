package notes_test

import (
	"os"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A save keeps the permissions of a notes.md that is already there, so a file someone has
// restricted by hand stays restricted.
func TestSave_KeepsTheModeOfAnExistingFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, "# Notes\n\n## hostname a.example.com\nchanged: 2026-12-07T10:15:00+11:00\n\nfirst\n")
	if err := os.Chmod(notesPath(dir), 0o600); err != nil {
		t.Fatal(err)
	}

	save(t, notes.Request{Dir: dir, Value: host("b.example.com"), Text: "second", Now: now})

	fi, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("notes.md has mode %o after a save, want 600 as it was", got)
	}
}
