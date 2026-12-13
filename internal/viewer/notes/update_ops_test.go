package notes_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// An update with no operation, or with a value that has no key, is refused and writes nothing.
func TestUpdate_BadRequestRefused(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		r    notes.UpdateRequest
	}{
		{"no operation", notes.UpdateRequest{Value: target, Text: "x", Now: now}},
		{"a value with no key", notes.UpdateRequest{Value: ipValue("999.1.1.1"), Op: notes.Append, Text: "x", Now: now}},
		{"a heading with a line break", notes.UpdateRequest{Value: host("a.example.com\nb"), Op: notes.Append, Text: "x", Now: now}},
	} {
		dir := t.TempDir()
		c.r.Dir = dir
		if _, _, err := notes.Update(t.Context(), c.r); err == nil {
			t.Errorf("%s: Update succeeded, want it refused", c.name)
		}
		if got := listDir(t, dir); len(got) != 0 {
			t.Errorf("%s: Update wrote %q", c.name, got)
		}
	}
}

// Text with Windows line endings is stored with line breaks, as a save stores it.
func TestUpdate_LineEndingsBecomeLineBreaks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ent, _ := update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: notes.Append, Text: "a\r\nb\rc\r\n", Now: now})
	if ent.Text != "a\nb\nc" {
		t.Errorf("Update stored %q, want %q", ent.Text, "a\nb\nc")
	}
}

// Delete takes no text, and asking it not to create a note changes nothing about deleting.
func TestUpdate_DeleteIgnoresTextAndMustExist(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, keptFile)
	_, out := update(t, notes.UpdateRequest{Dir: dir, Value: hostD, Op: notes.Delete, Text: "ignored", Now: now, MustExist: true})
	if out != notes.Absent {
		t.Errorf("deleting with no note gave outcome %d, want Absent (%d)", int(out), int(notes.Absent))
	}
}
