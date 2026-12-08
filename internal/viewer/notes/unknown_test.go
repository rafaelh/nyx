package notes_test

import (
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// unknownEntries holds an entry of a kind this nyx doesn't know, with a last-changed time, and a
// finding of a category it doesn't know, without one, around a note that is saved.
const (
	unknownWidget = "# Notes\n" +
		"\n" +
		"## widget thing-1\n" +
		"changed: 2026-12-03T09:00:00+11:00\n" +
		"\n" +
		"Kept   as is.  \n" +
		"\n"
	unknownNote = "## hostname a.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"old text\n" +
		"\n"
	unknownFinding = "## finding quantum www.example.com\n" +
		"\n" +
		"Future   category.\t\n"
	unknownEntries = unknownWidget + unknownNote + unknownFinding
)

// checkUnknown checks that f holds the two entries of unknownEntries of unknown kind, in file
// order with their headings and last-changed times, and only the known note in Entries.
func checkUnknown(t *testing.T, what string, f notes.File) {
	t.Helper()
	want := []notes.Unknown{
		{Heading: "widget thing-1", Changed: time.Date(2026, 12, 3, 9, 0, 0, 0, time.FixedZone("", 11*3600))},
		{Heading: "finding quantum www.example.com"},
	}
	if len(f.Unknown) != len(want) {
		t.Errorf("%s: Unknown = %+v, want %+v", what, f.Unknown, want)
	} else {
		for i, w := range want {
			got := f.Unknown[i]
			if got.Heading != w.Heading || !got.Changed.Equal(w.Changed) {
				t.Errorf("%s: Unknown[%d] = %q changed %v, want %q changed %v", what, i, got.Heading, got.Changed, w.Heading, w.Changed)
			}
		}
	}
	if len(f.Entries) != 1 || f.Entries[0].Value != hostA {
		var got []string
		for _, e := range f.Entries {
			got = append(got, label(e.Value))
		}
		t.Errorf("%s: Entries = %q, want only %s", what, got, label(hostA))
	}
	if len(f.Problems) != 0 {
		t.Errorf("%s: entries of unknown kind gave problems: %v", what, f.Problems)
	}
}

// Parse returns the entries of unknown kind in their own field, with their last-changed times
// and not among the notes, and a save of another note keeps them byte for byte and returns them.
func TestFormat_UnknownEntriesAreReturned(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte(unknownEntries))
	checkUnknown(t, "the parsed file", f)

	dir := t.TempDir()
	writeNotes(t, dir, unknownEntries)
	saved := save(t, notes.Request{Dir: dir, Value: hostA, Text: "new text", Snapshot: snapshot(f, hostA), Now: now})
	got := readNotes(t, dir)
	if !strings.HasPrefix(got, unknownWidget) || !strings.HasSuffix(got, unknownFinding) {
		t.Errorf("a save changed the entries of unknown kind:\n got %q\nwant %q + the saved note + %q", got, unknownWidget, unknownFinding)
	}
	if !strings.Contains(got, "new text") {
		t.Errorf("the saved note isn't in the file:\n%s", got)
	}
	checkUnknown(t, "the file the save returned", saved)
}
