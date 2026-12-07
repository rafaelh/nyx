package results

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// notesFile is a notes.md with a note that has a last-changed time and one that hasn't.
const notesFile = "# Notes\n" +
	"\n" +
	"## hostname www.example.com\n" +
	"changed: 2026-12-07T10:15:00+11:00\n" +
	"\n" +
	"Login page.\n" +
	"\n" +
	"## IP 192.0.2.10\n" +
	"\n" +
	"Written by hand.\n"

// noteTexts is each of f's notes as "<kind> <value>: <text>", by kind number so as not to rely
// on the code under test.
func noteTexts(f notes.File) []string {
	var out []string
	for _, e := range f.Entries {
		out = append(out, fmt.Sprintf("%d %s: %s", int(e.Value.Kind), e.Value.Text, e.Text))
	}
	return out
}

// A read gives the notes in notes.md with the results, and notes.md is in no tab.
func TestRead_ReadsTheNotesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	write(t, dir, "notes.md", notesFile)
	r := mustRead(t, dir)

	want := []string{"1 www.example.com: Login page.", "2 192.0.2.10: Written by hand."}
	if got := noteTexts(r.Notes); !slices.Equal(got, want) {
		t.Errorf("Notes = %q, want %q", got, want)
	}
	if r.NotesProblem != nil || len(r.Notes.Problems) != 0 {
		t.Errorf("NotesProblem = %v, Notes.Problems = %v; want none", r.NotesProblem, r.Notes.Problems)
	}
	if s := section(t, r, "subdomains.txt"); len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line beside the notes", s)
	}
}

// A folder with no notes.md has no notes and no problem.
func TestRead_NoNotesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	r := mustRead(t, dir)
	if len(r.Notes.Entries) != 0 || len(r.Notes.Problems) != 0 || r.NotesProblem != nil {
		t.Errorf("Notes = %+v, NotesProblem = %v; want none without a notes.md", r.Notes, r.NotesProblem)
	}
}

// A notes.md with a part that can't be read as notes gives the problem and its line, and the
// notes it could read; the results read as before.
func TestRead_NotesFileWithAProblem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	write(t, dir, "notes.md", "# Notes\n"+
		"\n"+
		"## hostname www.example.com\n"+
		"\n"+
		"fine\n"+
		"\n"+
		"## IP 999.1.1.1\n"+ // line 7: not an IP
		"\n"+
		"bad\n")
	r := mustRead(t, dir)

	p, ok := errors.AsType[notes.Problem](r.NotesProblem)
	if !ok {
		t.Fatalf("NotesProblem = %v (%T), want the notes.Problem", r.NotesProblem, r.NotesProblem)
	}
	if p.Line != 7 {
		t.Errorf("the problem %v is on line %d, want 7", p, p.Line)
	}
	if got, want := noteTexts(r.Notes), []string{"1 www.example.com: fine"}; !slices.Equal(got, want) {
		t.Errorf("Notes = %q, want the readable note %q", got, want)
	}
	if s := section(t, r, "subdomains.txt"); len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line beside the notes", s)
	}
}

// A notes.md that exists but can't be opened is a problem, not an error of the read: the results
// read as before.
func TestRead_NotesFileThatCannotBeOpened(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	path := write(t, dir, "notes.md", notesFile)
	chmod(t, path, 0)
	r := mustRead(t, dir)
	if r.NotesProblem == nil {
		t.Error("NotesProblem is nil, want why notes.md can't be read")
	}
	if _, ok := errors.AsType[notes.Problem](r.NotesProblem); ok {
		t.Errorf("NotesProblem = %v, a problem in the file's text; want the error that it can't be read", r.NotesProblem)
	}
	if len(r.Notes.Entries) != 0 {
		t.Errorf("Notes = %q, want none from a file that can't be read", noteTexts(r.Notes))
	}
	if s := section(t, r, "subdomains.txt"); len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line beside the notes", s)
	}
}

// A Reader reads notes.md on every read, even when it was rewritten at the same size and time.
func TestReader_ReadsTheNotesFileEveryTime(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	mod := time.Now().Add(-time.Hour)
	rewrite(t, dir, "notes.md", "## hostname www.example.com\n\nAAAA\n", mod)
	var rd Reader
	read := func() Results {
		t.Helper()
		r, err := rd.Read(context.Background(), dir)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		return r
	}

	if got, want := noteTexts(read().Notes), []string{"1 www.example.com: AAAA"}; !slices.Equal(got, want) {
		t.Errorf("first read: Notes = %q, want %q", got, want)
	}
	rewrite(t, dir, "notes.md", "## hostname www.example.com\n\nBBBB\n", mod)
	if got, want := noteTexts(read().Notes), []string{"1 www.example.com: BBBB"}; !slices.Equal(got, want) {
		t.Errorf("after a rewrite at the same size and time: Notes = %q, want %q", got, want)
	}
	write(t, dir, "notes.md", notesFile)
	if got := noteTexts(read().Notes); len(got) != 2 {
		t.Errorf("after notes were added: Notes = %q, want two", got)
	}
	if err := os.Remove(filepath.Join(dir, "notes.md")); err != nil {
		t.Fatal(err)
	}
	if r := read(); len(r.Notes.Entries) != 0 || r.NotesProblem != nil {
		t.Errorf("after notes.md was removed: Notes = %q, NotesProblem = %v; want none", noteTexts(r.Notes), r.NotesProblem)
	}
}

// notes.md and a temporary file of a save are in no tab: they aren't results files.
func TestRead_TheNotesFileIsInNoTab(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	write(t, dir, "notes.md", notesFile)
	write(t, dir, ".notes.md.12345.tmp", notesFile)
	r := mustRead(t, dir)
	if len(r.Tabs) != 7 {
		t.Errorf("tabs = %q, want the first seven and no Other", tabNames(r))
	}
	for tab, names := range allFiles(r) {
		for _, name := range names {
			if strings.Contains(name, "notes.md") {
				t.Errorf("%s shows %s", tab, name)
			}
		}
	}
}

// A folder holding only notes.md holds no results, and isn't a choice of its parent.
func TestFind_TheNotesFileAloneIsNoResults(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	onlyNotes := mkdir(t, parent, "only-notes")
	write(t, onlyNotes, "notes.md", notesFile)
	assertNoResults(t, onlyNotes)

	withResults := mkdir(t, parent, "with-results")
	write(t, withResults, "subdomains.txt", "www.example.com\n")
	write(t, withResults, "notes.md", notesFile)
	f := mustFind(t, parent)
	if f.Dir != withResults || f.Choices != nil {
		t.Errorf("Find(%q) = %+v, want only %s, not the folder with only notes.md", parent, f, withResults)
	}
}

// The stamp changes when notes.md appears, is written, changes mode or goes, and not for a
// temporary file of a save.
func TestStamp_ChangesWithTheNotesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	before := mustStamp(t, dir)

	path := write(t, dir, "notes.md", notesFile)
	added := mustStamp(t, dir)
	if added == before {
		t.Error("a new notes.md left the stamp as it was")
	}

	write(t, dir, "notes.md", notesFile+"\n## hostname a.example.com\n\nmore\n")
	grown := mustStamp(t, dir)
	if grown == added {
		t.Error("a notes.md that grew left the stamp as it was")
	}

	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	touched := mustStamp(t, dir)
	if touched == grown {
		t.Error("a notes.md written again at the same size left the stamp as it was")
	}

	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	moded := mustStamp(t, dir)
	if moded == touched {
		t.Error("a notes.md whose mode changed, as one made readable again, left the stamp as it was")
	}

	write(t, dir, ".notes.md.12345.tmp", "half a fi")
	if got := mustStamp(t, dir); got != moded {
		t.Error("a temporary file of a save changed the stamp")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := mustStamp(t, dir); got == moded {
		t.Error("removing notes.md left the stamp as it was")
	}
}
