package recon_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notesCOrdered is a notes.md whose entries, in the Notes tab's order, are notesCOrder: most
// recently changed first and those with no time last, the notes before the entries of unknown
// kind among those with no time.
const notesCOrdered = `# Notes

` + "`nyx view`" + ` writes this file. You can edit it by hand.

## IP 198.51.100.5
changed: 2026-10-01T08:00:00Z

oldest

## colour blue
changed: 2026-10-02T08:00:00Z

the text of an entry of unknown kind

## hostname www.a.com

no time

## technology nginx:1.25
changed: 2026-10-03T08:00:00Z

newest note

## colour red

## finding bogus-category something
changed: 2026-10-04T08:00:00Z

a finding of a category this nyx doesn't know
`

// notesCOrder is notesCOrdered's entries as notes list gives them.
var notesCOrder = []struct {
	kind, value, text string
	changed           string // "" for none
}{
	{"unknown", "finding bogus-category something", "", "2026-10-04T08:00:00Z"},
	{"technology", "nginx:1.25", "newest note", "2026-10-03T08:00:00Z"},
	{"unknown", "colour blue", "", "2026-10-02T08:00:00Z"},
	{"IP", notesCIP, "oldest", "2026-10-01T08:00:00Z"},
	{"hostname", notesCHost, "no time", ""},
	{"unknown", "colour red", "", ""},
}

// notesCTime parses an RFC 3339 time, or gives zero for "".
func notesCTime(t *testing.T, s string) time.Time {
	t.Helper()
	if s == "" {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// notes list gives every note in the Notes tab's order, entries of unknown kind as unknown with
// their heading and no text, with meta.count and an empty meta.errors; the text list starts with
// the engagement and shows each note's kind and value with its text indented, in the same order.
func TestNotesCLI_ListOrderAndUnknownEntries(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	notesCWriteFile(t, h, notesCOrdered)
	before := notesCFile(t, h)

	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng), "list --json")
	l := notesCList(t, h)
	if len(l.Notes) != len(notesCOrder) {
		t.Fatalf("listed %d notes, want %d: %+v", len(l.Notes), len(notesCOrder), l.Notes)
	}
	for i, want := range notesCOrder {
		n := l.Notes[i]
		notesCWantNote(t, "note "+want.value, &n, want.kind, want.value, want.text, notesCTime(t, want.changed))
	}
	if l.Engagement != notesCEng || l.Count != len(notesCOrder) || len(l.Errors) != 0 {
		t.Errorf("meta = %s, count %d, errors %v; want %s, %d, none", l.Engagement, l.Count, l.Errors, notesCEng, len(notesCOrder))
	}

	notesCOK(t, h, notesCRun(h, false, "list", "-e", notesCEng), "list")
	out := h.Stdout.String()
	if first, _, _ := strings.Cut(out, "\n"); first != "Engagement: "+notesCEng {
		t.Errorf("the text list starts %q, want %q", first, "Engagement: "+notesCEng)
	}
	at := 0
	for _, want := range notesCOrder {
		i := strings.Index(out[at:], want.value)
		if i < 0 {
			t.Errorf("the text list does not show %s %s after the notes before it:\n%s", want.kind, want.value, out)
			continue
		}
		at += i + len(want.value)
		if want.text != "" {
			notesCIndented(t, "the text list", out, want.text)
		}
	}
	for _, s := range []string{"IP " + notesCIP + " (changed ", "technology nginx:1.25 (changed "} {
		if !strings.Contains(out, s) {
			t.Errorf("the text list lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "the text of an entry of unknown kind") {
		t.Errorf("the text list shows the text of an entry of unknown kind:\n%s", out)
	}
	if notesCFile(t, h) != before {
		t.Error("notes list changed notes.md")
	}
}

// notes list for one value gives that value's note, matched as the viewer compares values, and a
// value with no note gives an empty list and exits 0; with no notes.md the list is empty.
func TestNotesCLI_ListOneValue(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)

	// No notes.md at all.
	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng), "list with no notes.md")
	if l := notesCList(t, h); len(l.Notes) != 0 || l.Count != 0 || len(l.Errors) != 0 {
		t.Errorf("list with no notes.md: %+v, want no notes and no errors", l)
	}
	notesCOK(t, h, notesCRun(h, false, "list", "-e", notesCEng), "list with no notes.md, text")
	if !strings.Contains(h.Stdout.String(), "No notes.") {
		t.Errorf("list with no notes.md does not say there are none:\n%s", h.Stdout.String())
	}
	notesCNoNotesFile(t, h, "list")

	notesCWriteFile(t, h, notesCOrdered)
	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng, "hostname", "WWW.A.COM"), "list hostname WWW.A.COM")
	l := notesCList(t, h)
	if len(l.Notes) != 1 || l.Count != 1 {
		t.Fatalf("list hostname WWW.A.COM: %+v, want the one note on %s", l.Notes, notesCHost)
	}
	notesCWantNote(t, "list hostname WWW.A.COM", &l.Notes[0], "hostname", notesCHost, "no time", time.Time{})

	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng, "ip", notesCIP), "list ip")
	if l = notesCList(t, h); len(l.Notes) != 1 {
		t.Fatalf("list ip: %+v, want one note", l.Notes)
	}
	notesCWantNote(t, "list ip", &l.Notes[0], "IP", notesCIP, "oldest", notesCTime(t, "2026-10-01T08:00:00Z"))

	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng, "IP", notesCOther), "list a value with no note")
	if l = notesCList(t, h); len(l.Notes) != 0 || l.Count != 0 || len(l.Errors) != 0 {
		t.Errorf("list a value with no note: %+v, want an empty list", l)
	}
	if data := h.Stdout.String(); !strings.Contains(data, `"notes":[]`) {
		t.Errorf("list a value with no note: data.notes is not []: %s", data)
	}
	notesCOK(t, h, notesCRun(h, false, "list", "-e", notesCEng, "IP", notesCOther), "list a value with no note, text")
	if !strings.Contains(h.Stdout.String(), "No note on IP "+notesCOther+".") {
		t.Errorf("list a value with no note does not say there is none:\n%s", h.Stdout.String())
	}
}

// notesCWithProblems is a notes.md with two problems, on lines 9 and 17, around two readable notes.
const notesCWithProblems = `# Notes

## IP 198.51.100.5
changed: 2026-10-01T08:00:00Z

readable one

## hostname www.a.com
changed: yesterday

broken

## IP 198.51.100.6

readable two

## IP 198.51.100.5

the same IP again
`

// A notes.md with problems: list exits 7 with the notes it could read and each problem in
// meta.errors as "notes.md line N: …"; a write exits 2, names the first problem's line and leaves
// the file as it was.
func TestNotesCLI_NotesFileWithAProblem(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	notesCWriteFile(t, h, notesCWithProblems)

	for _, jsonMode := range clitest.Modes {
		notesCCheckPartialList(t, h, jsonMode)
	}

	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, args := range [][]string{
		{"add", "-e", notesCEng, "IP", notesCOther, "more"},
		{"add", "-e", notesCEng, "IP", "192.0.2.1", "a new note"},
		{"replace", "-e", notesCEng, "IP", notesCOther, "other"},
		{"delete", "-e", notesCEng, "IP", notesCOther},
	} {
		for _, jsonMode := range clitest.Modes {
			what := strings.Join(args, " ")
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, args[0], args[1:]...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", what, jsonMode, f.Code)
			}
			if !strings.Contains(f.Message, "line 9") {
				t.Errorf("%s json=%v: message %q does not name line 9", what, jsonMode, f.Message)
			}
			if !strings.Contains(f.Hint, "nyx recon notes list -e "+notesCEng) {
				t.Errorf("%s json=%v: hint %q does not point to notes list", what, jsonMode, f.Hint)
			}
		}
	}
}

// notes list on a notes.md that is a directory exits 1.
func TestNotesCLI_ListNotesFileThatIsADirectory(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	if err := os.Mkdir(notesCPath(h), 0o755); err != nil {
		t.Fatal(err)
	}
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, jsonMode := range clitest.Modes {
		f := notesCFailed(t, h, before, notesCRun(h, jsonMode, "list", "-e", notesCEng), 1, jsonMode)
		if f.Code != "UNEXPECTED_ERROR" {
			t.Errorf("json=%v: code %s, want UNEXPECTED_ERROR", jsonMode, f.Code)
		}
	}
}

// A note on a URL that doesn't normalise, written by hand, can be listed, appended to and
// deleted; add or replace of such a URL with no note is refused.
func TestNotesCLI_URLThatDoesNotNormalise(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	odd := "www.a.com/login"
	notesCWriteFile(t, h, "# Notes\n\n## URL "+odd+"\nchanged: 2026-10-01T08:00:00Z\n\nhand-written\n")

	notesCOK(t, h, notesCRun(h, true, "list", "-e", notesCEng, "URL", odd), "list the URL")
	if l := notesCList(t, h); len(l.Notes) != 1 || l.Notes[0].Kind != "URL" || l.Notes[0].Value != odd || l.Notes[0].Text != "hand-written" {
		t.Errorf("list the URL: %+v, want its hand-written note", l.Notes)
	}

	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, verb := range []string{"add", "replace"} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, verb, "-e", notesCEng, "URL", "www.a.com/other", "text"), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s of a new URL that doesn't normalise json=%v: code %s, want INVALID_INPUT", verb, jsonMode, f.Code)
			}
		}
	}

	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "URL", odd, "appended"), "add to the URL")
	w := notesCWrite(t, h)
	if w.Action != "appended" || w.Value != odd {
		t.Errorf("add to the URL: %s %q, want appended %q", w.Action, w.Value, odd)
	}
	notesCWantNote(t, "add to the URL", w.Note, "URL", odd, "hand-written\n\nappended", h.Now)

	notesCOK(t, h, notesCRun(h, true, "delete", "-e", notesCEng, "URL", odd), "delete the URL")
	if w := notesCWrite(t, h); w.Action != "deleted" || w.Value != odd || w.Note != nil {
		t.Errorf("delete the URL: %+v, want deleted %q with no note", w, odd)
	}
	if strings.Contains(notesCFile(t, h), odd) {
		t.Errorf("notes.md still holds the deleted URL note:\n%s", notesCFile(t, h))
	}
}

// notesCCheckPartialList fails unless notes list on notesCWithProblems exits 7 with PARTIAL, the
// two readable notes and, in JSON, each problem in meta.errors.
func notesCCheckPartialList(t *testing.T, h *clitest.Harness, jsonMode bool) {
	t.Helper()
	code := notesCRun(h, jsonMode, "list", "-e", notesCEng)
	if code != 7 {
		t.Fatalf("list json=%v: exit %d, want 7\nstdout %q\nstderr %q", jsonMode, code, h.Stdout.String(), h.Stderr.String())
	}
	if f := h.TheError(jsonMode); f.Code != "PARTIAL" {
		t.Errorf("list json=%v: code %s, want PARTIAL", jsonMode, f.Code)
	}
	if !jsonMode {
		out := h.Stdout.String()
		listQContainsAll(t, "the text list", out, "Engagement: "+notesCEng, "line 9", "line 17", "readable one", "readable two")
		return
	}
	l := notesCList(t, h)
	var got []string
	for _, n := range l.Notes {
		got = append(got, n.Value+"="+n.Text)
	}
	if len(got) != 2 || !strings.Contains(strings.Join(got, "|"), notesCIP+"=readable one") ||
		!strings.Contains(strings.Join(got, "|"), notesCOther+"=readable two") {
		t.Errorf("list: notes %q, want the two readable ones", got)
	}
	if len(l.Errors) != 2 {
		t.Fatalf("meta.errors = %+v, want the two problems", l.Errors)
	}
	for i, line := range []string{"9", "17"} {
		if e := l.Errors[i]; e.Code != "INVALID_INPUT" || !strings.HasPrefix(e.Error, "notes.md line "+line+": ") {
			t.Errorf("meta.errors[%d] = %+v, want INVALID_INPUT \"notes.md line %s: …\"", i, e, line)
		}
	}
}
