package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Each problem in notes.md is an INVALID_INPUT entry that names its line, and the answer ends
// PARTIAL naming the first.
func TestAddNotesProblems_EachProblemIsAnEntryAndTheAnswerIsPartial(t *testing.T) {
	t.Parallel()
	f := notes.File{Problems: []notes.Problem{{Line: 7, Text: "not an IP"}, {Line: 12, Text: "no text"}}}
	ans := queryAnswer{}
	addNotesProblems(&ans, "a.com", f, f.Err())
	if len(ans.errs) != 2 || ans.errs[0].Code != clierr.InvalidInput || ans.errs[0].Message != "notes.md line 7: not an IP" || ans.errs[1].Message != "notes.md line 12: no text" {
		t.Errorf("errs = %+v, want one INVALID_INPUT entry for each problem", ans.errs)
	}
	if ans.final == nil || ans.final.Code != clierr.Partial || !strings.Contains(ans.final.Message, "notes.md line 7: not an IP") {
		t.Errorf("final = %+v, want PARTIAL naming the first problem", ans.final)
	}
	if !strings.Contains(ans.final.Hint, "nyx recon notes list -e a.com") {
		t.Errorf("hint = %q, want it to name nyx recon notes list", ans.final.Hint)
	}
}

// A notes.md that cannot be read at all is one entry, and the answer is still partial.
func TestAddNotesProblems_UnreadableFileIsOneEntry(t *testing.T) {
	t.Parallel()
	ans := queryAnswer{}
	addNotesProblems(&ans, "a.com", notes.File{}, errors.New("cannot read notes.md: not a regular file"))
	if len(ans.errs) != 1 || !strings.Contains(ans.errs[0].Message, "not a regular file") {
		t.Errorf("errs = %+v, want one entry", ans.errs)
	}
	if ans.final == nil || ans.final.Code != clierr.Partial {
		t.Errorf("final = %+v, want PARTIAL", ans.final)
	}
}

// With no problem and no read error nothing is added, and an answer that already ends in an
// error keeps it.
func TestAddNotesProblems_NoProblemAndExistingFinalError(t *testing.T) {
	t.Parallel()
	ans := queryAnswer{}
	addNotesProblems(&ans, "a.com", notes.File{}, nil)
	if len(ans.errs) != 0 || ans.final != nil {
		t.Errorf("no problem changed the answer: %+v", ans)
	}
	own := &clierr.Error{Code: clierr.Unexpected, Message: "own"}
	ans = queryAnswer{final: own}
	addNotesProblems(&ans, "a.com", notes.File{Problems: []notes.Problem{{Line: 3, Text: "bad"}}}, errors.New("bad"))
	if ans.final != own || len(ans.errs) != 1 {
		t.Errorf("answer = %+v, want its own final error kept and the problem listed", ans)
	}
}

// A note is its kind and value, when it changed if it did, then its text indented under it, with
// an empty line left empty.
func TestWriteNotesText(t *testing.T) {
	t.Parallel()
	changed := "2026-12-07T10:15:00+11:00"
	d := &textDoc{}
	writeNotesText(d, "    ", []query.Note{
		{Kind: "IP", Value: "192.0.2.1", Changed: &changed, Text: "one\n\ntwo"},
		{Kind: "IP:port", Value: "192.0.2.1:23", Text: "three"},
	})
	want := "    note on IP 192.0.2.1 (changed 2026-12-07T10:15:00+11:00):\n      one\n\n      two\n" +
		"    note on IP:port 192.0.2.1:23:\n      three\n"
	if got := d.String(); got != want {
		t.Errorf("writeNotesText =\n%q\nwant\n%q", got, want)
	}
	d = &textDoc{}
	writeNotesText(d, "  ", nil)
	if d.Len() != 0 {
		t.Errorf("no notes wrote %q", d.String())
	}
}

// A note with no text, such as an entry of an unknown kind in notes list, is its heading alone,
// with no blank line under it.
func TestWriteNoteText_NoTextIsTheHeadingAlone(t *testing.T) {
	t.Parallel()
	d := &textDoc{}
	writeNoteText(d, query.Note{Kind: query.UnknownKind, Value: "Gadget: thing"})
	if got, want := d.String(), "unknown Gadget: thing (no time of change)\n"; got != want {
		t.Errorf("writeNoteText = %q, want %q", got, want)
	}
}
