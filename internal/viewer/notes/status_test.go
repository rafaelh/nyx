package notes_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A note's status is its first line, "status: <status>", in any case and with any spacing; a
// status anywhere else, or a word that is not one, gives none.
func TestStatusOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text string
		want notes.Status
	}{
		{"status: accepted", notes.Accepted},
		{"Status:In-Progress\n\nCDN lockdown under way", notes.InProgress},
		{"\n  STATUS:   false-positive  \nrest", notes.FalsePositive},
		{"status: done", ""},
		{"status: accepted because", ""},
		{"first line\nstatus: accepted", ""},
		{"stat", ""},
		{"", ""},
	} {
		got, ok := notes.StatusOf(c.text)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("StatusOf(%q) = %q, %v; want %q", c.text, got, ok, c.want)
		}
	}
}

// WithStatus puts the status line first, replacing one already there and keeping the rest; ""
// removes it.
func TestWithStatus(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text   string
		status notes.Status
		want   string
	}{
		{"", notes.Accepted, "status: accepted"},
		{"RDP is open", notes.InProgress, "status: in-progress\n\nRDP is open"},
		{"status: accepted\n\nRDP is open", notes.FalsePositive, "status: false-positive\n\nRDP is open"},
		{"Status: Accepted\nRDP is open", "", "RDP is open"},
		{"status: accepted", "", ""},
		{"RDP is open", "", "RDP is open"},
	} {
		if got := notes.WithStatus(c.text, c.status); got != c.want {
			t.Errorf("WithStatus(%q, %q) = %q, want %q", c.text, c.status, got, c.want)
		}
	}
}

// WithParagraph adds a paragraph once.
func TestWithParagraph(t *testing.T) {
	t.Parallel()
	got := notes.WithParagraph("status: accepted", "Fix under way")
	if want := "status: accepted\n\nFix under way"; got != want {
		t.Fatalf("WithParagraph = %q, want %q", got, want)
	}
	if again := notes.WithParagraph(got, "Fix under way\n"); again != got {
		t.Errorf("WithParagraph again = %q, want it unchanged", again)
	}
	if empty := notes.WithParagraph("", "x"); empty != "x" {
		t.Errorf("WithParagraph on no text = %q, want %q", empty, "x")
	}
}

// EditAll makes every edit in one write, keeps the other entries byte for byte, and says what
// each did.
func TestEditAll(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, keptFile)
	ack := func(cur string, _ bool) string { return notes.WithStatus(cur, notes.Accepted) }
	clear := func(cur string, _ bool) string { return notes.WithStatus(cur, "") }
	newHost := host("new.example.com")
	outcomes, err := notes.EditAll(t.Context(), dir, now, []notes.Edit{
		{Value: target, Text: ack},
		{Value: newHost, Text: ack},
		{Value: host("b.example.com"), Text: func(cur string, _ bool) string { return cur }},
		{Value: host("absent.example.com"), Text: clear},
		{Value: host("e.example.com"), Text: func(string, bool) string { return "" }},
	})
	if err != nil {
		t.Fatalf("EditAll: %v", err)
	}
	want := []notes.Outcome{notes.Replaced, notes.Created, notes.Unchanged, notes.Absent, notes.Deleted}
	if !slices.Equal(outcomes, want) {
		t.Errorf("outcomes = %v, want %v", outcomes, want)
	}
	got := readNotes(t, dir)
	if !strings.HasPrefix(got, keptBefore) || !strings.Contains(got, "## finding quantum www.example.com\n\nFuture   category.\t\n") {
		t.Errorf("EditAll changed the other entries:\n%s", got)
	}
	f := notes.Parse([]byte(got))
	for _, v := range []notes.Value{target, newHost} {
		e, ok := f.Lookup(v)
		if s, _ := notes.StatusOf(e.Text); !ok || s != notes.Accepted {
			t.Errorf("%s: note %q, want it accepted", v, e.Text)
		}
	}
	if e, _ := f.Lookup(target); e.Text != "status: accepted\n\n"+keptText {
		t.Errorf("target's text = %q, want the status before its text", e.Text)
	}
	if _, ok := f.Lookup(host("e.example.com")); ok {
		t.Error("the deleted note is still there")
	}
}

// EditAll that changes nothing writes nothing, and one with a value that has no key writes
// nothing at all.
func TestEditAll_WritesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	same := func(cur string, _ bool) string { return cur }
	if _, err := notes.EditAll(t.Context(), dir, now, []notes.Edit{{Value: target, Text: same}}); err != nil {
		t.Fatalf("EditAll: %v", err)
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Errorf("EditAll with no change wrote %q", got)
	}
	ack := func(string, bool) string { return "status: accepted" }
	if _, err := notes.EditAll(t.Context(), dir, now, []notes.Edit{{Value: target, Text: ack}, {Value: ipValue("999.1.1.1"), Text: ack}}); err == nil {
		t.Error("EditAll with a value that has no key succeeded")
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Errorf("a refused EditAll wrote %q", got)
	}
}
