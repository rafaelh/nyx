package recon_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notesCSecret is the API key the redaction test configures.
const notesCSecret = "tok_Nq73pLx9"

// A configured API key in a note's text is masked in the output of every verb, in text and JSON:
// in text the agent writes and in a note written by hand.
func TestNotesCLI_RedactsKeys(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	h.SetKey("shodan", notesCSecret)
	notesCWriteFile(t, h, "# Notes\n\n## IP "+notesCIP+"\nchanged: 2026-10-01T08:00:00Z\n\nhand-written key "+notesCSecret+"\n")
	for _, jsonMode := range clitest.Modes {
		for _, c := range []struct {
			args   []string
			masked bool // whether the answer necessarily shows the text that held the key
		}{
			{[]string{"add", "-e", notesCEng, "hostname", notesCHost, "agent saw key " + notesCSecret}, true},
			{[]string{"add", "-e", notesCEng, "hostname", notesCHost, "again " + notesCSecret}, true},
			{[]string{"list", "-e", notesCEng}, true},
			{[]string{"list", "-e", notesCEng, "IP", notesCIP}, true},
			{[]string{"replace", "-e", notesCEng, "hostname", notesCHost, "replaced " + notesCSecret}, true},
			{[]string{"replace", "-e", notesCEng, "hostname", notesCHost, "replaced " + notesCSecret}, true}, // unchanged
			{[]string{"delete", "-e", notesCEng, "hostname", notesCHost}, false},
		} {
			what := strings.Join(c.args, " ")
			notesCOK(t, h, notesCRun(h, jsonMode, c.args[0], c.args[1:]...), what)
			all := h.Stdout.String() + h.Stderr.String()
			if strings.Contains(all, notesCSecret) {
				t.Errorf("%s json=%v shows the key:\n%s", what, jsonMode, all)
			}
			if c.masked && !strings.Contains(h.Stdout.String(), "****") {
				t.Errorf("%s json=%v: the key is not masked where the text holds it:\n%s", what, jsonMode, h.Stdout.String())
			}
		}
	}
}

// Text is stored as the viewer's editor stores it: line endings become line breaks, a tab becomes
// four spaces, and other control and bidi characters, an escape among them, are dropped. Output
// keeps the line breaks and shows no control character, in text and JSON, also for a note written
// by hand with escapes in it.
func TestNotesCLI_CleansText(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	raw := "line one\r\nline\ttwo\x07\u202e\rline three\u2028line \x1b[31mfour"
	want := "line one\nline    two\nline three\nline [31mfour"

	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP, raw), "add --json")
	notesCWantNote(t, "add --json", notesCWrite(t, h).Note, "IP", notesCIP, want, h.Now)
	listQNoControls(t, "add --json", h.Stdout.String())
	body := notesCFile(t, h)
	if strings.ContainsAny(body, "\x1b\x07\t\r\u202e\u2028") {
		t.Errorf("notes.md holds a control character, tab or bidi control:\n%q", body)
	}
	if !strings.Contains(body, "\n"+want+"\n") {
		t.Errorf("notes.md does not hold the cleaned text %q:\n%s", want, body)
	}

	notesCOK(t, h, notesCRun(h, false, "list", "-e", notesCEng), "list")
	listQNoControls(t, "list", h.Stdout.String())
	notesCIndented(t, "list", h.Stdout.String(), want)

	// A note written by hand with escapes and a bidi control in its text.
	notesCWriteFile(t, h, "# Notes\n\n## hostname "+notesCHost+"\nchanged: 2026-10-01T08:00:00Z\n\n"+
		"first \x1b[31mred\x1b[0m \u202eline\nsecond line\n")
	for _, jsonMode := range clitest.Modes {
		notesCOK(t, h, notesCRun(h, jsonMode, "list", "-e", notesCEng, "hostname", notesCHost), "list a hand-written note")
		out := h.Stdout.String()
		listQNoControls(t, "list a hand-written note", out)
		if !jsonMode {
			notesCIndented(t, "list a hand-written note", out, "second line")
			continue
		}
		l := notesCList(t, h)
		if len(l.Notes) != 1 {
			t.Fatalf("list a hand-written note: %+v, want one note", l.Notes)
		}
		first, second, ok := strings.Cut(l.Notes[0].Text, "\n")
		if !ok || second != "second line" || !strings.Contains(first, "first") || !strings.Contains(first, "red") {
			t.Errorf("list a hand-written note: text %q, want its two lines, cleaned", l.Notes[0].Text)
		}
	}
	notesCOK(t, h, notesCRun(h, false, "add", "-e", notesCEng, "hostname", notesCHost, "added"), "add to a hand-written note")
	listQNoControls(t, "add to a hand-written note", h.Stdout.String())
	notesCIndented(t, "add to a hand-written note", h.Stdout.String(), "second line\n\nadded")
}
