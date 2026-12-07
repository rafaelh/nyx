package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A row's detail lists the notes on any of its values, each with its kind, its value and every
// line of its text, after the row's technologies. A note on a value the row doesn't offer isn't
// listed.
func TestNoteDetail_ARowListsTheNotesOnItsValues(t *testing.T) {
	t.Parallel()
	res := nmNoted(build(tabs{
		"Hosts": {nmResolutions(nmHost, "192.0.2.10")},
		"Web":   {nmTechnologies("192.0.2.10")},
	}),
		nmNote(notes.Hostname, nmHost, "Owned by marketing.\nAsk before testing."),
		nmNote(notes.IP, "192.0.2.10", "Shared CDN edge."),
		nmNote(notes.Hostname, "unrelated.example.com", "Not this one."),
	)
	h := open(t, res, atSize(nmWidth, nmHeight))
	row := openDetail(t, h, "Hosts", "192.0.2.10", groupedDetailAt)
	got := strings.Join(detail(h, row, groupedDetailAt), "\n")
	screentest.MustHave(t, got,
		"hostname "+nmHost, "Owned by marketing.", "Ask before testing.",
		"IP 192.0.2.10", "Shared CDN edge.")
	screentest.MustNotHave(t, got, "unrelated.example.com", "Not this one.")
	tech := strings.Index(got, "technologies:")
	for _, text := range []string{"Owned by marketing.", "Shared CDN edge."} {
		if at := strings.Index(got, text); tech < 0 || at < tech {
			t.Errorf("the note %q isn't listed after the row's technologies:\n%s", text, got)
		}
	}
}

// A CSV row and a TXT line that have nothing else to show can be opened once a note is on their
// value, and their detail lists the note. Without the note they have nothing to open, and a line
// whose value has no note still has none.
func TestNoteDetail_ALineWithNothingElseOpensToItsNotes(t *testing.T) {
	t.Parallel()
	plain := build(tabs{
		"Scope": {candidates(nmHost, nmOther)},
		"Hosts": {results.NewTXT("subdomains.txt", nmHost, nmOther)},
	})
	noted := nmNoted(plain, nmNote(notes.Hostname, nmHost, "Owned by marketing."))

	h := open(t, plain, atSize(nmWidth, nmHeight))
	for _, tc := range []struct{ tab, what string }{{"Scope", "the candidates.csv row"}, {"Hosts", "the subdomains.txt line"}} {
		if nmOpens(t, h, tc.tab, nmHas(nmHost)) {
			t.Errorf("without notes, %s has a detail to open:\n%s", tc.what, h.bodyText())
		}
	}

	for _, tc := range []struct{ tab, what string }{{"Scope", "the candidates.csv row"}, {"Hosts", "the subdomains.txt line"}} {
		h := open(t, noted, atSize(nmWidth, nmHeight))
		if nmOpens(t, h, tc.tab, nmHas(nmOther)) {
			t.Errorf("%s of %s, which has no note, has a detail to open:\n%s", tc.what, nmOther, h.bodyText())
		}
		h.press("home")
		row := openDetail(t, h, tc.tab, nmHost, detailAt)
		got := strings.Join(detail(h, row, detailAt), "\n")
		screentest.MustHave(t, got, "hostname "+nmHost, "Owned by marketing.")
	}
}

// A hand-written note's text holding escape sequences, control bytes and bidi overrides is
// drawn in a row's detail with them removed: the frame holds none of them, its lines keep the
// window's width, and the note's words still show.
func TestNoteDetail_ControlCharactersInANoteAreDrawnHarmlessly(t *testing.T) {
	t.Parallel()
	const text = "\x1b[2J\x1b]0;title\x07cleared\x00 nul\u009b31m csi\x7f del \u202erevers\u202c bidi\x1b[31m"
	res := nmNoted(build(tabs{"Scope": {candidates(nmHost)}}), nmNote(notes.Hostname, nmHost, text))
	h := open(t, res, atSize(nmWidth, nmHeight))
	row := openDetail(t, h, "Scope", nmHost, detailAt)
	got := strings.Join(detail(h, row, detailAt), "\n")
	screentest.MustHave(t, got, "cleared", "nul", "csi", "del", "bidi")

	raw := h.raw()
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\u009b", "\x7f", "\u202e", "\u202c"} {
		if strings.Contains(raw, bad) {
			t.Errorf("the frame holds %q from the note:\n%q", bad, raw)
		}
	}
	lines := strings.Split(raw, "\n")
	if len(lines) != nmHeight {
		t.Errorf("the frame has %d lines, want %d", len(lines), nmHeight)
	}
	for i, l := range lines {
		if w := layout.Measure(l); w > nmWidth {
			t.Errorf("frame line %d is %d cells wide, more than the window's %d: %q", i, w, nmWidth, l)
		}
	}
}
