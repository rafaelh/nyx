package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// The note marker is one cell wide, so it can take the place of a blank, and is a symbol
// whatever the colour; a symbol that measures wider is never chosen.
func TestNoteMarkExtra_TheMarkerIsOneCell(t *testing.T) {
	t.Parallel()
	if w := layout.Measure(noteMark); w != 1 || strings.TrimSpace(noteMark) == "" {
		t.Errorf("the note marker %q is %d cells wide, want a visible symbol of 1", noteMark, w)
	}
	for _, tc := range []struct {
		symbols []string
		want    string
	}{
		{[]string{"✎", "*"}, "✎"},
		{[]string{"世", "*"}, "*"},     // two cells wide
		{[]string{"", "世", "*"}, "*"}, // none
		{[]string{"世"}, "世"},          // the last is the fallback, however wide
	} {
		if got := oneCell(tc.symbols...); got != tc.want {
			t.Errorf("oneCell(%q) = %q, want %q", tc.symbols, got, tc.want)
		}
	}
}

// The index finds notes by key, ignoring the case and the dot of a hostname, in the order of the
// values asked about, keeps the first of two notes on one value and ignores a value with no key.
func TestNoteMarkExtra_TheIndexFindsNotesByKey(t *testing.T) {
	t.Parallel()
	var x noteIndex
	if got := x.of([]notes.Value{{Kind: notes.Hostname, Text: nmHost}}); got != nil {
		t.Errorf("an index with no notes found %v", got)
	}
	x.set(notes.File{Entries: []notes.Entry{
		nmNote(notes.IP, "192.0.2.10", "ip"),
		nmNote(notes.Hostname, "WWW.Example.com.", "first"),
		nmNote(notes.Hostname, nmHost, "second"),
		nmNote(notes.IP, "not an address", "no key"),
	}})
	got := x.of([]notes.Value{
		{Kind: notes.Hostname, Text: nmHost}, {Kind: notes.URL, Text: "https://www.example.com/"},
		{Kind: notes.IP, Text: "not an address"}, {Kind: notes.IP, Text: "192.0.2.10"},
	})
	var text []string
	for _, e := range got {
		text = append(text, e.Text)
	}
	if want := []string{"first", "ip"}; !slices.Equal(text, want) {
		t.Errorf("the notes found are %q, want %q", text, want)
	}
}

// The gutter has the marker in the cell at the marker's column, whatever precedes it, and
// otherwise as many blanks as asked for.
func TestNoteMarkExtra_TheGutterHoldsTheMarkerInItsColumn(t *testing.T) {
	t.Parallel()
	m := &model{}
	text := func(lead, n int, noted bool) string {
		l := m.noteGap(lead, n, noted)
		b := strings.Builder{}
		b.WriteString(strings.Repeat("-", lead))
		for _, sp := range l {
			b.WriteString(sp.Text)
		}
		return b.String()
	}
	for _, tc := range []struct {
		lead, n int
		noted   bool
		want    string
	}{
		{2, 2, true, "--" + noteMark + " "},
		{2, 2, false, "--  "},
		{1, 3, true, "- " + noteMark + " "},
		{1, 1, true, "- "}, // no blank at the marker's column: none is drawn
		{3, 2, true, "---  "},
	} {
		if got := text(tc.lead, tc.n, tc.noted); got != tc.want {
			t.Errorf("noteGap(%d, %d, %v) after %d cells = %q, want %q", tc.lead, tc.n, tc.noted, tc.lead, got, tc.want)
		}
	}
}

// The lines of a detail offer the values a note can be about: a technology's line its technology,
// a note's line its note's value, and a column's line the value it shows. A note's lines are
// found by their text inside its box: the top border's is the value the note is about.
func TestNoteMarkExtra_DetailLinesOfferTheirValues(t *testing.T) {
	t.Parallel()
	res := nmNoted(build(tabs{
		"Hosts": {nmResolutions(nmHost, "192.0.2.10")},
		"Web":   {nmTechnologies("192.0.2.10")},
	}),
		nmNote(notes.IP, "192.0.2.10", "Shared CDN edge.\n\nAsk first."),
	)
	h := open(t, res, atSize(nmWidth, nmHeight))
	openDetail(t, h, "Hosts", "192.0.2.10", groupedDetailAt)
	tv := h.m.cur()
	offered := map[string][]notes.Value{}
	for _, li := range tv.sel {
		if r := tv.lines[li]; r.kind == kindDetail {
			offered[strings.Trim(tv.details[r.rowKey()][r.detail].text, "╭╮╰╯│─ ")] = tv.offersOf(r)
		}
	}
	for text, want := range map[string]notes.Value{
		"Nginx 1.25.3 (Web servers)": {Kind: notes.Technology, Text: "Nginx:1.25.3"},
		"IP 192.0.2.10":              {Kind: notes.IP, Text: "192.0.2.10"},
		"Shared CDN edge.":           {Kind: notes.IP, Text: "192.0.2.10"},
		"Ask first.":                 {Kind: notes.IP, Text: "192.0.2.10"},
	} {
		got, ok := offered[text]
		if !ok {
			t.Errorf("no detail line is %q among %v", text, offered)
		} else if len(got) != 1 || got[0] != want {
			t.Errorf("the detail line %q offers %v, want %v", text, got, want)
		}
	}
	if _, ok := offered[""]; !ok {
		t.Errorf("the note's blank line between its paragraphs isn't drawn: %v", offered)
	}
}

// New notes while a detail line is selected keep the selection on it, and a heading or a section
// heading has no notes of its own to show.
func TestNoteMarkExtra_NewNotesKeepASelectedDetailLine(t *testing.T) {
	t.Parallel()
	plain := nmNoted(build(tabs{
		"Hosts": {nmResolutions(nmHost, "192.0.2.10")},
		"Web":   {nmTechnologies("192.0.2.10")},
	}))
	h := open(t, plain, atSize(nmWidth, nmHeight))
	openDetail(t, h, "Hosts", "192.0.2.10", groupedDetailAt)
	h.press("down")
	i, before := h.selected()
	if i < 0 {
		t.Fatalf("no line is selected:\n%s", h.bodyText())
	}
	h.m.setNotes(notes.File{Entries: []notes.Entry{nmNote(notes.IP, "192.0.2.10", "Shared CDN edge.")}})
	h.snap()
	if j, after := h.selected(); j != i || after != before {
		t.Errorf("new notes moved the selection from %q (line %d) to %q (line %d):\n%s", before, i, after, j, h.bodyText())
	}
}
