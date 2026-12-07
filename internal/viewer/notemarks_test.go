package viewer

import (
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The hostname the tests write notes about, and one beside it that has none.
const (
	nmHost  = "www.example.com"
	nmOther = "other.example.com"
)

// The columns, counted in terminal cells, that a line's gutter ends at and its own text starts
// at: the blank cells after the pointer and a dimmed row's mark, up to a row's or a TXT line's
// fold marker, or a group heading's label.
const (
	nmRowGutter, nmRowText         = rowCol, textCol                        // a row of a file that isn't grouped
	nmGroupedGutter, nmGroupedText = groupRowCol, groupRowCol + markerWidth // a row of a grouped file
	nmTextGutter, nmTextText       = rowCol, textCol                        // a TXT line
	nmHeadingGutter, nmHeadingText = groupHeadingCol, groupHeadingCol       // a group heading
)

// The window the tests draw in: wide enough that every row is drawn whole, and tall enough that
// no tab scrolls.
const nmWidth, nmHeight = 120, 60

// nmTechCols are technologies.csv's columns, before the last three.
var nmTechCols = []string{"technology", "version", "categories", "cpe", "host", "port", "url", "found_by"}

// nmNote is a note on the value of kind written as value.
func nmNote(kind notes.Kind, value, text string) notes.Entry {
	return notes.Entry{Value: notes.Value{Kind: kind, Text: value}, Text: text}
}

// nmNoted is res with entries as the notes read with it.
func nmNoted(res results.Results, entries ...notes.Entry) results.Results {
	res.Notes = notes.File{Entries: entries}
	return res
}

// nmResolutions is resolutions.csv with a current A record for each name and address pair.
func nmResolutions(pairs ...string) results.Section {
	var rows [][]string
	for i := 0; i+1 < len(pairs); i += 2 {
		rows = append(rows, current(pairs[i], "A", pairs[i+1], "resolve"))
	}
	return results.NewCSV("resolutions.csv", dated("name", "type", "value", "source"), rows...)
}

// nmTechnologies is technologies.csv with Nginx 1.25.3 seen on port 443 of each host.
func nmTechnologies(hosts ...string) results.Section {
	var rows [][]string
	for _, host := range hosts {
		rows = append(rows, current("Nginx", "1.25.3", "Web servers", "", host, "443", "", "httpprobe"))
	}
	return results.NewCSV("technologies.csv", dated(slices.Clone(nmTechCols)...), rows...)
}

// nmBody is the plain body of tab as the viewer draws res, in a window tall enough to show all
// of it: without colour, unless opts say otherwise, and with its colour stripped.
func nmBody(t *testing.T, res results.Results, tab string, opts ...vtOpt) []string {
	t.Helper()
	h := open(t, res, append([]vtOpt{atSize(nmWidth, nmHeight)}, opts...)...)
	h.toTab(tab)
	return h.body()
}

// nmCell is the character at terminal column col of the plain line l: a space past its end.
func nmCell(l string, col int) rune {
	r, n := utf8.DecodeRuneInString(from(l, col))
	if n == 0 {
		return ' '
	}
	return r
}

// nmIsText reports whether l is the TXT line text, whatever its gutter.
func nmIsText(text string) func(string) bool {
	return func(l string) bool { return strings.TrimRight(from(l, nmTextText), " ") == text }
}

// nmHas reports whether l holds every one of subs.
func nmHas(subs ...string) func(string) bool {
	return func(l string) bool {
		for _, s := range subs {
			if !strings.Contains(l, s) {
				return false
			}
		}
		return true
	}
}

// nmGroupOf reports whether l is the group heading of value.
func nmGroupOf(value string) func(string) bool {
	return func(l string) bool { return groupMarked(l) && strings.Contains(l, "▾ "+value+" ") }
}

// nmCheckMarked checks that with, a body line drawn with notes, is without, the same line drawn
// with none, with a symbol in one of the blank cells of its gutter, from column 1 up to gutter.
// The cells of the gutter that weren't blank, such as the mark of a row no longer current, stay
// as they were, and nothing from column text on moves or changes.
func nmCheckMarked(t *testing.T, what, without, with string, gutter, text int) {
	t.Helper()
	if got, want := from(with, text), from(without, text); got != want {
		t.Errorf("%s: a note changed the line from column %d on:\nwithout notes: %q\nwith notes:    %q", what, text, without, with)
	}
	added := false
	for col := 1; col < gutter; col++ {
		was, is := nmCell(without, col), nmCell(with, col)
		switch {
		case was != ' ' && is != was:
			t.Errorf("%s: the note's marker replaced %q at column %d:\nwithout notes: %q\nwith notes:    %q", what, was, col, without, with)
		case was == ' ' && unicode.IsGraphic(is) && !unicode.IsSpace(is):
			added = true
		}
	}
	if !added {
		t.Errorf("%s: no marker in the gutter, before column %d:\nwithout notes: %q\nwith notes:    %q", what, gutter, without, with)
	}
}

// nmPlace is a line of a tab that a note's value is offered on, found by match in the body drawn
// without notes, and its gutter and text columns (nmCheckMarked).
type nmPlace struct {
	what         string
	match        func(string) bool
	gutter, text int
}

// nmCompare checks that with, a tab's body drawn with notes, marks each of places in without,
// the body drawn with none, and leaves every other line as it was, but for the pointer.
func nmCompare(t *testing.T, tab string, without, with []string, places []nmPlace) {
	t.Helper()
	if len(with) != len(without) {
		t.Fatalf("%s: notes changed the body's lines:\nwithout notes:\n%s\nwith notes:\n%s",
			tab, strings.Join(without, "\n"), strings.Join(with, "\n"))
	}
	marked := map[int]bool{}
	for _, p := range places {
		i := slices.IndexFunc(without, p.match)
		if i < 0 {
			t.Errorf("%s: no line is %s:\n%s", tab, p.what, strings.Join(without, "\n"))
			continue
		}
		marked[i] = true
		nmCheckMarked(t, tab+": "+p.what, without[i], with[i], p.gutter, p.text)
	}
	for i := range without {
		if !marked[i] && from(with[i], 1) != from(without[i], 1) {
			t.Errorf("%s: notes changed a line that offers none of their values:\nwithout notes: %q\nwith notes:    %q",
				tab, without[i], with[i])
		}
	}
}

// nmOpens reports whether enter opens a detail under the first line of tab that match holds,
// closing it again when it does.
func nmOpens(t *testing.T, h *vt, tab string, match func(string) bool) bool {
	t.Helper()
	h.toTab(tab)
	h.press("home")
	for range 80 {
		if _, l := h.selected(); match(l) {
			before := h.body()
			h.press("enter")
			opened := !slices.Equal(h.body(), before)
			if opened {
				h.press("enter")
			}
			return opened
		}
		h.press("down")
	}
	t.Fatalf("%s: no selectable line matches:\n%s", tab, h.bodyText())
	return false
}

// nmHostnames are the results the hostname tests show: nmHost and nmOther as candidates, one
// of them no longer current, as subdomains, and as resolved names.
func nmHostnames() results.Results {
	return build(tabs{
		"Scope": {results.NewCSV("candidates.csv", candidateCols,
			candidateRow(nmHost), oldCandidateRow(nmHost), candidateRow(nmOther))},
		"Hosts": {
			results.NewTXT("subdomains.txt", nmHost, nmOther),
			nmResolutions(nmHost, "192.0.2.10", nmOther, "192.0.2.20"),
		},
	})
}

// A note on a hostname marks every row, group heading and TXT line that offers that hostname, in
// every file, whether or not the row is current, and compares hostnames as the file map does,
// ignoring case and a trailing dot. The marker is a symbol in the gutter's blank cells, drawn
// without colour, and moves none of the line's text. Lines that don't offer the hostname are
// drawn as they were.
func TestNoteMarks_AHostnameNoteMarksEveryLineThatOffersIt(t *testing.T) {
	t.Parallel()
	plain := nmHostnames()
	noted := nmNoted(plain, nmNote(notes.Hostname, "WWW.Example.com.", "Owned by marketing."))
	for _, tc := range []struct {
		tab    string
		places []nmPlace
	}{
		{"Scope", []nmPlace{
			{"the current candidates.csv row", nmHas(nmHost, "2026-10-01"), nmRowGutter, nmRowText},
			{"the candidates.csv row no longer current", nmHas(nmHost, "2026-09-01"), nmRowGutter, nmRowText},
		}},
		{"Hosts", []nmPlace{
			{"the subdomains.txt line", nmIsText(nmHost), nmTextGutter, nmTextText},
			{"the resolutions.csv group heading", nmGroupOf(nmHost), nmHeadingGutter, nmHeadingText},
			{"the resolutions.csv row", nmHas("192.0.2.10"), nmGroupedGutter, nmGroupedText},
		}},
	} {
		// The marker is a symbol, so it shows whether the frame is drawn in colour or not.
		for name, d := range map[string]palette.Depth{"without colour": palette.None, "in colour": palette.TrueColor} {
			nmCompare(t, tc.tab+" "+name, nmBody(t, plain, tc.tab, atDepth(d)), nmBody(t, noted, tc.tab, atDepth(d)), tc.places)
		}
	}
}

// A URL note shows only on the same URL: the case of its scheme and host and a default port
// don't matter, but another path, another query or a path in another case is another URL. An
// IP:port note never shows on a URL.
func TestNoteMarks_AURLNoteShowsOnlyOnTheSameURL(t *testing.T) {
	t.Parallel()
	row := func(url, host string) []string { return current(url, host, "200", "crawl") }
	plain := build(tabs{"Web": {results.NewCSV("urls.csv", dated("url", "host", "status", "found_by"),
		row("https://www.example.com/admin", nmHost),
		row("https://www.example.com/admin?debug=1", nmHost),
		row("https://www.example.com/Admin", nmHost),
		row("https://www.example.com/login", nmHost),
		row("HTTP://WWW.EXAMPLE.COM:80/status", nmHost),
		row("https://192.0.2.10/", "192.0.2.10"),
	)}})
	noted := nmNoted(plain,
		nmNote(notes.URL, "HTTPS://WWW.Example.com:443/admin", "The admin console."),
		nmNote(notes.URL, "http://www.example.com/status", "A status page."),
		nmNote(notes.IPPort, "192.0.2.10:443", "The origin."),
	)
	isURL := func(url string) func(string) bool {
		return func(l string) bool {
			f := strings.Fields(from(l, nmGroupedText))
			return len(f) > 0 && f[0] == url
		}
	}
	nmCompare(t, "Web", nmBody(t, plain, "Web"), nmBody(t, noted, "Web"), []nmPlace{
		{"the row of the same URL", isURL("https://www.example.com/admin"), nmGroupedGutter, nmGroupedText},
		{"the row of the same URL with its scheme and host in capitals and a default port",
			isURL("HTTP://WWW.EXAMPLE.COM:80/status"), nmGroupedGutter, nmGroupedText},
	})
}

// Changes rows and change groups show no note, even where their value is one a note is about,
// and a note gives a Changes row nothing to open. The same note shows on a row of another tab.
func TestNoteMarks_ChangesShowNoNotes(t *testing.T) {
	t.Parallel()
	plain := build(tabs{
		"Scope": {candidates(nmHost)},
		"Changes": {results.NewCSV("changes.csv", dated("change", "kind", "key", "scope", "severity"),
			current("added", "hostname", nmHost, "in", ""),
			current("removed", "subdomain", nmHost, "in", ""))},
	})
	noted := nmNoted(plain, nmNote(notes.Hostname, nmHost, "Owned by marketing."))
	nmCompare(t, "Scope", nmBody(t, plain, "Scope"), nmBody(t, noted, "Scope"), []nmPlace{
		{"the candidates.csv row", nmHas(nmHost), nmRowGutter, nmRowText},
	})
	nmCompare(t, "Changes", nmBody(t, plain, "Changes"), nmBody(t, noted, "Changes"), nil)

	h := open(t, noted, atSize(nmWidth, nmHeight))
	if nmOpens(t, h, "Changes", nmHas("hostname", nmHost)) {
		t.Errorf("a note gave a Changes row a detail to open:\n%s", h.bodyText())
	}
}

// When the notes change, as a save makes them, every marker and every row's detail shows the
// change at once, with no read: a line that offers the noted value is marked and can be opened,
// a detail already open lists the note, and once the note is gone they are as they were.
func TestNoteMarks_ShowAtOnceWhenTheNotesChange(t *testing.T) {
	t.Parallel()
	plain := build(tabs{
		"Hosts": {results.NewTXT("subdomains.txt", nmHost, nmOther), nmResolutions(nmHost, "192.0.2.10")},
		"Web":   {nmTechnologies("192.0.2.10")},
	})
	h := open(t, plain, atSize(nmWidth, nmHeight))
	row := openDetail(t, h, "Hosts", "192.0.2.10", groupedDetailAt)
	before := h.body()
	reads := len(h.readDirs())
	line := slices.IndexFunc(before, nmIsText(nmHost))
	if line < 0 {
		t.Fatalf("no subdomains.txt line is %s:\n%s", nmHost, h.bodyText())
	}

	noted := notes.File{Entries: []notes.Entry{nmNote(notes.Hostname, nmHost, "Owned by marketing.")}}
	h.m.setNotes(noted)
	h.snap()
	if got := len(h.readDirs()); got != reads {
		t.Errorf("new notes read the files again: %d reads, want %d", got, reads)
	}
	after := h.body()
	nmCheckMarked(t, "the subdomains.txt line", before[line], after[line], nmTextGutter, nmTextText)
	got := strings.Join(detail(h, row, groupedDetailAt), "\n")
	for _, want := range []string{"hostname " + nmHost, "Owned by marketing."} {
		if !strings.Contains(got, want) {
			t.Errorf("the open detail of the resolution lacks %q once the notes changed:\n%s", want, got)
		}
	}

	h.m.setNotes(notes.File{})
	h.snap()
	if got := h.body(); !slices.Equal(got, before) {
		t.Errorf("with the note gone, the body isn't as it was:\nwas:\n%s\nis:\n%s",
			strings.Join(before, "\n"), strings.Join(got, "\n"))
	}

	h.m.setNotes(noted)
	h.snap()
	if !nmOpens(t, h, "Hosts", nmIsText(nmHost)) {
		t.Errorf("once a note is on its hostname, the subdomains.txt line has nothing to open:\n%s", h.bodyText())
	}
}

// Notes changed on disk show after the automatic re-read that the change starts, on files that
// are otherwise as they were, and go once they are removed again.
func TestNoteMarks_AReReadShowsNotesChangedOnDisk(t *testing.T) {
	t.Parallel()
	versioned := func(res results.Results) results.Results {
		for i := range res.Tabs {
			res.Tabs[i].Version = uint64(i + 1) // the same files as at the last read
		}
		return res
	}
	plain := versioned(build(tabs{
		"Hosts": {results.NewTXT("subdomains.txt", nmHost, nmOther), nmResolutions(nmHost, "192.0.2.10")},
		"Web":   {nmTechnologies("192.0.2.10")},
	}))
	noted := nmNoted(plain, nmNote(notes.Hostname, nmHost, "Owned by marketing."))
	st := &wtStamps{stamp: "1"}
	h, src := rrOpen(t, plain, stamping(st), atSize(nmWidth, nmHeight))
	row := openDetail(t, h, "Hosts", "192.0.2.10", groupedDetailAt)
	before := h.body()
	line := slices.IndexFunc(before, nmIsText(nmHost))
	if line < 0 {
		t.Fatalf("no subdomains.txt line is %s:\n%s", nmHost, h.bodyText())
	}

	src.set(noted, nil)
	st.set("2", nil)
	h.tick()
	if got := len(h.readDirs()); got != 2 {
		t.Fatalf("the stamp's change made %d reads in all, want 2", got)
	}
	nmCheckMarked(t, "the subdomains.txt line", before[line], h.body()[line], nmTextGutter, nmTextText)
	if got := strings.Join(detail(h, row, groupedDetailAt), "\n"); !strings.Contains(got, "Owned by marketing.") {
		t.Errorf("after the re-read, the open detail of the resolution lacks the note:\n%s", got)
	}

	src.set(plain, nil)
	st.set("3", nil)
	h.tick()
	if got := h.body(); !slices.Equal(got, before) {
		t.Errorf("with the note gone from disk, the body isn't as it was:\nwas:\n%s\nis:\n%s",
			strings.Join(before, "\n"), strings.Join(got, "\n"))
	}
}
