package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// curPorts is risk-ports.csv with eight rows: high (p1 current, p2 old), medium (p7 and p8,
// both old), low (p3 and p4, current) and two old rows with no severity, which make the
// (no longer current) group.
func curPorts() results.Section {
	return results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "detail"),
		current("high", "192.0.2.1", "22", "p1"),
		notCurrent("high", "192.0.2.2", "23", "p2"),
		current("low", "192.0.2.3", "80", "p3"),
		current("low", "192.0.2.4", "81", "p4"),
		notCurrent("", "192.0.2.5", "443", "p5"),
		notCurrent("", "192.0.2.6", "444", "p6"),
		notCurrent("medium", "192.0.2.7", "25", "p7"),
		notCurrent("medium", "192.0.2.8", "26", "p8"))
}

// curResults has old rows in candidates.csv and risk-ports.csv, and the files current-only does
// not affect: a CSV with no current column, a TXT file and changes.csv.
func curResults() results.Results {
	cols := candidateCols
	return build(tabs{
		"Scope": {
			results.NewCSV("candidates.csv", cols, current("hostname", "live.example.com", "crt", "1", "low"), notCurrent("hostname", "old.example.com", "crt", "1", "low")),
			results.NewCSV("notes.csv", []string{"name"}, []string{"n1.example.org"}, []string{"n2.example.org"}),
		},
		"Hosts":    {results.NewTXT("subdomains.txt", "a.example.net", "b.example.net")},
		"Findings": {curPorts()},
		"Changes": {results.NewCSV("changes.csv", dated("change", "kind", "key"),
			current("added", "host", "new.example.com"),
			notCurrent("removed", "host", "gone.example.com"))},
	})
}

// curHeading is file's heading from its fold marker on.
func curHeading(h *vt, file string) string {
	return strings.TrimSpace(from(headingLine(h, file), 2))
}

// The viewer opens showing every row, and c switches to current rows only and back.
func TestCurrentOnly_CHidesOldRowsAndBack(t *testing.T) {
	t.Parallel()
	h := open(t, curResults(), atSize(80, 30))
	screentest.MustHave(t, h.bodyText(), "live.example.com", "old.example.com")
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  2 rows" {
		t.Errorf("heading at open = %q, want every row", got)
	}
	opened := h.raw()
	if cmd := h.press("c"); cmd != nil {
		t.Error("c returned a command")
	}
	fltShows(t, h, "after c", []string{"live.example.com", "n1.example.org", "n2.example.org"}, []string{"old.example.com"})
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  1 of 2 rows" {
		t.Errorf("heading under current-only = %q, want ▾ candidates.csv  1 of 2 rows", got)
	}
	if got := curHeading(h, "notes.csv"); got != "▾ notes.csv  2 rows" {
		t.Errorf("a file with no current column under current-only = %q, want its plain count", got)
	}
	h.press("c")
	if h.raw() != opened {
		t.Errorf("c twice gives\n%s\nwant the frame as opened\n%s", h.raw(), opened)
	}
}

// Current-only hides old rows in every tab, a group with none shown included, so (no longer
// current) goes; TXT files and changes.csv keep every row and their plain counts.
func TestCurrentOnly_EveryTabAndTheFilesItDoesNotAffect(t *testing.T) {
	t.Parallel()
	h := open(t, curResults(), atSize(80, 30))
	h.press("c")
	h.toTab("Findings")
	want := []string{"▾ risk-ports.csv  3 of 8 rows", "▾ high  1 of 2 rows", "▾ low  2 of 2 rows"}
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("Findings headings under current-only = %q, want %q", got, want)
	}
	body := h.bodyText()
	screentest.MustHave(t, body, "192.0.2.1", "192.0.2.3", "192.0.2.4")
	screentest.MustNotHave(t, body, "(no longer current)", "medium", "192.0.2.2", "192.0.2.5", "192.0.2.7")

	h.toTab("Hosts")
	if got := curHeading(h, "subdomains.txt"); got != "▾ subdomains.txt  2 lines" {
		t.Errorf("a TXT file under current-only = %q, want its plain count", got)
	}
	screentest.MustHave(t, h.bodyText(), "a.example.net", "b.example.net")

	h.toTab("Changes")
	if got := curHeading(h, "changes.csv"); got != "▾ changes.csv  2 rows" {
		t.Errorf("changes.csv under current-only = %q, want its plain count", got)
	}
	screentest.MustHave(t, h.bodyText(), "new.example.com", "gone.example.com")
	for _, g := range grpHeadings(h)[1:] {
		if strings.Contains(g, " of ") {
			t.Errorf("a group of changes.csv under current-only reads %q, want its plain count", g)
		}
	}
	for _, name := range []string{"Scope", "Hosts", "Findings", "Changes"} {
		if fltMarked(h, name) {
			t.Errorf("%s shows rows under current-only but is marked ∅: %q", name, h.tabRow())
		}
	}
}

// Current-only and a filter combine: a row is shown only when it is current and matches. Every
// narrowable heading, changes.csv's too, then reads x of N; clearing the filter leaves
// current-only on.
func TestCurrentOnly_CombinesWithAFilter(t *testing.T) {
	t.Parallel()
	h := open(t, curResults(), atSize(80, 30))
	h.toTab("Findings")
	h.press("c")
	nrwFilter(h, "192.0.2.2")
	if got := grpHeadings(h); !slices.Equal(got, []string{"▾ risk-ports.csv  0 of 8 rows"}) {
		t.Errorf("an old row's filter under current-only gives headings %q, want only ▾ risk-ports.csv  0 of 8 rows", got)
	}
	h.press("/", "ctrl+u")
	h.typeText("192.0.2.3")
	h.press("enter")
	if got, want := grpHeadings(h), []string{"▾ risk-ports.csv  1 of 8 rows", "▾ low  1 of 2 rows"}; !slices.Equal(got, want) {
		t.Errorf("headings = %q, want %q", got, want)
	}
	h.press("/", "ctrl+u")
	h.typeText(".example.")
	h.press("enter")
	h.toTab("Changes")
	if got := curHeading(h, "changes.csv"); got != "▾ changes.csv  2 of 2 rows" {
		t.Errorf("changes.csv under a filter and current-only = %q, want ▾ changes.csv  2 of 2 rows", got)
	}
	h.toTab("Scope")
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  1 of 2 rows" {
		t.Errorf("candidates.csv under a filter and current-only = %q, want ▾ candidates.csv  1 of 2 rows", got)
	}
	if got := curHeading(h, "notes.csv"); got != "▾ notes.csv  2 of 2 rows" {
		t.Errorf("notes.csv under a filter = %q, want ▾ notes.csv  2 of 2 rows", got)
	}
	h.press("esc")
	screentest.MustNotHave(t, h.header(), "filter:")
	fltShows(t, h, "filter cleared", []string{"live.example.com"}, []string{"old.example.com"})
	if got := strings.TrimSpace(h.notice()); !strings.HasPrefix(got, "current rows only") {
		t.Errorf("once the filter is cleared the notice row is %q, want current-only still on", got)
	}
}

// While current-only is on the notice row says so at its left, with the read time at its
// right, and the footer offers c All rows.
func TestCurrentOnly_TheNoticeAndFooterSayItIsOn(t *testing.T) {
	t.Parallel()
	h := open(t, curResults())
	h.press("c")
	n := h.notice()
	if got := strings.TrimSpace(n); !strings.HasPrefix(got, "current rows only") || !strings.HasSuffix(got, readStamp) {
		t.Errorf("notice row = %q, want current rows only and then %s", got, readStamp)
	}
	if a, b := colOf(n, "current rows only"), colOf(n, readStamp); a < 0 || b < h.w/2 {
		t.Errorf("notice row %q: current rows only at %d and %s at %d, want the first at the left and the second at the right", n, a, readStamp, b)
	}
	l1, _ := h.footer()
	screentest.MustHave(t, l1, "c All rows")
	screentest.MustNotHave(t, l1, "c Current")
	h.press("c")
	if got := strings.TrimSpace(h.notice()); got != readStamp {
		t.Errorf("after c again the notice row = %q, want %q", got, readStamp)
	}
	l1, _ = h.footer()
	screentest.MustHave(t, l1, "c Current")
}

// During the first read, / and c take effect and apply once the rows arrive.
func TestCurrentOnly_FilterAndCurrentOnlyDuringTheFirstRead(t *testing.T) {
	t.Parallel()
	res := curResults()
	h := newVT(t, results.Found{Parent: testDir, Dir: testDir}, func(string) results.Results { return res })
	read := h.m.Init()
	h.snap()
	h.press("c", "/")
	h.typeText("example.com")
	h.press("enter")
	h.run(read)
	fltShows(t, h, "once read", []string{"live.example.com"}, []string{"old.example.com", "n1.example.org"})
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  1 of 2 rows" {
		t.Errorf("heading once read = %q, want ▾ candidates.csv  1 of 2 rows", got)
	}
	if got := curHeading(h, "notes.csv"); got != "▾ notes.csv  0 of 2 rows" {
		t.Errorf("notes.csv once read = %q, want ▾ notes.csv  0 of 2 rows", got)
	}
	screentest.MustHave(t, h.header(), "filter: example.com")
	if got := strings.TrimSpace(h.notice()); !strings.HasPrefix(got, "current rows only") {
		t.Errorf("notice row once read = %q, want current rows only", got)
	}
}

// Opening another directory from the chooser starts with every row shown.
func TestCurrentOnly_ANewDirectoryStartsWithEveryRow(t *testing.T) {
	t.Parallel()
	byName := map[string]results.Results{"alpha": curResults(), "bravo": curResults()}
	h := choose(t, []string{"alpha", "bravo"}, byName, atSize(80, 30))
	h.run(h.press("enter"))
	h.press("c")
	screentest.MustNotHave(t, h.bodyText(), "old.example.com")
	if quits(h.press("esc")) {
		t.Fatal("esc quit a viewer opened from the chooser")
	}
	h.press("down")
	h.run(h.press("enter"))
	screentest.MustHave(t, h.header(), "bravo")
	screentest.MustHave(t, h.bodyText(), "old.example.com")
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  2 rows" {
		t.Errorf("heading in the new directory = %q, want every row", got)
	}
	if got := strings.TrimSpace(h.notice()); got != readStamp {
		t.Errorf("notice row in the new directory = %q, want %q", got, readStamp)
	}
}

// In the chooser /, s, c and r do nothing: no field, no read, no change.
func TestCurrentOnly_TheChooserIgnoresTheFindKeys(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	chooser := h.raw()
	for _, k := range []string{"/", "s", "c", "r"} {
		if cmd := h.press(k); cmd != nil {
			t.Errorf("%s in the chooser returned a command", k)
		}
		if h.raw() != chooser {
			t.Errorf("%s changed the chooser:\n%s", k, h.raw())
		}
		if c := fltCursor(h); c != nil {
			t.Errorf("%s in the chooser shows a cursor", k)
		}
	}
	if n := len(h.readDirs()); n != 0 {
		t.Errorf("the chooser read %d directories", n)
	}
	if !quits(h.press("q")) {
		t.Error("q after / in the chooser did not quit, as if a field were open")
	}
}
