package viewer

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// nrwEmail is risk-email.csv grouped by severity with two rows in each group: high (one,
// two), medium (three, four) and low (five, six). Rows one and three are of type spf, and no
// other cell holds spf.
func nrwEmail() results.Section {
	return results.NewCSV("risk-email.csv", dated("severity", "root", "type", "detail"),
		current("high", "one.example.com", "spf", "d1"),
		current("high", "two.example.com", "dmarc", "d2"),
		current("medium", "three.example.com", "spf", "d3"),
		current("medium", "four.example.com", "dkim", "d4"),
		current("low", "five.example.com", "mx", "d5"),
		current("low", "six.example.com", "mx", "d6"))
}

// nrwPorts is risk-ports.csv, four rows of which none holds spf.
func nrwPorts() results.Section {
	return results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "detail"),
		current("high", "192.0.2.1", "22", "p1"),
		current("high", "192.0.2.2", "23", "p2"),
		current("low", "192.0.2.3", "80", "p3"),
		current("low", "192.0.2.4", "81", "p4"))
}

// nrwBad is a section whose file could not be parsed.
func nrwBad() results.Section {
	return results.Section{File: "bad.csv", Format: results.CSV, Problem: "cannot parse: record on line 2: wrong number of fields"}
}

// nrwFilter types text into the field and closes it with enter, keeping the filter.
func nrwFilter(h *vt, text string) {
	h.t.Helper()
	h.press("/")
	h.typeText(text)
	h.press("enter")
}

// nrwHeaderRow reports whether a body line names every one of cols, as a header row does.
func nrwHeaderRow(h *vt, cols ...string) bool {
	return slices.ContainsFunc(h.body(), func(l string) bool {
		fields := strings.Fields(l)
		return !slices.ContainsFunc(cols, func(c string) bool { return !slices.Contains(fields, c) })
	})
}

// Under a filter, headings read x of N rows; a group with no match is not shown; a section with
// none shows only its heading with 0 of N; an empty file reads 0 of 0; a problem is unaffected.
func TestNarrowed_HeadingsCountShownOutOfTotal(t *testing.T) {
	t.Parallel()
	empty := results.NewCSV("notes.csv", nil)
	h := grpOpen(t, build(tabs{
		"Hosts":    {results.NewTXT("subdomains.txt", "a.example.net", "b.example.net")},
		"Findings": {nrwEmail(), nrwPorts(), empty, nrwBad()},
	}), atSize(80, 40))
	plain := []string{
		"▾ risk-email.csv  6 rows", "▾ high  2 rows", "▾ medium  2 rows", "▾ low  2 rows",
		"▾ risk-ports.csv  4 rows", "▾ high  2 rows", "▾ low  2 rows",
		"▾ notes.csv  0 rows", "▾ bad.csv",
	}
	if got := grpHeadings(h); !slices.Equal(got, plain) {
		t.Fatalf("headings before filtering = %q, want %q", got, plain)
	}
	if !nrwHeaderRow(h, "ip", "port") {
		t.Fatalf("risk-ports.csv has no header row before filtering:\n%s", h.bodyText())
	}
	nrwFilter(h, "spf")
	want := []string{
		"▾ risk-email.csv  2 of 6 rows", "▾ high  1 of 2 rows", "▾ medium  1 of 2 rows",
		"▾ risk-ports.csv  0 of 4 rows",
		"▾ notes.csv  0 of 0 rows", "▾ bad.csv",
	}
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("headings under a filter = %q\nwant %q", got, want)
	}
	body := h.bodyText()
	screentest.MustHave(t, body, "one.example.com", "three.example.com", "cannot parse: record on line 2")
	screentest.MustNotHave(t, body, "two.example.com", "four.example.com", "five.example.com", "192.0.2.")
	if nrwHeaderRow(h, "ip", "port") {
		t.Errorf("risk-ports.csv, with no row shown, still draws its header row:\n%s", body)
	}
	if !nrwHeaderRow(h, "root", "type") {
		t.Errorf("risk-email.csv lost its header row:\n%s", body)
	}
	h.toTab("Hosts")
	if got := strings.TrimSpace(from(headingLine(h, "subdomains.txt"), 2)); got != "▾ subdomains.txt  0 of 2 lines" {
		t.Errorf("TXT heading under a filter = %q, want ▾ subdomains.txt  0 of 2 lines", got)
	}
	h.toTab("Findings")
	h.press("esc")
	if got := grpHeadings(h); !slices.Equal(got, plain) {
		t.Errorf("headings once the filter is cleared = %q, want %q", got, plain)
	}
}

// A folded section keeps its fold and shows the count; a group the filter hides comes back
// with its fold when the filter clears.
func TestNarrowed_FoldsAreKept(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, build(tabs{"Findings": {nrwEmail(), nrwPorts()}}), atSize(80, 40))
	grpSelect(t, h, "▾ low  2 rows")
	h.press("enter")
	grpSelect(t, h, "▾ risk-ports.csv")
	h.press("enter")
	folded := []string{
		"▾ risk-email.csv  6 rows", "▾ high  2 rows", "▾ medium  2 rows", "▸ low  2 rows",
		"▸ risk-ports.csv  4 rows",
	}
	if got := grpHeadings(h); !slices.Equal(got, folded) {
		t.Fatalf("headings once folded = %q, want %q", got, folded)
	}
	nrwFilter(h, "spf")
	want := []string{"▾ risk-email.csv  2 of 6 rows", "▾ high  1 of 2 rows", "▾ medium  1 of 2 rows", "▸ risk-ports.csv  0 of 4 rows"}
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("headings under a filter = %q, want %q", got, want)
	}
	h.press("esc")
	if got := grpHeadings(h); !slices.Equal(got, folded) {
		t.Errorf("headings once the filter is cleared = %q, want the folds as they were %q", got, folded)
	}
}

// A tab that shows no row under a filter is marked ∅, a problem not counting as shown, and the
// marks go when the filter clears.
func TestNarrowed_ATabShowingNothingIsMarked(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{
		"Scope":    {candidates("one.example.com", "two.example.com")},
		"Hosts":    {results.NewTXT("subdomains.txt", "a.example.net", "b.example.net")},
		"Services": {nrwBad()},
	}))
	marked := func() map[string]bool {
		out := map[string]bool{}
		for _, name := range tabOrder[:7] {
			out[name] = fltMarked(h, name)
		}
		return out
	}
	before := marked()
	for _, name := range []string{"Scope", "Hosts", "Services"} {
		if before[name] {
			t.Fatalf("%s is marked ∅ before filtering: %q", name, h.tabRow())
		}
	}
	nrwFilter(h, "two")
	for name, want := range map[string]bool{"Scope": false, "Hosts": true, "Services": true, "Web": true} {
		if got := fltMarked(h, name); got != want {
			t.Errorf("under a filter matching Scope only, %s is marked ∅: %v, want %v (tab row %q)", name, got, want, h.tabRow())
		}
	}
	if w := layout.Measure(strings.TrimRight(h.tabRow(), " ")); w > 80 {
		t.Errorf("the tab row is %d cells", w)
	}
	h.press("/", "x", "enter")
	if !fltMarked(h, "Scope") {
		t.Errorf("under a filter matching nothing, the selected Scope tab is not marked ∅: %q", h.tabRow())
	}
	h.press("esc")
	if got := marked(); !maps.Equal(got, before) {
		t.Errorf("once the filter is cleared the marks are %v, want %v as before (tab row %q)", got, before, h.tabRow())
	}
}

var nrwFilterText = regexp.MustCompile(`filter: (.*?)  `)

// The header shows the filter text after the directory's name, cut with … to a third of the
// width, and the path's end still shows.
func TestNarrowed_TheHeaderShowsTheFilter(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {candidates("one.example.com", "two.example.com")}}))
	screentest.MustNotHave(t, h.header(), "filter:")
	nrwFilter(h, "two")
	head := strings.TrimRight(h.header(), " ")
	if !strings.HasPrefix(head, "nyx view  acme  filter: two  ") || !strings.HasSuffix(head, "acme") {
		t.Errorf("header = %q, want nyx view  acme  filter: two  and the path", head)
	}
	long := strings.Repeat("abcdefghij", 5)
	h.press("/")
	h.typeText(long)
	h.press("enter")
	head = strings.TrimRight(h.header(), " ")
	m := nrwFilterText.FindStringSubmatch(head)
	if m == nil {
		t.Fatalf("header %q shows no filter", head)
	}
	shown := m[1]
	if w := layout.Measure(shown); w > 80/3 || !strings.HasSuffix(shown, "…") || !strings.HasPrefix("two"+long, strings.TrimSuffix(shown, "…")) {
		t.Errorf("a long filter is shown as %q (%d cells), want it cut with … to at most a third of 80", shown, w)
	}
	if w := layout.Measure(head); w > 80 {
		t.Errorf("header is %d cells", w)
	}
	if !strings.HasSuffix(head, "acme") {
		t.Errorf("header %q lost the path's end", head)
	}
}

// nrwRoleBefore is the last escape sequence before sub in raw; "" when sub is absent.
func nrwRoleBefore(raw, sub string) string {
	before, _, ok := strings.Cut(raw, sub)
	if !ok {
		return ""
	}
	all := fixture.SGR.FindAllString(before, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// The header's filter text is in the key role; the standing notice's current rows only is in
// the caution role and its read time is faint.
func TestNarrowed_ChromeRoles(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {candidates("one.example.com", "two.example.com")}}), atDepth(palette.Color16))
	nrwFilter(h, "two")
	h.press("c")
	raw := h.rawLines()
	if got, want := nrwRoleBefore(raw[0], "two"), roleStart(palette.Color16, palette.Setup, screen.RoleKey); got != want {
		t.Errorf("the filter text in the header is drawn after %q, want the key role's %q: %q", got, want, raw[0])
	}
	notice := raw[len(raw)-3]
	if got, want := nrwRoleBefore(notice, "current rows only"), roleStart(palette.Color16, palette.Setup, screen.RoleCaution); got != want {
		t.Errorf("current rows only is drawn after %q, want the caution role's %q: %q", got, want, notice)
	}
	if got, want := nrwRoleBefore(notice, readStamp), roleStart(palette.Color16, palette.Setup, screen.RoleFaint); got != want {
		t.Errorf("%s is drawn after %q, want the faint role's %q: %q", readStamp, got, want, notice)
	}
}

// nrwKeep is notes.csv, not grouped, with a row for each name.
func nrwKeep(names ...string) results.Section {
	var rows [][]string
	for _, n := range names {
		rows = append(rows, []string{n, "x"})
	}
	return results.NewCSV("notes.csv", []string{"name", "kind"}, rows...)
}

// A selected row the filter hides moves to the nearest line still shown: the one below on a
// tie, the one above at the end of the tab, and a group heading when that is nearer. The moved
// selection then stays put through a resize and the filter being cleared.
func TestNarrowed_AHiddenSelectionMovesToTheNearestShownLine(t *testing.T) {
	t.Parallel()
	grouped := results.NewCSV("risk-email.csv", dated("severity", "root", "type", "detail"),
		current("high", "zed-one.example.com", "spf", "dx"),
		current("high", "zed-two.example.com", "spf", "dx"),
		current("medium", "gone-three.example.com", "spf", "dx"),
		current("medium", "gone-four.example.com", "spf", "dx"),
		current("medium", "zed-five.example.com", "spf", "dx"),
		current("low", "zed-six.example.com", "spf", "dx"))
	for _, c := range []struct {
		name, sec, from, want string
	}{
		{"below on a tie", "tie", "drop.example.com", "zed-c.example.com"},
		{"above at the end", "end", "drop.example.com", "zed-b.example.com"},
		{"a nearer group heading", "grouped", "gone-three.example.com", "▾ medium  1 of 3 rows"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sec := map[string]results.Section{
				"tie":     nrwKeep("zed-a.example.com", "zed-b.example.com", "drop.example.com", "zed-c.example.com", "zed-d.example.com"),
				"end":     nrwKeep("zed-a.example.com", "zed-b.example.com", "drop.example.com"),
				"grouped": grouped,
			}[c.sec]
			h := open(t, build(tabs{"Scope": {sec}}), atSize(80, 30))
			grpSelect(t, h, c.from)
			nrwFilter(h, "zed")
			if got := grpSel(h); !strings.HasPrefix(got, c.want) {
				t.Errorf("under the filter the selection is %q, want %q:\n%s", got, c.want, h.bodyText())
			}
			h.resize(100, 20)
			if got := grpSel(h); !strings.HasPrefix(got, c.want) {
				t.Errorf("after a resize the selection is %q, want it still on %q", got, c.want)
			}
			h.resize(80, 30)
			h.press("esc")
			want := c.want
			if c.sec == "grouped" {
				want = "▾ medium  3 rows"
			}
			if got := grpSel(h); !strings.HasPrefix(got, want) {
				t.Errorf("once the filter is cleared the selection is %q, want it still on %q", got, want)
			}
		})
	}
}

// The nearest shown line is nearest by position in the lines, so a row just above wins over the
// next file's heading, which lies a blank line further below.
func TestNarrowed_TheNearestLineIsCountedInLines(t *testing.T) {
	t.Parallel()
	more := results.NewCSV("more.csv", []string{"name", "kind"}, []string{"zed-x.example.com", "x"})
	h := open(t, build(tabs{"Scope": {nrwKeep("zed-a.example.com", "drop.example.com"), more}}), atSize(80, 30))
	grpSelect(t, h, "drop.example.com")
	nrwFilter(h, "zed")
	if got := grpSel(h); !strings.HasPrefix(got, "zed-a.example.com") {
		t.Errorf("under the filter the selection is %q, want the row above, zed-a.example.com:\n%s", got, h.bodyText())
	}
}
