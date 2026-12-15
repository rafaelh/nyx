package viewer

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The grouped fixtures. risk-email.csv is written in the order low, high, medium, high, so its
// groups are high (t1, t4), medium (t2) and low (t3); its roots differ in width so that the
// columns' alignment across groups shows.
var grpEmailCols = dated("severity", "root", "type", "detail")

func grpEmail() results.Section {
	return results.NewCSV("risk-email.csv", grpEmailCols,
		current("low", "short.example", "t3", "d3"+grpLong),
		current("high", "a.example.com", "t1", "d1"+grpLong),
		current("medium", "longer-root.example.com", "t2", "d2"+grpLong),
		current("high", "b.example.com", "t4", "d4"+grpLong))
}

// grpLong makes a detail too wide to draw whole at 80 columns, so that every row has a detail.
const grpLong = " is a detail too wide to draw whole at eighty columns"

// grpPorts is risk-ports.csv with a high row, a low row and a row no longer current, whose
// severity is empty.
func grpPorts() results.Section {
	return results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "detail"),
		current("high", "192.0.2.1", "22", "p1"),
		current("low", "192.0.2.2", "80", "p2"),
		notCurrent("", "192.0.2.3", "443", "p3"))
}

func grpFindings() results.Results {
	return build(tabs{"Findings": {grpEmail(), grpPorts()}})
}

// grpAllHeadings are the Findings tab's section and group headings, unfolded, in order.
var grpAllHeadings = []string{
	"▾ risk-email.csv  4 rows", "▾ high  2 rows", "▾ medium  1 row", "▾ low  1 row",
	"▾ risk-ports.csv  3 rows", "▾ high  1 row", "▾ low  1 row", "▾ (no longer current)  1 row",
}

// grpTall is risk-email.csv with eight rows of each severity: r1–r8 high, r9–r16 medium and
// r17–r24 low.
func grpTall() results.Section {
	var rows [][]string
	for i := range 24 {
		sev := []string{"high", "medium", "low"}[i/8]
		n := strconv.Itoa(i + 1)
		rows = append(rows, current(sev, "r"+n+".example.com", "t"+n, "d"+n))
	}
	return results.NewCSV("risk-email.csv", grpEmailCols, rows...)
}

// grpOpen opens res and goes to the Findings tab.
func grpOpen(t *testing.T, res results.Results, opts ...vtOpt) *vt {
	t.Helper()
	h := open(t, res, append([]vtOpt{atSize(80, 30)}, opts...)...)
	h.toTab("Findings")
	return h
}

// grpSel is the selected body line without its pointer and indent.
func grpSel(h *vt) string {
	_, l := h.selected()
	return strings.TrimSpace(strings.TrimPrefix(l, ">"))
}

// grpSelect selects the first selectable line of the tab that holds sub.
func grpSelect(t *testing.T, h *vt, sub string) {
	t.Helper()
	h.press("home")
	for range 80 {
		if _, l := h.selected(); strings.Contains(l, sub) {
			return
		}
		h.press("down")
	}
	t.Fatalf("no selectable line holds %q:\n%s", sub, h.bodyText())
}

// grpHeadings are the body's section and group headings, without pointer or indent.
func grpHeadings(h *vt) []string { return headingsOf(h.body()) }

// grpFolded is want with every group heading folded, and the section headings as they are.
func grpFolded(want []string) []string {
	out := slices.Clone(want)
	for i, s := range out {
		if !strings.Contains(s, ".csv") {
			out[i] = "▸" + strings.TrimPrefix(s, "▾")
		}
	}
	return out
}

// grpLine is the plain and raw body line that first holds sub.
func grpLine(t *testing.T, h *vt, sub string) (string, string) {
	t.Helper()
	i := h.find(sub)
	if i < 0 {
		t.Fatalf("no body line holds %q:\n%s", sub, h.bodyText())
	}
	return h.body()[i], h.rawBody()[i]
}

// grpHeaderRow is the index of the only body line that names every one of cols, failing unless
// there is exactly one.
func grpHeaderRow(t *testing.T, h *vt, cols ...string) int {
	t.Helper()
	at := -1
	for i, l := range h.body() {
		fields := strings.Fields(l)
		if slices.ContainsFunc(cols, func(c string) bool { return !slices.Contains(fields, c) }) {
			continue
		}
		if at >= 0 {
			t.Errorf("the header row naming %q is drawn twice, at body lines %d and %d:\n%s", cols, at, i, h.bodyText())
		}
		at = i
	}
	if at < 0 {
		t.Fatalf("no header row names %q:\n%s", cols, h.bodyText())
	}
	return at
}

// grpBold reports whether any escape sequence in raw turns bold on.
func grpBold(raw string) bool {
	for _, s := range fixture.SGR.FindAllString(raw, -1) {
		ps := strings.FieldsFunc(strings.TrimSuffix(strings.TrimPrefix(s, "\x1b["), "m"), func(r rune) bool { return r == ';' || r == ':' })
		for i := 0; i < len(ps); i++ {
			switch {
			case ps[i] == "1":
				return true
			case (ps[i] == "38" || ps[i] == "48") && i+1 < len(ps) && ps[i+1] == "5":
				i += 2
			case (ps[i] == "38" || ps[i] == "48") && i+1 < len(ps) && ps[i+1] == "2":
				i += 4
			}
		}
	}
	return false
}

// B3: a file whose header lacks its grouping column is drawn ungrouped, as in spec 1, while the
// same file with the column is grouped.
func TestGroup_AFileWithoutItsGroupingColumnIsUngrouped(t *testing.T) {
	t.Parallel()
	named := results.NewCSV("resolutions.csv", dated("name", "type", "value", "source"),
		current("a.example.com", "A", "192.0.2.1", "dns"), current("b.example.com", "AAAA", "2001:db8::1", "dns"))
	h := open(t, build(tabs{"Hosts": {named}}), atSize(80, 30))
	h.toTab("Hosts")
	if h.find("▾ a.example.com  1 row") < 0 {
		t.Errorf("resolutions.csv with a name column has no group heading ▾ a.example.com  1 row:\n%s", h.bodyText())
	}

	unnamed := results.NewCSV("resolutions.csv", dated("type", "value", "source"),
		current("A", "192.0.2.1", "dns"), current("AAAA", "2001:db8::1", "dns"))
	h = open(t, build(tabs{"Hosts": {unnamed}}), atSize(80, 30))
	h.toTab("Hosts")
	if got := grpHeadings(h); !slices.Equal(got, []string{"▾ resolutions.csv  2 rows"}) {
		t.Errorf("the headings of resolutions.csv without name are %q, want only the file's", got)
	}
	header := h.body()[grpHeaderRow(t, h, "type", "value", "source", "first_seen", "last_seen")]
	if colOf(header, "type") != 6 {
		t.Errorf("the header row %q does not start at column 6", header)
	}
	screentest.MustNotHave(t, header, "+")
	// The row draws every column, so has no detail and no marker before it.
	row, _ := grpLine(t, h, "2001:db8::1")
	if colOf(row, "AAAA") != 6 || strings.ContainsAny(row, "▸▾") {
		t.Errorf("the row %q does not start at column 6 with no marker", row)
	}
}

// B4: the header row is drawn once, above the first group, without the grouping column; the
// columns line up across groups; grouped rows are at column 8 after their marker at 6, and their
// details at 10, while an ungrouped file's are at 6 after a marker at 4, and 8.
func TestGroup_TheHeaderRowIsDrawnOnceAndTheColumnsAlign(t *testing.T) {
	t.Parallel()
	owner := "Example Networks Incorporated of Somewhere" // too wide to draw whole, so in the detail
	ips := results.NewCSV("ips.csv", dated("ip", "asn", "owner"), current("192.0.2.5", "AS64500", owner))
	h := grpOpen(t, build(tabs{"Hosts": {ips}, "Findings": {grpEmail()}}))

	at := grpHeaderRow(t, h, "root", "type", "detail")
	header := h.body()[at]
	section, high := h.find("▾ risk-email.csv"), h.find("▾ high  2 rows")
	if high < 0 || section < 0 || at <= section || at >= high {
		t.Errorf("the header row is body line %d, want it between the file heading (%d) and the first group heading (%d):\n%s",
			at, section, high, h.bodyText())
	}
	screentest.MustNotHave(t, header, "severity")
	if colOf(header, "root") != 8 {
		t.Errorf("the header row %q does not start at column 8", header)
	}

	typeCol := colOf(header, "type")
	for _, c := range []struct{ root, typ, sev string }{
		{"a.example.com", "t1", "high"}, {"b.example.com", "t4", "high"},
		{"longer-root.example.com", "t2", "medium"}, {"short.example", "t3", "low"},
	} {
		row, _ := grpLine(t, h, " "+c.typ+" ")
		if colOf(row, c.root) != 8 || colOf(row, "▸") != 6 {
			t.Errorf("the %s row %q does not start at column 8 after its marker at 6", c.sev, row)
		}
		if got := colOf(row, " "+c.typ+" ") + 1; got != typeCol {
			t.Errorf("the %s row's type is at column %d, want %d as in the header row %q:\n%s", c.sev, got, typeCol, header, h.bodyText())
		}
		if fields := strings.Fields(row); slices.Contains(fields, c.sev) {
			t.Errorf("the %s row %q draws its grouping value", c.sev, row)
		}
	}

	grpSelect(t, h, " t1 ")
	h.press("enter")
	dl, _ := grpLine(t, h, "detail: d1 ")
	if colOf(dl, "detail:") != 10 {
		t.Errorf("the grouped row's detail line is %q, want detail: d1 at column 10", dl)
	}
	screentest.MustNotHave(t, h.bodyText(), "severity:") // the group heading shows it

	h.toTab("Hosts")
	row, _ := grpLine(t, h, "AS64500")
	if colOf(row, "192.0.2.5") != 6 || colOf(row, "▸") != 4 {
		t.Errorf("the ungrouped row %q does not start at column 6 after its marker at 4", row)
	}
	grpSelect(t, h, "AS64500")
	h.press("enter")
	l, _ := grpLine(t, h, "owner:")
	if colOf(l, "owner: "+owner) != 8 {
		t.Errorf("the ungrouped row's detail line is %q, want owner: %s at column 8", l, owner)
	}
}

// B4: the grouping column is not one of the columns "+N columns" counts as hidden.
func TestGroup_TheGroupingColumnIsNotCountedAsHidden(t *testing.T) {
	t.Parallel()
	var cols, high, low []string
	for i := range 8 {
		n := "c0" + strconv.Itoa(i+1)
		cols = append(cols, n)
		high = append(high, "h"+n+"-"+strings.Repeat("x", 18))
		low = append(low, "l"+n+"-"+strings.Repeat("x", 18))
	}
	header := append(append([]string{"severity"}, cols...), "current")
	wide := results.NewCSV("risk-wide.csv", header,
		append(append([]string{"high"}, high...), "true"), append(append([]string{"low"}, low...), "true"))
	h := grpOpen(t, build(tabs{"Findings": {wide}}))
	if h.find("▾ high  1 row") < 0 {
		t.Errorf("risk-wide.csv is not grouped by severity:\n%s", h.bodyText())
	}
	at := grpHeaderRow(t, h, "c01")
	row := h.body()[at]
	screentest.MustNotHave(t, row, "severity")
	drawn := 0
	for _, c := range cols {
		if slices.Contains(strings.Fields(row), c) {
			drawn++
		}
	}
	m := regexp.MustCompile(`\+(\d+) columns?\s*$`).FindStringSubmatch(row)
	if m == nil {
		t.Fatalf("the header row %q has no +N columns", row)
	}
	hidden, _ := strconv.Atoi(m[1])
	if drawn+hidden != len(cols) {
		t.Errorf("the header row %q draws %d columns and hides %d, want %d in all: the grouping column is not counted", row, drawn, hidden, len(cols))
	}
}

// D4: a group heading starts at column 4 with its marker, its value and its row count, and is
// cut to the width.
func TestGroup_HeadingFormat(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	for _, want := range []string{"▾ high  2 rows", "▾ medium  1 row", "▾ low  1 row", "▾ (no longer current)  1 row"} {
		l, _ := grpLine(t, h, want)
		if colOf(l, want) != 4 || strings.TrimRight(l, " ") != "    "+want {
			t.Errorf("the group heading is %q, want %q at column 4", l, want)
		}
	}
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".example.com"
	res := results.NewCSV("resolutions.csv", dated("name", "type", "value"), current(long, "A", "192.0.2.1"))
	h = open(t, build(tabs{"Hosts": {res}}))
	h.toTab("Hosts")
	l, _ := grpLine(t, h, "▾ aaaa")
	if colOf(l, "▾ aaaa") != 4 || layout.Measure(l) > 80 {
		t.Errorf("the long group heading is %q (%d cells), want it at column 4 and cut to 80", l, layout.Measure(l))
	}
}

// D3: the position indicator counts group headings, which can be selected.
func TestGroup_ThePositionCountsGroupHeadings(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, build(tabs{"Findings": {grpTall()}}), atSize(80, 16))
	// The file's heading, three group headings and 24 rows.
	if got := h.pos(); got != "1/28" {
		t.Errorf("position at open = %q, want 1/28", got)
	}
	h.press("down")
	if got, sel := h.pos(), grpSel(h); got != "2/28" || sel != "▾ high  8 rows" {
		t.Errorf("after down the position is %q on %q, want 2/28 on ▾ high  8 rows", got, sel)
	}
}

// B5: enter on a group heading folds the group to its heading and enter again unfolds it; groups
// are unfolded at open.
func TestGroup_EnterFoldsAndUnfoldsAGroup(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.None, palette.Color16} {
		h := grpOpen(t, grpFindings(), atDepth(d))
		if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
			t.Errorf("depth %d: the headings at open are\n%q\nwant\n%q", d, got, grpAllHeadings)
		}
		screentest.MustHave(t, h.bodyText(), " t1 ", " t2 ", " t3 ", " t4 ", "p1", "p3")
		h.press("down")
		if got := grpSel(h); got != "▾ high  2 rows" {
			t.Fatalf("depth %d: after down the selection is %q, want the high group heading", d, got)
		}
		h.press("enter")
		if got := grpSel(h); got != "▸ high  2 rows" {
			t.Errorf("depth %d: after enter the selection is %q, want ▸ high  2 rows", d, got)
		}
		body := h.bodyText()
		screentest.MustNotHave(t, body, " t1 ", " t4 ")
		screentest.MustHave(t, body, "▾ medium  1 row", " t2 ", " t3 ", "▾ risk-ports.csv", "p1")
		h.press("enter")
		if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
			t.Errorf("depth %d: after enter again the headings are\n%q\nwant\n%q", d, got, grpAllHeadings)
		}
		screentest.MustHave(t, h.bodyText(), " t1 ", " t4 ")
	}
}

// B5: folding and unfolding a section shows its groups as they were.
func TestGroup_ASectionFoldKeepsItsGroupFolds(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("down", "enter", "up")
	if got := grpSel(h); got != "▾ risk-email.csv  4 rows" {
		t.Fatalf("the selection is %q, want the file heading", got)
	}
	h.press("enter")
	screentest.MustNotHave(t, h.bodyText(), "high  2 rows", "medium  1 row", " t2 ", " t3 ")
	h.press("enter")
	want := slices.Clone(grpAllHeadings)
	want[1] = "▸ high  2 rows"
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("after the file is folded and unfolded the headings are\n%q\nwant\n%q", got, want)
	}
	body := h.bodyText()
	screentest.MustHave(t, body, " t2 ", " t3 ")
	screentest.MustNotHave(t, body, " t1 ", " t4 ")
}

// B5 and D3: a selection inside a group that folds falls back to the group heading, and one
// inside a section that folds to the section heading.
func TestGroup_TheSelectionFallsBackWhenItsGroupOrSectionFolds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		row    string
		detail bool
		key    string
		want   string
	}{
		{"row, g", " t4 ", false, "g", "▸ high  2 rows"},
		{"detail line, g", " t4 ", true, "g", "▸ high  2 rows"},
		{"row, z", " t4 ", false, "z", "▸ risk-email.csv  4 rows"},
		{"detail line, z", " t4 ", true, "z", "▸ risk-email.csv  4 rows"},
		{"second file's row, z", "p2", false, "z", "▸ risk-ports.csv  3 rows"},
		{"old row, g", "p3", false, "g", "▸ (no longer current)  1 row"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := grpOpen(t, grpFindings())
			grpSelect(t, h, c.row)
			if c.detail {
				h.press("enter", "down")
				if _, l := h.selected(); !strings.Contains(l, " detail: d4 ") {
					t.Fatalf("the selection is %q, want the row's first detail line", l)
				}
			}
			h.press(c.key)
			if got := grpSel(h); got != c.want {
				t.Errorf("after %s the selection is %q, want %q", c.key, got, c.want)
			}
		})
	}
}

// B6: z folds every section of the tab and leaves the group folds as they are.
func TestGroup_ZFoldsEverySection(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("down", "enter", "z")
	if got := grpHeadings(h); !slices.Equal(got, []string{"▸ risk-email.csv  4 rows", "▸ risk-ports.csv  3 rows"}) {
		t.Errorf("after z the headings are %q, want both files folded", got)
	}
	grpSelect(t, h, "risk-email.csv")
	h.press("enter")
	want := []string{"▾ risk-email.csv  4 rows", "▸ high  2 rows", "▾ medium  1 row", "▾ low  1 row", "▸ risk-ports.csv  3 rows"}
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("after z and unfolding the first file the headings are\n%q\nwant\n%q", got, want)
	}
}

// B6: g folds every group of the tab, and a second g unfolds them all.
func TestGroup_GFoldsEveryGroupThenUnfoldsThem(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("g")
	if got, want := grpHeadings(h), grpFolded(grpAllHeadings); !slices.Equal(got, want) {
		t.Errorf("after g the headings are\n%q\nwant\n%q", got, want)
	}
	screentest.MustNotHave(t, h.bodyText(), " t1 ", " t2 ", " t3 ", " t4 ", "p1", "p2", "p3")
	h.press("g")
	if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
		t.Errorf("after g twice the headings are\n%q\nwant\n%q", got, grpAllHeadings)
	}
	screentest.MustHave(t, h.bodyText(), " t1 ", " t2 ", " t3 ", " t4 ", "p1", "p2", "p3")
}

// B6: g folds the groups of a folded section too, and counts them when it decides whether all
// are folded. Z would unfold the groups as well (B6), so the section is unfolded with enter.
func TestGroup_GFoldsTheGroupsOfAFoldedSection(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	grpSelect(t, h, "risk-ports.csv")
	h.press("enter", "g", "enter")
	if got, want := grpHeadings(h), grpFolded(grpAllHeadings); !slices.Equal(got, want) {
		t.Errorf("after g with risk-ports.csv folded, then unfolding it, the headings are\n%q\nwant\n%q", got, want)
	}

	h = grpOpen(t, grpFindings())
	grpSelect(t, h, "risk-ports.csv")
	h.press("enter", "g", "g", "enter")
	if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
		t.Errorf("after g twice with risk-ports.csv folded, then unfolding it, the headings are\n%q\nwant\n%q", got, grpAllHeadings)
	}
}

// B6: g with one group already folded folds the rest.
func TestGroup_GWithOneGroupFoldedFoldsTheRest(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("down", "enter", "g")
	if got, want := grpHeadings(h), grpFolded(grpAllHeadings); !slices.Equal(got, want) {
		t.Errorf("after folding high and g the headings are\n%q\nwant\n%q", got, want)
	}
}

// B6: g does nothing in a tab with no groups.
func TestGroup_GDoesNothingWithoutGroups(t *testing.T) {
	t.Parallel()
	ips := results.NewCSV("ips.csv", dated("ip", "asn", "owner"), current("192.0.2.5", "AS64500", "Example"), current("192.0.2.6", "AS64500", "Example"))
	subs := results.NewTXT("subdomains.txt", "a.example.com", "b.example.com")
	h := open(t, build(tabs{"Hosts": {ips, subs}, "Findings": {grpEmail()}}), atSize(80, 30))
	h.toTab("Hosts")
	for _, sel := range []string{"ips.csv", "192.0.2.6", "subdomains.txt"} {
		grpSelect(t, h, sel)
		before := h.raw()
		h.press("g")
		if h.raw() != before {
			t.Errorf("g on %s in a tab with no groups changed the frame:\n%s\nwas\n%s", sel, h.raw(), before)
		}
	}
}

// B6: Z unfolds every section and group of the tab.
func TestGroup_ZUnfoldsEverySectionAndGroup(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("down", "enter")
	grpSelect(t, h, "risk-ports.csv")
	h.press("enter")
	h.press("Z")
	if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
		t.Errorf("after Z the headings are\n%q\nwant\n%q", got, grpAllHeadings)
	}
	screentest.MustHave(t, h.bodyText(), " t1 ", " t4 ", "p1", "p3")

	h.press("z", "g", "Z")
	if got := grpHeadings(h); !slices.Equal(got, grpAllHeadings) {
		t.Errorf("after z, g and Z the headings are\n%q\nwant\n%q", got, grpAllHeadings)
	}
}

// B6: z, g and Z leave an opened detail open. At 80 columns a row's detail is its detail
// column, which its line draws cut.
func TestGroup_TheFoldKeysLeaveDetailsOpen(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings(), atSize(80, 40))
	grpSelect(t, h, " t1 ")
	h.press("enter")
	opened := func() bool {
		at := h.find(" t1 ")
		return at >= 0 && at+1 < len(h.body()) && strings.Contains(h.body()[at+1], "detail: d1 ")
	}
	if !opened() {
		t.Errorf("the t1 row's detail is not open:\n%s", h.bodyText())
	}
	h.press("z")
	screentest.MustNotHave(t, h.bodyText(), "detail: d1 ")
	h.press("Z")
	if !opened() {
		t.Errorf("after z and Z the t1 row's detail is not open:\n%s", h.bodyText())
	}
	h.press("g")
	screentest.MustNotHave(t, h.bodyText(), "detail: d1 ")
	h.press("g")
	if !opened() {
		t.Errorf("after g and g the t1 row's detail is not open:\n%s", h.bodyText())
	}
	if n := strings.Count(h.bodyText(), "detail: "); n != 1 {
		t.Errorf("%d details are open, want only the t1 row's:\n%s", n, h.bodyText())
	}
}

// D6: the fold and heading keys do nothing in the chooser, with the key list open or on an
// empty tab.
func TestGroup_TheKeysDoNothingInTheChooserTheKeyListOrAnEmptyTab(t *testing.T) {
	t.Parallel()
	keys := []string{"z", "g", "Z", "[", "]"}
	c := choose(t, []string{"alpha", "bravo"}, map[string]results.Results{"alpha": grpFindings(), "bravo": grpFindings()})
	before := c.raw()
	for _, k := range keys {
		if quits(c.press(k)) {
			t.Errorf("%s in the chooser quit", k)
		}
	}
	if c.raw() != before {
		t.Errorf("the keys changed the chooser:\n%s\nwas\n%s", c.raw(), before)
	}

	h := grpOpen(t, grpFindings())
	h.press("down")
	viewer := h.raw()
	h.press("?")
	list := h.raw()
	for _, k := range keys {
		if quits(h.press(k)) {
			t.Errorf("%s in the key list quit", k)
		}
	}
	if h.raw() != list {
		t.Errorf("the keys changed the key list:\n%s\nwas\n%s", h.raw(), list)
	}
	h.press("esc")
	if h.raw() != viewer {
		t.Errorf("the keys pressed in the key list changed the tab behind it:\n%s\nwas\n%s", h.raw(), viewer)
	}

	h.toTab("Hosts")
	empty := h.raw()
	for _, k := range keys {
		h.press(k)
	}
	if h.raw() != empty {
		t.Errorf("the keys changed an empty tab:\n%s\nwas\n%s", h.raw(), empty)
	}
}

// B7: ] visits every section and group heading in order and stays on the last; [ comes back and
// stays on the first.
func TestGroup_BracketsVisitEveryHeading(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	if got := grpSel(h); got != grpAllHeadings[0] {
		t.Fatalf("the selection at open is %q, want %q", got, grpAllHeadings[0])
	}
	for _, want := range grpAllHeadings[1:] {
		h.press("]")
		if got := grpSel(h); got != want {
			t.Errorf("after ] the selection is %q, want %q", got, want)
		}
	}
	h.press("]")
	if got, want := grpSel(h), grpAllHeadings[len(grpAllHeadings)-1]; got != want {
		t.Errorf("] on the last heading moved the selection to %q", got)
	}
	for i := len(grpAllHeadings) - 2; i >= 0; i-- {
		h.press("[")
		if got := grpSel(h); got != grpAllHeadings[i] {
			t.Errorf("after [ the selection is %q, want %q", got, grpAllHeadings[i])
		}
	}
	h.press("[")
	if got := grpSel(h); got != grpAllHeadings[0] {
		t.Errorf("[ on the first heading moved the selection to %q", got)
	}
}

// B7: from a row or a detail line, ] and [ go to the next and previous headings.
func TestGroup_BracketsFromARowOrADetailLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		detail bool
		key    string
		want   string
	}{
		{"row ]", false, "]", "▾ medium  1 row"},
		{"row [", false, "[", "▾ high  2 rows"},
		{"detail line ]", true, "]", "▾ medium  1 row"},
		{"detail line [", true, "[", "▾ high  2 rows"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := grpOpen(t, grpFindings())
			grpSelect(t, h, " t4 ")
			if c.detail {
				h.press("enter", "down")
				if _, l := h.selected(); !strings.Contains(l, " detail: d4 ") {
					t.Fatalf("the selection is %q, want the row's detail line", l)
				}
			}
			h.press(c.key)
			if got := grpSel(h); got != c.want {
				t.Errorf("after %s the selection is %q, want %q", c.key, got, c.want)
			}
		})
	}
}

// B7: the headings of a folded section's groups are skipped.
func TestGroup_BracketsSkipAFoldedSectionsGroups(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("enter", "]")
	if got := grpSel(h); got != "▾ risk-ports.csv  3 rows" {
		t.Errorf("] from the folded risk-email.csv selected %q, want the next file's heading", got)
	}
	h.press("]")
	if got := grpSel(h); got != "▾ high  1 row" {
		t.Errorf("] from risk-ports.csv selected %q, want its high group", got)
	}
	h.press("[", "[")
	if got := grpSel(h); got != "▸ risk-email.csv  4 rows" {
		t.Errorf("[ back to the folded file selected %q", got)
	}
}

// B7 and D6: after ] or [ the heading is the body's top line, unless that would leave blank
// lines below the last line.
func TestGroup_BracketsBringTheHeadingToTheTop(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, build(tabs{"Findings": {grpTall()}}), atSize(80, 16))
	// The tab is 29 lines: the file's heading, the header row, then each group heading at lines
	// 2, 11 and 20 with eight rows. The body holds 10.
	top := func(key, heading string, at int) {
		t.Helper()
		h.press(key)
		i, l := h.selected()
		if i != at || !strings.Contains(l, heading) {
			t.Errorf("after %s the selection is %q at body line %d, want %q at line %d:\n%s", key, l, i, heading, at, h.bodyText())
		}
	}
	top("]", "▾ high  8 rows", 0)
	top("]", "▾ medium  8 rows", 0)
	top("]", "▾ low  8 rows", 1)
	if body := h.body(); !strings.Contains(body[len(body)-1], " t24 ") {
		t.Errorf("the body's last line is %q, want the last row", body[len(body)-1])
	}
	top("[", "▾ medium  8 rows", 0)
}

// B8: a severity group's heading is in its severity's colour and not bold, and differs from a
// section heading and the header row; a host group is in host blue and (no longer current) is
// faint.
func TestGroup_HeadingColours(t *testing.T) {
	t.Parallel()
	res := results.NewCSV("resolutions.csv", dated("name", "type", "value"), current("n.example.com", "A", "192.0.2.1"))
	urls := results.NewCSV("urls.csv", dated("url", "host", "status", "found_by"), current("https://u.example.com/", "u.example.com", "200", "crawl"))
	all := build(tabs{"Hosts": {res}, "Web": {urls}, "Findings": {grpEmail(), grpPorts()}})
	for _, d := range []palette.Depth{palette.Color16, palette.TrueColor} {
		h := grpOpen(t, all, atDepth(d))
		check := func(heading, value, role string) string {
			t.Helper()
			_, raw := grpLine(t, h, heading)
			want := roleStart(d, palette.Viewer, role)
			if want == "" {
				t.Fatalf("the palette has no %s role", role)
			}
			if got := stylesAt(raw, value); !slices.Contains(got, want) {
				t.Errorf("depth %d: %q in its group heading is drawn %q, want %q (%s)", d, value, got, want, role)
			}
			if grpBold(raw) {
				t.Errorf("depth %d: the group heading %q is bold: %q", d, heading, raw)
			}
			return want
		}
		for _, v := range []string{"high", "medium", "low"} {
			check("▾ "+v+"  ", v, "severity-"+v)
		}
		low := check("▾ low  1 row", "low", "severity-low")
		check("▾ (no longer current)", "(no longer current)", "faint")
		_, section := grpLine(t, h, "▾ risk-email.csv")
		header := h.rawBody()[grpHeaderRow(t, h, "root", "type", "detail")]
		if got := stylesAt(section, "risk-email.csv"); slices.Contains(got, low) {
			t.Errorf("depth %d: the low group heading's %q is also the file heading's %q", d, low, got)
		}
		if got := stylesAt(header, "root"); slices.Contains(got, low) {
			t.Errorf("depth %d: the low group heading's %q is also the header row's %q", d, low, got)
		}
		h.toTab("Hosts")
		check("▾ n.example.com", "n.example.com", "host")
		h.toTab("Web")
		check("▾ u.example.com", "u.example.com", "host")
	}
}

// B8 and D5: without colour a grouped tab writes no escape sequence; a group heading is at column
// 4 with its marker and rows are at column 6.
func TestGroup_WithoutColour(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings(), atDepth(palette.None))
	l, _ := grpLine(t, h, "high  2 rows")
	if colOf(l, "▾ high") != 4 {
		t.Errorf("the group heading %q does not start at column 4 with its marker", l)
	}
	row, _ := grpLine(t, h, " t1 ")
	if colOf(row, "a.example.com") != 8 || colOf(row, "▸") != 6 {
		t.Errorf("the row %q does not start at column 8 after its marker at 6", row)
	}
	h.press("down", "enter", "]", "g", "z", "Z", "down", "down", "enter", "[")
	all := strings.Join(h.frames, "\n")
	if loc := fixture.SGR.FindStringIndex(all); loc != nil {
		t.Errorf("a grouped frame without colour holds %q", all[loc[0]:loc[1]])
	}
	screentest.MustHave(t, all, "▾ high", "▸ high")
}

// B9 and D7: the key list names [/], z, g and Z, and enter on a group heading.
func TestGroup_TheKeyListNamesTheGroupKeys(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings(), atSize(80, 34)) // tall enough for the whole key list
	h.press("?")
	var lines []string
	for _, l := range h.body() {
		lines = append(lines, strings.TrimSpace(l))
		if strings.Contains(l, "…") {
			t.Errorf("the key list line %q is cut at 80 columns", l)
		}
	}
	find := func(re string) int {
		t.Helper()
		r := regexp.MustCompile(re)
		i := slices.IndexFunc(lines, r.MatchString)
		if i < 0 {
			t.Errorf("no key list line matches %s:\n%s", re, strings.Join(lines, "\n"))
		}
		return i
	}
	move, tabsAt, fold, other := find(`^Move$`), find(`^Tabs$`), find(`^Fold and details$`), find(`^Other$`)
	brackets := find(`^\[/\] +Go to the previous or next heading$`)
	enter := find(`^enter +On a file or group heading: fold or unfold it$`)
	z := find(`^z +Fold every file of the tab$`)
	g := find(`^g +Fold every group, or unfold all when all are folded$`)
	bigZ := find(`^Z +Unfold every file and group of the tab$`)
	if brackets <= move || brackets >= tabsAt {
		t.Errorf("[/] is at key list line %d, want it under Move (%d–%d)", brackets, move, tabsAt)
	}
	for name, i := range map[string]int{"enter": enter, "z": z, "g": g, "Z": bigZ} {
		if i <= fold || i >= other {
			t.Errorf("%s is at key list line %d, want it under Fold and details (%d–%d)", name, i, fold, other)
		}
	}
}

// B9 and D7: footer line 2 on a section or group heading gives the fold and heading keys, g only
// in a tab with groups, within 80 cells.
func TestGroup_TheFooterOnAHeading(t *testing.T) {
	t.Parallel()
	ips := results.NewCSV("ips.csv", dated("ip", "asn", "owner"), current("192.0.2.5", "AS64500", "Example"))
	h := grpOpen(t, build(tabs{"Hosts": {ips}, "Findings": {grpEmail(), grpPorts()}}))
	const (
		fold   = "enter Fold  [/] Heading  z Fold files  g Fold groups  Z Unfold all  y Copy"
		unfold = "enter Unfold  [/] Heading  z Fold files  g Fold groups  Z Unfold all  y Copy"
	)
	for _, step := range []struct {
		keys []string
		want string
	}{
		{nil, fold},                 // the file heading
		{[]string{"down"}, fold},    // the high group heading
		{[]string{"enter"}, unfold}, // folded
		{[]string{"g"}, "enter Unfold  [/] Heading  z Fold files  g Unfold groups  Z Unfold all  y Copy"},
		{[]string{"up"}, "enter Fold  [/] Heading  z Fold files  g Unfold groups  Z Unfold all  y Copy"},
		{[]string{"g", "down", "down"}, "enter Details  y Copy  + Note"},  // a row
		{[]string{"enter", "down"}, "enter Hide details  y Copy  + Note"}, // a detail line
	} {
		h.press(step.keys...)
		_, l2 := h.footer()
		if got := strings.TrimSpace(l2); got != step.want {
			t.Errorf("after %v footer line 2 = %q, want %q", step.keys, got, step.want)
		}
		if w := layout.Measure(l2); w > 80 {
			t.Errorf("after %v footer line 2 is %d cells", step.keys, w)
		}
	}
	h.toTab("Hosts")
	_, l2 := h.footer()
	if got := strings.TrimSpace(l2); got != "enter Fold  [/] Heading  z Fold files  Z Unfold all  y Copy  + Note" {
		t.Errorf("footer line 2 on a heading in a tab with no groups = %q, want it without g", got)
	}
}

// D3: section and group folds survive the tab being laid out again for a new width.
func TestGroup_FoldsSurviveAResize(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	h.press("down", "enter")
	grpSelect(t, h, "risk-ports.csv")
	h.press("enter")
	want := []string{"▾ risk-email.csv  4 rows", "▸ high  2 rows", "▾ medium  1 row", "▾ low  1 row", "▸ risk-ports.csv  3 rows"}
	h.resize(120, 30)
	h.resize(80, 30)
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("after a resize the headings are\n%q\nwant\n%q", got, want)
	}
	if got := grpSel(h); got != "▸ risk-ports.csv  3 rows" {
		t.Errorf("after a resize the selection is %q, want the folded file heading", got)
	}
}

// D3: an identity of a group heading that is not shown falls back to its section heading, never
// to another group's row 0, whatever row the identity holds.
func TestGroup_AHiddenGroupHeadingFallsBackToTheSectionHeading(t *testing.T) {
	t.Parallel()
	// The file holds a low row, then a high row: the high group comes first and holds row 1, and
	// the low group holds row 0. The identity names a third group that is not there.
	sec := results.NewCSV("risk-email.csv", grpEmailCols, current("low", "l.example.com", "t1", "d1"), current("high", "h.example.com", "t2", "d2"))
	sec.Grouped, sec.GroupBy = true, 0
	sec.Groups = []results.Group{
		{Kind: results.GroupValue, Value: results.Cells([]string{"high"})[0], Rows: []int{1}},
		{Kind: results.GroupValue, Value: results.Cells([]string{"low"})[0], Rows: []int{0}},
	}
	for _, row := range []int{-1, 0} {
		tv := newTabView(results.Tab{Name: "Findings", Sections: []results.Section{sec}}, true, narrowing{})
		tv.id = ident{kind: kindGroup, section: 0, group: 2, row: row}
		tv.rebuild(80)
		r, ok := tv.selected()
		if !ok || r.kind != kindHeading || r.section != 0 {
			t.Errorf("with row %d the hidden group heading falls back to %+v (selected %v), want the section heading", row, r, ok)
		}
	}
}

// D5: a group heading's row count is faint.
func TestGroup_TheRowCountIsFaint(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.Color16, palette.TrueColor} {
		h := grpOpen(t, grpFindings(), atDepth(d))
		_, raw := grpLine(t, h, "▾ high  2 rows")
		if got, want := stylesAt(raw, "2 rows"), roleStart(d, palette.Viewer, "faint"); !slices.Contains(got, want) {
			t.Errorf("depth %d: the group heading's count is drawn %q, want %q (faint)", d, got, want)
		}
	}
}
