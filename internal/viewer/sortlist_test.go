package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The sort list's footer.
const slFooter = "↑/↓ Move  enter Sort  esc Close"

// slCandidates is candidates.csv, a file that is not grouped, whose evidence counts sort one way
// as numbers (9, 10, 100: a, b, c) and another as text (10, 100, 9: b, c, a). Its file order is
// b, a, c.
func slCandidates() results.Section {
	return results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "b.example.com", "crt", "10", "low"),
		current("hostname", "a.example.com", "crt", "9", "high"),
		current("hostname", "c.example.com", "crt", "100", "medium"))
}

// slExcluded is excluded.csv, whose file order is m, z, k.
func slExcluded() results.Section {
	return results.NewCSV("excluded.csv", dated("value", "reason"),
		current("m.example.net", "out of scope"),
		current("z.example.net", "out of scope"),
		current("k.example.net", "out of scope"))
}

// slSubdomains is subdomains.txt, whose file order is b, a, c.
func slSubdomains() results.Section {
	return results.NewTXT("subdomains.txt", "b.example.com", "a.example.com", "c.example.com")
}

// slOpen opens res tall enough for a whole sort list, on tab.
func slOpen(t *testing.T, res results.Results, tab string) *vt {
	t.Helper()
	h := open(t, res, atSize(80, 30))
	h.toTab(tab)
	return h
}

// slEntry is a sort list line as its entry: without the pointer, the blanks and the ↑ or ↓ mark.
func slEntry(l string) string { return strings.Trim(l, " >↑↓") }

// slList is the open sort list's body lines after the title "Sort <file> by", without the blank
// ones; it fails the test when the body has no such title.
func slList(t *testing.T, h *vt, file string) []string {
	t.Helper()
	body := h.body()
	title := "Sort " + file + " by"
	at := slices.IndexFunc(body, func(l string) bool { return slEntry(l) == title })
	if at < 0 {
		t.Fatalf("no sort list titled %q:\n%s", title, strings.Join(body, "\n"))
	}
	var out []string
	for _, l := range body[at+1:] {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// slEntries are the open sort list's entries, in order.
func slEntries(t *testing.T, h *vt, file string) []string {
	t.Helper()
	var out []string
	for _, l := range slList(t, h, file) {
		out = append(out, slEntry(l))
	}
	return out
}

// slChoose opens the sort list of the selection's file, moves to entry and chooses it.
func slChoose(t *testing.T, h *vt, file, entry string) {
	t.Helper()
	h.press("s")
	entries := slEntries(t, h, file)
	i := slices.Index(entries, entry)
	if i < 0 {
		t.Fatalf("the sort list of %s has no entry %q: %q", file, entry, entries)
	}
	h.repeat("up", len(entries))
	h.repeat("down", i)
	h.press("enter")
}

// slHeading is file's section heading from column 2 on, as drawn.
func slHeading(h *vt, file string) string {
	return strings.TrimRight(from(headingLine(h, file), 2), " ")
}

// slInOrder checks that the body lines holding vals come one below another, in that order.
func slInOrder(t *testing.T, h *vt, what string, vals ...string) {
	t.Helper()
	last := -1
	for i, v := range vals {
		at := h.find(v)
		if at < 0 {
			t.Errorf("%s: no body line holds %q:\n%s", what, v, h.bodyText())
			return
		}
		if at <= last {
			t.Errorf("%s: %q is not below %q, want the order %q:\n%s", what, v, vals[i-1], vals, h.bodyText())
			return
		}
		last = at
	}
}

// slMarked are the lines of the open sort list that hold ↑ or ↓.
func slMarked(t *testing.T, h *vt, file string) []string {
	t.Helper()
	var out []string
	for _, l := range slList(t, h, file) {
		if strings.ContainsAny(l, "↑↓") {
			out = append(out, l)
		}
	}
	return out
}

// s lists file order, then every column of the file in file order, drawn or not (current,
// first_seen and last_seen included), in place of the body, with its own footer.
func TestSortList_ListsFileOrderThenEveryColumn(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	h.press("s")
	want := []string{"file order", "type", "value", "sources", "evidence_count", "confidence", "current", "first_seen", "last_seen"}
	if got := slEntries(t, h, "candidates.csv"); !slices.Equal(got, want) {
		t.Errorf("the sort list's entries are\n%q\nwant\n%q", got, want)
	}
	screentest.MustNotHave(t, h.bodyText(), "a.example.com", "b.example.com", "▾ candidates.csv")
	if l1, _ := h.footer(); strings.TrimSpace(l1) != slFooter {
		t.Errorf("footer line 1 with the sort list open = %q, want %q", strings.TrimSpace(l1), slFooter)
	}
}

// A TXT file's list offers file order and its values ascending or descending, and no column.
func TestSortList_ATextFileListsItsDirections(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Hosts": {slSubdomains()}}), "Hosts")
	h.press("s")
	want := []string{"file order", "ascending", "descending"}
	if got := slEntries(t, h, "subdomains.txt"); !slices.Equal(got, want) {
		t.Errorf("the sort list's entries are %q, want %q", got, want)
	}
}

// The list is of the file the selection is in: a row's file, not the first of the tab.
func TestSortList_IsOfTheSelectionsFile(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates(), slExcluded()}}), "Scope")
	grpSelect(t, h, "z.example.net")
	h.press("s")
	want := []string{"file order", "value", "reason", "current", "first_seen", "last_seen"}
	if got := slEntries(t, h, "excluded.csv"); !slices.Equal(got, want) {
		t.Errorf("the sort list's entries are %q, want %q", got, want)
	}
}

// Choosing a column sorts ascending and names it in the heading; choosing it again sorts
// descending, and a third time ascending again. evidence_count sorts as numbers.
func TestSortList_ChoosingAColumnAgainReversesIt(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	slInOrder(t, h, "at open", "b.example.com", "a.example.com", "c.example.com")
	for _, step := range []struct {
		heading string
		order   []string
	}{
		{"▾ candidates.csv  3 rows  sorted by evidence_count ↑", []string{"a.example.com", "b.example.com", "c.example.com"}},
		{"▾ candidates.csv  3 rows  sorted by evidence_count ↓", []string{"c.example.com", "b.example.com", "a.example.com"}},
		{"▾ candidates.csv  3 rows  sorted by evidence_count ↑", []string{"a.example.com", "b.example.com", "c.example.com"}},
	} {
		slChoose(t, h, "candidates.csv", "evidence_count")
		if got := slHeading(h, "candidates.csv"); got != step.heading {
			t.Errorf("heading = %q, want %q", got, step.heading)
		}
		slInOrder(t, h, step.heading, step.order...)
	}
	// Another column sorts ascending, whatever the direction of the last.
	slChoose(t, h, "candidates.csv", "evidence_count")
	slChoose(t, h, "candidates.csv", "confidence")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows  sorted by confidence ↑"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "by confidence", "a.example.com", "c.example.com", "b.example.com")
}

// file order puts the rows back in the order the file has, and the heading names no sort.
func TestSortList_FileOrderRestoresTheFilesOrder(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	before := h.raw()
	slChoose(t, h, "candidates.csv", "value")
	slChoose(t, h, "candidates.csv", "value")
	slInOrder(t, h, "by value descending", "c.example.com", "b.example.com", "a.example.com")
	slChoose(t, h, "candidates.csv", "file order")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "in file order", "b.example.com", "a.example.com", "c.example.com")
	if h.raw() != before {
		t.Errorf("file order does not give the frame at open:\n%s\nwas\n%s", h.raw(), before)
	}
}

// The list opens on the file's current sort, marked with its direction, so that enter at once
// reverses it; with no sort it opens on file order, unmarked, and enter changes nothing.
func TestSortList_OpensOnTheCurrentSort(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	before := h.raw()
	h.press("s")
	if got := slMarked(t, h, "candidates.csv"); len(got) != 0 {
		t.Errorf("with no sort the list marks %q", got)
	}
	h.press("enter")
	if h.raw() != before {
		t.Errorf("enter on a list opened with no sort changed the frame:\n%s\nwas\n%s", h.raw(), before)
	}

	slChoose(t, h, "candidates.csv", "evidence_count")
	slChoose(t, h, "candidates.csv", "evidence_count")
	h.press("s")
	marked := slMarked(t, h, "candidates.csv")
	if len(marked) != 1 || slEntry(marked[0]) != "evidence_count" || !strings.Contains(marked[0], "↓") {
		t.Errorf("sorted by evidence_count descending, the list marks %q, want evidence_count with ↓ alone", marked)
	}
	h.press("enter")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows  sorted by evidence_count ↑"; got != want {
		t.Errorf("enter at once on the list gives the heading %q, want %q", got, want)
	}
	h.press("s")
	marked = slMarked(t, h, "candidates.csv")
	if len(marked) != 1 || slEntry(marked[0]) != "evidence_count" || !strings.Contains(marked[0], "↑") {
		t.Errorf("sorted by evidence_count ascending, the list marks %q, want evidence_count with ↑ alone", marked)
	}
}

// A TXT file sorts by its values in either direction, and the heading says which.
func TestSortList_ATextFileSortsBothWays(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Hosts": {slSubdomains()}}), "Hosts")
	for _, step := range []struct {
		entry, heading string
		order          []string
	}{
		{"ascending", "▾ subdomains.txt  3 lines  sorted ↑", []string{"a.example.com", "b.example.com", "c.example.com"}},
		{"descending", "▾ subdomains.txt  3 lines  sorted ↓", []string{"c.example.com", "b.example.com", "a.example.com"}},
		{"file order", "▾ subdomains.txt  3 lines", []string{"b.example.com", "a.example.com", "c.example.com"}},
	} {
		slChoose(t, h, "subdomains.txt", step.entry)
		if got := slHeading(h, "subdomains.txt"); got != step.heading {
			t.Errorf("after %s the heading is %q, want %q", step.entry, got, step.heading)
		}
		slInOrder(t, h, step.entry, step.order...)
	}
}

// In a grouped file the rows are sorted within their groups, and the groups keep their order.
func TestSortList_AGroupedFileSortsWithinItsGroups(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, grpFindings())
	slChoose(t, h, "risk-email.csv", "root")
	slChoose(t, h, "risk-email.csv", "root")
	want := slices.Clone(grpAllHeadings)
	want[0] = "▾ risk-email.csv  4 rows  sorted by root ↓"
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Errorf("the headings sorted by root descending are\n%q\nwant\n%q", got, want)
	}
	// high holds a.example.com (t1) then b.example.com (t4) in the file.
	slInOrder(t, h, "the high group by root descending", "b.example.com", "a.example.com", "▾ medium", "longer-root.example.com", "▾ low", "short.example")
}

// Each file keeps its own sort: sorting one leaves the other's as it was.
func TestSortList_TwoFilesKeepTheirOwnSorts(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates(), slExcluded()}}), "Scope")
	slChoose(t, h, "candidates.csv", "evidence_count")
	grpSelect(t, h, "z.example.net")
	slChoose(t, h, "excluded.csv", "value")
	slChoose(t, h, "excluded.csv", "value")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows  sorted by evidence_count ↑"; got != want {
		t.Errorf("candidates.csv heading = %q, want %q", got, want)
	}
	if got, want := slHeading(h, "excluded.csv"), "▾ excluded.csv  3 rows  sorted by value ↓"; got != want {
		t.Errorf("excluded.csv heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "both sorted", "a.example.com", "b.example.com", "c.example.com", "z.example.net", "m.example.net", "k.example.net")
	grpSelect(t, h, "a.example.com")
	h.press("s")
	marked := slMarked(t, h, "candidates.csv")
	if len(marked) != 1 || slEntry(marked[0]) != "evidence_count" || !strings.Contains(marked[0], "↑") {
		t.Errorf("candidates.csv's list marks %q, want evidence_count with ↑ alone", marked)
	}
}

// esc closes the list and leaves the sort, and the frame, as they were, after moving in it.
func TestSortList_EscLeavesTheSortUnchanged(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	before := h.raw()
	h.press("s", "down", "down", "esc")
	if h.raw() != before {
		t.Errorf("esc from a list opened with no sort changed the frame:\n%s\nwas\n%s", h.raw(), before)
	}
	slChoose(t, h, "candidates.csv", "evidence_count")
	sorted := h.raw()
	h.press("s", "up", "esc")
	if h.raw() != sorted {
		t.Errorf("esc from the list changed the frame:\n%s\nwas\n%s", h.raw(), sorted)
	}
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows  sorted by evidence_count ↑"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
}

// With the list open, keys other than movement, enter, esc, q and ctrl+c do nothing, there or
// behind it.
func TestSortList_OtherKeysAreIgnored(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	before := h.raw()
	h.press("s")
	list := h.raw()
	for _, k := range []string{"z", "Z", "right", "tab", "?", "/", "c", "r", "]"} {
		if cmd := h.press(k); cmd != nil {
			t.Errorf("%s with the sort list open returned a command", k)
		}
		if h.raw() != list {
			t.Errorf("%s with the sort list open changed the frame:\n%s\nwas\n%s", k, h.raw(), list)
		}
	}
	h.press("esc")
	if h.raw() != before {
		t.Errorf("after the ignored keys and esc the frame is\n%s\nwas\n%s", h.raw(), before)
	}
	if got := h.readDirs(); len(got) != 1 {
		t.Errorf("the directory was read %d times, want once", len(got))
	}
}

// s does nothing on a tab with no files, where nothing is selected; the same key opens the
// list on a file.
func TestSortList_SDoesNothingOnAnEmptyTab(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Hosts")
	if i, _ := h.selected(); i >= 0 {
		t.Fatalf("an empty tab has a selection at %d", i)
	}
	before := h.raw()
	if cmd := h.press("s"); cmd != nil || h.raw() != before {
		t.Errorf("s on an empty tab changed the frame:\n%s\nwas\n%s", h.raw(), before)
	}
	h.toTab("Scope")
	h.press("s")
	slList(t, h, "candidates.csv")
}

// s does nothing while the first read is under way, when no tab has a selection.
func TestSortList_SDoesNothingBeforeTheFirstRead(t *testing.T) {
	t.Parallel()
	h := opening(t)
	before := h.raw()
	if cmd := h.press("s"); cmd != nil || h.raw() != before {
		t.Errorf("s before the first read changed the frame:\n%s\nwas\n%s", h.raw(), before)
	}
}

// s does nothing on a problem section, nor on a CSV with no header; on the next file it opens.
func TestSortList_SDoesNothingOnAProblemOrAHeaderlessFile(t *testing.T) {
	t.Parallel()
	bad := results.Section{File: "bad.csv", Format: results.CSV, Problem: "cannot parse: record on line 2: wrong number of fields"}
	extra := results.NewCSV("extra.csv", []string{"name", "note"}, []string{"one", "x"})
	for _, c := range []struct {
		name string
		res  results.Results
		tab  string
	}{
		{"a problem section", build(tabs{"Scope": {bad, slCandidates()}}), "Scope"},
		{"a CSV with no header", build(tabs{"Other": {results.NewCSV("notes.csv", nil), extra}}), "Other"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := slOpen(t, c.res, c.tab)
			before := h.raw()
			if cmd := h.press("s"); cmd != nil || h.raw() != before {
				t.Errorf("s on %s changed the frame:\n%s\nwas\n%s", c.name, h.raw(), before)
			}
			h.press("down")
			h.press("s")
			next := c.res.Tabs[slices.IndexFunc(c.res.Tabs, func(tb results.Tab) bool { return tb.Name == c.tab })].Sections[1].File
			slList(t, h, next)
		})
	}
}

// In the chooser s and r do nothing: no list, no read.
func TestSortList_SAndRDoNothingInTheChooser(t *testing.T) {
	t.Parallel()
	h := choose(t, []string{"alpha", "bravo"}, byNameOf("alpha", "bravo"))
	before := h.raw()
	for _, k := range []string{"s", "r"} {
		if cmd := h.press(k); cmd != nil || h.raw() != before {
			t.Errorf("%s in the chooser changed the frame or returned a command:\n%s\nwas\n%s", k, h.raw(), before)
		}
	}
	if got := h.readDirs(); len(got) != 0 {
		t.Errorf("the chooser read %q", got)
	}
}

// A sort's order is worked out once and kept: typing a filter arranges the rows again from the
// order the tab kept, without parsing and sorting the column again. The kept order is reversed
// here, so a sort that went on working it out would put the evidence counts in number order.
func TestSortList_AFilterKeepsTheSortsOrder(t *testing.T) {
	t.Parallel()
	h := slOpen(t, build(tabs{"Scope": {slCandidates()}}), "Scope")
	slChoose(t, h, "candidates.csv", "evidence_count")
	slInOrder(t, h, "by evidence_count as numbers", "a.example.com", "b.example.com", "c.example.com")

	tv := h.m.cur()
	k := orderKey{section: 0, by: results.ColumnIndex(tv.sections[0].Header, "evidence_count")}
	order, ok := tv.orders[k]
	if !ok || len(order) != 1 {
		t.Fatalf("the kept order of evidence_count is %v, want one list", order)
	}
	slices.Reverse(order[0])
	h.press("/", "e")
	slInOrder(t, h, "under a filter, in the kept order", "c.example.com", "b.example.com", "a.example.com")
}

// A column whose name is empty sorts like any other, rather than leaving its file in file order.
func TestSortList_AColumnWithNoNameSorts(t *testing.T) {
	t.Parallel()
	sec := results.NewCSV("mine.csv", []string{"id", ""}, []string{"1", "b"}, []string{"2", "a"})
	tv := newTabView(results.Tab{Name: "Other", Sections: []results.Section{sec}}, true,
		narrowing{sorts: map[string]sortBy{"mine.csv": {col: ""}}})
	if !tv.sorted[0].on {
		t.Error("a sort by the column with no name is not shown as on")
	}
	if got := tv.arranged[0].Groups[0]; !slices.Equal(got, []int{1, 0}) {
		t.Errorf("sorted by the column with no name, the rows are %v, want [1 0]", got)
	}
}
