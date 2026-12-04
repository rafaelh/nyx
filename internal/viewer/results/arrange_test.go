package results

import (
	"fmt"
	"slices"
	"testing"
)

// cellsOf makes a row of cells from their texts.
func cellsOf(texts []string) []Cell {
	out := make([]Cell, 0, len(texts))
	for _, s := range texts {
		out = append(out, cell(s))
	}
	return out
}

// csvSec is the CSV section of file with header and rows, grouped and indexed as Read leaves it.
func csvSec(file string, header []string, rows ...[]string) Section {
	s := Section{File: file, Format: CSV, Header: cellsOf(header)}
	for _, r := range rows {
		s.Rows = append(s.Rows, cellsOf(r))
	}
	return Prepare(s)
}

// txtSec is the TXT section of file with lines, as Read leaves it.
func txtSec(file string, lines ...string) Section {
	s := Section{File: file, Format: TXT}
	for _, l := range lines {
		s.Rows = append(s.Rows, []Cell{cell(l)})
	}
	return Prepare(s)
}

// columnSec is an ungrouped section of other.csv with a single column, name, a row for each value.
func columnSec(name string, values ...string) Section {
	rows := make([][]string, 0, len(values))
	for _, v := range values {
		rows = append(rows, []string{v})
	}
	return csvSec("other.csv", []string{name}, rows...)
}

// arrange calls Arrange, failing the test (not the whole run) when it panics.
func arrange(t *testing.T, sec Section, query string, currentOnly bool, by int, desc bool) (a Arranged) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Arrange(%s, %q, currentOnly %v, by %d, desc %v) panicked: %v", sec.File, query, currentOnly, by, desc, r)
		}
	}()
	return Arrange(sec, Order(sec, by, desc), query, currentOnly)
}

// kindOf calls KindOf, failing the test when it panics.
func kindOf(t *testing.T, sec Section, col int) (k SortKind) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("KindOf(%s, %d) panicked: %v", sec.File, col, r)
		}
	}()
	return KindOf(sec, col)
}

// isOld calls IsOld, failing the test when it panics.
func isOld(t *testing.T, sec Section, row []Cell) (old bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("IsOld(%s, %q) panicked: %v", sec.File, texts(row), r)
		}
	}()
	return IsOld(sec, row)
}

// checkArranged checks that a holds want, one list of row indexes for each group, and that Shown
// is how many rows they hold.
func checkArranged(t *testing.T, what string, a Arranged, want ...[]int) {
	t.Helper()
	if len(a.Groups) != len(want) || !slices.EqualFunc(a.Groups, want, slices.Equal) {
		t.Errorf("%s: Groups = %v, want %v", what, a.Groups, want)
	}
	n := 0
	for _, g := range want {
		n += len(g)
	}
	if a.Shown != n {
		t.Errorf("%s: Shown = %d, want %d", what, a.Shown, n)
	}
}

// shownValues is the text of column col of each shown row, in display order across the groups.
func shownValues(sec Section, a Arranged, col int) []string {
	var out []string
	for _, g := range a.Groups {
		for _, i := range g {
			if i < 0 || i >= len(sec.Rows) {
				out = append(out, fmt.Sprintf("<row %d out of range>", i))
				continue
			}
			out = append(out, CellAt(sec.Rows[i], col).Text)
		}
	}
	return out
}

// snapshot is a copy of sec's rows and groups, to check that arranging changes neither.
type snapshot struct {
	rows   [][]string
	groups [][]int
}

func snapshotOf(sec Section) snapshot {
	s := snapshot{rows: rowTexts(sec.Rows)}
	for _, g := range sec.Groups {
		s.groups = append(s.groups, slices.Clone(g.Rows))
	}
	return s
}

// checkUnchanged fails when sec's rows or groups differ from before.
func checkUnchanged(t *testing.T, sec Section, before snapshot) {
	t.Helper()
	after := snapshotOf(sec)
	if !slices.EqualFunc(after.rows, before.rows, slices.Equal) {
		t.Errorf("%s: Arrange reordered the section's rows: %q, want %q", sec.File, after.rows, before.rows)
	}
	if !slices.EqualFunc(after.groups, before.groups, slices.Equal) {
		t.Errorf("%s: Arrange reordered the section's groups: %v, want %v", sec.File, after.groups, before.groups)
	}
}

func TestIsOld_OnlyACurrentCellOfFalseOutsideChangesCSVIsOld(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		file   string
		header []string
		row    []string
		want   bool
	}{
		{"false", "scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"}, []string{"hostname", "a.example.com", "false", "2026-10-01", "2026-10-02"}, true},
		{"true", "scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"}, []string{"hostname", "a.example.com", "true", "2026-10-01", "2026-11-01"}, false},
		{"empty", "scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"}, []string{"hostname", "a.example.com", "", "2026-10-01", "2026-11-01"}, false},
		{"another value", "other.csv", []string{"value", "current"}, []string{"x", "no"}, false},
		{"another case", "other.csv", []string{"value", "current"}, []string{"x", "FALSE"}, false},
		{"current found by name", "other.csv", []string{"current", "value"}, []string{"false", "x"}, true},
		{"changes.csv", "changes.csv", []string{"change", "kind", "key", "scope", "severity", "current", "first_seen", "last_seen"}, []string{"gone", "hostname", "a.example.com", "in", "", "false", "2026-10-01", "2026-10-02"}, false},
		{"no current column", "other.csv", []string{"value", "state"}, []string{"false", "false"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sec := csvSec(c.file, c.header, c.row)
			if got := isOld(t, sec, sec.Rows[0]); got != c.want {
				t.Errorf("IsOld(%s, %q) under %q = %v, want %v", c.file, c.row, c.header, got, c.want)
			}
		})
	}
}

func TestKindOf_DecidesAColumnsSortOverAllItsRows(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		column string
		values []string
		want   SortKind
	}{
		{"integers", "port", []string{"9", "10", "443"}, SortNumber},
		{"decimals and negatives", "score", []string{"-1", "2.5", "-0.75", "10"}, SortNumber},
		{"numbers with empty cells", "status", []string{"200", "", "404"}, SortNumber},
		{"numbers and one word", "status", []string{"200", "404", "n/a"}, SortText},
		{"an exponent", "n", []string{"2", "1e3"}, SortText},
		{"a plus sign", "n", []string{"2", "+1"}, SortText},
		{"a trailing point", "n", []string{"2", "1."}, SortText},
		{"a leading point", "n", []string{"2", ".5"}, SortText},
		{"a thousands separator", "n", []string{"2", "1,000"}, SortText},
		{"infinity", "n", []string{"2", "Inf"}, SortText},
		{"hexadecimal", "n", []string{"2", "0x10"}, SortText},
		{"dates", "seen", []string{"2026-11-01", "2025-12-31", ""}, SortDate},
		{"RFC 3339 times", "seen", []string{"2026-10-01T10:00:00+09:00", "2026-10-01T02:00:00Z"}, SortDate},
		{"dates and RFC 3339 times", "seen", []string{"2026-10-02", "2026-10-01T23:00:00Z"}, SortDate},
		{"dates and one word", "seen", []string{"2026-10-02", "soon"}, SortText},
		{"an impossible date", "seen", []string{"2026-10-02", "2026-13-01"}, SortText},
		{"dates and numbers", "seen", []string{"2026-10-02", "7"}, SortText},
		{"IPv4 addresses", "ip", []string{"10.0.0.10", "10.0.0.9", "", "192.0.2.1"}, SortAddress},
		{"IPv4 and IPv6 addresses", "ip", []string{"192.0.2.1", "2001:db8::1", "1::"}, SortAddress},
		{"an address with a zone", "ip", []string{"192.0.2.1", "fe80::1%eth0"}, SortAddress},
		{"netblocks", "netblock", []string{"192.0.2.0/24", "10.0.0.0/8"}, SortText},
		{"addresses and a netblock", "ip", []string{"192.0.2.1", "10.0.0.0/8"}, SortText},
		{"addresses and a hostname", "value", []string{"192.0.2.1", "www.example.com"}, SortText},
		{"addresses and numbers", "value", []string{"192.0.2.1", "7"}, SortText},
		{"severity", "severity", []string{"low", "high", "medium", "info"}, SortLevel},
		{"confidence", "confidence", []string{"high", "low"}, SortLevel},
		{"severity of numbers", "severity", []string{"1", "2"}, SortLevel},
		{"text", "value", []string{"banana", "Apple", "cherry"}, SortText},
		{"only empty cells", "value", []string{"", ""}, SortNone},
		{"no rows", "value", nil, SortNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := kindOf(t, columnSec(c.column, c.values...), 0); got != c.want {
				t.Errorf("KindOf(column %q of %q) = %d, want %d", c.column, c.values, got, c.want)
			}
		})
	}
}

// A level column is one named severity or confidence in any file, not only a risk file.
func TestKindOf_SeverityAndConfidenceAreLevelsInAnyFile(t *testing.T) {
	t.Parallel()
	changes := csvSec("changes.csv", []string{"change", "kind", "key", "scope", "severity", "current", "first_seen", "last_seen"},
		[]string{"new", "finding", "takeover:a.example.com", "in", "high", "true", "2026-10-01", "2026-11-01"},
		[]string{"gone", "hostname", "b.example.com", "in", "", "true", "2026-10-01", "2026-11-01"})
	if got := kindOf(t, changes, 4); got != SortLevel {
		t.Errorf("KindOf(changes.csv, severity) = %d, want SortLevel (%d)", got, SortLevel)
	}
	other := csvSec("notes.csv", []string{"value", "confidence"}, []string{"a", "medium"}, []string{"b", "low"})
	if got := kindOf(t, other, 1); got != SortLevel {
		t.Errorf("KindOf(notes.csv, confidence) = %d, want SortLevel (%d)", got, SortLevel)
	}
	if got := kindOf(t, other, 0); got != SortText {
		t.Errorf("KindOf(notes.csv, value) = %d, want SortText (%d)", got, SortText)
	}
}

// Each kind sorts ascending and descending, with empty cells last both ways.
func TestArrange_SortsEachKindBothWays(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		column    string
		values    []string
		asc, desc []string
	}{
		{
			"numbers", "port",
			[]string{"10", "9", "", "-1", "2.5", "100", "-20", "10.25"},
			[]string{"-20", "-1", "2.5", "9", "10", "10.25", "100", ""},
			[]string{"100", "10.25", "10", "9", "2.5", "-1", "-20", ""},
		},
		{
			"dates", "seen",
			[]string{"2026-11-01", "", "2025-12-31", "2026-01-15"},
			[]string{"2025-12-31", "2026-01-15", "2026-11-01", ""},
			[]string{"2026-11-01", "2026-01-15", "2025-12-31", ""},
		},
		{
			// By the instant, not the text: +09:00 makes the second the earliest but one.
			"RFC 3339 times", "seen",
			[]string{"2026-10-01T02:00:00Z", "2026-10-01T10:00:00+09:00", "", "2026-10-01T00:30:00Z"},
			[]string{"2026-10-01T00:30:00Z", "2026-10-01T10:00:00+09:00", "2026-10-01T02:00:00Z", ""},
			[]string{"2026-10-01T02:00:00Z", "2026-10-01T10:00:00+09:00", "2026-10-01T00:30:00Z", ""},
		},
		{
			"dates and RFC 3339 times", "seen",
			[]string{"2026-10-02", "2026-10-01T23:00:00Z", "2026-10-01"},
			[]string{"2026-10-01", "2026-10-01T23:00:00Z", "2026-10-02"},
			[]string{"2026-10-02", "2026-10-01T23:00:00Z", "2026-10-01"},
		},
		{
			"addresses", "ip",
			[]string{"10.0.0.10", "1::", "", "10.0.0.9", "fe80::1%eth0", "192.0.2.1"},
			[]string{"10.0.0.9", "10.0.0.10", "192.0.2.1", "1::", "fe80::1%eth0", ""},
			[]string{"fe80::1%eth0", "1::", "192.0.2.1", "10.0.0.10", "10.0.0.9", ""},
		},
		{
			"levels", "severity",
			[]string{"low", "info", "", "high", "medium", "Critical"},
			[]string{"high", "medium", "low", "Critical", "info", ""},
			[]string{"info", "Critical", "low", "medium", "high", ""},
		},
		{
			"confidence levels", "confidence",
			[]string{"low", "high", "medium"},
			[]string{"high", "medium", "low"},
			[]string{"low", "medium", "high"},
		},
		{
			"text", "value",
			[]string{"banana", "", "Apple", "cherry", "apple pie"},
			[]string{"Apple", "apple pie", "banana", "cherry", ""},
			[]string{"cherry", "banana", "apple pie", "Apple", ""},
		},
		{
			// One word makes the numbers text: 10 before 9.
			"numbers and a word", "status",
			[]string{"9", "10", "n/a"},
			[]string{"10", "9", "n/a"},
			[]string{"n/a", "9", "10"},
		},
		{
			"netblocks", "netblock",
			[]string{"192.0.2.0/24", "10.0.0.0/8", "9.0.0.0/8"},
			[]string{"10.0.0.0/8", "192.0.2.0/24", "9.0.0.0/8"},
			[]string{"9.0.0.0/8", "192.0.2.0/24", "10.0.0.0/8"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sec := columnSec(c.column, c.values...)
			before := snapshotOf(sec)
			for _, d := range []struct {
				desc bool
				want []string
			}{{false, c.asc}, {true, c.desc}} {
				a := arrange(t, sec, "", false, 0, d.desc)
				if got := shownValues(sec, a, 0); !slices.Equal(got, d.want) {
					t.Errorf("sorted by %s (desc %v) = %q, want %q", c.column, d.desc, got, d.want)
				}
				if a.Shown != len(c.values) {
					t.Errorf("sorted by %s (desc %v): Shown = %d, want %d", c.column, d.desc, a.Shown, len(c.values))
				}
			}
			checkUnchanged(t, sec, before)
		})
	}
}

// Rows that compare equal keep their file order whichever the direction, and so do empty cells.
func TestArrange_TiesKeepFileOrderBothWays(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		column    string
		values    []string // in file order; the rows are numbered from 0
		asc, desc []int
	}{
		{"text ignoring case", "value", []string{"x", "b", "X", "", "B", "", "x"}, []int{1, 4, 0, 2, 6, 3, 5}, []int{0, 2, 6, 1, 4, 3, 5}},
		{"numbers", "port", []string{"5", "3", "5.0", "", "03"}, []int{1, 4, 0, 2, 3}, []int{0, 2, 1, 4, 3}},
		{"dates", "seen", []string{"2026-10-01T00:00:00Z", "2025-01-01", "2026-10-01"}, []int{1, 0, 2}, []int{0, 2, 1}},
		{"levels", "severity", []string{"Info", "high", "info", "", "high"}, []int{1, 4, 0, 2, 3}, []int{0, 2, 1, 4, 3}},
		{"addresses", "ip", []string{"10.0.0.2", "10.0.0.1", "", "10.0.0.2", "10.0.0.1"}, []int{1, 4, 0, 3, 2}, []int{0, 3, 1, 4, 2}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rows := make([][]string, 0, len(c.values))
			for i, v := range c.values {
				rows = append(rows, []string{fmt.Sprint(i), v})
			}
			sec := csvSec("other.csv", []string{"id", c.column}, rows...)
			checkArranged(t, c.name+" ascending", arrange(t, sec, "", false, 1, false), c.asc)
			checkArranged(t, c.name+" descending", arrange(t, sec, "", false, 1, true), c.desc)
		})
	}
}

// A column with no non-empty cell keeps the file's order.
func TestArrange_AColumnWithNoValuesKeepsFileOrder(t *testing.T) {
	t.Parallel()
	sec := csvSec("other.csv", []string{"id", "note"}, []string{"b", ""}, []string{"a", ""}, []string{"c", ""})
	for _, desc := range []bool{false, true} {
		checkArranged(t, fmt.Sprintf("by an empty column (desc %v)", desc), arrange(t, sec, "", false, 1, desc), []int{0, 1, 2})
	}
}

// By -1 is the file's order, in every group.
func TestArrange_ByMinusOneIsFileOrder(t *testing.T) {
	t.Parallel()
	sec := csvSec("scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"},
		[]string{"hostname", "b.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"root", "example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"hostname", "a.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"netblock", "192.0.2.0/24", "true", "2026-10-01", "2026-11-01"},
		[]string{"hostname", "C.example.com", "true", "2026-10-01", "2026-11-01"},
	)
	checkArranged(t, "scope.csv in file order", arrange(t, sec, "", false, -1, false), []int{0, 2, 4}, []int{1}, []int{3})

	flat := columnSec("value", "b", "a", "", "c")
	checkArranged(t, "other.csv in file order", arrange(t, flat, "", false, -1, false), []int{0, 1, 2, 3})

	txt := txtSec("subdomains.txt", "b.example.com", "a.example.com")
	checkArranged(t, "subdomains.txt in file order", arrange(t, txt, "", false, -1, false), []int{0, 1})
}

// A grouped file's rows are sorted within their groups, and the groups keep their order.
func TestArrange_AGroupedFileSortsWithinItsGroups(t *testing.T) {
	t.Parallel()
	sec := csvSec("scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"},
		[]string{"hostname", "b.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"root", "example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"hostname", "a.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"netblock", "192.0.2.0/24", "true", "2026-10-01", "2026-11-01"},
		[]string{"hostname", "C.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"root", "acme.test", "true", "2026-10-01", "2026-11-01"},
	)
	checkGrouped(t, sec, "type", valueGroup("hostname", 0, 2, 4), valueGroup("root", 1, 5), valueGroup("netblock", 3))
	before := snapshotOf(sec)
	checkArranged(t, "scope.csv by value ascending", arrange(t, sec, "", false, 1, false), []int{2, 0, 4}, []int{5, 1}, []int{3})
	checkArranged(t, "scope.csv by value descending", arrange(t, sec, "", false, 1, true), []int{4, 0, 2}, []int{1, 5}, []int{3})
	checkUnchanged(t, sec, before)
}

// A TXT file sorts by its value, column 0, either way, in a single list.
func TestArrange_ATXTFileSortsByItsValue(t *testing.T) {
	t.Parallel()
	sec := txtSec("subdomains.txt", "b.example.com", "A.example.com", "", "c.example.com")
	before := snapshotOf(sec)
	checkArranged(t, "subdomains.txt ascending", arrange(t, sec, "", false, 0, false), []int{1, 0, 3, 2})
	checkArranged(t, "subdomains.txt descending", arrange(t, sec, "", false, 0, true), []int{3, 0, 1, 2})
	checkUnchanged(t, sec, before)
}

// Current-only hides the rows no longer current, leaving an empty list for a group with none
// left.
func TestArrange_CurrentOnlyHidesOldRows(t *testing.T) {
	t.Parallel()
	header := []string{"target", "severity", "detail", "current", "first_seen", "last_seen"}
	sec := csvSec("risk-zzz.csv", header,
		[]string{"a.example.com", "high", "x", "true", "2026-10-01", "2026-11-01"},
		[]string{"b.example.com", "", "y", "false", "2026-10-01", "2026-10-02"},
		[]string{"c.example.com", "low", "z", "false", "2026-10-01", "2026-10-02"},
		[]string{"d.example.com", "low", "w", "true", "2026-10-01", "2026-11-01"},
		[]string{"e.example.com", "high", "v", "false", "2026-10-01", "2026-10-02"},
	)
	checkGrouped(t, sec, "severity", valueGroup("high", 0, 4), valueGroup("low", 2, 3), oldGroup(1))
	before := snapshotOf(sec)
	checkArranged(t, "every row", arrange(t, sec, "", false, -1, false), []int{0, 4}, []int{2, 3}, []int{1})
	checkArranged(t, "current only", arrange(t, sec, "", true, -1, false), []int{0}, []int{3}, nil)
	checkArranged(t, "current only, by target descending", arrange(t, sec, "", true, 0, true), []int{0}, []int{3}, nil)
	checkUnchanged(t, sec, before)
}

// Current-only does not touch changes.csv, a TXT file or a CSV with no current column.
func TestArrange_CurrentOnlyLeavesOtherFilesAlone(t *testing.T) {
	t.Parallel()
	changes := csvSec("changes.csv", []string{"change", "kind", "key", "scope", "severity", "current", "first_seen", "last_seen"},
		[]string{"gone", "hostname", "a.example.com", "in", "", "false", "2026-10-01", "2026-10-02"},
		[]string{"new", "hostname", "b.example.com", "in", "", "true", "2026-10-01", "2026-11-01"},
	)
	checkGrouped(t, changes, "change", valueGroup("gone", 0), valueGroup("new", 1))
	checkArranged(t, "changes.csv", arrange(t, changes, "", true, -1, false), []int{0}, []int{1})

	txt := txtSec("subdomains.txt", "false", "a.example.com")
	checkArranged(t, "subdomains.txt", arrange(t, txt, "", true, -1, false), []int{0, 1})

	plain := csvSec("notes.csv", []string{"value", "state"}, []string{"a", "false"}, []string{"b", "true"})
	checkArranged(t, "notes.csv", arrange(t, plain, "", true, -1, false), []int{0, 1})
}

// Numbers a float64 cannot tell apart still sort by value.
func TestArrange_NumbersBeyondFloatPrecisionSortExactly(t *testing.T) {
	t.Parallel()
	sec := columnSec("id", "9007199254740993", "9007199254740992", "9007199254740994", "9007199254740992.0")
	checkArranged(t, "ascending", arrange(t, sec, "", false, 0, false), []int{1, 3, 0, 2})
	checkArranged(t, "descending", arrange(t, sec, "", false, 0, true), []int{2, 0, 1, 3})
}

// A TXT file sorts by its value whatever column is asked for, as KindOf decides.
func TestArrange_ATXTFileSortsByItsValueForAnyColumn(t *testing.T) {
	t.Parallel()
	txt := txtSec("subdomains.txt", "b.example.com", "a.example.com", "c.example.com")
	checkArranged(t, "by column 2", arrange(t, txt, "", false, 2, false), []int{1, 0, 2})
}
