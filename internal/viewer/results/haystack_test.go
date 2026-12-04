package results

import (
	"slices"
	"strings"
	"testing"
)

// longDetail is a value far wider than any column is drawn, which the viewer cuts with "…".
var longDetail = strings.Repeat("abcdefghij", 30) + "TailEnd"

// filterDir writes notes.csv, an Other file, and subdomains.txt into a new directory and reads
// them. notes.csv's rows hold, in turn: a value in capitals and a spreadsheet-quoted formula; a
// non-ASCII capital and a value full of terminal controls (and no longer current); and a long
// value. Only current, first_seen and last_seen hold 2026, true or false.
func filterDir(t *testing.T) Results {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "notes.csv", csvFile("id,host,detail,historical_first_seen,current,first_seen,last_seen",
		"k1,WWW.Example.COM,'=SUM(A1),2025-01-02,true,2026-10-01,2026-11-01",
		`k2,CAFÉ.example.org,"pre`+dirty+`",2024-05-06,false,2026-10-01,2026-11-01`,
		"k3,api.test,"+longDetail+",2024-05-06,true,2026-10-01,2026-11-01",
	))
	write(t, dir, "subdomains.txt", "WWW.Example.com\nmail.example.com\n'=x\n")
	return mustRead(t, dir)
}

func TestRead_TheHaystackIsEachRowsMatchedCellsLowerCased(t *testing.T) {
	t.Parallel()
	r := filterDir(t)
	notes := section(t, r, "notes.csv")
	want := []string{
		"k1\x00www.example.com\x00=sum(a1)\x002025-01-02",
		"k2\x00café.example.org\x00pre" + clean + "\x002024-05-06",
		"k3\x00api.test\x00" + strings.ToLower(longDetail) + "\x002024-05-06",
	}
	if !slices.Equal(notes.Haystack, want) {
		t.Errorf("notes.csv: Haystack = %q, want %q", notes.Haystack, want)
	}
	if got, want := section(t, r, "subdomains.txt").Haystack, []string{"www.example.com", "mail.example.com", "'=x"}; !slices.Equal(got, want) {
		t.Errorf("subdomains.txt: Haystack = %q, want %q", got, want)
	}
}

// current, first_seen and last_seen are left out by their names, wherever they are.
func TestIndex_LeavesOutTheColumnsNyxAddsByName(t *testing.T) {
	t.Parallel()
	sec := csvSec("odd.csv", []string{"last_seen", "Value", "current", "first_seen", "Note"},
		[]string{"2026-11-01", "Alpha", "true", "2026-10-01", "Beta"})
	if got, want := sec.Haystack, []string{"alpha\x00beta"}; !slices.Equal(got, want) {
		t.Errorf("Haystack = %q, want %q", got, want)
	}
}

// With no header there are no names to leave out, so every cell is matched.
func TestIndex_ACSVWithNoHeaderMatchesEveryCell(t *testing.T) {
	t.Parallel()
	sec := index(Section{File: "odd.csv", Format: CSV, Rows: [][]Cell{cellsOf([]string{"Alpha", "true", "2026-10-01"})}})
	if got, want := sec.Haystack, []string{"alpha\x00true\x002026-10-01"}; !slices.Equal(got, want) {
		t.Errorf("Haystack = %q, want %q", got, want)
	}
}

func TestIndex_ATXTLineIsItsValueLowerCased(t *testing.T) {
	t.Parallel()
	sec := txtSec("subdomains.txt", "WWW.Example.com", "", "mail.example.com")
	if got, want := sec.Haystack, []string{"www.example.com", "", "mail.example.com"}; !slices.Equal(got, want) {
		t.Errorf("Haystack = %q, want %q", got, want)
	}
}

// The filter shows the rows with a cell that holds the (lower-cased) query, matching every
// column but current, first_seen and last_seen, on the whole sanitised value.
func TestArrange_TheFilterMatchesAnyCellOnItsWholeSanitisedValue(t *testing.T) {
	t.Parallel()
	notes := section(t, filterDir(t), "notes.csv")
	cases := []struct {
		why, query string
		want       []int
	}{
		{"no filter", "", []int{0, 1, 2}},
		{"case is ignored", "www.example.com", []int{0}},
		{"several rows", "example", []int{0, 1}},
		{"a non-ASCII capital", "café", []int{1}},
		{"the first column", "k3", []int{2}},
		{"a middle column", "api.test", []int{2}},
		{"the spreadsheet quote is dropped", "=sum(a1)", []int{0}},
		{"the spreadsheet quote is not matched", "'=sum", nil},
		{"the sanitised text", "pre" + clean, []int{1}},
		{"a removed colour sequence", "[31m", nil},
		{"a removed title sequence", "title", nil},
		{"the end of a long value", "tailend", []int{2}},
		{"a whole long value", strings.ToLower(longDetail), []int{2}},
		{"another date column", "2025-01-02", []int{0}},
		{"another date column's year", "2024", []int{1, 2}},
		{"only first_seen and last_seen hold the year", "2026", nil},
		{"only first_seen holds the date", "2026-10-01", nil},
		{"only current holds true", "true", nil},
		{"only current holds false", "false", nil},
		{"text across two cells", "com=sum", nil},
		{"text across two cells with a space", "www.example.com =sum(a1)", nil},
	}
	for _, c := range cases {
		checkArranged(t, c.why+": "+c.query, arrange(t, notes, c.query, false, -1, false), c.want)
	}
}

// A TXT file's lines are matched on their value, in its single list.
func TestArrange_TheFilterMatchesTXTLines(t *testing.T) {
	t.Parallel()
	txt := section(t, filterDir(t), "subdomains.txt")
	checkArranged(t, "www", arrange(t, txt, "www", false, -1, false), []int{0})
	checkArranged(t, "example", arrange(t, txt, "example", false, -1, false), []int{0, 1})
	checkArranged(t, "the quote a TXT line keeps", arrange(t, txt, "'=x", false, -1, false), []int{2})
	checkArranged(t, "no match", arrange(t, txt, "nothing", false, -1, false), []int{})
}

// Each group keeps its list, empty when none of its rows match.
func TestArrange_TheFilterGivesEachGroupItsList(t *testing.T) {
	t.Parallel()
	sec := csvSec("scope.csv", []string{"type", "value", "current", "first_seen", "last_seen"},
		[]string{"hostname", "www.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"root", "example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"hostname", "mail.example.com", "true", "2026-10-01", "2026-11-01"},
		[]string{"netblock", "192.0.2.0/24", "true", "2026-10-01", "2026-11-01"},
	)
	checkGrouped(t, sec, "type", valueGroup("hostname", 0, 2), valueGroup("root", 1), valueGroup("netblock", 3))
	checkArranged(t, "mail", arrange(t, sec, "mail", false, -1, false), []int{2}, nil, nil)
	checkArranged(t, "example.com", arrange(t, sec, "example.com", false, -1, false), []int{0, 2}, []int{1}, nil)
	checkArranged(t, "the grouping column", arrange(t, sec, "hostname", false, -1, false), []int{0, 2}, nil, nil)
	checkArranged(t, "no match", arrange(t, sec, "nothing", false, -1, false), nil, nil, nil)
}

// The filter, current-only and a sort apply together.
func TestArrange_FilterCurrentOnlyAndSortTogether(t *testing.T) {
	t.Parallel()
	notes := section(t, filterDir(t), "notes.csv")
	before := snapshotOf(notes)
	checkArranged(t, "2024, by host ascending", arrange(t, notes, "2024", false, 1, false), []int{2, 1})
	checkArranged(t, "2024, by host descending", arrange(t, notes, "2024", false, 1, true), []int{1, 2})
	checkArranged(t, "2024, current only", arrange(t, notes, "2024", true, 1, true), []int{2})
	checkArranged(t, "example, current only", arrange(t, notes, "example", true, -1, false), []int{0})
	checkArranged(t, "current only", arrange(t, notes, "", true, -1, false), []int{0, 2})
	checkUnchanged(t, notes, before)
}
