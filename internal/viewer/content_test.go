package viewer

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// headingLine is the body line of file's heading; "" when there is none.
func headingLine(h *vt, file string) string {
	for _, l := range h.body() {
		if strings.Contains(l, " "+file+"  ") || strings.HasSuffix(strings.TrimRight(l, " "), " "+file) {
			return l
		}
	}
	return ""
}

func TestContent_HeadingsCountRows(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {
		scopeRows(3),
		results.NewCSV("excluded.csv", dated("value", "reason"), current("192.0.2.9", "out of scope")),
		results.NewCSV("notes.csv", nil),
	}}), atSize(80, 30))
	for _, c := range []struct{ file, want string }{
		{"candidates.csv", "▾ candidates.csv  3 rows"},
		{"excluded.csv", "▾ excluded.csv  1 row"},
		{"notes.csv", "▾ notes.csv  0 rows"},
	} {
		l := headingLine(h, c.file)
		if got := strings.TrimRight(from(l, 2), " "); got != c.want {
			t.Errorf("heading of %s from column 2 = %q (line %q), want %q", c.file, got, l, c.want)
		}
		if col := colOf(l, "▾"); col != 2 {
			t.Errorf("heading of %s starts at column %d, want 2", c.file, col)
		}
	}
	if l := headingLine(h, "candidates.csv"); !strings.HasPrefix(l, "> ") {
		t.Errorf("the first heading %q is not selected at open", l)
	}
}

// Table rows start at column 4; columns are as wide as their widest cell and 2 cells apart, and
// current is never drawn.
func TestContent_TableColumnsAlign(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {results.NewCSV("candidates.csv", dated("type", "value", "sources"),
		current("hostname", "www.example.com", "crt"),
		current("cidr", "192.0.2.0/24", "crt"),
		current("asn", "AS64500", "whois"),
	)}}))
	body := h.body()
	head := h.find("first_seen")
	if head < 0 {
		t.Fatalf("no header row:\n%s", strings.Join(body, "\n"))
	}
	if strings.Contains(body[head], "current") {
		t.Errorf("the header row draws current: %q", body[head])
	}
	// type is 8 wide (hostname), value 15 (www.example.com), sources 7, then the dates.
	want := []struct {
		line  int
		cells []string
	}{
		{head, []string{"type", "value", "sources", "first_seen", "last_seen"}},
		{head + 1, []string{"hostname", "www.example.com", "crt", "2026-10-01", "2026-10-30"}},
		{head + 2, []string{"cidr", "192.0.2.0/24", "crt", "2026-10-01", "2026-10-30"}},
		{head + 3, []string{"asn", "AS64500", "whois", "2026-10-01", "2026-10-30"}},
	}
	cols := []int{6, 16, 33, 42, 54}
	for _, w := range want {
		if w.line >= len(body) {
			t.Fatalf("missing row %d", w.line)
		}
		l := body[w.line]
		for i, cell := range w.cells {
			if got := colOf(l, cell); got != cols[i] {
				t.Errorf("%q is at column %d of %q, want %d", cell, got, l, cols[i])
			}
		}
		if strings.Contains(l, "true") {
			t.Errorf("row %q draws current", l)
		}
	}
}

func TestContent_TXTIsOneValuePerLine(t *testing.T) {
	t.Parallel()
	vals := []string{"a.example.com", "b.example.com", "c.example.com"}
	h := open(t, build(tabs{"Hosts": {results.NewTXT("subdomains.txt", vals...)}}))
	h.press("right")
	at := h.find("subdomains.txt")
	if at < 0 {
		t.Fatalf("no subdomains.txt heading:\n%s", h.bodyText())
	}
	if !regexp.MustCompile(`▾ subdomains\.txt  3 \w+`).MatchString(h.body()[at]) {
		t.Errorf("heading %q does not count 3 lines", h.body()[at])
	}
	body := h.body()
	for i, v := range vals {
		if at+1+i >= len(body) {
			t.Fatalf("missing %s", v)
		}
		if got := strings.TrimSpace(from(body[at+1+i], 2)); got != v {
			t.Errorf("line %d after the heading = %q, want %q", i+1, got, v)
		}
	}
}

func TestLayout_AColumnIsAtMostAThirdOfTheBody(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("abcdefghij", 5) // 50 cells
	for _, c := range []struct{ width, capw int }{{80, 24}, {120, 38}} {
		t.Run(fmt.Sprint(c.width), func(t *testing.T) {
			t.Parallel()
			h := open(t, build(tabs{"Scope": {results.NewCSV("notes.csv", []string{"a", "b"}, []string{long, "short"})}}), atSize(c.width, 16))
			at := h.find("short")
			if at < 0 {
				t.Fatalf("no row:\n%s", h.bodyText())
			}
			l := h.body()[at]
			if got, want := from(l, 6), long[:c.capw-1]+"…"; !strings.HasPrefix(got, want) {
				t.Errorf("the long cell is drawn %q, want it cut to %q", got, want)
			}
			if got, want := colOf(l, "short"), 6+c.capw+2; got != want {
				t.Errorf("the second column is at %d, want %d", got, want)
			}
			if got, want := colOf(h.body()[at-1], "b"), 6+c.capw+2; got != want {
				t.Errorf("the second header is at %d, want %d", got, want)
			}
		})
	}
}

func TestLayout_TheOnlyColumnIsUncapped(t *testing.T) {
	t.Parallel()
	sixty := strings.Repeat("abcdefghij", 6)
	hundred := strings.Repeat("klmnopqrst", 10)
	for _, header := range [][]string{{"note"}, {"note", "current"}} {
		t.Run(strings.Join(header, ","), func(t *testing.T) {
			t.Parallel()
			row := func(v string) []string {
				if len(header) == 2 {
					return []string{v, "true"}
				}
				return []string{v}
			}
			h := open(t, build(tabs{"Scope": {results.NewCSV("notes.csv", header, row(sixty), row(hundred))}}))
			body := h.bodyText()
			screentest.MustHave(t, body, sixty)
			at := h.find("klmnop")
			if at < 0 {
				t.Fatalf("no long row:\n%s", body)
			}
			cell := strings.TrimRight(from(h.body()[at], 6), " ")
			if layout.Measure(cell) != 74 || !strings.HasSuffix(cell, "…") || !strings.HasPrefix(hundred, strings.TrimSuffix(cell, "…")) {
				t.Errorf("a 100-cell value in the only column is drawn %q, want it cut with … to 74 cells", cell)
			}
		})
	}
}

var hiddenCount = regexp.MustCompile(`\+(\d+) columns?$`)

func TestLayout_ColumnsAreHiddenFromTheRight(t *testing.T) {
	t.Parallel()
	eighteen := func(c string) string { return strings.Repeat(c, 18) }
	h := open(t, build(tabs{"Scope": {results.NewCSV("notes.csv", []string{"a", "b", "c", "d", "e"},
		[]string{eighteen("1"), eighteen("2"), eighteen("3"), eighteen("4"), eighteen("5")})}}))
	at := h.find(eighteen("1"))
	if at < 1 {
		t.Fatalf("no row:\n%s", h.bodyText())
	}
	header, row := h.body()[at-1], h.body()[at]
	for i, c := range []string{"1", "2", "3"} {
		if got, want := colOf(row, eighteen(c)), 6+20*i; got != want {
			t.Errorf("column %d is at %d, want %d: %q", i+1, got, want, row)
		}
	}
	screentest.MustNotHave(t, row, eighteen("4"), eighteen("5"))
	if got := strings.TrimRight(header, " "); !strings.HasSuffix(got, "+2 columns") {
		t.Errorf("header row %q does not end with +2 columns", got)
	}

	twentyfour := func(c string) string { return strings.Repeat(c, 24) }
	h = open(t, build(tabs{"Scope": {results.NewCSV("notes.csv", []string{"a", "b", "c"},
		[]string{twentyfour("1"), twentyfour("2"), twentyfour("3")})}}))
	at = h.find(twentyfour("1"))
	if at < 1 {
		t.Fatalf("no row:\n%s", h.bodyText())
	}
	screentest.MustHave(t, h.body()[at], twentyfour("2"))
	screentest.MustNotHave(t, h.body()[at], twentyfour("3"))
	if got := strings.TrimRight(h.body()[at-1], " "); !strings.HasSuffix(got, "+1 column") {
		t.Errorf("header row %q does not end with +1 column", got)
	}
}

// first_seen and last_seen, the last columns, are the first hidden; current is never drawn.
func TestLayout_TheDatesAreHiddenFirst(t *testing.T) {
	t.Parallel()
	// name 20, type 4, value 20 and source 8 take 58 cells of 76: last_seen cannot fit too.
	cols := []string{"name", "type", "value", "source"}
	cells := []string{"www-01.example.co.uk", "AAAA", "2001:db8::1234:5678", "dns-hist"}
	h := open(t, build(tabs{"Scope": {results.NewCSV("ips.csv", dated(cols...), current(cells...))}}))
	at := h.find(cells[0])
	if at < 1 {
		t.Fatalf("no row:\n%s", h.bodyText())
	}
	header := strings.TrimRight(h.body()[at-1], " ")
	for _, c := range cols {
		if !strings.Contains(header, c) {
			t.Errorf("header row %q hides %s before the dates", header, c)
		}
	}
	screentest.MustNotHave(t, header, "last_seen", "current")
	m := hiddenCount.FindStringSubmatch(header)
	if m == nil {
		t.Fatalf("header row %q does not say how many columns are hidden", header)
	}
	want := "1"
	if !strings.Contains(header, "first_seen") {
		want = "2"
	}
	if m[1] != want {
		t.Errorf("header row %q says %s hidden, want %s", header, m[1], want)
	}
	screentest.MustNotHave(t, h.body()[at], "true", "2026-10-30")
}

func TestLayout_WideCharactersStayAligned(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {results.NewCSV("wide.csv", []string{"name", "note"},
		[]string{"日本語ホスト", "x1"},
		[]string{"abc", "x2"},
		[]string{"ｆｕｌｌ", "x3"},
	)}}))
	for _, cell := range []string{"note", "x1", "x2", "x3"} {
		at := h.find(cell)
		if at < 0 {
			t.Errorf("no line holds %s", cell)
			continue
		}
		if got := colOf(h.body()[at], cell); got != 6+12+2 {
			t.Errorf("%s is at column %d of %q, want 20", cell, got, h.body()[at])
		}
	}
}

func TestContent_AProblemReplacesTheRowsAndAShortRowIsPadded(t *testing.T) {
	t.Parallel()
	bad := results.Section{File: "bad.csv", Format: results.CSV, Problem: "cannot parse: record on line 2: wrong number of fields"}
	short := results.NewCSV("notes.csv", []string{"a", "b", "current"}, []string{"x"}, []string{"y", "z", "false"})
	h := open(t, build(tabs{"Scope": {bad, short}}))
	body := h.bodyText()
	screentest.MustHave(t, body, "▾ bad.csv\n", "cannot parse: record on line 2: wrong number of fields", "▾ notes.csv  2 rows")
	if l := headingLine(h, "bad.csv"); strings.Contains(l, "rows") {
		t.Errorf("a heading with a problem shows a count: %q", l)
	}
	h.press("enter")
	screentest.MustHave(t, h.bodyText(), "▸ bad.csv")
	screentest.MustNotHave(t, h.bodyText(), "cannot parse")
}
