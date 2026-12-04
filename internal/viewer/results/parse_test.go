package results

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

// dirty holds ESC, a CSI colour sequence, an OSC title sequence, BEL, bidi controls (U+202E and
// U+2066), a lone ESC, a carriage return and a newline. sanitize.Line turns it into clean.
const (
	dirty = "a\x1b[31mb\x1b]0;title\x07c\x07d\u202ee\u2066g\x1bh\ri\nj"
	clean = "abcdegh i j"
)

// assertNoTerminalControls fails when s holds a control character or a bidi control.
func assertNoTerminalControls(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			t.Errorf("%s %q holds the control %U", what, s, r)
			return
		}
	}
}

func TestRead_TerminalControlsAreRemovedFromCellsAndHeaderNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", csvFile(`type,"h`+dirty+`",current,first_seen,last_seen`,
		`hostname,"`+dirty+`",true,2026-10-01,2026-11-01`))
	s := section(t, mustRead(t, dir), "scope.csv")
	if len(s.Header) != 5 || len(s.Rows) != 1 || len(s.Rows[0]) != 5 {
		t.Fatalf("header %q and rows %q, want five names and one row of five cells", texts(s.Header), rowTexts(s.Rows))
	}
	if got := s.Header[1].Text; got != "h"+clean {
		t.Errorf("header name = %q, want %q", got, "h"+clean)
	}
	if got := s.Rows[0][1].Text; got != clean {
		t.Errorf("cell = %q, want %q", got, clean)
	}
	for _, c := range append(slices.Clone(s.Header), s.Rows[0]...) {
		assertNoTerminalControls(t, "cell", c.Text)
	}
}

func TestRead_TerminalControlsAreRemovedFromTXTLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	line := strings.ReplaceAll(dirty, "\n", "") // a TXT value cannot hold a newline
	write(t, dir, "subdomains.txt", line+"\nwww.example.com\n")
	s := section(t, mustRead(t, dir), "subdomains.txt")
	if len(s.Rows) != 2 || len(s.Rows[0]) != 1 {
		t.Fatalf("lines = %q, want two", rowTexts(s.Rows))
	}
	if got, want := s.Rows[0][0].Text, "abcdegh ij"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}
	assertNoTerminalControls(t, "line", s.Rows[0][0].Text)
}

func TestRead_TerminalControlsAreRemovedFromAnOtherFileName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "odd\x1b[31m\x1b]0;t\x07\x07\u202e\nname.csv", csvFile("value\x1b[2J", "x\x1b]8;;http://evil\x07y"))
	r := mustRead(t, dir)
	if len(r.Tabs) != 8 {
		t.Fatalf("tabs = %q, want Other as well", tabNames(r))
	}
	other := r.Tabs[7]
	if got, want := files(other), []string{"odd name.csv"}; !slices.Equal(got, want) {
		t.Errorf("Other: files = %q, want %q", got, want)
	}
	for _, s := range other.Sections {
		assertNoTerminalControls(t, "file name", s.File)
		if got := texts(s.Header); !slices.Equal(got, []string{"value"}) {
			t.Errorf("header = %q, want [value]", got)
		}
		if got := rowTexts(s.Rows); len(got) != 1 || !slices.Equal(got[0], []string{"xy"}) {
			t.Errorf("rows = %q, want [[xy]]", got)
		}
	}
}

// A cell's leading quote, which keeps a spreadsheet from reading a formula, is dropped when =,
// +, - or @ follows it, after the cell has been cleaned. Other quotes, and TXT lines, keep it.
func TestRead_TheSpreadsheetQuoteIsDropped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	values := []struct{ raw, want string }{
		{"'=1", "=1"},
		{"'+1", "+1"},
		{"'-1", "-1"},
		{"'@x", "@x"},
		{"'x", "'x"},
		{"'", "'"},
		{"a'=1", "a'=1"},
		{"'\x1b[31m=1", "=1"},
	}
	var rows []string
	for _, v := range values {
		rows = append(rows, "hostname,"+v.raw+",true,2026-10-01,2026-11-01")
	}
	write(t, dir, "scope.csv", csvFile("type,value,current,first_seen,last_seen", rows...))
	write(t, dir, "subdomains.txt", "'=1\n'@x\n")
	r := mustRead(t, dir)
	s := section(t, r, "scope.csv")
	if len(s.Rows) != len(values) {
		t.Fatalf("rows = %q, want %d", rowTexts(s.Rows), len(values))
	}
	for i, v := range values {
		if got := s.Rows[i][1].Text; got != v.want {
			t.Errorf("cell %q = %q, want %q", v.raw, got, v.want)
		}
		if got := s.Rows[i][1].Width; got != len(v.want) {
			t.Errorf("cell %q has width %d, want %d", v.raw, got, len(v.want))
		}
	}
	if got := rowTexts(section(t, r, "subdomains.txt").Rows); !slices.EqualFunc(got, [][]string{{"'=1"}, {"'@x"}}, slices.Equal) {
		t.Errorf("TXT lines = %q, want the quotes kept", got)
	}
}

// A file that cannot be read shows the reason without its path, in place of its rows, and the
// other sections read as usual.
func TestRead_AnUnreadableFileShowsTheProblemInItsSectionOnly(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	dir := t.TempDir()
	chmod(t, write(t, dir, "scope.csv", sampleCSV), 0)
	write(t, dir, "candidates.csv", sampleCSV)
	chmod(t, write(t, dir, "unresolved.txt", "gone.example.com\n"), 0)
	write(t, dir, "subdomains.txt", "www.example.com\n")
	r := mustRead(t, dir)
	for _, name := range []string{"scope.csv", "unresolved.txt"} {
		s := section(t, r, name)
		if !strings.HasPrefix(s.Problem, "cannot read: ") || !strings.Contains(s.Problem, "permission denied") {
			t.Errorf("%s: Problem = %q, want cannot read: and the reason, permission denied", name, s.Problem)
		}
		if strings.Contains(s.Problem, dir) || strings.Contains(s.Problem, name) {
			t.Errorf("%s: Problem = %q, want the reason without the path", name, s.Problem)
		}
		if len(s.Rows) != 0 {
			t.Errorf("%s: rows = %q, want none in place of the problem", name, rowTexts(s.Rows))
		}
	}
	if s := section(t, r, "candidates.csv"); s.Problem != "" || len(s.Rows) != 1 || len(s.Header) != 4 {
		t.Errorf("candidates.csv = %+v, want its header and one row", s)
	}
	if s := section(t, r, "subdomains.txt"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line", s)
	}
}

// A CSV that cannot be parsed shows the parser's reason in place of its rows, and the other
// sections read as usual.
func TestRead_AnUnparsableCSVShowsTheProblemInItsSectionOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "candidates.csv", "type,value\nhostname,a.example.com\nroot\n")
	write(t, dir, "subdomains.txt", "www.example.com\n")
	r := mustRead(t, dir)
	s := section(t, r, "candidates.csv")
	if want := "cannot parse: record on line 3: wrong number of fields"; s.Problem != want {
		t.Errorf("Problem = %q, want %q", s.Problem, want)
	}
	if len(s.Rows) != 0 {
		t.Errorf("rows = %q, want none in place of the problem", rowTexts(s.Rows))
	}
	if s := section(t, r, "scope.csv"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("scope.csv = %+v, want one row", s)
	}
	if s := section(t, r, "subdomains.txt"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line", s)
	}
}

// A 0-byte CSV is a section with no header, no rows and no problem.
func TestRead_AnEmptyCSVIsASectionWithNoRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", "")
	write(t, dir, "candidates.csv", sampleCSV)
	r := mustRead(t, dir)
	s := section(t, r, "scope.csv")
	if s.Format != CSV || len(s.Header) != 0 || len(s.Rows) != 0 || s.Problem != "" {
		t.Errorf("empty scope.csv = %+v, want a CSV section with no header, rows or problem", s)
	}
	if got, want := files(r.Tabs[0]), []string{"scope.csv", "candidates.csv"}; !slices.Equal(got, want) {
		t.Errorf("Scope: files = %q, want %q", got, want)
	}
}

// A UTF-8 byte order mark is stripped from the first header name.
func TestRead_AByteOrderMarkIsStrippedFromTheFirstHeaderName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", "\ufefftype,value,current,first_seen,last_seen\nroot,example.com,true,2026-10-01,2026-11-01\n")
	s := section(t, mustRead(t, dir), "scope.csv")
	if len(s.Header) != 5 {
		t.Fatalf("header = %q, want five names", texts(s.Header))
	}
	if c := s.Header[0]; c.Text != "type" || c.Width != 4 {
		t.Errorf("first header name = %+v, want type, 4 cells wide", c)
	}
	if got := rowTexts(s.Rows); len(got) != 1 || got[0][0] != "root" {
		t.Errorf("rows = %q, want one row starting with root", got)
	}
}

// A UTF-8 byte order mark is stripped from a TXT file's first line.
func TestRead_AByteOrderMarkIsStrippedFromTheFirstTXTLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "\ufeffwww.example.com\napi.example.com\n")
	s := section(t, mustRead(t, dir), "subdomains.txt")
	if got := rowTexts(s.Rows); len(got) != 2 || got[0][0] != "www.example.com" {
		t.Errorf("lines = %q, want www.example.com first", got)
	}
}
