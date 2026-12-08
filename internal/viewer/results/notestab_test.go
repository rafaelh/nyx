package results

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// notesColumns are the columns of the Notes tab's notes.md section.
var notesColumns = []string{"kind", "value", "changed", "status", "text"}

// notesTab is the Notes tab of res in loc, failing the test when there is none.
func notesTab(t *testing.T, res Results, loc *time.Location) Tab {
	t.Helper()
	tab, ok := NotesTab(res, loc)
	if !ok {
		t.Fatalf("NotesTab gave no tab for notes %+v and problem %v, want one", res.Notes, res.NotesProblem)
	}
	if tab.Name != "Notes" {
		t.Errorf("the Notes tab is called %q", tab.Name)
	}
	return tab
}

// notesSection is the index of the section of tab with the notes' columns, or -1.
func notesSection(tab Tab) int {
	return slices.IndexFunc(tab.Sections, func(s Section) bool { return slices.Equal(texts(s.Header), notesColumns) })
}

// notesOf is the section of tab with the notes' columns, failing the test when there is none.
func notesOf(t *testing.T, tab Tab) Section {
	t.Helper()
	si := notesSection(tab)
	if si < 0 {
		t.Fatalf("the Notes tab has no section with the columns %q: %s", notesColumns, tabText(tab))
	}
	return tab.Sections[si]
}

// shownColumn is the text of column name of each of sec's rows as shown with no sort or filter.
func shownColumn(t *testing.T, sec Section, name string) []string {
	t.Helper()
	col := ColumnIndex(sec.Header, name)
	if col < 0 {
		t.Fatalf("%s has no column %s: %q", sec.File, name, texts(sec.Header))
	}
	return shownValues(sec, Arrange(sec, Order(sec, -1, false), "", false, nil), col)
}

// tabLines are the lines of what tab shows, in order: for each section its problem, its header
// and its rows, the cells of each joined with a tab. rowAt is the index of each of the rows of
// the notes section among them.
func tabLines(tab Tab) (lines []string, rowAt []int) {
	ns := notesSection(tab)
	for si, s := range tab.Sections {
		if s.Problem != "" {
			lines = append(lines, s.Problem)
		}
		if s.Header != nil {
			lines = append(lines, strings.Join(texts(s.Header), "\t"))
		}
		for _, row := range s.Rows {
			if si == ns {
				rowAt = append(rowAt, len(lines))
			}
			lines = append(lines, strings.Join(texts(row), "\t"))
		}
	}
	return lines, rowAt
}

// tabText is what tab shows, for a failure message.
func tabText(tab Tab) string {
	lines, _ := tabLines(tab)
	return fmt.Sprintf("%q", lines)
}

// cellOf is the text of column name of the row of the notes section sec whose value is value,
// failing the test when there is none.
func cellOf(t *testing.T, sec Section, value, name string) string {
	t.Helper()
	return sec.Value(rowWhere(t, sec, "value", value), name)
}

// The notes are listed most recently changed first, those with no time last, and those changed
// at the same moment in file order; an entry of unknown kind takes its place by its time.
func TestNotesTab_Order(t *testing.T) {
	t.Parallel()
	aest := time.FixedZone("", 11*3600)
	at := func(day, hour int, loc *time.Location) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, loc) }
	res := Results{Notes: notes.File{
		Entries: []notes.Entry{
			{Value: hostname("a.example.com"), Changed: at(1, 10, aest), Text: "a"},
			{Value: hostname("b.example.com"), Text: "b"},
			{Value: hostname("c.example.com"), Changed: at(5, 9, aest), Text: "c"},
			// The same moment as c, written in another zone.
			{Value: hostname("d.example.com"), Changed: at(4, 22, time.UTC), Text: "d"},
			{Value: hostname("e.example.com"), Text: "e"},
		},
		Unknown: []notes.Unknown{{Heading: "widget thing-1", Changed: at(3, 0, aest)}},
	}}
	sec := notesOf(t, notesTab(t, res, time.UTC))
	want := []string{"c.example.com", "d.example.com", "widget thing-1", "a.example.com", "b.example.com", "e.example.com"}
	if got := shownColumn(t, sec, "value"); !slices.Equal(got, want) {
		t.Errorf("the notes are listed in the order %q, want %q", got, want)
	}
}

// Each note is listed with its kind, value, last-changed time in the viewer's zone and text, its
// text on one line and sanitised but found by the filter whole; an entry of unknown kind is
// listed as unknown, with its heading as its value.
func TestNotesTab_Cells(t *testing.T) {
	t.Parallel()
	res := Results{Notes: notes.File{
		Entries: []notes.Entry{
			{Value: hostname("www.example.com"), Changed: time.Date(2026, 12, 7, 10, 15, 30, 0, time.FixedZone("", 11*3600)),
				Text: "First line\nsecond LINE words \x1b[31mred"},
			{Value: tech("nginx:1.18.0"), Text: "Old."},
		},
		Unknown: []notes.Unknown{{Heading: "widget thing-1"}},
	}}
	for _, c := range []struct {
		loc  *time.Location
		want string
	}{
		{time.UTC, "2026-12-06 23:15"},
		{time.FixedZone("AEDT", 11*3600), "2026-12-07 10:15"},
	} {
		sec := notesOf(t, notesTab(t, res, c.loc))
		if got := cellOf(t, sec, "www.example.com", "changed"); got != c.want {
			t.Errorf("in %s the note changed at 10:15 +11:00 is listed as changed %q, want %q", c.loc, got, c.want)
		}
	}

	sec := notesOf(t, notesTab(t, res, time.UTC))
	if got := cellOf(t, sec, "www.example.com", "kind"); got != "hostname" {
		t.Errorf("the hostname note's kind is %q, want hostname", got)
	}
	if got := cellOf(t, sec, "nginx:1.18.0", "kind"); got != "technology" {
		t.Errorf("the technology note's kind is %q, want technology", got)
	}
	text := cellOf(t, sec, "www.example.com", "text")
	if !strings.HasPrefix(text, "First line") || strings.ContainsAny(text, "\n\r\x1b") {
		t.Errorf("the note's text is listed as %q, want it on one line, sanitised, from its first line", text)
	}
	if got := cellOf(t, sec, "nginx:1.18.0", "text"); got != "Old." {
		t.Errorf("the technology note's text is %q, want Old.", got)
	}
	if got := cellOf(t, sec, "widget thing-1", "kind"); got != "unknown" {
		t.Errorf("the entry of unknown kind is listed with the kind %q, want unknown", got)
	}
	a := Arrange(sec, Order(sec, -1, false), "second line words", false, nil)
	got := shownValues(sec, a, ColumnIndex(sec.Header, "value"))
	if !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("filtering the Notes tab by words of a note's second line shows %q, want only that note", got)
	}
}

// Problems reading notes.md come first, each with its line, and the notes that could be read
// follow; a read error is shown alone; and a notes.md that holds no entry and reads cleanly gives
// no tab.
func TestNotesTab_Problems(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte(strings.Join([]string{
		"# Notes", // 1
		"",
		"## IP 999.1.1.1", // 3: not an IP
		"",
		"bad value",
		"",
		"## hostname good.example.com", // 7
		"changed: yesterday",           // 8: not a time
		"",
		"bad time",
		"",
		"## hostname ok.example.com",
		"",
		"fine",
		"",
	}, "\n")))
	if len(f.Problems) != 2 {
		t.Fatalf("the fixture has problems %v, want two", f.Problems)
	}
	tab := notesTab(t, Results{Notes: f, NotesProblem: f.Problems[0]}, time.UTC)
	lines, rowAt := tabLines(tab)
	if len(rowAt) != 1 {
		t.Fatalf("the Notes tab lists %d notes, want the one that could be read: %s", len(rowAt), tabText(tab))
	}
	if got := strings.Split(lines[rowAt[0]], "\t"); !slices.Contains(got, "ok.example.com") {
		t.Errorf("the Notes tab lists %q, want ok.example.com", got)
	}
	for _, p := range f.Problems {
		var at []int
		for i, l := range lines {
			if strings.Contains(l, p.Text) {
				at = append(at, i)
			}
		}
		if len(at) != 1 {
			t.Errorf("the problem %q is shown %d times, want once: %s", p.Text, len(at), tabText(tab))
			continue
		}
		l := lines[at[0]]
		if !strings.Contains(l, fmt.Sprintf("line %d", p.Line)) && !slices.Contains(strings.Split(l, "\t"), fmt.Sprint(p.Line)) {
			t.Errorf("the problem %q is shown as %q, without its line %d", p.Text, l, p.Line)
		}
		if at[0] > rowAt[0] {
			t.Errorf("the problem %q is shown after the notes: %s", p.Text, tabText(tab))
		}
	}

	only := notes.Parse([]byte("# Notes\n\n## IP 999.1.1.1\n\nbad\n"))
	tab = notesTab(t, Results{Notes: only, NotesProblem: only.Problems[0]}, time.UTC)
	if lines, rowAt := tabLines(tab); len(rowAt) != 0 || !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, only.Problems[0].Text) }) {
		t.Errorf("a notes.md with only a problem gives the tab %s, want the problem and no notes", tabText(tab))
	}

	readErr := errors.New("cannot read notes.md: permission denied")
	tab = notesTab(t, Results{NotesProblem: readErr}, time.UTC)
	lines, rowAt = tabLines(tab)
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, "permission denied") }) || len(rowAt) != 0 {
		t.Errorf("a notes.md that can't be read gives the tab %s, want its error alone", tabText(tab))
	}

	for _, c := range []struct {
		what string
		res  Results
	}{
		{"no notes.md", Results{}},
		{"a notes.md with only a preamble", Results{Notes: notes.Parse([]byte("# Notes\n\nWritten by nyx view.\n"))}},
	} {
		if tab, ok := NotesTab(c.res, time.UTC); ok {
			t.Errorf("%s gives the Notes tab %s, want none", c.what, tabText(tab))
		}
	}
	if _, ok := NotesTab(Results{Notes: notes.File{Unknown: []notes.Unknown{{Heading: "widget thing-1"}}}}, time.UTC); !ok {
		t.Error("a notes.md with only an entry of unknown kind gives no Notes tab, want one")
	}
}

// statusFiles are results that show the notes of statusNotes through a row, a TXT line, a
// technologies heading with no version, a Changes row and a URL's host, but not nowhere's.
var statusFiles = map[string][]fields{
	"resolutions.csv":      {{"name": "www.example.com", "type": "A", "value": "192.0.2.10", "source": "resolve"}},
	TechnologiesFile:       {{"technology": "nginx", "version": "1.18.0", "host": "app.example.com", "port": "443", "url": "https://app.example.com"}},
	"changes.csv":          {{"change": "new", "kind": "hostname", "key": "changed.example.com", "scope": "in-scope"}},
	"risk-web-posture.csv": {{"severity": "low", "url": "https://implied.example.com/login", "type": "missing-hsts"}},
}

// statusNotes is a notes.md with a note on each value of statusFound and on nowhere.example.com.
var statusNotes = "# Notes\n\n" +
	"## hostname www.example.com\n\nrow\n\n" +
	"## hostname txt.example.com\n\nTXT line\n\n" +
	"## technology nginx\n\nheading\n\n" +
	"## hostname changed.example.com\n\nChanges row\n\n" +
	"## hostname implied.example.com\n\nURL host\n\n" +
	"## hostname nowhere.example.com\n\nnowhere\n"

// statusFound are the values of statusNotes that statusFiles show.
var statusFound = []string{"www.example.com", "txt.example.com", "nginx", "changed.example.com", "implied.example.com"}

// writeStatusDir writes statusFiles, subdomains.txt and statusNotes into a new directory, and
// extra, by name, there too.
func writeStatusDir(t *testing.T, extra map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for file, rows := range statusFiles {
		write(t, dir, file, schemaCSV(t, file, rows...))
	}
	write(t, dir, "subdomains.txt", "txt.example.com\n")
	write(t, dir, "notes.md", statusNotes)
	for name, content := range extra {
		write(t, dir, name, content)
	}
	return dir
}

// A note is found when a row, TXT line, group heading or Changes row of a results file shows it;
// one that isn't is not found, or not checked when a file the schema knows failed to read. A file
// in Other that failed to read is ignored.
func TestNotesTab_Statuses(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what    string
		extra   map[string]string
		failed  string // a file that fails to read
		nowhere string // the status of the note shown nowhere
	}{
		{"every file read", nil, "", "not found"},
		{"a schema file failed to read", map[string]string{"urls.csv": "url,host\nonly-one-field\n"}, "urls.csv", "not checked"},
		{"an Other file failed to read", map[string]string{"extra.csv": "host,url\nonly-one-field\n"}, "extra.csv", "not found"},
	} {
		res := mustRead(t, writeStatusDir(t, c.extra))
		if c.failed != "" && section(t, res, c.failed).Problem == "" {
			t.Fatalf("%s: %s read without a problem", c.what, c.failed)
		}
		sec := notesOf(t, notesTab(t, res, time.UTC))
		if got := cellOf(t, sec, "nowhere.example.com", "status"); got != c.nowhere {
			t.Errorf("%s: the note shown nowhere has the status %q, want %q", c.what, got, c.nowhere)
		}
		for _, v := range statusFound {
			if got := cellOf(t, sec, v, "status"); got == "not found" || got == "not checked" {
				t.Errorf("%s: the note on %s, which a line shows, has the status %q", c.what, v, got)
			}
		}
	}
}
