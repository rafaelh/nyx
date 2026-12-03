package viewer

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// fltHosts is candidates.csv, a file that is not grouped, with one current hostname row for
// each name, in order. Its other cells are hostname, crt, 1 and low, so a filter of one of their
// letters matches every row.
func fltHosts(names ...string) results.Section {
	var rows [][]string
	for _, n := range names {
		rows = append(rows, current("hostname", n, "crt", "1", "low"))
	}
	return csvFile("candidates.csv", dated("type", "value", "sources", "evidence_count", "confidence"), rows...)
}

// fltCursor is the terminal cursor the frame shows; nil when it shows none.
func fltCursor(h *vt) *tea.Cursor {
	_, c := h.m.View()
	return c
}

// fltBody is the plain body as one text.
func fltBody(h *vt) string { return strings.Join(h.body(), "\n") }

// fltShows checks that the body holds every one of shown and none of hidden.
func fltShows(t *testing.T, h *vt, step string, shown, hidden []string) {
	t.Helper()
	body := fltBody(h)
	for _, s := range shown {
		if !strings.Contains(body, s) {
			t.Errorf("%s: %q is not shown:\n%s", step, s, body)
		}
	}
	for _, s := range hidden {
		if strings.Contains(body, s) {
			t.Errorf("%s: %q is shown:\n%s", step, s, body)
		}
	}
}

// fltMarked reports whether the tab called name is marked ∅ on the tab row.
func fltMarked(h *vt, name string) bool {
	row := h.tabRow()
	return strings.Contains(row, " "+name+"∅") || strings.HasPrefix(row, name+"∅") || strings.Contains(row, "["+name+"]∅")
}

// Each key typed into the field narrows the rows at once, and every tab with them: the Hosts
// tab's TXT file is narrowed too, which the tab row shows while the field is still open.
func TestFilter_TypingNarrowsEveryTabAfterEachKey(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{
		"Scope": {fltHosts("alpha.example.com", "alpine.example.com", "beta.example.com")},
		"Hosts": {txtFile("subdomains.txt", "alps.example.net", "zulu.example.net")},
	}), atSize(80, 30))
	h.press("/")
	all := []string{"alpha.example.com", "alpine.example.com", "beta.example.com"}
	for _, step := range []struct {
		key            string
		shown, hidden  []string
		hostsAllHidden bool
	}{
		{"a", all, nil, false},
		{"l", all[:2], all[2:], false},
		{"p", all[:2], all[2:], false},
		{"h", all[:1], all[1:], true},
		{"backspace", all[:2], all[2:], false},
	} {
		h.press(step.key)
		fltShows(t, h, "after "+step.key, step.shown, step.hidden)
		if got := fltMarked(h, "Hosts"); got != step.hostsAllHidden {
			t.Errorf("after %s the Hosts tab is marked ∅: %v, want %v (tab row %q)", step.key, got, step.hostsAllHidden, h.tabRow())
		}
	}
	h.press("enter")
	h.toTab("Hosts")
	fltShows(t, h, "Hosts under alp", []string{"alps.example.net"}, []string{"zulu.example.net"})
}

// A column that is not drawn is matched like any other.
func TestFilter_MatchesAColumnThatIsNotDrawn(t *testing.T) {
	t.Parallel()
	pad18 := func(s string) string { return s + strings.Repeat("-", 18-len(s)) }
	h := open(t, build(tabs{"Scope": {csvFile("notes.csv", []string{"a", "b", "c", "d", "e"},
		[]string{pad18("first-row"), pad18("b"), pad18("c"), pad18("d"), pad18("zz-marker-one")},
		[]string{pad18("second-row"), pad18("b"), pad18("c"), pad18("d"), pad18("zz-marker-two")},
	)}}))
	if strings.Contains(fltBody(h), "zz-marker") {
		t.Fatalf("column e is drawn, so this test proves nothing:\n%s", fltBody(h))
	}
	h.press("/")
	h.typeText("marker-two")
	fltShows(t, h, "filter marker-two", []string{"second-row"}, []string{"first-row"})
}

// Case is ignored on both sides.
func TestFilter_IgnoresCase(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {fltHosts("MixedCase.Example.com", "other.example.com")}})
	for _, typed := range []string{"mixedcase", "MIXEDCASE", "mIxEdCaSe"} {
		t.Run(typed, func(t *testing.T) {
			t.Parallel()
			h := open(t, res)
			h.press("/")
			h.typeText(typed)
			fltShows(t, h, "filter "+typed, []string{"MixedCase.Example.com"}, []string{"other.example.com"})
		})
	}
}

// A value drawn cut with … is matched on its whole text, and never on the …
func TestFilter_ACutValueMatchesOnItsWholeText(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("abcdefghij", 4) + "-tailmark"
	h := open(t, build(tabs{"Scope": {csvFile("notes.csv", []string{"a", "b"},
		[]string{long, "x-one"}, []string{"short", "x-two"})}}))
	body := fltBody(h)
	if strings.Contains(body, "tailmark") || !strings.Contains(body, "…") {
		t.Fatalf("the long value is not drawn cut, so this test proves nothing:\n%s", body)
	}
	h.press("/")
	h.typeText("tailmark")
	fltShows(t, h, "filter tailmark", []string{"x-one"}, []string{"x-two"})
	h.press("ctrl+u")
	h.typeText("…")
	fltShows(t, h, "filter …", nil, []string{"x-one", "x-two"})
	if got := strings.TrimSpace(from(headingLine(h, "notes.csv"), 2)); got != "▾ notes.csv  0 of 2 rows" {
		t.Errorf("heading under a filter of … = %q, want ▾ notes.csv  0 of 2 rows", got)
	}
}

// fltWriteCSV writes a CSV file of header and rows into dir.
func fltWriteCSV(t *testing.T, dir, name string, header []string, rows ...[]string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	w := csv.NewWriter(f)
	if err := w.WriteAll(append([][]string{header}, rows...)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// Read from a real file, a value written with the spreadsheet-safety quote matches without it,
// and one written with a terminal escape matches on the text left once the escape is removed.
func TestFilter_MatchesTheValueAsReadNotAsWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fltWriteCSV(t, dir, "candidates.csv", dated("type", "value", "sources", "evidence_count", "confidence"),
		current("hostname", "'=formula.example.com", "crt", "1", "low"),
		current("hostname", "esc\x1b[31mape.example.com", "crt", "1", "low"),
		current("hostname", "plain.example.com", "crt", "1", "low"))
	readFiles := reading(results.Read)
	for _, c := range []struct {
		typed         string
		shown, hidden []string
	}{
		{"=formula", []string{"=formula.example.com"}, []string{"escape.example.com", "plain.example.com"}},
		{"'=", nil, []string{"formula.example.com", "escape.example.com", "plain.example.com"}},
		{"escape", []string{"escape.example.com"}, []string{"formula.example.com", "plain.example.com"}},
		{"[31m", nil, []string{"formula.example.com", "escape.example.com", "plain.example.com"}},
	} {
		t.Run(c.typed, func(t *testing.T) {
			t.Parallel()
			h := newVT(t, results.Found{Parent: dir, Dir: dir}, nil, readFiles)
			h.run(h.m.Init())
			fltShows(t, h, "before filtering", []string{"=formula.example.com", "escape.example.com", "plain.example.com"}, nil)
			h.press("/")
			h.typeText(c.typed)
			fltShows(t, h, "filter "+c.typed, c.shown, c.hidden)
		})
	}
}

// current, first_seen and last_seen are not matched; another date column is.
func TestFilter_SkipsCurrentAndTheSeenDates(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {csvFile("certs.csv", dated("name", "tls_expiry"),
		current("one.example.com", "2026-12-31"),
		current("two.example.com", "none"),
		[]string{"three.example.com", "none", "false", "2026-09-01", "2026-09-30"},
	)}})
	all := []string{"one.example.com", "two.example.com", "three.example.com"}
	for _, c := range []struct {
		typed string
		shown []string
	}{
		{"2026", all[:1]},
		{"true", nil},
		{"false", nil},
		{"10-30", nil},
	} {
		t.Run(c.typed, func(t *testing.T) {
			t.Parallel()
			h := open(t, res)
			h.press("/")
			h.typeText(c.typed)
			var hidden []string
			for _, n := range all {
				if !strings.Contains(strings.Join(c.shown, " "), n) {
					hidden = append(hidden, n)
				}
			}
			fltShows(t, h, "filter "+c.typed, c.shown, hidden)
		})
	}
}

// Inside the field, printable keys are text, the vertical and tab keys change nothing, and ←/→
// move the shown cursor within the text.
func TestFilter_TheFieldTakesEveryKey(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {fltHosts("one.example.com", "two.example.com")}, "Hosts": {txtFile("subdomains.txt", "a.example.net")}})
	h := open(t, res)
	if c := fltCursor(h); c != nil {
		t.Errorf("a cursor is shown before the field opens: %+v", *c)
	}
	h.press("/")
	for _, k := range []string{"q", "space", "j", "s", "?"} {
		if quits(h.press(k)) {
			t.Fatalf("%s in the field quit", k)
		}
	}
	if got := strings.TrimSpace(h.notice()); got != "/q js?" {
		t.Errorf("after typing q, space, j, s and ? the notice row is %q, want /q js?", got)
	}
	if l1, _ := h.footer(); strings.Contains(l1, "Sort") || strings.Contains(l1, "Scroll") {
		t.Errorf("s or ? acted as a key in the field: footer %q", l1)
	}
	h.press("ctrl+u")
	h.typeText("one")
	frame, cur := h.raw(), fltCursor(h)
	if cur == nil {
		t.Fatal("no cursor is shown while the field is open")
	}
	for _, k := range []string{"up", "down", "tab", "pgdown"} {
		h.press(k)
		if h.raw() != frame {
			t.Errorf("%s in the field changed the frame:\n%s\nwas\n%s", k, h.raw(), frame)
		}
		if c := fltCursor(h); c == nil || *c != *cur {
			t.Errorf("%s in the field moved the cursor to %v from %+v", k, c, *cur)
		}
	}
	row := h.h - 3
	end := colOf(h.notice(), "/one") + layout.Measure("/one")
	if cur.Y != row || cur.X != end {
		t.Errorf("the cursor is at %d,%d, want %d,%d: the end of %q on the notice row", cur.X, cur.Y, end, row, h.notice())
	}
	for _, step := range []struct {
		key    string
		x      int
		notice string
	}{
		{"left", end - 1, "/one"},
		{"left", end - 2, "/one"},
		{"x", end - 1, "/oxne"},
		{"right", end, "/oxne"},
		{"right", end + 1, "/oxne"},
		{"right", end + 1, "/oxne"},
		{"home", end - 3, "/oxne"},
		{"ctrl+e", end + 1, "/oxne"},
		{"ctrl+a", end - 3, "/oxne"},
		{"delete", end - 3, "/xne"},
		{"end", end, "/xne"},
		{"backspace", end - 1, "/xn"},
	} {
		h.press(step.key)
		c := fltCursor(h)
		if c == nil {
			t.Fatalf("after %s no cursor is shown", step.key)
		}
		if c.X != step.x || c.Y != row {
			t.Errorf("after %s the cursor is at %d,%d, want %d,%d", step.key, c.X, c.Y, step.x, row)
		}
		if got := strings.TrimSpace(h.notice()); got != step.notice {
			t.Errorf("after %s the notice row is %q, want %q", step.key, got, step.notice)
		}
		if !strings.HasPrefix(h.tabRow(), "[Scope]") {
			t.Errorf("after %s in the field the tab row is %q, want Scope still selected", step.key, h.tabRow())
		}
	}
}

// enter keeps the filter, esc clears it, and / reopens the field on the filter in force.
func TestFilter_EnterKeepsEscClearsSlashReopens(t *testing.T) {
	t.Parallel()
	names := []string{"one.example.com", "two.example.com", "three.example.com"}
	h := open(t, build(tabs{"Scope": {fltHosts(names...)}}))
	h.press("/")
	h.typeText("two")
	h.press("enter")
	if c := fltCursor(h); c != nil {
		t.Errorf("a cursor is shown after enter: %+v", *c)
	}
	if got := strings.TrimSpace(h.notice()); got != readStamp {
		t.Errorf("after enter the notice row is %q, want %q", got, readStamp)
	}
	fltShows(t, h, "after enter", names[1:2], []string{names[0], names[2]})
	h.press("/")
	if got := strings.TrimSpace(h.notice()); got != "/two" {
		t.Errorf("/ reopened the field as %q, want /two", got)
	}
	if c := fltCursor(h); c == nil || c.X != colOf(h.notice(), "/two")+4 {
		t.Errorf("/ reopened the field with the cursor at %v, want it at the end of %q", c, h.notice())
	}
	h.press("x")
	fltShows(t, h, "filter twox", nil, names)
	h.press("esc")
	if c := fltCursor(h); c != nil {
		t.Errorf("a cursor is shown after esc: %+v", *c)
	}
	fltShows(t, h, "after esc", names, nil)
	mustNotHave(t, h.header(), "filter:")
	if got := strings.TrimSpace(from(headingLine(h, "candidates.csv"), 2)); got != "▾ candidates.csv  3 rows" {
		t.Errorf("after esc the heading is %q, want the plain count", got)
	}
	h.press("/")
	if got := strings.TrimSpace(h.notice()); got != "/" {
		t.Errorf("/ after esc opened the field as %q, want it empty", got)
	}
}

// A paste goes into the open field sanitised, as does a typed bidi override, and is ignored
// while the field is closed. No frame draws the override.
func TestFilter_PasteAndBidiAreSanitised(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {csvFile("notes.csv", []string{"name", "note"},
		[]string{"one.example.com", "alpha beta"},
		[]string{"two.example.com", "alphabet"},
		[]string{"three.example.com", "gamma"},
	)}})
	all := []string{"one.example.com", "two.example.com", "three.example.com"}

	h := open(t, res)
	before := h.raw()
	if cmd := h.paste("gamma"); cmd != nil || h.raw() != before {
		t.Errorf("a paste with the field closed changed the frame:\n%s", h.raw())
	}

	for _, c := range []struct {
		name   string
		enter  func(h *vt)
		notice string
		shown  []string
	}{
		{"pasted newline", func(h *vt) { h.paste("alpha\nbeta") }, "/alpha beta", all[:1]},
		{"pasted bidi", func(h *vt) { h.paste("\u202ealpha\u2066") }, "/alpha", all[:2]},
		{"typed bidi", func(h *vt) { h.typeText("\u202ealpha") }, "/alpha", all[:2]},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := open(t, res)
			h.press("/")
			c.enter(h)
			if got := strings.TrimSpace(h.notice()); got != c.notice {
				t.Errorf("notice row = %q, want %q", got, c.notice)
			}
			hidden := all[len(c.shown):]
			fltShows(t, h, c.name, c.shown, hidden)
			h.press("enter")
			if !strings.Contains(h.header(), "filter: "+strings.TrimPrefix(c.notice, "/")) {
				t.Errorf("header = %q, want the sanitised filter", h.header())
			}
			for i, f := range h.frames {
				if strings.ContainsAny(f, "\u202e\u2066") {
					t.Errorf("frame %d draws a bidi override:\n%q", i, f)
				}
			}
		})
	}
}

// Inside the field q is text and ctrl+c quits.
func TestFilter_QIsTextAndCtrlCQuitsInTheField(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {fltHosts("one.example.com")}}))
	h.press("/")
	if quits(h.press("q")) {
		t.Fatal("q in the field quit")
	}
	if got := strings.TrimSpace(h.notice()); got != "/q" {
		t.Errorf("notice row = %q, want /q", got)
	}
	if !quits(h.press("ctrl+c")) {
		t.Error("ctrl+c in the field did not quit")
	}
}

// Each key that changes the filter changes the frame in the same Update, with no command.
func TestFilter_NarrowingIsDoneInTheSameUpdate(t *testing.T) {
	t.Parallel()
	names := []string{"one.example.com", "two.example.com"}
	h := open(t, build(tabs{"Scope": {nrwKeep(names...)}}))
	if cmd := h.press("/"); cmd != nil && quits(cmd) {
		t.Fatal("/ quit")
	}
	for _, step := range []struct {
		key           string
		shown, hidden []string
	}{
		{"t", names[1:], names[:1]},
		{"backspace", names, nil},
		{"o", names, nil},
		{"n", names[:1], names[1:]},
		{"enter", names[:1], names[1:]},
	} {
		if cmd := h.press(step.key); cmd != nil {
			t.Errorf("%s returned a command", step.key)
		}
		fltShows(t, h, "after "+step.key, step.shown, step.hidden)
	}
	h.press("/")
	if cmd := h.press("esc"); cmd != nil {
		t.Error("esc in the field returned a command")
	}
	fltShows(t, h, "after esc", names, nil)
}
