package viewer

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The note sidebar's helpers. The sidebar is max(40, a third of the window) wide at the right of
// the body, and the results are drawn in the columns to its left.

// nbSideWidth is how wide the sidebar is in a window w columns wide.
func nbSideWidth(w int) int { return max(40, w/3) }

// nbBodyWidth is how many columns the results keep beside the sidebar in a window w wide.
func nbBodyWidth(w int) int { return w - nbSideWidth(w) }

// nbLeft are the plain body lines cut to the results' columns, without trailing blanks.
func nbLeft(h *vt) []string {
	bw := nbBodyWidth(h.w)
	var out []string
	for _, l := range h.body() {
		head, _ := screen.Take(l, bw)
		out = append(out, strings.TrimRight(head, " "))
	}
	return out
}

// nbRight are the plain body lines from the sidebar's first column on.
func nbRight(h *vt) []string {
	bw := nbBodyWidth(h.w)
	var out []string
	for _, l := range h.body() {
		out = append(out, from(l, bw))
	}
	return out
}

// nbSide is the sidebar's part of the body as one text.
func nbSide(h *vt) string { return strings.Join(nbRight(h), "\n") }

// nbFrame is the whole plain frame as one text.
func nbFrame(h *vt) string { return strings.Join(h.lines(), "\n") }

// nbSideLine is the sidebar's part of the first body line whose sidebar part holds sub; "" when
// none does.
func nbSideLine(h *vt, sub string) string {
	for _, l := range nbRight(h) {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return ""
}

// nbSchemaCSV is file with the schema's columns and the run columns, each row given by column
// name, current unless it says otherwise. A column the file doesn't have fails the test.
func nbSchemaCSV(t *testing.T, file string, rows ...map[string]string) results.Section {
	t.Helper()
	header := slices.Concat(schema.MustLookup(file).Names(), schema.RunColumns)
	run := map[string]string{"current": "true", "first_seen": "2026-10-01", "last_seen": "2026-10-30"}
	var recs [][]string
	for _, r := range rows {
		for name := range r {
			if !slices.Contains(header, name) {
				t.Fatalf("%s has no column %q", file, name)
			}
		}
		rec := make([]string, len(header))
		for i, c := range header {
			v, ok := r[c]
			if !ok {
				v = run[c]
			}
			rec[i] = v
		}
		recs = append(recs, rec)
	}
	return results.NewCSV(file, header, recs...)
}

// nbHost is a hostname value.
func nbHost(s string) notes.Value { return notes.Value{Kind: notes.Hostname, Text: s} }

// nbEntry is a note on v with text, last changed at changed.
func nbEntry(v notes.Value, text string, changed time.Time) notes.Entry {
	return notes.Entry{Value: v, Text: text, Changed: changed}
}

// nbWith is res holding the notes entries.
func nbWith(res results.Results, entries ...notes.Entry) results.Results {
	res.Notes = notes.File{Entries: entries}
	return res
}

// nbHosts is a Hosts tab of subdomains.txt with lines, holding the notes entries.
func nbHosts(lines []string, entries ...notes.Entry) results.Results {
	return nbWith(build(tabs{"Hosts": {results.NewTXT("subdomains.txt", lines...)}}), entries...)
}

// nbChanged is when the notes the tests start with were last changed.
var nbChanged = time.Date(2026, 10, 20, 8, 0, 0, 0, time.FixedZone("AEDT", 11*60*60))

// nbSelect selects the first selectable line of the tab that holds sub.
func nbSelect(t *testing.T, h *vt, sub string) {
	t.Helper()
	h.press("home")
	for range 100 {
		if _, l := h.selected(); strings.Contains(l, sub) {
			return
		}
		h.press("down")
	}
	t.Fatalf("no selectable line holds %q:\n%s", sub, h.bodyText())
}

// nbStart presses + on the selection, which must open the sidebar on the value labelled label.
func nbStart(t *testing.T, h *vt, label string) {
	t.Helper()
	h.press("+")
	if nbSideLine(h, label) == "" {
		t.Fatalf("+ did not open a note on %q at the right of the body:\n%s", label, nbFrame(h))
	}
}

// nbOpenLine opens res at w×ht on the Hosts tab with the subdomains.txt line line selected, and
// starts a note on its hostname.
func nbOpenLine(t *testing.T, res results.Results, line string, w, ht int, opts ...vtOpt) *vt {
	t.Helper()
	h := open(t, res, append([]vtOpt{atSize(w, ht)}, opts...)...)
	h.toTab("Hosts")
	nbSelect(t, h, line)
	nbStart(t, h, "hostname "+line)
	return h
}

// nbDisk is a fake notes.md behind Options.Save. It records every request, and saves as
// notes.Save does: a request whose snapshot differs from the entry on disk is a conflict unless it
// overwrites, and empty or whitespace text deletes the note. Values compare exactly.
type nbDisk struct {
	mu      sync.Mutex
	entries []notes.Entry
	reqs    []notes.Request
	fail    error // the error every save returns while it is set
}

// nbDiskOf is a fake notes.md holding entries.
func nbDiskOf(entries ...notes.Entry) *nbDisk { return &nbDisk{entries: slices.Clone(entries)} }

func (d *nbDisk) save(_ context.Context, r notes.Request) (notes.File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reqs = append(d.reqs, r)
	if d.fail != nil {
		return notes.File{}, d.fail
	}
	i := slices.IndexFunc(d.entries, func(e notes.Entry) bool { return e.Value == r.Value })
	var disk notes.Snapshot
	if i >= 0 {
		disk = notes.Snapshot{Exists: true, Text: d.entries[i].Text, Changed: d.entries[i].Changed}
	}
	if !r.Overwrite && !nbSameSnapshot(disk, r.Snapshot) {
		return notes.File{}, &notes.ConflictError{Disk: disk}
	}
	e := notes.Entry{Value: r.Value, Text: r.Text, Changed: r.Now}
	switch {
	case strings.TrimSpace(r.Text) == "" && i >= 0:
		d.entries = slices.Delete(d.entries, i, i+1)
	case strings.TrimSpace(r.Text) == "":
	case i >= 0:
		d.entries[i] = e
	default:
		d.entries = append(d.entries, e)
	}
	return notes.File{Entries: slices.Clone(d.entries)}, nil
}

// set replaces what is on disk, as another viewer's save or a hand edit does.
func (d *nbDisk) set(entries ...notes.Entry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries = slices.Clone(entries)
}

// failWith makes every save fail with err, or succeed again when err is nil.
func (d *nbDisk) failWith(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fail = err
}

// requests are the saves asked for so far.
func (d *nbDisk) requests() []notes.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.reqs)
}

// last is the last save asked for, failing the test when there was none.
func (d *nbDisk) last(t *testing.T) notes.Request {
	t.Helper()
	reqs := d.requests()
	if len(reqs) == 0 {
		t.Fatal("Options.Save was never called")
	}
	return reqs[len(reqs)-1]
}

// nbSaving makes d the viewer's Options.Save.
func nbSaving(d *nbDisk) vtOpt { return func(c *vtConfig) { c.o.Save = d.save } }

func nbSameSnapshot(a, b notes.Snapshot) bool {
	return a.Exists == b.Exists && a.Text == b.Text && a.Changed.Equal(b.Changed)
}

// nbDrive runs cmd, sends the model the messages it gives, and runs and sends on what those
// return, a few rounds deep. It reports whether any of them quit the program.
func nbDrive(h *vt, cmd tea.Cmd) (quit bool) {
	for range 4 {
		var next []tea.Cmd
		for _, msg := range collect(cmd) {
			if _, ok := msg.(tea.QuitMsg); ok {
				quit = true
				continue
			}
			if c := h.send(msg); c != nil {
				next = append(next, c)
			}
		}
		if len(next) == 0 {
			return quit
		}
		cmd = tea.Batch(next...)
	}
	return quit
}

// nbControls are terminal controls a note's text must never reach the terminal with.
var nbControls = []string{"\x1b", "\x07", "\x08", "\r", "\u009b", "\u202e"}

// The sidebar is max(40, a third of the window) wide, with its left border on every body row at
// the first column the results don't use, and the value's label after the border; the frame
// stays within the window.
func TestNoteBar_WidthIsAThirdOfTheWindowOrForty(t *testing.T) {
	t.Parallel()
	for _, w := range []int{80, 200} {
		h := nbOpenLine(t, nbHosts([]string{"www.example.com"}), "www.example.com", w, 16)
		bw := nbBodyWidth(w)
		var border rune
		for i, l := range h.body() {
			cell := []rune(from(l, bw))
			if len(cell) == 0 || cell[0] == ' ' {
				t.Errorf("at %d columns body row %d has no border at column %d: %q", w, i, bw, l)
				continue
			}
			if border == 0 {
				border = cell[0]
			} else if cell[0] != border {
				t.Errorf("at %d columns body row %d has %q at column %d, want the border %q", w, i, cell[0], bw, border)
			}
		}
		at := -1
		for _, l := range h.body() {
			if c := colOf(l, "hostname www.example.com"); c >= 0 {
				at = c
				break
			}
		}
		if at <= bw || at > bw+3 {
			t.Errorf("at %d columns the label starts at column %d, want just after the border at %d", w, at, bw)
		}
		for i, l := range h.lines() {
			if lw := layout.Measure(l); lw > w {
				t.Errorf("at %d columns frame line %d is %d cells: %q", w, i, lw, l)
			}
		}
	}
}

// nbLongRows is candidates.csv with long values, and a short one to start the note from last.
func nbLongRows() results.Results {
	return build(tabs{"Scope": {results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "a-rather-long-hostname-for-the-layout-test.example.com", "crt;sourcealpha", "12", "medium"),
		current("hostname", "another-rather-long-hostname-for-the-layout.example.com", "crt", "3", "high"),
		current("hostname", "h1.example.com", "crt;sourcealpha;sourcebeta", "1", "low"),
	)}})
}

// nbHiddenLabel is the "+N columns" label of the body's header row, or "".
func nbHiddenLabel(lines []string) string {
	for _, l := range lines {
		if f := strings.Fields(l); len(f) >= 2 && strings.HasPrefix(f[len(f)-2], "+") && strings.HasPrefix(f[len(f)-1], "column") {
			return f[len(f)-2] + " " + f[len(f)-1]
		}
	}
	return ""
}

// At 80×16 the results beside the sidebar are laid out to the 40 columns left: long rows are cut
// there, more columns are hidden and the "+N columns" label ends there, and a row's details
// wrap there; none of it runs on into the sidebar.
func TestNoteBar_ResultsAreLaidOutToTheRemainingWidth(t *testing.T) {
	t.Parallel()
	h := open(t, nbLongRows())
	nbSelect(t, h, "h1.example.com")
	h.press("enter")
	before := nbHiddenLabel(h.body())
	nbStart(t, h, "hostname h1.example.com")
	left, right := nbLeft(h), nbRight(h)
	for i, r := range right {
		for _, tok := range []string{"rather", "sourcealpha", "2026-10-", "column", "sources:", "crt"} {
			if strings.Contains(r, tok) {
				t.Errorf("body row %d runs on into the sidebar with %q: %q", i, tok, h.body()[i])
			}
		}
	}
	after := nbHiddenLabel(left)
	if after == "" {
		t.Errorf("no hidden-column label in the results beside the sidebar:\n%s", strings.Join(left, "\n"))
	} else if before != "" && nbCount(after) <= nbCount(before) {
		t.Errorf("beside the sidebar the label is %q, and %q at the full width; want more columns hidden", after, before)
	}
	screentest.MustHave(t, strings.Join(left, "\n"), "sources:")
	if !slices.ContainsFunc(left, func(l string) bool { return strings.Contains(l, "a-rather") }) {
		t.Errorf("the long rows are not drawn beside the sidebar:\n%s", strings.Join(left, "\n"))
	}
}

// nbCount is N of "+N columns".
func nbCount(label string) int {
	n := 0
	for _, r := range strings.TrimPrefix(label, "+") {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// At 200 columns the results beside the sidebar are drawn exactly as a window as wide as the
// columns left draws them: the same cut rows, details and hidden-column label.
func TestNoteBar_ResultsMatchAWindowOfTheRemainingWidth(t *testing.T) {
	t.Parallel()
	const w = 200
	bw := nbBodyWidth(w)
	h := open(t, nbLongRows(), atSize(w, 16))
	ref := open(t, nbLongRows(), atSize(bw, 16))
	for _, v := range []*vt{h, ref} {
		nbSelect(t, v, "h1.example.com")
	}
	nbStart(t, h, "hostname h1.example.com")
	got, want := nbLeft(h), ref.body()
	for i := range want {
		want[i] = strings.TrimRight(want[i], " ")
	}
	if !slices.Equal(got, want) {
		t.Errorf("beside the sidebar the results are\n%s\nwant them as a %d-column window draws them\n%s",
			strings.Join(got, "\n"), bw, strings.Join(want, "\n"))
	}
}

// The header names the value's kind and value, and then the file and leading value of the line
// the note was started from; the text area holds the value's note.
func TestNoteBar_HeaderNamesTheValueAndWhereItWasStarted(t *testing.T) {
	t.Parallel()
	res := nbHosts([]string{"www.example.com"}, nbEntry(nbHost("www.example.com"), "checked by hand", nbChanged))
	h := nbOpenLine(t, res, "www.example.com", 200, 16)
	side := nbSide(h)
	screentest.MustHave(t, side, "hostname www.example.com", "from subdomains.txt: www.example.com", "checked by hand")
	first, second := strings.Index(side, "hostname www.example.com"), strings.Index(side, "from subdomains.txt")
	if first < 0 || second < 0 || first > second {
		t.Errorf("the header's second line is not below its first:\n%s", side)
	}
}

// A row's leading value is its first shown cell.
func TestNoteBar_ARowsLeadingValueIsItsFirstCell(t *testing.T) {
	t.Parallel()
	ips := nbSchemaCSV(t, "ips.csv", map[string]string{"ip": "192.0.2.10", "hostnames": "www.example.com;mail.example.com"})
	h := open(t, build(tabs{"Hosts": {ips}}), atSize(200, 30))
	h.toTab("Hosts")
	nbSelect(t, h, "192.0.2.10")
	h.press("+")
	if !strings.Contains(h.bodyText(), "hostname mail.example.com") {
		t.Fatalf("+ on the ips.csv row lists no hostname mail.example.com:\n%s", h.bodyText())
	}
	h.press("end", "enter")
	screentest.MustHave(t, nbSide(h), "hostname mail.example.com", "from ips.csv: 192.0.2.10")
}

// A value too long for the sidebar is cut with … within it.
func TestNoteBar_ALongValueIsCut(t *testing.T) {
	t.Parallel()
	long := "a-very-long-label-for-a-hostname.another-long-label-for-it.yet-another-long-label.example.com"
	h := open(t, nbHosts([]string{long}))
	h.toTab("Hosts")
	nbSelect(t, h, long[:30])
	h.press("+")
	l := nbSideLine(h, "hostname "+long[:20])
	if l == "" {
		t.Fatalf("+ on the TXT line opened no note naming its hostname at the right of the body:\n%s", nbFrame(h))
	}
	if strings.Contains(l, long) || !strings.Contains(l, "…") {
		t.Errorf("the header line is %q, want the hostname cut with …", l)
	}
	if w := layout.Measure(l); w > nbSideWidth(80) {
		t.Errorf("the header line is %d cells, wider than the sidebar's %d: %q", w, nbSideWidth(80), l)
	}
}

// The technologies file's heading starts a note on the technology with no version, and the
// header says it applies only where no version is known.
func TestNoteBar_ATechnologyHeadingSaysItHasNoVersion(t *testing.T) {
	t.Parallel()
	techs := nbSchemaCSV(t, "technologies.csv",
		map[string]string{"technology": "nginx", "version": "1.18.0", "categories": "Web servers", "host": "app.example.com",
			"port": "443", "url": "https://app.example.com", "found_by": "httpprobe"})
	h := open(t, build(tabs{"Web": {techs}}), atSize(300, 30))
	h.toTab("Web")
	nbSelect(t, h, "nginx")
	if _, l := h.selected(); strings.Contains(l, "app.example.com") {
		t.Fatalf("the selection is a row, want the nginx heading: %q", l)
	}
	nbStart(t, h, "technology nginx")
	side := nbSide(h)
	screentest.MustHave(t, side, "from technologies.csv: nginx")
	if !strings.Contains(strings.ToLower(side), "no version") {
		t.Errorf("the sidebar of the nginx heading's note does not say it applies only where no version is known:\n%s", side)
	}
	if strings.Contains(nbSideLine(h, "technology nginx"), "1.18.0") {
		t.Errorf("the heading's note is on a version: %q", nbSideLine(h, "technology nginx"))
	}
}

// Typed keys edit the note, S and q and + included; enter starts a new line; a paste keeps its
// line breaks. The footer shows the sidebar's keys, not the tabs'. ctrl+s saves what was typed.
func TestNoteBar_TypingEditsTheNote(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenLine(t, nbHosts([]string{"www.example.com"}), "www.example.com", 80, 16, nbSaving(d), besideSetup)
	l1, l2 := h.footer()
	footer := l1 + "\n" + l2
	screentest.MustHave(t, footer, "ctrl+s", "esc")
	screentest.MustNotHave(t, footer, "/ Filter", "s Sort", "+ Note", "? Keys")
	for _, k := range []string{"S", "q", "+", " ", "?"} {
		if cmd := h.press(k); quits(cmd) || asks(cmd, screen.SwitchMsg{}) {
			t.Fatalf("%q in the sidebar quit or asked for nyx setup", k)
		}
	}
	h.press("enter")
	h.typeText("x")
	h.paste("a\r\nb\rc\nd")
	screentest.MustHave(t, nbSide(h), "Sq+ ?")
	nbDrive(h, h.press("ctrl+s"))
	if got, want := d.last(t).Text, "Sq+ ?\nxa\nb\nc\nd"; got != want {
		t.Errorf("the note saved is %q, want %q", got, want)
	}
}

// The wheel scrolls the side it is over: over the sidebar its text, and over the results the
// results.
func TestNoteBar_TheWheelScrollsTheSideItIsOver(t *testing.T) {
	t.Parallel()
	var lines []string
	for i := range 30 {
		lines = append(lines, "line"+string(rune('a'+i/10))+string(rune('0'+i%10)))
	}
	res := nbWith(build(tabs{"Scope": {scopeRows(30)}}), nbEntry(nbHost(hostN(1)), strings.Join(lines, "\n"), nbChanged))
	h := open(t, res)
	nbSelect(t, h, hostN(1))
	nbStart(t, h, "hostname "+hostN(1))
	bw := nbBodyWidth(h.w)

	left, right := nbLeft(h), nbRight(h)
	for range 12 {
		h.send(tea.MouseWheelMsg{Button: tea.MouseWheelUp, X: bw + 5, Y: screen.BodyTop + 4})
	}
	if slices.Equal(nbRight(h), right) {
		t.Errorf("the wheel over the sidebar did not scroll it:\n%s", nbSide(h))
	}
	if !strings.Contains(nbSide(h), lines[0]) {
		t.Errorf("the wheel up over the sidebar did not reach the note's first line %q:\n%s", lines[0], nbSide(h))
	}
	if !slices.Equal(nbLeft(h), left) {
		t.Errorf("the wheel over the sidebar scrolled the results:\n%s\nwas\n%s", strings.Join(nbLeft(h), "\n"), strings.Join(left, "\n"))
	}

	left, right = nbLeft(h), nbRight(h)
	h.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 5, Y: screen.BodyTop + 4})
	if slices.Equal(nbLeft(h), left) {
		t.Errorf("the wheel over the results did not scroll them:\n%s", strings.Join(nbLeft(h), "\n"))
	}
	if !slices.Equal(nbRight(h), right) {
		t.Errorf("the wheel over the results scrolled the sidebar:\n%s\nwas\n%s", nbSide(h), strings.Join(right, "\n"))
	}
}

// Clicks on the results, on a tab and on the Setup button do nothing while the sidebar is open,
// and S is typed into the note, so nyx setup can't be shown over unsaved changes.
func TestNoteBar_ClicksAreIgnoredAndSetupCantBeShown(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}, "Hosts": {results.NewTXT("subdomains.txt", "www.example.com")}})
	d := nbDiskOf()
	h := open(t, res, nbSaving(d), besideSetup)
	nbSelect(t, h, hostN(1))
	nbStart(t, h, "hostname "+hostN(1))
	if asks(h.press("S"), screen.SwitchMsg{}) {
		t.Error("S in the sidebar asked for nyx setup")
	}
	before := h.raw()
	hosts := colOf(h.tabRow(), "Hosts")
	if hosts < 0 {
		t.Fatalf("no Hosts tab in the tab row %q", h.tabRow())
	}
	for _, c := range []struct {
		what string
		x, y int
	}{
		{"the file heading", 5, screen.BodyTop},
		{"a row", 8, screen.BodyTop + 2},
		{"the Hosts tab", hosts + 1, 1},
		{"the Setup button", h.w - 1, 1},
	} {
		if asks(h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: c.x, Y: c.y}), screen.SwitchMsg{}) {
			t.Errorf("a click on %s asked for nyx setup", c.what)
		}
		if h.raw() != before {
			t.Errorf("a click on %s changed the frame:\n%s\nwas\n%s", c.what, nbFrame(h), before)
		}
	}
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t).Text; got != "S" {
		t.Errorf("the note saved is %q, want the S typed", got)
	}
}

// While the sidebar is open its footer hints take clicks: with unsaved text, clicking esc Close
// asks about it. Clicks on the results, the tabs and the Setup button still change nothing.
func TestNoteBar_OnlyTheFooterTakesClicks(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}, "Hosts": {results.NewTXT("subdomains.txt", "www.example.com")}})
	d := nbDiskOf()
	h := open(t, res, nbSaving(d), besideSetup)
	nbSelect(t, h, hostN(1))
	nbStart(t, h, "hostname "+hostN(1))
	h.typeText("mine")
	before := h.raw()
	hosts := colOf(h.tabRow(), "Hosts")
	if hosts < 0 {
		t.Fatalf("no Hosts tab in the tab row %q", h.tabRow())
	}
	for _, c := range []struct {
		what string
		x, y int
	}{
		{"the file heading", 5, screen.BodyTop},
		{"a row", 8, screen.BodyTop + 2},
		{"the Hosts tab", hosts + 1, 1},
		{"the Setup button", h.w - 1, 1},
	} {
		if asks(h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: c.x, Y: c.y}), screen.SwitchMsg{}) {
			t.Errorf("a click on %s asked for nyx setup", c.what)
		}
		if h.raw() != before {
			t.Errorf("a click on %s changed the frame:\n%s\nwas\n%s", c.what, nbFrame(h), before)
		}
	}
	l1, _ := h.footer()
	c := colOf(l1, "esc Close")
	if c < 0 {
		t.Fatalf("the sidebar's footer has no esc Close: %q", l1)
	}
	nbDrive(h, h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: c + len("esc Close") - 1, Y: h.h - 2}))
	if !nbAsks(h) {
		t.Errorf("a click on esc Close with unsaved text did not ask about it:\n%s", nbFrame(h))
	}
	if n := len(d.requests()); n != 0 {
		t.Errorf("a click on esc Close saved %d times", n)
	}
}

// A note holding terminal controls is drawn without them in the picker of the noted values and
// the sidebar, its visible text still shown; saving it unchanged writes nothing.
func TestNoteBar_ControlsInANoteAreDrawnHarmlessly(t *testing.T) {
	t.Parallel()
	ips := nbSchemaCSV(t, "ips.csv", map[string]string{"ip": "192.0.2.10", "hostnames": "www.example.com;mail.example.com"})
	evil := "red\x1b[31m alert\x1b]0;pwned\x07 bell\x08\r over\u009b2J \u202eright"
	res := nbWith(build(tabs{"Hosts": {ips}}),
		nbEntry(nbHost("www.example.com"), evil, nbChanged),
		nbEntry(nbHost("mail.example.com"), evil, nbChanged),
		nbEntry(notes.Value{Kind: notes.Technology, Text: "ng\x1b[2Jinx"}, evil, nbChanged))
	d := nbDiskOf(res.Notes.Entries...)
	h := open(t, res, atSize(300, 30), nbSaving(d))
	h.toTab("Hosts")
	nbSelect(t, h, "192.0.2.10")
	h.press("+")
	if !strings.Contains(h.bodyText(), "hostname www.example.com") {
		t.Fatalf("+ on the ips.csv row lists no hostname www.example.com:\n%s", h.bodyText())
	}
	screentest.MustNotHave(t, h.raw(), nbControls...)
	h.press("home", "enter")
	if nbSideLine(h, "hostname www.example.com") == "" {
		t.Fatalf("choosing www.example.com opened no note on it:\n%s", nbFrame(h))
	}
	screentest.MustNotHave(t, h.raw(), nbControls...)
	screentest.MustHave(t, nbSide(h), "red", "alert", "bell", "over", "right")
	if len(h.lines()) != h.h {
		t.Errorf("the frame has %d lines, want %d", len(h.lines()), h.h)
	}
	for i, l := range h.lines() {
		if lw := layout.Measure(l); lw > h.w {
			t.Errorf("frame line %d is %d cells: %q", i, lw, l)
		}
	}
	nbDrive(h, h.press("ctrl+s"))
	if n := len(d.requests()); n != 0 {
		t.Errorf("saving the note as it was loaded called Options.Save %d times, want none", n)
	}
}
