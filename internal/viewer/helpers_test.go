package viewer

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The directories the tests open. The model never touches them: Options.Read is faked.
const (
	testParent = "/work/results"
	testDir    = "/work/results/acme"
)

const sizeMessage = "Make the terminal at least 80×16"

// working is the notice row during a read at readAt, its spinner standing still.
var working = screen.Spinner(readAt) + " Working…"

// readAt is the local time Options.Now gives in every test, and readStamp how the notice row
// shows it.
var readAt = time.Date(2026, 11, 1, 9, 30, 15, 0, time.UTC)

const readStamp = "read 09:30:15"

// clock is an Options.Now a test moves on.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *clock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// opt makes c the viewer's clock.
func (c *clock) opt() vtOpt { return func(cfg *vtConfig) { cfg.o.Now = c.get } }

// tabOrder is every tab, in order; Other is shown only when the results have it.
var tabOrder = results.TabNames()

// roleStart is the escape sequence that starts text in role of group g at depth d; "" when
// there is none.
func roleStart(d palette.Depth, g palette.Group, role string) string {
	p, _, _ := strings.Cut(d.Text(g, role, "\x00"), "\x00")
	return p
}

// kp turns a key name into the message Bubble Tea sends for it.
func kp(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "right":
		return tea.KeyPressMsg{Code: tea.KeyRight}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome}
	case "end":
		return tea.KeyPressMsg{Code: tea.KeyEnd}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	case "ctrl+a":
		return tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl}
	case "ctrl+e":
		return tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl}
	case "ctrl+u":
		return tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "delete":
		return tea.KeyPressMsg{Code: tea.KeyDelete}
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	}
	r := []rune(s)
	if len(r) != 1 {
		panic("kp: unknown key " + s)
	}
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

// vt drives one model.
type vt struct {
	t      *testing.T
	m      *model
	w, h   int
	frames []string // every frame drawn, raw

	mu    sync.Mutex
	reads []string // the directories Read was asked for
}

type vtConfig struct {
	o    Options
	read func(ctx context.Context, dir string) (results.Results, error)
}

type vtOpt func(*vtConfig)

func atSize(w, h int) vtOpt { return func(c *vtConfig) { c.o.Width, c.o.Height = w, h } }

func atDepth(d palette.Depth) vtOpt { return func(c *vtConfig) { c.o.Depth = d } }

// reading replaces the Read that returns the test's results.
func reading(fn func(ctx context.Context, dir string) (results.Results, error)) vtOpt {
	return func(c *vtConfig) { c.read = fn }
}

func newVT(t *testing.T, f results.Found, res func(dir string) results.Results, opts ...vtOpt) *vt {
	t.Helper()
	c := vtConfig{o: Options{Width: 80, Height: 16, Depth: palette.None, Now: func() time.Time { return readAt }}}
	c.read = func(_ context.Context, dir string) (results.Results, error) { return res(dir), nil }
	for _, opt := range opts {
		opt(&c)
	}
	h := &vt{t: t, w: c.o.Width, h: c.o.Height}
	read := c.read
	c.o.Read = func(ctx context.Context, dir string) (results.Results, error) {
		h.mu.Lock()
		h.reads = append(h.reads, dir)
		h.mu.Unlock()
		return read(ctx, dir)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.m = newModel(ctx, f, c.o)
	h.snap()
	return h
}

// open opens the results directory testDir, whose Read returns res at once, and delivers the
// read's result.
func open(t *testing.T, res results.Results, opts ...vtOpt) *vt {
	t.Helper()
	h := newVT(t, results.Found{Parent: testDir, Dir: testDir}, func(string) results.Results { return res }, opts...)
	h.run(h.m.Init())
	return h
}

// opening opens testDir and leaves its read undelivered, as a Read that has not returned.
func opening(t *testing.T, opts ...vtOpt) *vt {
	t.Helper()
	h := newVT(t, results.Found{Parent: testDir, Dir: testDir}, func(string) results.Results { return results.Results{} }, opts...)
	h.m.Init()
	h.snap()
	return h
}

// choose shows the chooser over names in testParent; opening one reads byName[name].
func choose(t *testing.T, names []string, byName map[string]results.Results, opts ...vtOpt) *vt {
	t.Helper()
	h := newVT(t, results.Found{Parent: testParent, Choices: names}, func(dir string) results.Results {
		return byName[filepath.Base(dir)]
	}, opts...)
	h.run(h.m.Init())
	return h
}

func (h *vt) snap() string {
	f, _ := h.m.View()
	h.frames = append(h.frames, f)
	return f
}

// press sends each key and returns the last command, without running it.
func (h *vt) press(keys ...string) tea.Cmd {
	h.t.Helper()
	var cmd tea.Cmd
	for _, k := range keys {
		cmd = h.m.Update(kp(k))
		h.snap()
	}
	return cmd
}

// repeat presses key n times.
func (h *vt) repeat(key string, n int) {
	h.t.Helper()
	for range n {
		h.press(key)
	}
}

func (h *vt) send(msg tea.Msg) tea.Cmd {
	cmd := h.m.Update(msg)
	h.snap()
	return cmd
}

// paste delivers s as a bracketed paste.
func (h *vt) paste(s string) tea.Cmd { return h.send(tea.PasteMsg{Content: s}) }

// typeText presses each rune of s as a key.
func (h *vt) typeText(s string) {
	h.t.Helper()
	for _, r := range s {
		h.press(string(r))
	}
}

func (h *vt) resize(w, ht int) {
	h.w, h.h = w, ht
	h.send(tea.WindowSizeMsg{Width: w, Height: ht})
}

// run runs cmd and delivers the messages it gives, other than a quit. The commands those
// messages return are not run.
func (h *vt) run(cmd tea.Cmd) {
	for _, msg := range collect(cmd) {
		if _, quit := msg.(tea.QuitMsg); !quit {
			h.send(msg)
		}
	}
}

func (h *vt) readDirs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.reads...)
}

// collect runs cmd, and each command of a batch, and returns their messages. A command that
// has not returned within two seconds gives nothing.
func collect(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-ch:
	case <-time.After(2 * time.Second):
		return nil
	}
	if b, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range b {
			out = append(out, collect(c)...)
		}
		return out
	}
	if msg == nil {
		return nil
	}
	return []tea.Msg{msg}
}

// quits reports whether cmd quits the program.
func quits(cmd tea.Cmd) bool {
	for _, msg := range collect(cmd) {
		if _, ok := msg.(tea.QuitMsg); ok {
			return true
		}
	}
	return false
}

// The frame, raw and plain, and its parts.

func (h *vt) raw() string {
	f, _ := h.m.View()
	return f
}

func (h *vt) lines() []string { return strings.Split(fixture.StripSGR(h.raw()), "\n") }

func (h *vt) rawLines() []string { return strings.Split(h.raw(), "\n") }

// line is line i of the plain frame, counting from the end when i is negative; "" when absent.
func (h *vt) line(i int) string {
	ls := h.lines()
	if i < 0 {
		i += len(ls)
	}
	if i < 0 || i >= len(ls) {
		return ""
	}
	return ls[i]
}

func (h *vt) header() string { return h.line(0) }
func (h *vt) tabRow() string { return h.line(1) }
func (h *vt) rule() string   { return h.line(2) }
func (h *vt) notice() string { return h.line(-3) }

func (h *vt) footer() (string, string) { return h.line(-2), h.line(-1) }

// body is the plain lines between the rule and the notice row.
func (h *vt) body() []string {
	ls := h.lines()
	if len(ls) < 7 {
		return nil
	}
	return ls[3 : len(ls)-3]
}

// bodyText is the plain body as one text.
func (h *vt) bodyText() string { return strings.Join(h.body(), "\n") }

func (h *vt) rawBody() []string {
	ls := h.rawLines()
	if len(ls) < 7 {
		return nil
	}
	return ls[3 : len(ls)-3]
}

// selected is the body line with the pointer, and its index; -1 when there is none.
func (h *vt) selected() (int, string) {
	for i, l := range h.body() {
		if strings.HasPrefix(l, ">") {
			return i, l
		}
	}
	return -1, ""
}

// find is the index of the first body line that holds sub; -1 when none does.
func (h *vt) find(sub string) int {
	for i, l := range h.body() {
		if strings.Contains(l, sub) {
			return i
		}
	}
	return -1
}

var position = regexp.MustCompile(`(\d+)/(\d+)\s*$`)

// pos is the position indicator at the right end of the rule.
func (h *vt) pos() string {
	m := position.FindStringSubmatch(h.rule())
	if m == nil {
		return ""
	}
	return m[1] + "/" + m[2]
}

// toTab presses right until name is the selected tab.
func (h *vt) toTab(name string) {
	h.t.Helper()
	for range len(tabOrder) + 1 {
		if strings.Contains(h.tabRow(), "["+name+"]") {
			return
		}
		h.press("right")
	}
	h.t.Fatalf("no tab %q in the tab row %q", name, h.tabRow())
}

// colOf is the terminal column where sub first starts in l; -1 when it is absent.
func colOf(l, sub string) int {
	before, _, ok := strings.Cut(l, sub)
	if !ok {
		return -1
	}
	return layout.Measure(before)
}

// from is l from terminal column col on.
func from(l string, col int) string {
	head, _ := screen.Take(l, col)
	return l[len(head):]
}

// The results the tests show.

// cellsOf gives each value its width; no values give nil, as for an empty CSV's header.
func cellsOf(vals []string) []results.Cell {
	if len(vals) == 0 {
		return nil
	}
	out := make([]results.Cell, len(vals))
	for i, v := range vals {
		out[i] = results.Cell{Text: v, Width: layout.Measure(v)}
	}
	return out
}

func csvFile(name string, header []string, rows ...[]string) results.Section {
	s := results.Section{File: name, Format: results.CSV, Header: cellsOf(header)}
	for _, r := range rows {
		s.Rows = append(s.Rows, cellsOf(r))
	}
	return results.Prepare(s)
}

func txtFile(name string, lines ...string) results.Section {
	s := results.Section{File: name, Format: results.TXT}
	for _, l := range lines {
		s.Rows = append(s.Rows, cellsOf([]string{l}))
	}
	return results.Prepare(s)
}

// dated adds the three columns nyx ends every CSV with.
func dated(cols ...string) []string { return append(cols, "current", "first_seen", "last_seen") }

// current adds a current row's last three cells.
func current(vals ...string) []string { return append(vals, "true", "2026-10-01", "2026-10-30") }

// tabs holds each tab's sections by name.
type tabs map[string][]results.Section

// build gives the first seven tabs always, and Other only when it has sections.
func build(ts tabs) results.Results {
	var r results.Results
	for _, name := range tabOrder {
		if name == "Other" && len(ts[name]) == 0 {
			continue
		}
		r.Tabs = append(r.Tabs, results.Tab{Name: name, Sections: ts[name]})
	}
	return r
}

// notCurrent adds the last three cells of a row no longer current.
func notCurrent(vals ...string) []string { return append(vals, "false", "2026-09-01", "2026-09-30") }

// candidateCols are candidates.csv's columns.
var candidateCols = dated("type", "value", "sources", "evidence_count", "confidence")

// candidateRow is a current hostname row of candidates.csv for host. Its other cells are
// hostname, crt, 1 and low, so a filter of one of their letters matches every row.
func candidateRow(host string) []string { return current("hostname", host, "crt", "1", "low") }

// oldCandidateRow is candidateRow for host, no longer current.
func oldCandidateRow(host string) []string { return notCurrent("hostname", host, "crt", "1", "low") }

// candidates is candidates.csv, a file that is not grouped, with a current row for each host,
// in order.
func candidates(hosts ...string) results.Section {
	var rows [][]string
	for _, host := range hosts {
		rows = append(rows, candidateRow(host))
	}
	return csvFile("candidates.csv", candidateCols, rows...)
}

// scopeRows is candidates.csv with n current hostname rows, h1.example.com up.
func scopeRows(n int) results.Section {
	hosts := make([]string, n)
	for i := range n {
		hosts[i] = hostN(i + 1)
	}
	return candidates(hosts...)
}

// groupCount is the row count a group heading ends with.
var groupCount = regexp.MustCompile(`  (\d+ of )?\d+ rows?$`)

// markedAt reports whether the plain body line l has a fold marker at column col.
func markedAt(l string, col int) bool {
	at := from(l, col)
	return strings.HasPrefix(at, "▾ ") || strings.HasPrefix(at, "▸ ")
}

// groupMarked reports whether the plain body line l is a group heading: a fold marker at
// column 4 and a row count at its end. A row of a file that is not grouped has its marker at
// column 4 too, and no count.
func groupMarked(l string) bool {
	return markedAt(l, 4) && groupCount.MatchString(strings.TrimRight(l, " "))
}

// headingMarked reports whether the plain body line l is a file's or a group's heading.
func headingMarked(l string) bool { return markedAt(l, 2) || groupMarked(l) }

// headingsOf are the file and group headings of body, without pointer or indent.
func headingsOf(body []string) []string {
	var out []string
	for _, l := range body {
		if headingMarked(l) {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(l, ">")))
		}
	}
	return out
}

func hostN(i int) string { return "h" + strconv.Itoa(i) + ".example.com" }

func mustHave(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("missing %q in:\n%s", sub, s)
		}
	}
}

func mustNotHave(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			t.Errorf("unexpected %q in:\n%s", sub, s)
		}
	}
}
