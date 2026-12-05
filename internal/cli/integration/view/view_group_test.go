package view_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/output"
)

// terminal replays what nyx view writes, as a terminal would, so that a frame can be read back
// cell by cell: the renderer writes only the cells that changed, moving the cursor between them,
// so the text of the stream alone does not say where anything is drawn. It handles the parts of
// ECMA-48 and xterm that the renderer uses; every character is taken to be one cell wide. A
// newline also returns the carriage, as a terminal's output processing does: Bubble Tea relies on
// it when its input is not a terminal, as here (mapNl in its tea.go).
type terminal struct {
	w, h         int
	cells        [][]rune
	x, y         int
	top, bot     int // the scroll region, inclusive
	autowrap     bool
	insert       bool
	last         rune // the last character printed, for REP
	saveX, saveY int
}

// replay is the screen after out is written to a terminal of w×h cells, one string per line,
// with the blanks at the end of each line removed.
func replay(out string, w, h int) []string {
	t := &terminal{w: w, h: h, bot: h - 1, autowrap: true}
	t.clear()
	rs := []rune(out)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == 0x1b:
			i = t.escape(rs, i)
		case r == '\r':
			t.x = 0
		case r == '\n', r == '\v', r == '\f':
			t.x = 0
			t.index()
		case r == '\b':
			t.x = max(t.cx()-1, 0)
		case r == '\t':
			t.tab(1)
		case r < 0x20 || r == 0x7f:
		default:
			t.print(r)
		}
	}
	lines := make([]string, h)
	for y, row := range t.cells {
		lines[y] = strings.TrimRight(string(row), " ")
	}
	return lines
}

func (t *terminal) clear() {
	t.cells = make([][]rune, t.h)
	for y := range t.cells {
		t.cells[y] = t.blankRow()
	}
	t.x, t.y = 0, 0
}

func (t *terminal) blankRow() []rune { return []rune(strings.Repeat(" ", t.w)) }

// cx is the cursor's column, which is one past the last while a wrap is pending.
func (t *terminal) cx() int { return min(t.x, t.w-1) }

func (t *terminal) print(r rune) {
	if t.x >= t.w {
		if !t.autowrap {
			t.x = t.w - 1
		} else {
			t.x = 0
			t.index()
		}
	}
	row := t.cells[t.y]
	if t.insert {
		copy(row[t.x+1:], row[t.x:t.w-1])
	}
	row[t.x], t.last = r, r
	t.x++
}

// index moves down a line, scrolling the region at its bottom.
func (t *terminal) index() {
	switch {
	case t.y == t.bot:
		t.scrollUp(1)
	case t.y < t.h-1:
		t.y++
	}
}

// reverseIndex moves up a line, scrolling the region at its top.
func (t *terminal) reverseIndex() {
	switch {
	case t.y == t.top:
		t.scrollDown(1)
	case t.y > 0:
		t.y--
	}
}

func (t *terminal) scrollUp(n int) {
	for range min(n, t.bot-t.top+1) {
		copy(t.cells[t.top:t.bot], t.cells[t.top+1:t.bot+1])
		t.cells[t.bot] = t.blankRow()
	}
}

func (t *terminal) scrollDown(n int) {
	for range min(n, t.bot-t.top+1) {
		copy(t.cells[t.top+1:t.bot+1], t.cells[t.top:t.bot])
		t.cells[t.top] = t.blankRow()
	}
}

func (t *terminal) tab(n int) {
	for range n {
		t.x = min((t.cx()/8+1)*8, t.w-1)
	}
}

func (t *terminal) backTab(n int) {
	for range n {
		t.x = max((t.cx()-1)/8*8, 0)
	}
}

// escape handles the escape sequence that starts at rs[i], and returns the index of its last
// rune.
func (t *terminal) escape(rs []rune, i int) int {
	if i+1 >= len(rs) {
		return i
	}
	switch rs[i+1] {
	case '[':
		j := i + 2
		start := j
		for j < len(rs) && rs[j] >= 0x30 && rs[j] <= 0x3f {
			j++
		}
		params, inter := string(rs[start:j]), j
		for j < len(rs) && rs[j] >= 0x20 && rs[j] <= 0x2f {
			j++
		}
		if j >= len(rs) {
			return len(rs) - 1
		}
		if j == inter {
			t.csi(params, rs[j])
		}
		return j
	case ']', 'P', '_', '^', 'X': // a string, ended by BEL (OSC only) or ST
		for j := i + 2; j < len(rs); j++ {
			if rs[i+1] == ']' && rs[j] == 0x07 {
				return j
			}
			if rs[j] == 0x1b && j+1 < len(rs) && rs[j+1] == '\\' {
				return j + 1
			}
		}
		return len(rs) - 1
	case 'M':
		t.reverseIndex()
	case 'D':
		t.index()
	case 'E':
		t.x = 0
		t.index()
	case '7':
		t.saveX, t.saveY = t.x, t.y
	case '8':
		t.x, t.y = t.saveX, t.saveY
	case '(', ')', '*', '+', '#', ' ', '%':
		return min(i+2, len(rs)-1)
	}
	return i + 1
}

// csi handles a control sequence with params and its final byte.
func (t *terminal) csi(params string, final rune) {
	private := ""
	if params != "" && strings.ContainsRune("<=>?", rune(params[0])) {
		private, params = params[:1], params[1:]
	}
	var args []int
	if params != "" {
		for p := range strings.SplitSeq(params, ";") {
			p, _, _ = strings.Cut(p, ":")
			n, _ := strconv.Atoi(p)
			args = append(args, n)
		}
	}
	raw := func(k int) int {
		if k < len(args) {
			return args[k]
		}
		return 0
	}
	if private == "?" && (final == 'h' || final == 'l') {
		for _, a := range args {
			switch a {
			case 47, 1047, 1049:
				t.clear()
			case 7:
				t.autowrap = final == 'h'
			}
		}
		return
	}
	if private == "" && !t.move(final, args, raw) {
		t.edit(final, args, raw)
	}
}

// move handles a control sequence that moves the cursor, and reports whether final is one.
func (t *terminal) move(final rune, args []int, raw func(int) int) bool {
	n := max(raw(0), 1)
	clampX := func(x int) int { return max(min(x, t.w-1), 0) }
	clampY := func(y int) int { return max(min(y, t.h-1), 0) }
	switch final {
	case 'A':
		t.y = clampY(t.y - n)
	case 'B':
		t.y = clampY(t.y + n)
	case 'C':
		t.x = clampX(t.cx() + n)
	case 'D':
		t.x = clampX(t.cx() - n)
	case 'E':
		t.x, t.y = 0, clampY(t.y+n)
	case 'F':
		t.x, t.y = 0, clampY(t.y-n)
	case 'G', '`':
		t.x = clampX(n - 1)
	case 'd':
		t.y = clampY(n - 1)
	case 'H', 'f':
		t.y, t.x = clampY(max(raw(0), 1)-1), clampX(max(raw(1), 1)-1)
	case 'I':
		t.tab(n)
	case 'Z':
		t.backTab(n)
	case 'r':
		top, bot := max(raw(0), 1)-1, t.h-1
		if raw(1) > 0 {
			bot = min(raw(1), t.h) - 1
		}
		if top < bot {
			t.top, t.bot = top, bot
		}
		t.x, t.y = 0, 0
	case 'h', 'l':
		if slices.Contains(args, 4) {
			t.insert = final == 'h'
		}
	default:
		return false
	}
	return true
}

// edit handles a control sequence that changes cells.
func (t *terminal) edit(final rune, args []int, raw func(int) int) {
	n := max(raw(0), 1)
	row := t.cells[t.y]
	switch final {
	case 'J':
		t.eraseDisplay(raw(0))
	case 'K':
		t.eraseLine(raw(0))
	case 'X':
		for x := t.cx(); x < min(t.cx()+n, t.w); x++ {
			row[x] = ' '
		}
	case '@':
		x := t.cx()
		k := min(n, t.w-x)
		copy(row[x+k:], row[x:t.w-k])
		for i := x; i < x+k; i++ {
			row[i] = ' '
		}
	case 'P':
		x := t.cx()
		k := min(n, t.w-x)
		copy(row[x:], row[x+k:])
		for i := t.w - k; i < t.w; i++ {
			row[i] = ' '
		}
	case 'L', 'M':
		if t.y < t.top || t.y > t.bot {
			return
		}
		top := t.top
		t.top = t.y
		if final == 'L' {
			t.scrollDown(n)
		} else {
			t.scrollUp(n)
		}
		t.top, t.x = top, 0
	case 'S':
		t.scrollUp(n)
	case 'T':
		t.scrollDown(n)
	case 'b':
		for range n {
			t.print(t.last)
		}
	}
}

func (t *terminal) eraseLine(mode int) {
	row, x := t.cells[t.y], t.cx()
	from, to := x, t.w
	switch mode {
	case 1:
		from, to = 0, x+1
	case 2:
		from = 0
	}
	for i := from; i < to; i++ {
		row[i] = ' '
	}
}

func (t *terminal) eraseDisplay(mode int) {
	switch mode {
	case 0:
		t.eraseLine(0)
		for y := t.y + 1; y < t.h; y++ {
			t.cells[y] = t.blankRow()
		}
	case 1:
		t.eraseLine(1)
		for y := range t.y {
			t.cells[y] = t.blankRow()
		}
	default:
		for y := range t.cells {
			t.cells[y] = t.blankRow()
		}
	}
}

// groupedFindings is a risk-ports.csv with the columns nyx recon writes: two high rows, a low
// row and a row no longer current, whose severity is empty, out of severity order.
func groupedFindings(t *testing.T) string {
	t.Helper()
	var cols []string
	for _, f := range output.Default() {
		if f.Name == "risk-ports.csv" {
			cols = f.Columns
		}
	}
	if !slices.Contains(cols, "severity") || !slices.Contains(cols, "ip") || !slices.Contains(cols, "port") {
		t.Fatalf("risk-ports.csv's columns %q lack severity, ip or port", cols)
	}
	header := append(slices.Clone(cols), "current", "first_seen", "last_seen")
	var b strings.Builder
	b.WriteString(strings.Join(header, ",") + "\n")
	for _, r := range []map[string]string{
		{"severity": "low", "ip": "192.0.2.20", "port": "23", "hostnames": "telnet.example.com", "current": "true"},
		{"severity": "high", "ip": "192.0.2.10", "port": "3389", "hostnames": "rdp.example.com", "current": "true"},
		{"severity": "", "ip": "192.0.2.30", "port": "21", "current": "false"},
		{"severity": "high", "ip": "192.0.2.11", "port": "445", "hostnames": "smb.example.com", "current": "true"},
	} {
		r["first_seen"], r["last_seen"] = "2026-09-01", "2026-10-31"
		cells := make([]string, len(header))
		for i, c := range header {
			cells[i] = r[c]
		}
		b.WriteString(strings.Join(cells, ",") + "\n")
	}
	return b.String()
}

// The rows of groupedFindings, by the group each is under, and the port each shows.
var (
	highRows = []string{"192.0.2.10", "192.0.2.11"}
	lowRows  = []string{"192.0.2.20"}
	oldRows  = []string{"192.0.2.30"}
	rowPorts = map[string]string{"192.0.2.10": "3389", "192.0.2.11": "445", "192.0.2.20": "23", "192.0.2.30": "21"}
)

// The headings of groupedFindings, unfolded, without their fold marker.
const (
	sectionHeading = "risk-ports.csv  4 rows"
	highHeading    = "high  2 rows"
	lowHeading     = "low  1 row"
	oldHeading     = "(no longer current)  1 row"
)

// frameCheck reads the body of one frame and collects what is wrong with it.
type frameCheck struct {
	body     []string
	problems []string
}

func (c *frameCheck) errorf(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// textAt is line's text from col, when the cells from gutter up to col are blank and col is not.
func textAt(line string, gutter, col int) (string, bool) {
	rs := []rune(line)
	if len(rs) <= col || rs[col] == ' ' {
		return "", false
	}
	for _, r := range rs[gutter:col] {
		if r != ' ' {
			return "", false
		}
	}
	return string(rs[col:]), true
}

// pointed reports whether line is the selected one.
func pointed(line string) bool { return strings.HasPrefix(line, ">") }

// find is the index of the body line whose text, after a blank gutter, starts at col and is
// match; -1 when none is.
func (c *frameCheck) find(gutter, col int, match func(text string) bool) int {
	for i, l := range c.body {
		if text, ok := textAt(l, gutter, col); ok && match(text) {
			return i
		}
	}
	return -1
}

// heading is the line of the heading marker+" "+text at col: 2 for a section, 4 for a group.
func (c *frameCheck) heading(col int, marker, text string) int {
	return c.find(1, col, func(s string) bool { return s == marker+" "+text })
}

// wantHeading checks that the heading is drawn at col with marker, and returns its line.
func (c *frameCheck) wantHeading(col int, marker, text string) int {
	i := c.heading(col, marker, text)
	if i < 0 {
		c.errorf("no heading %q at column %d", marker+" "+text, col)
	}
	return i
}

// row is the line of the row of ip, drawn at column 8, or -1. A row has a fold marker at 6 only
// when it has a detail to open.
func (c *frameCheck) row(ip string) int {
	for i, l := range c.body {
		rs := []rune(l)
		if len(rs) <= 8 || strings.TrimSpace(string(rs[2:6])) != "" || !strings.ContainsRune(" ▸▾", rs[6]) || rs[7] != ' ' {
			continue
		}
		if cells := string(rs[8:]); strings.HasPrefix(cells, ip+" ") || cells == ip {
			return i
		}
	}
	return -1
}

// header is the line of the column header row, drawn at column 8, or -1; more than one is a
// problem.
func (c *frameCheck) header() int {
	at := -1
	for i, l := range c.body {
		if text, ok := textAt(l, 0, 8); ok && strings.HasPrefix(text, "ip ") && strings.Contains(text, " port ") {
			if at >= 0 {
				c.errorf("the header row is drawn more than once, on lines %d and %d", at, i)
			}
			at = i
		}
	}
	return at
}

// selected checks that line i, and no other, carries the pointer.
func (c *frameCheck) selected(i int, what string) {
	for j, l := range c.body {
		if pointed(l) != (j == i) {
			c.errorf("the selection is not on %s alone: line %d is %q", what, j, l)
		}
	}
}

// rowsUnder checks that each of ips is drawn at column 8 after the group heading at line from
// and before the line to (-1 for the end).
func (c *frameCheck) rowsUnder(from, to int, group string, ips []string) {
	for _, ip := range ips {
		i := c.row(ip)
		switch {
		case i < 0:
			c.errorf("the row of %s is not drawn at column 8", ip)
		case from >= 0 && (i < from || to >= 0 && i > to):
			c.errorf("the row of %s (line %d) is not under the %s heading (line %d)", ip, i, group, from)
		}
	}
}

// noRows checks that none of ips is drawn anywhere.
func (c *frameCheck) noRows(ips []string, why string) {
	for _, ip := range ips {
		for _, l := range c.body {
			if strings.Contains(l, ip) {
				c.errorf("the row of %s is drawn %s: %q", ip, why, l)
			}
		}
	}
}

// unfolded checks the whole grouped section unfolded: the header row once, above the groups in
// severity order with the rows under each, the severity column left out, and the columns aligned.
func (c *frameCheck) unfolded() (high int) {
	sec := c.wantHeading(2, "▾", sectionHeading)
	hdr := c.header()
	high = c.wantHeading(4, "▾", highHeading)
	low := c.wantHeading(4, "▾", lowHeading)
	old := c.wantHeading(4, "▾", oldHeading)
	if hdr < 0 {
		c.errorf("no header row at column 8")
	} else if sec >= 0 && high >= 0 && (hdr < sec || hdr > high) {
		c.errorf("the header row (line %d) is not between the file's heading (line %d) and the first group heading (line %d)", hdr, sec, high)
	}
	if sec >= 0 && high >= 0 && high < sec {
		c.errorf("the high group (line %d) is above the file's heading (line %d)", high, sec)
	}
	if high >= 0 && low >= 0 && old >= 0 && (high >= low || low >= old) {
		c.errorf("the groups are on lines high %d, low %d, (no longer current) %d: want them in that order", high, low, old)
	}
	c.rowsUnder(high, low, "high", highRows)
	c.rowsUnder(low, old, "low", lowRows)
	c.rowsUnder(old, -1, "(no longer current)", oldRows)
	c.aligned(hdr)
	return high
}

// aligned checks that the header row at line hdr leaves out the severity column, and that every
// row's port is under its port column and its severity is not drawn.
func (c *frameCheck) aligned(hdr int) {
	if hdr >= 0 {
		h := c.body[hdr]
		if strings.Contains(h, "severity") {
			c.errorf("the header row draws the severity column: %q", h)
		}
		port := strings.Index(string([]rune(h)), " port ") + 1
		for ip, p := range rowPorts {
			if i := c.row(ip); i >= 0 {
				rs := []rune(c.body[i])
				if got := string(rs[min(port, len(rs)):]); !strings.HasPrefix(got, p+" ") && got != p {
					c.errorf("the port of %s is not under the header's port column (cell %d): %q", ip, port, c.body[i])
				}
			}
		}
	}
	for ip := range rowPorts {
		if i := c.row(ip); i >= 0 {
			for f := range strings.FieldsSeq(c.body[i]) {
				if f == "high" || f == "low" {
					c.errorf("the row of %s draws its severity: %q", ip, c.body[i])
				}
			}
		}
	}
}

// groupStep is a key pressed in the session, what it does, and what the frame after it must show.
type groupStep struct {
	press, does string
	check       func(c *frameCheck)
}

// In nyx view, a findings file's rows are grouped by severity, under group headings that fold
// and unfold with enter, g, Z and z, and that ] moves between.
func TestView_GroupsAFindingsFileBySeverity(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := t.TempDir()
	clitest.WriteResults(t, dir, map[string]string{"risk-ports.csv": groupedFindings(t)})
	steps := []groupStep{
		{keyRight, "opening the Findings tab", func(c *frameCheck) {
			c.unfolded()
			c.selected(c.heading(2, "▾", sectionHeading), "the file's heading")
		}},
		{"]", "] (to the next heading)", func(c *frameCheck) {
			c.selected(c.unfolded(), "the high group's heading")
		}},
		{clitest.KeyEnter, "enter on the high group's heading", func(c *frameCheck) {
			c.wantHeading(2, "▾", sectionHeading)
			high := c.wantHeading(4, "▸", highHeading)
			c.selected(high, "the high group's heading")
			low := c.wantHeading(4, "▾", lowHeading)
			old := c.wantHeading(4, "▾", oldHeading)
			c.noRows(highRows, "under a folded group")
			c.rowsUnder(low, old, "low", lowRows)
			c.rowsUnder(old, -1, "(no longer current)", oldRows)
		}},
		{"g", "g (fold every group)", func(c *frameCheck) {
			c.wantHeading(2, "▾", sectionHeading)
			c.selected(c.wantHeading(4, "▸", highHeading), "the high group's heading")
			c.wantHeading(4, "▸", lowHeading)
			c.wantHeading(4, "▸", oldHeading)
			c.noRows(slices.Concat(highRows, lowRows, oldRows), "under folded groups")
		}},
		{"Z", "Z (unfold everything)", func(c *frameCheck) {
			c.selected(c.unfolded(), "the high group's heading")
		}},
		{"z", "z (fold every file)", func(c *frameCheck) {
			c.selected(c.wantHeading(2, "▸", sectionHeading), "the file's heading")
			for _, g := range []string{highHeading, lowHeading, oldHeading} {
				for _, m := range []string{"▾", "▸"} {
					if i := c.heading(4, m, g); i >= 0 {
						c.errorf("the group heading %q is drawn in a folded file", m+" "+g)
					}
				}
			}
			if i := c.header(); i >= 0 {
				c.errorf("the header row is drawn in a folded file: %q", c.body[i])
			}
			c.noRows(slices.Concat(highRows, lowRows, oldRows), "in a folded file")
		}},
	}
	// Scope is empty, so the viewer opens on its message; Findings is five tabs to the right, the
	// last of them the first step.
	keys := slices.Repeat([]string{keyRight}, 4)
	for _, s := range steps {
		keys = append(keys, s.press)
	}
	keys = append(keys, "q")
	v := newViewSession(h)
	const chrome = 3 // the header, the tab row and the rule above the body
	room := h.Height - 6
	body := func() []string { return replay(v.screen.String(), h.Width, h.Height)[chrome : chrome+room] }
	frames := make([][]string, len(steps))
	hooks := map[int]func(){0: v.shows("No files were written")}
	for k, s := range steps {
		hooks[5+k] = func() { // the frame after keys[4+k], the step's key, before the next is pressed
			if k == 0 {
				v.until("the Findings tab", func(string) bool {
					return slices.ContainsFunc(body(), func(l string) bool { return strings.Contains(l, "risk-ports.csv") })
				})()
			} else {
				// The key has been drawn once its frame passes; a frame that never does is
				// reported below, after a bounded wait.
				for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					c := &frameCheck{body: body()}
					if s.check(c); len(c.problems) == 0 {
						break
					}
				}
				v.settle()
			}
			frames[k] = body()
		}
	}
	code := v.run([]string{dir}, keys, hooks)
	opened(t, h, code)
	for k, s := range steps {
		c := &frameCheck{body: frames[k]}
		if s.check(c); len(c.problems) > 0 {
			t.Errorf("after %s:\n  %s\nthe body:\n%s", s.does, strings.Join(c.problems, "\n  "), strings.Join(frames[k], "\n"))
		}
	}
}
