package selfupdate_test

import (
	"slices"
	"strconv"
	"strings"
)

// terminal replays what nyx setup and nyx view write, as a terminal would, so that a frame can be
// read back cell by cell: the renderer writes only the cells that changed, moving the cursor
// between them, so the text of the stream alone does not say where anything is drawn. It is a
// copy of the view tests' terminal, which another package can't import. It handles the parts of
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
