package screen

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// pasteTab is what a pasted tab becomes.
const pasteTab = "    "

// Area is a multi-line text buffer drawn to a fixed number of rows and cells. Long lines wrap at
// the width, and the rows drawn scroll to keep the cursor in view.
type Area struct {
	buf    []rune
	cur    int // the cursor's place in buf, always before a whole cluster
	width  int
	height int
	top    int // the first wrapped row drawn
	want   int // the cell that up and down aim for, or -1 when the cursor's own cell is wanted
}

// NewArea returns an area of width cells and height rows holding text, with the cursor at its end.
func NewArea(text string, width, height int) *Area {
	a := &Area{buf: []rune(text), want: -1}
	a.cur = len(a.buf)
	a.SetSize(width, height)
	return a
}

// Text returns the text as it was typed, pasted or set, with "\n" between lines.
func (a *Area) Text() string { return string(a.buf) }

// SetText replaces the text and puts the cursor at its end.
func (a *Area) SetText(text string) {
	a.buf = []rune(text)
	a.cur = len(a.buf)
	a.want = -1
}

// SetSize changes the cells and rows the area is drawn to, keeping its text and cursor.
func (a *Area) SetSize(width, height int) {
	a.width, a.height = max(width, 1), max(height, 1)
}

// Key inserts the text of a printable key, starts a new line on enter, or handles an editing key,
// and reports whether it took the key.
func (a *Area) Key(k tea.KeyPressMsg) bool {
	if text := typedText(k); text != "" {
		a.insert([]rune(text))
		return true
	}
	switch k.String() {
	case "enter":
		a.insert([]rune{'\n'})
	case "up":
		a.vertical(-1)
	case "down":
		a.vertical(1)
	case "left":
		a.want = -1
		a.cur = a.before(a.cur)
	case "right":
		a.want = -1
		a.cur = a.after(a.cur)
	case "home", "ctrl+a":
		a.want = -1
		a.cur, _ = a.lineAt(a.cur)
	case "end", "ctrl+e":
		a.want = -1
		_, a.cur = a.lineAt(a.cur)
	case "backspace":
		a.want = -1
		a.remove(a.before(a.cur), a.cur)
	case "delete":
		a.want = -1
		a.remove(a.cur, a.after(a.cur))
	default:
		return false
	}
	return true
}

// pasteBreaks turns the line breaks and tabs of pasted text into what the area holds.
var pasteBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n", "\t", pasteTab)

// Paste inserts pasted text at the cursor. "\r\n", "\r" and the Unicode line and paragraph
// separators become "\n", a tab becomes spaces, and other control characters, and the bidi
// controls the area never draws, are dropped, so the text held is the text drawn.
func (a *Area) Paste(s string) {
	a.insert([]rune(strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || sanitize.Text(string(r)) == "") {
			return -1
		}
		return r
	}, pasteBreaks.Replace(s))))
}

// Scroll moves the rows drawn by delta, as the mouse wheel does, keeping the cursor among them.
func (a *Area) Scroll(delta int) {
	rows, ci, x := a.settle()
	if a.want < 0 {
		a.want = x
	}
	a.top = min(max(a.top+delta, 0), a.maxTop(len(rows)))
	if to := min(max(ci, a.top), a.top+a.height-1); to != ci {
		a.cur = rows[to].place(a.want)
	}
}

// Draw returns the area's rows, one per row of its height, each within its width.
func (a *Area) Draw() []string {
	rows, _, _ := a.settle()
	out := make([]string, a.height)
	for i := range out {
		if a.top+i < len(rows) {
			out[i] = rows[a.top+i].text
		}
	}
	return out
}

// DrawStyled is Draw with the text in the styles of spans, which hold the text in order: each
// cluster takes the style of the span its first rune is in, and the text past the spans is plain.
// A row with nothing drawn is nil.
func (a *Area) DrawStyled(spans []layout.Span) []Line {
	ends := make([]int, len(spans)) // the rune of the text just past each span
	n := 0
	for i, s := range spans {
		n += utf8.RuneCountInString(s.Text)
		ends[i] = n
	}
	rows, _, _ := a.settle()
	out := make([]Line, a.height)
	for i := range out {
		if a.top+i >= len(rows) {
			break
		}
		r := rows[a.top+i]
		last := -1 // the span of the last cluster
		for j, at := range r.ats {
			end := len(r.text)
			if j+1 < len(r.offs) {
				end = r.offs[j+1]
			}
			s := r.text[r.offs[j]:end]
			k, _ := slices.BinarySearch(ends, at+1)
			if k == last {
				out[i][len(out[i])-1].Text += s
				continue
			}
			last = k
			span := Plain(s)
			if k < len(spans) {
				span.Style = spans[k].Style
			}
			out[i] = append(out[i], span)
		}
	}
	return out
}

// Cursor is the cursor's cell and row within the rows Draw returns.
func (a *Area) Cursor() (x, y int) {
	_, ci, x := a.settle()
	return x, ci - a.top
}

// Top is the index of the first wrapped row drawn.
func (a *Area) Top() int {
	a.settle()
	return a.top
}

// insert puts r at the cursor.
func (a *Area) insert(r []rune) {
	a.want = -1
	a.buf = append(a.buf[:a.cur], append(r, a.buf[a.cur:]...)...)
	a.cur += len(r)
	a.snap()
}

// remove deletes buf[from:to], leaving the cursor at from.
func (a *Area) remove(from, to int) {
	a.buf = append(a.buf[:from], a.buf[to:]...)
	a.cur = from
	a.snap()
}

// snap moves the cursor forward to the start of the next cluster when an edit has joined the
// runes either side of it into one, as a regional indicator typed before another pairs with it,
// so that the cursor stays before a whole cluster.
func (a *Area) snap() {
	start, end := a.lineAt(a.cur)
	for _, c := range a.clusters(start, end) {
		if c.at >= a.cur {
			a.cur = c.at
			return
		}
	}
	a.cur = end
}

// vertical moves the cursor by n wrapped rows, aiming for the cell it started from.
func (a *Area) vertical(n int) {
	rows, ci, x := a.settle()
	if a.want < 0 {
		a.want = x
	}
	if to := ci + n; to >= 0 && to < len(rows) {
		a.cur = rows[to].place(a.want)
	}
}

// lineAt returns the bounds of the line holding index i: its first rune and the line break, or
// the end of buf, that ends it.
func (a *Area) lineAt(i int) (start, end int) {
	for start = i; start > 0 && a.buf[start-1] != '\n'; start-- {
	}
	for end = i; end < len(a.buf) && a.buf[end] != '\n'; end++ {
	}
	return start, end
}

// before returns the index of the cluster before i, or of the line break before the line.
func (a *Area) before(i int) int {
	start, end := a.lineAt(i)
	if i == start {
		return max(i-1, 0)
	}
	prev := start
	for _, c := range a.clusters(start, end) {
		if c.at >= i {
			break
		}
		prev = c.at
	}
	return prev
}

// after returns the index after the cluster at i, or of the start of the next line.
func (a *Area) after(i int) int {
	start, end := a.lineAt(i)
	if i == end {
		return min(i+1, len(a.buf))
	}
	for _, c := range a.clusters(start, end) {
		if c.at > i {
			return c.at
		}
	}
	return end
}

// cluster is a run of runes drawn in one place: a rune with the marks and joined emoji after it.
type cluster struct {
	at int    // where it starts in buf
	s  string // what it draws
	w  int    // the cells it takes
}

// clusters splits buf[start:end], one line, into the clusters it draws. A rune that adds no cells,
// a variation selector or the second half of a flag joins the one before it.
func (a *Area) clusters(start, end int) []cluster {
	var out []cluster
	var c layout.Counter
	flag := false // the last rune is a regional indicator that opens a flag
	for i := start; i < end; i++ {
		r := a.buf[i]
		s, w := sanitize.Line(string(r)), 0
		for _, x := range s {
			w += c.Next(x)
		}
		ri := r >= 0x1f1e6 && r <= 0x1f1ff
		join := i > start && (w == 0 || r == 0xfe0f || ri && flag)
		flag = ri && !flag
		if join {
			last := &out[len(out)-1]
			last.s += s
			last.w += w
			continue
		}
		out = append(out, cluster{i, s, w})
	}
	return out
}

// row is one wrapped row.
type row struct {
	text  string
	ats   []int // where each cluster starts in buf
	offs  []int // where each cluster starts in text
	xs    []int // the cell each cluster starts at
	end   int   // where the row ends in buf
	used  int   // the cells drawn
	last  bool  // the last row of its line
	width int
}

// place returns the index in buf of the cursor stop on r nearest cell x without passing it. The
// end of the last row of a line is a stop for a cell at or beyond the text, and a row that is not
// the last stops before its clusters only.
func (r row) place(x int) int {
	if r.last && x >= r.used && r.used < r.width {
		return r.end
	}
	at := r.end
	if len(r.ats) > 0 {
		at = r.ats[0]
	}
	for i, cx := range r.xs {
		if cx > x {
			break
		}
		at = r.ats[i]
	}
	return at
}

// rows wraps the text at the width. The line holding the cursor gets one more empty row when the
// cursor is at its end and the last row is full, so the cursor stays within the width.
func (a *Area) rows() []row {
	var out []row
	for start := 0; ; {
		_, end := a.lineAt(start)
		cs := a.clusters(start, end)
		cur := row{width: a.width}
		flush := func(last bool) {
			cur.last = last
			out = append(out, cur)
			cur = row{width: a.width}
		}
		for _, c := range cs {
			if c.w > a.width {
				c.s, c.w = "?", 1
			}
			if cur.used+c.w > a.width && len(cur.ats) > 0 {
				cur.end = c.at
				flush(false)
			}
			cur.offs = append(cur.offs, len(cur.text))
			cur.text += c.s
			cur.ats = append(cur.ats, c.at)
			cur.xs = append(cur.xs, cur.used)
			cur.used += c.w
		}
		cur.end = end
		flush(true)
		if last := &out[len(out)-1]; a.cur == end && last.used >= a.width {
			last.last = false
			out = append(out, row{end: end, last: true, width: a.width})
		}
		if end >= len(a.buf) {
			return out
		}
		start = end + 1
	}
}

// locate returns the index of the row holding the cursor and the cell it is at.
func (a *Area) locate(rows []row) (ci, x int) {
	for i, r := range rows {
		if a.cur == r.end && r.last {
			return i, r.used
		}
		if len(r.ats) == 0 || a.cur < r.ats[0] || a.cur >= r.end {
			continue
		}
		for j, at := range r.ats {
			if at > a.cur {
				break
			}
			x = r.xs[j]
		}
		return i, x
	}
	return len(rows) - 1, 0
}

// maxTop is the greatest first row that still fills the area, given n rows.
func (a *Area) maxTop(n int) int { return max(n-a.height, 0) }

// settle wraps the text and moves the rows drawn to hold the cursor, returning the rows, the row
// the cursor is on and its cell.
func (a *Area) settle() (rows []row, ci, x int) {
	rows = a.rows()
	ci, x = a.locate(rows)
	a.top = min(max(a.top, 0), a.maxTop(len(rows)))
	if ci < a.top {
		a.top = ci
	} else if ci >= a.top+a.height {
		a.top = ci - a.height + 1
	}
	return rows, ci, x
}
