// Package screen holds the frame helpers that nyx's full-screen programs share: styled lines cut
// to a width, footer hints, the rule and the tab row, the message for a terminal that is too
// small, and the panic-safe root that runs a Bubble Tea model.
package screen

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/colorprofile"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// Line is a row of styled spans. Styles are applied only after the line is cut to its width,
// so an escape sequence is never cut.
type Line []layout.Span

// Plain is an unstyled span.
func Plain(s string) layout.Span { return layout.Span{Text: s} }

// Paint is s in a palette.Setup role.
func Paint(d palette.Depth, role, s string) layout.Span { return PaintIn(d, palette.Setup, role, s) }

// Strong is s in a palette.Setup role, and bold.
func Strong(d palette.Depth, role, s string) layout.Span { return StrongIn(d, palette.Setup, role, s) }

// PaintIn is s in a role of group g.
func PaintIn(d palette.Depth, g palette.Group, role, s string) layout.Span {
	return layout.Span{Text: s, Style: func(t string) string { return d.Text(g, role, t) }}
}

// StrongIn is s in a role of group g, and bold.
func StrongIn(d palette.Depth, g palette.Group, role, s string) layout.Span {
	return layout.Span{Text: s, Style: func(t string) string { return d.BoldText(g, role, t) }}
}

// Width is the cells l takes.
func (l Line) Width() int {
	n := 0
	for _, s := range l {
		n += layout.Measure(s.Text)
	}
	return n
}

// Fit cuts l to w cells, ending a cut line with "…", and applies the styles after the cut. It
// is "" when w is not positive.
func Fit(l Line, w int) string {
	if w <= 0 {
		return ""
	}
	var sb strings.Builder
	for _, s := range cut(l, w) {
		sb.WriteString(styled(s, s.Text))
	}
	return sb.String()
}

// cut is l when it fits w cells, and otherwise as much of it as fits w-1 cells, each span
// keeping its style, then "…".
func cut(l Line, w int) Line {
	if l.Width() <= w {
		return l
	}
	var out Line
	room := w - 1
	for _, s := range l {
		text, used := Take(s.Text, room)
		room -= used
		out = append(out, layout.Span{Text: text, Style: s.Style})
		if text != s.Text {
			break
		}
	}
	return append(out, Plain("…"))
}

// Take returns the longest prefix of s that fits room cells, and its width.
func Take(s string, room int) (string, int) {
	var c layout.Counter
	used := 0
	for i, r := range s {
		rw := c.Next(r)
		if used+rw > room {
			return s[:i], used
		}
		used += rw
	}
	return s, used
}

func styled(s layout.Span, text string) string {
	if text == "" || s.Style == nil {
		return text
	}
	return s.Style(text)
}

// FitTail cuts s to w cells by dropping its start, which "…" replaces.
func FitTail(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if layout.Measure(s) <= w {
		return s
	}
	r := []rune(s)
	ws := make([]int, len(r))
	var c layout.Counter
	for k, x := range r {
		ws[k] = c.Next(x)
	}
	used, i := 1, len(r)
	for i > 0 {
		// Take the last rune with the zero-width runes and selectors that draw as part of it,
		// so a mark or a part of an emoji is never left at the start without its base.
		j, rw := i-1, ws[i-1]
		for j > 0 && (ws[j] == 0 || r[j] == 0xfe0f) {
			j--
			rw += ws[j]
		}
		if used+rw > w {
			break
		}
		used += rw
		i = j
	}
	return "…" + string(r[i:])
}

// Hint is a footer shortcut: the keys to press and what they do.
type Hint struct{ Keys, Does string }

// Hints is a footer line of shortcuts, two spaces apart. Keys are in the key role, and the '/'
// and '+' between them and the description in the help role.
func Hints(d palette.Depth, hs []Hint) Line {
	pieces, _ := hintPieces(d, hs)
	return joinPieces(pieces)
}

// hintPart is a key of a hint: the key as drawn, and the cells' spans [from, to) it covers. A
// hint for two keys, such as "↑/↓", has one for each, the '/' between them in neither and the
// description in the last.
type hintPart struct {
	key      string
	from, to int
}

// hintPieces lays out the hints as Hints draws them, two spaces apart, and the keys a click on
// each presses. A '/' or '+' after the start of a key is drawn as a separator; only a '/'
// separates the keys a click presses, so "ctrl+s" is one key.
func hintPieces(d palette.Depth, hs []Hint) ([]piece, [][]hintPart) {
	pieces, parts := make([]piece, len(hs)), make([][]hintPart, len(hs))
	for i, h := range hs {
		p := piece{sep: Plain("  ")}
		start, part, from := 0, 0, 0
		for j, r := range h.Keys {
			if (r == '/' || r == '+') && j > start {
				p.cells = append(p.cells, Paint(d, RoleKey, h.Keys[start:j]))
				if r == '/' {
					parts[i] = append(parts[i], hintPart{h.Keys[part:j], from, len(p.cells)})
					part, from = j+1, len(p.cells)+1
				}
				p.cells = append(p.cells, Paint(d, RoleHelp, string(r)))
				start = j + 1
			}
		}
		p.cells = append(p.cells, Paint(d, RoleKey, h.Keys[start:]), Plain(" "), Paint(d, RoleHelp, h.Does))
		parts[i] = append(parts[i], hintPart{h.Keys[part:], from, len(p.cells)})
		pieces[i] = p
	}
	return pieces, parts
}

// Rule is the line of w cells under the tab row, in the faint role. A non-empty end sits at its
// right end in the help role. A message msg, when there is one, follows a short lead-in at its
// left: "── ", msg, " ", then "─" filling the rest, then " " and end when there is one. A message
// too wide for the room is cut with "…"; end keeps the right end.
func Rule(d palette.Depth, w int, msg Line, end string) string {
	if w <= 0 {
		return ""
	}
	const lead, after = "── ", 2 // before a message, and the least after it: " ─"
	var left, tail Line
	if end != "" {
		tail = Line{Plain(" "), Paint(d, RoleHelp, end)}
	}
	if room := w - layout.Measure(lead) - after - tail.Width(); msg.Width() > 0 && room >= 2 {
		left = append(Line{Paint(d, RoleFaint, lead)}, cut(msg, room)...)
		left = append(left, Plain(" "))
	}
	fill := w - left.Width() - tail.Width()
	if fill <= 0 { // only without a message: an end too wide for the rule is dropped
		tail, fill = nil, w
	}
	return Fit(append(append(left, Paint(d, RoleFaint, strings.Repeat("─", fill))), tail...), w)
}

// Tab is one tab on the tab row.
type Tab struct {
	// Label is the tab's name and any markers inside its brackets, painted by the caller.
	Label Line
	// Mark, when set, replaces a non-selected tab's closing blank, and follows the selected
	// tab's "]".
	Mark *layout.Span
}

// TabRow is the tabs, drawn in the full layout when they fit width: joined by a space, the
// selected one in brackets and the others between blanks, the brackets and blanks in the faint
// role. width is the cells the row has room for. A row that does not fit it is drawn compact
// instead: no blanks around the names, a faint "|" between the tabs, the selected tab still in
// brackets and each mark following its tab.
func TabRow(d palette.Depth, tabs []Tab, selected, width int) Line {
	return joinPieces(tabPieces(d, tabs, selected, width))
}

// joinPieces is the row the pieces draw: each one's cells, after its separator from the second on.
func joinPieces(pieces []piece) Line {
	var l Line
	for i, p := range pieces {
		if i > 0 {
			l = append(l, p.sep)
		}
		l = append(l, p.cells...)
	}
	return l
}

// piece is what one tab or footer hint draws, and the separator drawn before it when it is not
// the first.
type piece struct {
	sep   layout.Span
	cells Line
}

// tabPieces draws each tab in the full layout, or in the compact layout when the full row is
// wider than width. "|" is ASCII because it is one cell wide in every terminal, where "│" and "·"
// are two in those that draw East Asian ambiguous-width characters wide.
func tabPieces(d palette.Depth, tabs []Tab, selected, width int) []piece {
	pieces := make([]piece, len(tabs))
	for i, t := range tabs {
		open, end := " ", " "
		if i == selected {
			open, end = "[", "]"
		}
		p := piece{sep: Plain(" ")}
		p.cells = append(p.cells, Paint(d, RoleFaint, open))
		p.cells = append(p.cells, t.Label...)
		switch {
		case t.Mark == nil:
			p.cells = append(p.cells, Paint(d, RoleFaint, end))
		case i == selected:
			p.cells = append(p.cells, Paint(d, RoleFaint, end), *t.Mark)
		default:
			p.cells = append(p.cells, *t.Mark)
		}
		pieces[i] = p
	}
	if joinPieces(pieces).Width() <= width {
		return pieces
	}
	for i, t := range tabs {
		var cells Line
		if i == selected {
			cells = append(cells, Paint(d, RoleFaint, "["))
		}
		cells = append(cells, t.Label...)
		if i == selected {
			cells = append(cells, Paint(d, RoleFaint, "]"))
		}
		if t.Mark != nil {
			cells = append(cells, *t.Mark)
		}
		pieces[i] = piece{sep: Paint(d, RoleFaint, "|"), cells: cells}
	}
	return pieces
}

// The rows a frame keeps for its chrome: the header, the tab row and the rule above the body,
// and the notice row and two footer lines below it.
const (
	// BodyTop is the row the body starts at, after the header, the tab row and the rule.
	BodyTop = 3
	// ChromeLines are the frame's rows that are not the body.
	ChromeLines = 6
)

// TooSmall is msg wrapped to width, shown in place of a frame that does not fit. It is "" when
// width is less than 1.
func TooSmall(msg string, width int) string {
	if width < 1 {
		return ""
	}
	return strings.Join(layout.Wrap(layout.Plain(msg), width, 0, 0, layout.Spaces), "\n")
}

// TooSmallFor is the message that asks for a terminal of at least minW×minH, wrapped to width.
func TooSmallFor(minW, minH, width int) string {
	return TooSmall(fmt.Sprintf("Make the terminal at least %d×%d", minW, minH), width)
}

// RightAlign is l with end at the right of a line w cells wide, after blanks. It is l alone when
// end is empty or would not leave a blank between them.
func RightAlign(l Line, end layout.Span, w int) Line {
	gap := w - l.Width() - layout.Measure(end.Text)
	if end.Text == "" || gap <= 0 {
		return l
	}
	return append(l, Plain(strings.Repeat(" ", gap)), end)
}

// Padded is s followed by blanks to w cells. It is s alone when s is w cells or wider.
func Padded(s layout.Span, w int) Line {
	return Line{s, Plain(strings.Repeat(" ", max(w-layout.Measure(s.Text), 0)))}
}

// Cut is s cut to w cells, ending a cut value with "…", and the width of what it returned. width
// is s's width in cells, which the caller has usually measured already.
func Cut(s string, width, w int) (string, int) {
	if width <= w {
		return s, width
	}
	if w <= 0 {
		return "", 0
	}
	head, used := Take(s, w-1)
	return head + "…", used + 1
}

// CycleTab is the tab step places from tab among n, wrapping round at either end. It is 0 when
// n is not positive.
func CycleTab(tab, n, step int) int {
	if n <= 0 {
		return 0
	}
	return ((tab+step)%n + n) % n
}

// profile is the Program's colour profile for nyx's colour depth.
func profile(d palette.Depth) colorprofile.Profile {
	switch d {
	case palette.None:
		return colorprofile.Ascii
	case palette.Color16:
		return colorprofile.ANSI
	case palette.Color256:
		return colorprofile.ANSI256
	case palette.TrueColor:
		return colorprofile.TrueColor
	}
	return colorprofile.Ascii
}
