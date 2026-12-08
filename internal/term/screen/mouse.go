package screen

import (
	tea "charm.land/bubbletea/v2"
	"golang.org/x/text/width"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// WheelDelta is the number of rows to scroll for a vertical wheel event.
func WheelDelta(msg tea.MouseMsg) int {
	if w, ok := msg.(tea.MouseWheelMsg); ok && w.Mod == 0 {
		switch w.Button {
		case tea.MouseWheelUp:
			return -3
		case tea.MouseWheelDown:
			return 3
		default:
			return 0
		}
	}
	return 0
}

// LeftClick reports an unmodified press of the left mouse button.
func LeftClick(msg tea.MouseMsg) bool {
	c, ok := msg.(tea.MouseClickMsg)
	return ok && c.Button == tea.MouseLeft && c.Mod == 0
}

// TabAt returns the tab drawn at column x, excluding gaps and Fit's ellipsis.
func TabAt(tabs []Tab, selected, width, x int) int {
	pieces := tabPieces(palette.None, tabs, selected, width)
	if x < 0 || x >= shownCells(joinPieces(pieces), width) {
		return -1
	}
	start := 0
	for i, p := range pieces {
		if i > 0 {
			start += layout.Measure(p.sep.Text)
		}
		end := start + p.cells.Width()
		if x >= start && x < end {
			return i
		}
		start = end
	}
	return -1
}

// ScrollList moves a list viewport, keeping the selection inside it.
func ScrollList(top, at, count, room, delta int) (int, int) {
	top = Scroll(top+delta, -1, count, room)
	return top, max(top, min(at, top+room-1))
}

// HintAt returns the index of the hint drawn whole at column x of the footer line Hints draws
// from hs, cut by Fit to width, and the key as drawn in the part of the hint under x. It is -1
// and "" where no key is: a gap, the '/' between two keys, a hint Fit cut, its "…", and past the
// line. A terminal that draws East Asian ambiguous-width characters, such as the arrows, two
// cells wide places what follows them further right, so a key is found only where it is under x
// whether they are drawn one cell wide or two: from where it starts drawn wide to where it ends
// drawn narrow.
func HintAt(hs []Hint, width, x int) (int, string) {
	pieces, parts := hintPieces(palette.None, hs)
	shown := shownCells(joinPieces(pieces), width)
	narrow, wide := 0, 0 // where the next span starts, drawing the arrows one cell wide and two
	for i, p := range pieces {
		if i > 0 {
			narrow, wide = narrow+layout.Measure(p.sep.Text), wide+ambiguousWide(p.sep.Text)
		}
		// Where each of the hint's spans starts, and where its last ends.
		narrows, wides := []int{narrow}, []int{wide}
		for _, s := range p.cells {
			narrow, wide = narrow+layout.Measure(s.Text), wide+ambiguousWide(s.Text)
			narrows, wides = append(narrows, narrow), append(wides, wide)
		}
		if narrow > shown {
			break
		}
		for _, pt := range parts[i] {
			if pt.key != "" && x >= wides[pt.from] && x < narrows[pt.to] {
				return i, pt.key
			}
		}
	}
	return -1, ""
}

// shownCells is the columns before the "…" that Fit to width ends l with, or width when Fit does
// not cut l. A line Fit cuts can show fewer than width-1 when a wide rune did not fit.
func shownCells(l Line, width int) int {
	if l.Width() <= width {
		return width
	}
	return layout.Measure(Fit(l, width)) - 1
}

// ambiguousWide is the cells s takes in a terminal that draws East Asian ambiguous-width
// characters two cells wide, where Measure counts them as one. A U+FE0F after such a character
// adds nothing, because the character is already two cells wide.
func ambiguousWide(s string) int {
	var c layout.Counter
	n, widened := 0, false
	for _, r := range s {
		w := c.Next(r)
		switch {
		case w == 0:
		case r == 0xfe0f:
			if !widened {
				n += w
			}
			widened = false
		case w == 1 && width.LookupRune(r).Kind() == width.EastAsianAmbiguous:
			n, widened = n+2, true
		default:
			n, widened = n+w, false
		}
	}
	return n
}
