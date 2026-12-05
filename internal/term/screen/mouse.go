package screen

import (
	tea "charm.land/bubbletea/v2"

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
	// A row Fit cuts shows only what comes before its ellipsis, which can be short of width-1
	// when a wide rune did not fit.
	shown := width
	if row := TabRow(palette.None, tabs, selected); row.Width() > width {
		shown = layout.Measure(Fit(row, width)) - 1
	}
	if x < 0 || x >= shown {
		return -1
	}
	start := 0
	for i := range tabs {
		// Render this tab with the same brackets and optional marker as the full row.
		end := start + TabRow(palette.None, tabs[i:i+1], selected-i).Width()
		if x >= start && x < end {
			return i
		}
		start = end + 1
	}
	return -1
}

// ScrollList moves a list viewport, keeping the selection inside it.
func ScrollList(top, at, count, room, delta int) (int, int) {
	top = Scroll(top+delta, -1, count, room)
	return top, max(top, min(at, top+room-1))
}
