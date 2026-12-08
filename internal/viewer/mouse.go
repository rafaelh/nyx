package viewer

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// onMouse handles a mouse event: a left click on a footer hint presses its key, a left click on a
// tab shows it, and the wheel and a left click on the body do what the mode in force says. Any
// event but a button's release, a move included, dismisses what the last action said or was
// refused for. A footer hint can be clicked in every mode; while the filter field or the note
// sidebar is open every other click does nothing, and the wheel scrolls the side it is over.
func (m *model) onMouse(msg tea.MouseMsg) tea.Cmd {
	// A click's release is part of the click, so it keeps what the click itself said or refused.
	if _, release := msg.(tea.MouseReleaseMsg); !release {
		m.said, m.refused = "", ""
	}
	p := msg.Mouse()
	if m.width < minWidth || m.height < minHeight || p.X < 0 || p.X >= m.width {
		return nil
	}
	md := m.mode()
	click := screen.LeftClick(msg)
	// The footer's two lines are below the body and the notice row.
	if line := p.Y - (screen.BodyTop + m.room() + 1); line >= 0 && line < 2 {
		if click {
			return m.clickFooter(line, p.X)
		}
		return nil
	}
	if _, at := m.tabLine(); p.Y == 1 && click && at >= 0 && p.X >= at && (md == modeTabs || md == modeChooser) {
		return screen.Switch
	}
	if p.Y == 1 && click && md == modeTabs {
		if tab := screen.TabAt(m.screenTabs(), m.tab, m.width, p.X); tab >= 0 {
			m.tab = tab
			m.cur()
		}
		return nil
	}
	row := p.Y - screen.BodyTop
	if row < 0 || row >= m.room() {
		return nil
	}
	spec := modes[md]
	if delta := screen.WheelDelta(msg); delta != 0 {
		if md == modeNote {
			m.barWheel(p.X, delta)
		} else if spec.wheel != nil {
			spec.wheel(m, delta)
		}
	} else if click && spec.click != nil {
		return spec.click(m, row)
	}
	return nil
}

// wheel scrolls the viewport and selects the nearest visible selectable line
// if the previous selection scrolled past an edge.
func (t *tabView) wheel(delta, room int) {
	t.top = screen.Scroll(t.top+delta, -1, len(t.lines), room)
	line := max(t.top, min(int(t.sel[t.at]), t.top+room-1))
	i, exact := slices.BinarySearch(t.sel, int32(line))
	if !exact && line != t.top {
		i--
	}
	t.selectAt(max(0, min(i, len(t.sel)-1)), room)
}
