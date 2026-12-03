package viewer

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// bodyTop follows the title, tabs and rule.
const bodyTop = 3

func (m *model) onMouse(msg tea.MouseMsg) tea.Cmd {
	p := msg.Mouse()
	if m.width < minWidth || m.height < minHeight || p.X < 0 || p.X >= m.width || m.field != nil {
		return nil
	}
	click := screen.LeftClick(msg)
	if p.Y == 1 && click && m.inViewer && !m.keyList && m.list == nil {
		if tab := screen.TabAt(m.screenTabs(), m.tab, m.width, p.X); tab >= 0 {
			m.tab = tab
			m.cur()
		}
		return nil
	}
	row := p.Y - bodyTop
	if row < 0 || row >= m.room() {
		return nil
	}
	if delta := screen.WheelDelta(msg); delta != 0 {
		m.scrollBody(delta)
	} else if click {
		return m.clickBody(row)
	}
	return nil
}

func (m *model) scrollBody(delta int) {
	switch {
	case m.keyList:
		m.keyTop = screen.Scroll(m.keyTop+delta, -1, len(m.keyListLines()), m.room())
	case m.list != nil:
		l := m.list
		l.top, l.at = screen.ScrollList(l.top, l.at, len(l.entries), m.listRoom(), delta)
	case !m.inViewer:
		m.chooseTop, m.chosen = screen.ScrollList(m.chooseTop, m.chosen, len(m.choices), m.room(), delta)
	default:
		if t := m.cur(); t != nil && len(t.sel) > 0 {
			t.wheel(delta, m.room())
		}
	}
}

func (m *model) clickBody(row int) tea.Cmd {
	switch {
	case m.keyList:
	case m.list != nil:
		l := m.list
		if i := l.top + row - 1; row > 0 && i < len(l.entries) {
			l.at = i
			m.chooseSort()
		}
	case !m.inViewer:
		if i := m.chooseTop + row; i < len(m.choices) {
			m.chosen = i
			return m.chooserKey("enter")
		}
	default:
		t := m.cur()
		if t == nil {
			return nil
		}
		if i, ok := slices.BinarySearch(t.sel, int32(t.top+row)); ok {
			t.selectAt(i, m.room())
			return m.viewerKey("enter")
		}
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
