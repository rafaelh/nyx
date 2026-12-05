package setup

import (
	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

func (m *model) onMouse(msg tea.MouseMsg) {
	p := msg.Mouse()
	if m.mode != modeBrowse || m.width < minWidth || m.height < minHeight || p.X < 0 || p.X >= m.width {
		return
	}
	click := screen.LeftClick(msg)
	if p.Y == 1 && click {
		if tab := screen.TabAt(m.screenTabs(), int(m.tab), m.width, p.X); tab >= 0 {
			m.tab = tabID(tab)
			m.notice = nil
		}
		return
	}
	row := p.Y - screen.BodyTop
	if row < 0 || row >= m.bodyHeight() {
		return
	}
	if delta := screen.WheelDelta(msg); delta != 0 {
		m.wheel(delta)
	} else if click {
		m.clickItem(row, p.X)
	}
}

func (m *model) clickItem(row, x int) {
	items := m.items(m.tab)
	for i := m.top[m.tab]; i < m.rows(m.tab); i++ {
		if row >= len(items[i].lines) {
			row -= len(items[i].lines)
			continue
		}
		m.sel[m.tab] = i
		m.notice = nil
		if m.tab == tabSkip && x >= markW && x < markW+3 && i < len(m.info.Procedures) {
			m.activate()
		}
		return
	}
}

// wheel scrolls whole items so a multi-line setting keeps its label in view.
func (m *model) wheel(delta int) {
	items := m.items(m.tab)
	n := m.rows(m.tab)
	if n == 0 {
		return
	}
	room := m.bodyHeight()
	last := n - 1
	used := len(items[last].lines)
	for last > 0 && used+len(items[last-1].lines) <= room {
		last--
		used += len(items[last].lines)
	}
	top := max(0, min(m.top[m.tab]+delta, last))
	sel := max(m.sel[m.tab], top)
	for sel > top && heights(items[top:sel+1]) > room {
		sel--
	}
	m.top[m.tab], m.sel[m.tab] = top, sel
}
