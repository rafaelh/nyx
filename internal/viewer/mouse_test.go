package viewer

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

func TestMouseScrollAndClickDisplayedRows(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(30)}}))
	m := h.m
	click := tea.MouseClickMsg{Button: tea.MouseLeft, X: 5, Y: screen.BodyTop}
	m.Update(click)
	if len(m.cur().lines) != 1 {
		t.Fatal("heading click did not fold file")
	}
	m.Update(click)
	m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, Y: screen.BodyTop})
	tab := m.cur()
	if tab.top != 3 {
		t.Fatalf("top after wheel = %d", tab.top)
	}
	row := tab.lines[tab.top]
	m.Update(click)
	if !tab.open[rowKey{int(row.section), int(row.row)}] {
		t.Fatal("click did not expand the displayed row")
	}
	h.press("?")
	m.Update(click)
	m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, Y: screen.BodyTop})
	if m.keyTop != 3 || !tab.open[rowKey{int(row.section), int(row.row)}] {
		t.Fatal("help did not isolate mouse input")
	}
}
