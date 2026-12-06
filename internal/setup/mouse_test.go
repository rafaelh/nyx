package setup

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

func TestMouseScrollSelectAndToggle(t *testing.T) {
	t.Parallel()
	m := newTH(t, newFake(), atSize(80, 16)).m
	m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, Y: screen.BodyTop})
	top := m.top[tabKeys]
	if top == 0 {
		t.Fatal("wheel did not scroll Keys")
	}
	click := func(x, y int) { m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: x, Y: y}) }
	click(3, screen.BodyTop+len(m.items(tabKeys)[top].lines)+1)
	if m.sel[tabKeys] != top+1 {
		t.Fatal("click on continuation selected wrong item")
	}
	click(strings.Index(m.tabLine(), "Skip"), 1)
	if m.tab != tabSkip {
		t.Fatal("click did not select Skip tab")
	}
	click(runX, screen.BodyTop+2) // below the heading and the first procedure
	if !m.skip.changed() || m.sel[tabSkip] != 1 {
		t.Fatal("checkbox click did not toggle clicked procedure")
	}
	click(refreshX+1, screen.BodyTop+3)
	if !m.noRefresh.changed() || m.sel[tabSkip] != 2 || !slices.Contains(m.noRefresh.on, m.info.Procedures[2].Name) {
		t.Fatal("refresh box click did not toggle clicked procedure's refresh")
	}
	click(runX, screen.BodyTop) // the heading
	if m.sel[tabSkip] != 0 || slices.Contains(m.skip.on, m.info.Procedures[0].Name) {
		t.Fatal("a click on the heading toggled the first procedure")
	}
}
