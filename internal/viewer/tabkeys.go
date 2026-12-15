package viewer

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// tabsMode is the open results directory's tabs.
var tabsMode = modeSpec{
	keys:  tabKeys,
	wheel: wheelTab,
	click: clickTab,
	body:  (*model).tabLines,
}

// tabKeys are the tabs' bindings, in the footer's order. The key list shows them by group.
var tabKeys = []binding{
	{
		keys: []string{"up", "down", "k", "j"}, label: "↑/↓  k/j", short: "↑/↓", hint: say("Move"),
		group: "Move", help: []string{"Move the selection one line"}, act: onTab(moveSelection),
	},
	{
		keys: []string{"pgup", "pgdown"}, label: "pgup/pgdn",
		group: "Move", help: []string{"Move the selection one page"}, act: onTab(moveSelection),
	},
	{
		keys: []string{"home", "end"}, label: "home/end",
		group: "Move", help: []string{"Go to the first or last line of the tab"}, act: onTab(moveSelection),
	},
	{
		keys: []string{"right", "tab", "left", "shift+tab"}, label: "←/→  tab/shift+tab", short: "←/→", hint: say("Tabs"),
		group: "Tabs", help: []string{"Switch tab, wrapping round"}, act: onTab(switchTab),
	},
	{
		keys: []string{"enter"}, label: "enter", hint: enterHint, line2: true,
		group: "Fold and details", help: []string{
			"On a file or group heading: fold or unfold it",
			"On a row: show or hide its details (Notes: open the note)",
			"On a detail line: hide the details",
		},
		act: onTab(func(m *model, t *tabView, _ string) tea.Cmd { m.enterLine(t); return nil }),
	},
	{
		keys: []string{"]", "["}, label: "[/]", hint: onHeading(func(*tabView) string { return "Heading" }), line2: true,
		group: "Move", help: []string{"Go to the previous or next heading"},
		act: onTab(func(m *model, t *tabView, key string) tea.Cmd {
			step := 1
			if key == "[" {
				step = -1
			}
			t.toHeading(step, m.room())
			return nil
		}),
	},
	{
		keys: []string{"z"}, label: "z", hint: onHeading(func(*tabView) string { return "Fold files" }), line2: true,
		group: "Fold and details", help: []string{"Fold every file of the tab"},
		act: onTab(func(m *model, t *tabView, _ string) tea.Cmd {
			t.foldSections()
			m.refolded(t, true)
			return nil
		}),
	},
	{
		keys: []string{"g"}, label: "g", hint: onHeading(groupsHint), line2: true,
		group: "Fold and details", help: []string{"Fold every group, or unfold all when all are folded"},
		act: onTab(func(m *model, t *tabView, _ string) tea.Cmd { m.refolded(t, t.foldGroups()); return nil }),
	},
	{
		keys: []string{"Z"}, label: "Z", hint: onHeading(func(*tabView) string { return "Unfold all" }), line2: true,
		group: "Fold and details", help: []string{"Unfold every file and group of the tab"},
		act: onTab(func(m *model, t *tabView, _ string) tea.Cmd {
			t.unfoldAll()
			m.refolded(t, true)
			return nil
		}),
	},
	{
		keys: []string{"/"}, label: "/", hint: say("Filter"),
		group: "Find", help: []string{"Filter every tab to the rows that hold some text"},
		act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd { m.field = screen.NewField(false, m.filter); return nil }),
	},
	{
		keys: []string{"s"}, label: "s", hint: say("Sort"),
		group: "Find", help: []string{"Sort the selected file by a column"},
		act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd { m.openSortList(); return nil }),
	},
	{
		keys: []string{"c"}, label: "c", hint: func(m *model) string { return screen.Pick(m.currentOnly, "All rows", "Current") },
		group: "Find", help: []string{"Show only the current rows, or every row"},
		act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd {
			m.currentOnly = !m.currentOnly
			m.renarrowAll()
			return nil
		}),
	},
	{
		keys: []string{"a"}, label: "a", hint: ackedHint, spare: true,
		group: "Find", help: []string{"Show or hide the findings a note acknowledges"},
		act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd {
			m.showAcked = !m.showAcked
			m.renarrowAll()
			return nil
		}),
	},
	{
		keys: []string{"r"}, label: "r", hint: say("Re-read"),
		group: "Find", help: []string{"Read the files again"},
		act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd {
			m.restart()
			return m.readCmd()
		}),
	},
	copyBinding,
	noteBinding,
	{
		keys: []string{"?"}, label: "?", hint: say("Keys"),
		group: "Other", help: []string{"Open or close this list"}, act: do((*model).toggleKeyList),
	},
	switchBinding,
	{
		keys: []string{"esc"}, label: "esc", hint: func(m *model) string { return screen.Pick(m.fromChooser() && m.filter == "", "Back", "") },
		group: "Other", help: []string{"Close a field, list or filter; go back; or quit"}, act: tabsEsc,
	},
	{
		keys: []string{"q", "ctrl+c"}, label: "q  ctrl+c", short: "q", hint: func(m *model) string { return screen.Pick(m.fromChooser(), "", "Quit") },
		group: "Other", help: []string{"Quit"}, act: quitAct,
	},
}

// ackedHint is what a does while a note acknowledges a finding.
func ackedHint(m *model) string {
	if !m.noteIdx.hasAcks() {
		return ""
	}
	return screen.Pick(m.showAcked, "Hide acknowledged", "Acknowledged")
}

// switchBinding is S, which shows nyx setup when the viewer runs beside it. V there comes back.
var switchBinding = binding{
	keys: []string{"S"}, label: "S",
	group: "Other", help: []string{"Switch to nyx setup; V there switches back"},
	act: func(m *model, _ string) tea.Cmd {
		if m.o.Switch {
			return screen.Switch
		}
		return nil
	},
}

// onTab is an action on the tab in view, which does nothing while there is none.
func onTab(act func(m *model, t *tabView, key string) tea.Cmd) func(*model, string) tea.Cmd {
	return func(m *model, key string) tea.Cmd {
		if t := m.cur(); t != nil {
			return act(m, t, key)
		}
		return nil
	}
}

// moveSelection moves t's selection by the move key key.
func moveSelection(m *model, t *tabView, key string) tea.Cmd {
	room := m.room()
	if to, moved := screen.Move(key, t.at, len(t.sel)-1, screen.Page(room)); moved {
		t.selectAt(to, room)
	}
	return nil
}

// switchTab shows the next tab, or with left or shift+tab the one before, wrapping round.
func switchTab(m *model, _ *tabView, key string) tea.Cmd {
	step := 1
	if key == "left" || key == "shift+tab" {
		step = -1
	}
	m.tab = screen.CycleTab(m.tab, len(m.tabs), step)
	m.cur()
	return nil
}

// tabsEsc clears a filter in force, else goes back to the chooser from a directory opened from
// it, else quits.
func tabsEsc(m *model, _ string) tea.Cmd {
	switch {
	case m.filter != "":
		m.clearFilter()
	case m.fromChooser():
		m.back()
	default:
		return m.quit()
	}
	return nil
}

// enterLine acts on t's selected line as enter does: it folds or unfolds a heading, and shows
// or hides a row's details.
func (m *model) enterLine(t *tabView) {
	if r, ok := t.selected(); ok && t.isNotes() && r.kind == kindRow {
		m.openFromNotes(t, r)
		return
	}
	m.refolded(t, t.enter())
}

// refolded lays t out again when a fold or a row's details changed.
func (m *model) refolded(t *tabView, changed bool) {
	if changed {
		t.flatten()
		t.scroll(m.room())
	}
}

// selection is the tab in view and its selected line; false when there is none.
func (m *model) selection() (*tabView, ref, bool) {
	t := m.cur()
	if t == nil {
		return nil, ref{}, false
	}
	r, ok := t.selected()
	return t, r, ok
}

// enterHint is what enter does on the selected line: on a heading, a CSV row or TXT line with a
// detail, or a detail line.
func enterHint(m *model) string {
	t, r, ok := m.selection()
	if !ok {
		return ""
	}
	switch r.kind {
	case kindHeading, kindGroup:
		return screen.Pick(t.isFolded(r), "Unfold", "Fold")
	case kindRow, kindText:
		if t.isNotes() {
			if _, ok := t.noteOf(r); ok {
				return "Open"
			}
			return "" // an entry of unknown kind or a problem can be edited only in notes.md
		}
		if !t.hasDetail(r) {
			return ""
		}
		return screen.Pick(t.open[r.rowKey()], "Hide details", "Details")
	case kindDetail:
		return "Hide details"
	case kindHeader, kindProblem, kindBlank, kindEmpty:
	}
	return ""
}

// onHeading is a hint shown only while a file or group heading is selected.
func onHeading(does func(t *tabView) string) func(*model) string {
	return func(m *model) string {
		if t, r, ok := m.selection(); ok && r.kind.isHeading() {
			return does(t)
		}
		return ""
	}
}

// groupsHint is what g does, in a tab with groups.
func groupsHint(t *tabView) string {
	if !t.hasGroups() {
		return ""
	}
	return screen.Pick(t.allGroupsFolded(), "Unfold groups", "Fold groups")
}

// wheelTab scrolls the tab in view.
func wheelTab(m *model, delta int) {
	if t := m.cur(); t != nil && len(t.sel) > 0 {
		t.wheel(delta, m.room())
	}
}

// clickTab selects the clicked line and acts on it as enter does; a line that cannot be selected
// does nothing.
func clickTab(m *model, row int) tea.Cmd {
	t := m.cur()
	if t == nil {
		return nil
	}
	if i, ok := slices.BinarySearch(t.sel, int32(t.top+row)); ok {
		t.selectAt(i, m.room())
		m.enterLine(t)
	}
	return nil
}

// tabLines are the lines of the tab in view, from its top.
func (m *model) tabLines(room int) []string {
	t := m.cur()
	if t == nil {
		return nil
	}
	var out []string
	for i := t.top; i < len(t.lines) && len(out) < room; i++ {
		out = append(out, m.line(t, i))
	}
	return out
}
