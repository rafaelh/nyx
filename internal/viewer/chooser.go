package viewer

import (
	"path/filepath"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// chooserMode is the chooser, which lists the results directories found under the directory nyx
// view was given.
var chooserMode = modeSpec{
	keys: []binding{
		{keys: moveKeys, label: "↑/↓", hint: say("Move"), act: moveChosen},
		{keys: []string{"enter"}, label: "enter", hint: say("Open"), act: func(m *model, _ string) tea.Cmd { return m.openChosen() }},
		{keys: []string{"?"}, label: "?", hint: say("Keys"), act: do((*model).toggleKeyList)},
		switchBinding,
		{keys: []string{"q", "esc", "ctrl+c"}, label: "q/esc", hint: say("Quit"), act: quitAct},
	},
	wheel: func(m *model, delta int) {
		m.chooseTop, m.chosen = screen.ScrollList(m.chooseTop, m.chosen, len(m.names), m.room(), delta)
	},
	click: func(m *model, row int) tea.Cmd {
		if i := m.chooseTop + row; i < len(m.names) {
			m.chosen = i
			return m.openChosen()
		}
		return nil
	},
	body: (*model).chooserLines,
}

// moveChosen moves the chooser's selection by the move key key.
func moveChosen(m *model, key string) tea.Cmd {
	m.chosen, _ = screen.Move(key, m.chosen, len(m.names)-1, screen.Page(m.room()))
	m.scrollChooser()
	return nil
}

// openChosen opens the selected results directory and starts reading and watching it.
func (m *model) openChosen() tea.Cmd {
	if m.chosen >= len(m.choices) {
		return nil
	}
	m.begin(filepath.Join(m.parent, m.choices[m.chosen]))
	return tea.Batch(m.readCmd(), m.resumeWatch())
}

// scrollChooser keeps the selected name in view, scrolling only as far as it must.
func (m *model) scrollChooser() {
	m.chooseTop = screen.Scroll(m.chooseTop, m.chosen, len(m.names), m.room())
}

// listItem is an entry of a list, the chooser's or the sort list's: its pointer and its name,
// the selected one bold.
func (m *model) listItem(name string, selected bool) (pointer, styled layout.Span) {
	if selected {
		return m.chrome(screen.RolePointer, ">"), m.chromeBold(screen.RoleName, name)
	}
	return screen.Plain(" "), m.chrome(screen.RoleNameDim, name)
}

// chooserLines are the names in view, the selected one with the pointer.
func (m *model) chooserLines(room int) []string {
	var out []string
	for i := m.chooseTop; i < len(m.names) && len(out) < room; i++ {
		pointer, name := m.listItem(m.names[i], i == m.chosen)
		out = append(out, screen.Fit(screen.Line{pointer, screen.Plain(" "), name}, m.width))
	}
	return out
}
