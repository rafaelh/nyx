package viewer

import (
	"path/filepath"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// chooserKey handles a key in the chooser, which lists the results directories found under the
// directory nyx view was given. q, esc and ctrl+c are handled before it.
func (m *model) chooserKey(s string) tea.Cmd {
	var moved bool
	m.chosen, moved = screen.Move(s, m.chosen, len(m.names)-1, screen.Page(m.room()))
	if !moved && s == "enter" && m.chosen < len(m.choices) {
		m.begin(filepath.Join(m.parent, m.choices[m.chosen]))
		return m.readCmd()
	}
	m.scrollChooser()
	return nil
}

// scrollChooser keeps the selected name in view, scrolling only as far as it must.
func (m *model) scrollChooser() {
	m.chooseTop = screen.Scroll(m.chooseTop, m.chosen, len(m.names), m.room())
}

// chooserLines are the names in view, the selected one with the pointer.
func (m *model) chooserLines(room int) []string {
	var out []string
	for i := m.chooseTop; i < len(m.names) && len(out) < room; i++ {
		pointer, name := screen.Plain(" "), m.chrome(screen.RoleNameDim, m.names[i])
		if i == m.chosen {
			pointer, name = m.chrome(screen.RolePointer, ">"), m.chromeBold(screen.RoleName, m.names[i])
		}
		out = append(out, screen.Fit(screen.Line{pointer, screen.Plain(" "), name}, m.width))
	}
	return out
}
