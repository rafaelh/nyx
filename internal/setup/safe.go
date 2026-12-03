package setup

import (
	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// scrubbedPanic converts panic text/stack to an error with all known keys removed, including
// before model creation.
func scrubbedPanic(m *model, text string, stack []byte) *clierr.PanicError {
	var scrub func(string) string
	if m != nil {
		scrub = m.scrub
	}
	return screen.ScrubbedPanic(scrub, text, stack)
}

// Init checks gh's sign-in for a github row that is blank as setup opens; model initialisation
// happens before Program startup and View starts nothing.
func (m *model) Init() tea.Cmd { return m.checkGH() }

// Update implements screen.Model.
func (m *model) Update(msg tea.Msg) tea.Cmd { return m.update(msg) }

// View implements screen.Model.
func (m *model) View() (string, *tea.Cursor) { return m.viewCursor() }

// Scrub implements screen.Model: it removes every known key from s.
func (m *model) Scrub(s string) string { return m.scrub(s) }
