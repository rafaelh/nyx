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

// Stop implements screen.Screen: it cancels any key test, check of gh's sign-in or threat-data
// update still running.
func (m *model) Stop() { m.stop() }

// Unsaved implements screen.Unsaved, so that quitting nyx view asks about unsaved changes here.
func (m *model) Unsaved() bool { return m.changes() > 0 }

// Scrub implements screen.Model: it removes every known key from s.
func (m *model) Scrub(s string) string { return m.scrub(s) }

// Status implements screen.Model: the window title, marked while there are unsaved changes, and
// busy, with the terminal's progress indicator, while a key test, a check of gh's sign-in or a
// threat-data update runs.
func (m *model) Status() screen.Status {
	title := "nyx setup"
	if m.changes() > 0 {
		title += " (unsaved changes)"
	}
	busy := m.busy()
	return screen.Status{Title: title, Busy: busy, Progress: busy}
}
