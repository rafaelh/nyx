package setup

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// View implements screen.Model: it returns the frame and optional active-field cursor.
func (m *model) View() (string, *tea.Cursor) {
	if m.width < minWidth || m.height < minHeight {
		return screen.TooSmallFor(minWidth, minHeight, m.width), nil
	}
	lines := []string{m.header(), m.tabLine(), m.rule()}
	body, cur := m.body()
	lines = append(lines, body...)
	for i := range max(len(m.notice), 1) {
		l := ""
		if i < len(m.notice) {
			l = screen.Fit(line{m.paint(m.noticeRole, m.notice[i])}, m.width)
		}
		lines = append(lines, l)
	}
	lines = append(lines, m.footer()...)
	var cursor *tea.Cursor
	if cur != nil {
		cursor = tea.NewCursor(cur.x, screen.BodyTop+cur.line)
	}
	return strings.Join(lines, "\n"), cursor
}

// busy reports whether a key test, a check of gh's sign-in or a threat-data update runs.
func (m *model) busy() bool {
	return m.updating || slices.ContainsFunc(m.keys, func(r *keyRow) bool { return r.testing() || r.gh.running() })
}

// spinning is the text of work under way, after a spinner that turns while it runs. Callers
// paint it in screen.RoleName, the cyan that stands out against the help text around it.
func (m *model) spinning(text string) string { return screen.Spinner(m.now()) + " " + text }

func (m *model) header() string {
	count, role := "no unsaved changes", screen.RoleHelp
	if n := m.changes(); n > 0 {
		count, role = layout.Count(n, "unsaved change", "unsaved changes"), screen.RoleCaution
	}
	const title, gap = "nyx setup", "  "
	room := m.width - layout.Measure(title+gap) - layout.Measure(gap+count)
	return screen.Fit(line{m.strong(screen.RoleName, title), plain(gap), m.paint(screen.RoleHelp, screen.FitTail(m.info.Path, room)), plain(gap), m.paint(role, count)}, m.width)
}

func (m *model) screenTabs() []screen.Tab {
	names := [tabCount]string{"Keys", "Settings", "Skip", "Threat data"}
	tabs := make([]screen.Tab, tabCount)
	for t := range tabCount {
		name := m.paint(screen.RoleNameDim, names[t])
		if t == m.tab {
			name = m.strong(screen.RoleName, names[t])
		}
		l := line{name}
		if m.tabChanged(t) {
			l = append(l, m.paint(screen.RoleCaution, "*"))
		}
		if _, bad := m.invalid(t); bad {
			l = append(l, m.paint(screen.RoleBad, "!"))
		}
		tabs[t].Label = l
	}
	return tabs
}

func (m *model) tabLine() string {
	l, _ := m.tabRow()
	return screen.Fit(l, m.width)
}

// tabRow is the tabs, then at the right the position and, beside nyx view, the button that
// shows it, with the column the button starts at (-1 without one).
func (m *model) tabRow() (line, int) {
	l := screen.TabRow(m.o.Depth, m.screenTabs(), int(m.tab), m.width)
	var button line
	if m.o.Switch {
		button = screen.SwitchButton(m.o.Depth, "V", "View")
	}
	return screen.WithButton(l, m.paint(screen.RoleHelp, m.position()), button, m.width)
}

// rule is the line between the tabs and the body.
func (m *model) rule() string {
	return screen.Rule(m.o.Depth, m.width, "")
}

// body fills the exact body height with the active tab or dialog.
func (m *model) body() ([]string, *cursorAt) {
	room := m.bodyHeight()
	var lines []string
	var cur *cursorAt
	switch m.mode {
	case modeQuit, modeConflict:
		lines = m.dialogLines(room)
	case modeBrowse, modeEdit:
		items := m.items(m.tab)
		for i := m.top[m.tab]; i < len(items) && len(lines) < room; i++ {
			it := items[i]
			if it.cursor != nil && len(lines)+it.cursor.line < room {
				cur = &cursorAt{line: len(lines) + it.cursor.line, x: it.cursor.x}
			}
			for _, l := range it.lines {
				if len(lines) == room {
					break
				}
				lines = append(lines, screen.Fit(l, m.width))
			}
		}
	}
	for len(lines) < room {
		lines = append(lines, "")
	}
	return lines[:room], cur
}

// keymap returns shortcuts for the active mode. Tab also advances tabs but is omitted to keep
// the footer short.
func (m *model) keymap() [][]screen.Hint {
	move := []screen.Hint{{Keys: "↑/↓", Does: "Move"}, {Keys: "←/→", Does: "Switch tab"}, {Keys: "q/esc", Does: "Quit"}}
	switch m.mode {
	case modeEdit:
		return [][]screen.Hint{
			{{Keys: "enter", Does: "Accept"}, {Keys: "esc", Does: "Cancel"}},
			{{Keys: "←/→", Does: "Move"}, {Keys: "home/end", Does: "Ends"}, {Keys: "ctrl+u", Does: "Clear"}},
		}
	case modeQuit:
		return [][]screen.Hint{{{Keys: "s", Does: "Save"}, {Keys: "d", Does: "Discard"}, {Keys: "esc", Does: "Back"}}}
	case modeConflict:
		return [][]screen.Hint{{{Keys: "r", Does: "Reload"}, {Keys: "o", Does: "Overwrite"}, {Keys: "esc", Does: "Back"}}}
	case modeBrowse:
	}
	save := screen.Hint{Keys: "ctrl+s", Does: "Save"}
	switch m.tab {
	case tabKeys:
		return [][]screen.Hint{move, {{Keys: "enter", Does: "Edit"}, {Keys: "t", Does: "Test"}, {Keys: "x", Does: "Clear"}, save}}
	case tabSettings:
		return [][]screen.Hint{move, {{Keys: "enter", Does: "Edit"}, {Keys: "x", Does: "Clear"}, save}}
	case tabSkip:
		return [][]screen.Hint{move, {{Keys: "enter", Does: "Run"}, {Keys: "r", Does: "Refresh"}, {Keys: "x", Does: "Remove entry"}, save}}
	case tabThreat:
		return [][]screen.Hint{move, {{Keys: "enter", Does: "Update"}, {Keys: "u", Does: "Update all"}, save}}
	case tabCount:
	}
	return nil
}

// footer is two lines of keys.
func (m *model) footer() []string {
	out := make([]string, 2)
	for i, hs := range m.keymap() {
		if i < len(out) {
			out[i] = screen.Fit(screen.Hints(m.o.Depth, hs), m.width)
		}
	}
	return out
}
