package viewer

import (
	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// keyListMode is the key list, open over the tabs or the chooser.
var keyListMode = modeSpec{
	keys: []binding{
		{keys: moveKeys, label: "↑/↓", hint: say("Scroll"), act: func(m *model, key string) tea.Cmd {
			room := m.room()
			m.keyTop, _ = screen.Move(key, m.keyTop, max(keyListLen-room, 0), screen.Page(room))
			return nil
		}},
		{keys: []string{"?", "esc"}, label: "?/esc", hint: say("Close"), act: do((*model).toggleKeyList)},
		{keys: []string{"q", "ctrl+c"}, act: quitAct},
	},
	wheel: func(m *model, delta int) {
		m.keyTop = screen.Scroll(m.keyTop+delta, -1, keyListLen, m.room())
	},
	body: func(m *model, room int) []string {
		all := m.keyListLines()
		top := screen.Scroll(m.keyTop, -1, len(all), room)
		return all[top:min(top+room, len(all))]
	},
}

// keyRow is a key list entry: the keys, and what they do. A row with no keys continues the one
// above.
type keyRow struct{ keys, does string }

// keyGroup is one of the key list's groups.
type keyGroup struct {
	title string
	rows  []keyRow
}

// keyGroupTitles are the key list's groups of the tabs' bindings, in order.
var keyGroupTitles = []string{"Move", "Tabs", "Fold and details", "Find", "Other"}

// mouseGroup is the key list's last group, of what the mouse does.
var mouseGroup = keyGroup{"Mouse", []keyRow{
	{"wheel", "Scroll the list or results"},
	{"click", "Choose a tab or entry, fold a heading, or toggle details"},
	{"F2", "Toggle terminal text selection, then drag and copy"},
}}

// keyGroups are the key list's groups: the tabs' bindings, which name the keys of every mode,
// then the mouse.
var keyGroups = func() []keyGroup {
	var out []keyGroup
	for _, title := range keyGroupTitles {
		g := keyGroup{title: title}
		for _, b := range tabKeys {
			if b.group != title {
				continue
			}
			for i, does := range b.help {
				r := keyRow{does: does}
				if i == 0 {
					r.keys = b.label
				}
				g.rows = append(g.rows, r)
			}
		}
		out = append(out, g)
	}
	return append(out, mouseGroup)
}()

// keyColumn is the width of the keys column of the key list.
const keyColumn = 20

// keyListLen is how many lines the key list has: each group's title and rows, and a blank line
// between groups.
var keyListLen = func() int {
	n := len(keyGroups) - 1
	for _, g := range keyGroups {
		n += 1 + len(g.rows)
	}
	return n
}()

// keyListLines are every line of the key list.
func (m *model) keyListLines() []string {
	var out []string
	for i, g := range keyGroups {
		if i > 0 {
			out = append(out, "")
		}
		out = append(out, screen.Fit(screen.Line{m.chromeBold(screen.RoleName, g.title)}, m.width))
		for _, r := range g.rows {
			l := screen.Line{screen.Plain("  ")}
			if r.keys != "" {
				l = append(l, m.chrome(screen.RoleKey, r.keys))
			}
			l = append(l, screen.Plain(pad(keyColumn-layout.Measure(r.keys))), m.chrome(screen.RoleHelp, r.does))
			out = append(out, screen.Fit(l, m.width))
		}
	}
	return out
}
