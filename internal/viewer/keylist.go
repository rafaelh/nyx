package viewer

import (
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// keyRow is a key list entry: the keys, and what they do. A row with no keys continues the one
// above.
type keyRow struct{ keys, does string }

// keyGroups are the key list's groups, with the keys of every screen.
var keyGroups = []struct {
	title string
	rows  []keyRow
}{
	{"Move", []keyRow{
		{"↑/↓  k/j", "Move the selection one line"},
		{"pgup/pgdn", "Move the selection one page"},
		{"home/end", "Go to the first or last line of the tab"},
		{"[/]", "Go to the previous or next heading"},
	}},
	{"Tabs", []keyRow{
		{"←/→  tab/shift+tab", "Switch tab, wrapping round"},
	}},
	{"Fold and details", []keyRow{
		{"enter", "On a file or group heading: fold or unfold it"},
		{"", "On a row: show or hide its details"},
		{"", "On a detail line: hide the details"},
		{"z", "Fold every file of the tab"},
		{"g", "Fold every group, or unfold all when all are folded"},
		{"Z", "Unfold every file and group of the tab"},
	}},
	{"Find", []keyRow{
		{"/", "Filter every tab to the rows that hold some text"},
		{"c", "Show only the current rows, or every row"},
		{"s", "Sort the selected file by a column"},
		{"r", "Read the files again"},
	}},
	{"Other", []keyRow{
		{"?", "Open or close this list"},
		{"esc", "Close a field, list or filter; go back; or quit"},
		{"q  ctrl+c", "Quit"},
	}},
	{"Mouse", []keyRow{
		{"wheel", "Scroll the list or results"},
		{"click", "Choose a tab or entry, fold a heading, or toggle details"},
		{"F2", "Toggle terminal text selection, then drag and copy"},
	}},
}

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

// scrollKeyList handles a key while the key list is open.
func (m *model) scrollKeyList(s string) {
	room := m.room()
	m.keyTop, _ = screen.Move(s, m.keyTop, max(keyListLen-room, 0), screen.Page(room))
}
