package viewer

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The entries every sort list starts with, and the two a TXT file's has after it.
const (
	fileOrder  = "file order"
	ascending  = "ascending"
	descending = "descending"
)

// sortList is the list s opens: how to sort the file the selection is in.
type sortList struct {
	section int      // the file's section in the tab in view
	name    string   // its fold name (tabView.foldNames), which its sort is kept by
	file    string   // its name as drawn
	txt     bool     // a TXT file, whose entries are directions rather than columns
	entries []string // file order, then the columns or the directions
	sorted  int      // the entry of the file's sort, marked; 0 in file order
	desc    bool     // the direction of that sort
	at, top int      // the selected entry, and the first in view
}

// openSortList opens the sort list of the selected line's file, on the entry of its sort. It does
// nothing with no selection, on a problem or on a CSV with no header.
func (m *model) openSortList() {
	t := m.cur()
	if t == nil {
		return
	}
	r, ok := t.selected()
	if !ok {
		return
	}
	si := int(r.section)
	sec := t.sections[si]
	if sec.Problem != "" || (sec.Format == results.CSV && sec.Header == nil) {
		return
	}
	l := &sortList{section: si, name: t.foldNames[si], file: sec.File, txt: sec.Format == results.TXT}
	l.entries = append(l.entries, fileOrder)
	if l.txt {
		l.entries = append(l.entries, ascending, descending)
	} else {
		for _, c := range sec.Header {
			l.entries = append(l.entries, c.Text)
		}
	}
	if sb := t.sorted[si]; sb.on {
		key := sb.col
		if l.txt {
			key = screen.Pick(sb.desc, descending, ascending)
		}
		l.sorted, l.desc = 1+slices.Index(l.entries[1:], key), sb.desc
	}
	l.at = l.sorted
	m.list = l
	m.scrollSortList()
}

// sortMode is the sort list, open over the tabs.
var sortMode = modeSpec{
	keys: []binding{
		{keys: moveKeys, label: "↑/↓", hint: say("Move"), act: func(m *model, key string) tea.Cmd {
			l := m.list
			l.at, _ = screen.Move(key, l.at, len(l.entries)-1, screen.Page(m.listRoom()))
			m.scrollSortList()
			return nil
		}},
		{keys: []string{"enter"}, label: "enter", hint: say("Sort"), act: do((*model).chooseSort)},
		{keys: []string{"esc"}, label: "esc", hint: say("Close"), act: do(func(m *model) { m.list = nil })},
		{keys: []string{"q", "ctrl+c"}, act: quitAct},
	},
	wheel: func(m *model, delta int) {
		l := m.list
		l.top, l.at = screen.ScrollList(l.top, l.at, len(l.entries), m.listRoom(), delta)
	},
	click: func(m *model, row int) tea.Cmd {
		l := m.list
		if i := l.top + row - 1; row > 0 && i < len(l.entries) {
			l.at = i
			m.chooseSort()
		}
		return nil
	},
	body: func(m *model, _ int) []string { return m.sortListLines() },
}

// chooseSort sorts the list's file by the selected entry and closes the list. Choosing the
// sorted column again reverses its direction; any other column sorts ascending.
func (m *model) chooseSort() {
	l := m.list
	m.list = nil
	switch {
	case l.at == 0:
		delete(m.sorts, l.name)
	case l.txt:
		m.sorts[l.name] = sortBy{desc: l.entries[l.at] == descending}
	default:
		m.sorts[l.name] = sortBy{col: l.entries[l.at], desc: l.at == l.sorted && !l.desc}
	}
	if t := m.cur(); t != nil {
		t.n = m.narrowing()
		t.arrangeSection(l.section)
		t.reflow()
		t.scroll(m.room())
	}
}

// listRoom is how many entries the body shows under the list's title.
func (m *model) listRoom() int { return max(m.room()-1, 1) }

// scrollSortList keeps the selected entry in view.
func (m *model) scrollSortList() {
	l := m.list
	l.top = screen.Scroll(l.top, l.at, len(l.entries), m.listRoom())
}

// sortListLines are the list's title and the entries in view, the selected one with the pointer
// and the sorted one with its direction.
func (m *model) sortListLines() []string {
	l := m.list
	out := []string{screen.Fit(screen.Line{screen.Plain("  "), m.chromeBold(screen.RoleName, "Sort "+l.file+" by")}, m.width)}
	for i := l.top; i < len(l.entries) && len(out) <= m.listRoom(); i++ {
		pointer, name := m.listItem(l.entries[i], i == l.at)
		line := screen.Line{pointer, screen.Plain("   "), name}
		if i == l.sorted && i > 0 {
			line = append(line, screen.Plain(" "), m.chrome(screen.RoleKey, sortArrow(l.desc)))
		}
		out = append(out, screen.Fit(line, m.width))
	}
	return out
}
