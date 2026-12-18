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
	listCursor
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
var sortMode = listMode(listSpec{
	cursor:     func(m *model) (*listCursor, int) { return &m.list.listCursor, len(m.list.entries) },
	choose:     (*model).chooseSort,
	chooseHint: "Sort",
	close:      func(m *model) { m.list = nil },
	closeHint:  "Close",
	body:       (*model).sortListLines,
})

// listCursor is the selected entry of a list open over the tabs, the sort list or the note
// picker, and the first entry in view.
type listCursor struct{ at, top int }

// scroll keeps the selected entry of a list of n entries in view.
func (c *listCursor) scroll(m *model, n int) { c.top = screen.Scroll(c.top, c.at, n, m.listRoom()) }

// listSpec is what one list open over the tabs has of its own.
type listSpec struct {
	cursor     func(m *model) (c *listCursor, n int) // the open list's cursor, and how many entries it has
	choose     func(m *model)                        // acts on the selected entry, closing the list
	chooseHint string                                // what the footer says enter does
	close      func(m *model)                        // closes the list
	closeHint  string                                // what the footer says esc does
	body       func(m *model) []string               // the list's title and its entries in view
}

// listMode is the mode of a list open over the tabs: the move keys and the wheel move through it,
// enter or a click chooses an entry, esc closes it, and q and ctrl+c quit.
func listMode(l listSpec) modeSpec {
	return modeSpec{
		keys: []binding{
			{keys: moveKeys, label: "↑/↓", hint: say("Move"), act: func(m *model, key string) tea.Cmd {
				c, n := l.cursor(m)
				c.at, _ = screen.Move(key, c.at, n-1, screen.Page(m.listRoom()))
				c.scroll(m, n)
				return nil
			}},
			{keys: []string{"enter"}, label: "enter", hint: say(l.chooseHint), act: do(l.choose)},
			{keys: []string{"esc"}, label: "esc", hint: say(l.closeHint), act: do(l.close)},
			{keys: []string{"q", "ctrl+c"}, act: quitAct},
		},
		wheel: func(m *model, delta int) {
			c, n := l.cursor(m)
			c.top, c.at = screen.ScrollList(c.top, c.at, n, m.listRoom(), delta)
		},
		click: func(m *model, row int) tea.Cmd {
			c, n := l.cursor(m)
			if i := c.top + row - 1; row > 0 && i < n {
				c.at = i
				l.choose(m)
			}
			return nil
		},
		body: func(m *model, _ int) []string { return l.body(m) },
	}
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
func (m *model) scrollSortList() { m.list.scroll(m, len(m.list.entries)) }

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
