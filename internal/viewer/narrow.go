package viewer

import (
	"maps"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// sortBy is a file's sort: the column, by name ("" for a TXT file's value), and its direction.
type sortBy struct {
	col  string
	desc bool
}

// narrowing is what decides the rows a tab shows, and their order: the filter, current-only,
// whether the findings a note acknowledges are left out, and each file's sort.
type narrowing struct {
	query       string // the filter, lower-cased; "" is none
	currentOnly bool
	hideAcked   bool
	sorts       map[string]sortBy // by fold name
}

// active reports whether a filter is in force or current-only is on.
func (n narrowing) active() bool { return n.query != "" || n.currentOnly }

// narrows reports whether n can hide rows of sec: a filter can hide any, and current-only those
// of a file whose rows can be old.
func (n narrowing) narrows(sec results.Section) bool {
	return n.query != "" || (n.currentOnly && results.CurrentColumn(sec) >= 0)
}

// sortArrow is the mark of a sort's direction.
func sortArrow(desc bool) string { return screen.Pick(desc, "↓", "↑") }

// sortShown is the sort a section's heading names; on is false in file order.
type sortShown struct {
	on bool
	sortBy
}

// narrowing is the model's filter, current-only choice and sorts.
func (m *model) narrowing() narrowing {
	return narrowing{query: strings.ToLower(m.filter), currentOnly: m.currentOnly, hideAcked: !m.showAcked, sorts: m.sorts}
}

// narrows reports whether the tab's narrowing can hide rows of section si, or has left out
// acknowledged findings from it.
func (t *tabView) narrows(si int) bool {
	return t.n.narrows(t.sections[si]) || (si < len(t.acked) && t.acked[si] > 0)
}

// ackedRows is how many rows of the tab are left out as a note acknowledges their finding.
func (t *tabView) ackedRows() int {
	n := 0
	for _, a := range t.acked {
		n += a
	}
	return n
}

// arrange arranges every section of the tab for n.
func (t *tabView) arrange(n narrowing) {
	t.n = n
	t.arranged = make([]results.Arranged, len(t.sections))
	t.acked = make([]int, len(t.sections))
	t.sorted = make([]sortShown, len(t.sections))
	for si := range t.sections {
		t.arrangeSection(si)
	}
}

// arrangeSection arranges section si for the tab's narrowing. A sort by a column the file no
// longer has is file order.
func (t *tabView) arrangeSection(si int) {
	sec, n := t.sections[si], t.n
	key, shown := orderKey{section: si, by: -1}, sortShown{}
	if sb, ok := n.sorts[t.foldNames[si]]; ok {
		switch sec.Format {
		case results.TXT:
			key.by = 0
		default: // a CSV column's name may be empty
			key.by = results.ColumnIndex(sec.Header, sb.col)
		}
		if key.by >= 0 {
			key.desc, shown = sb.desc, sortShown{on: true, sortBy: sb}
		}
	}
	t.arranged[si] = results.Arrange(sec, t.orderOf(key), n.query, n.currentOnly, t.noteMatch(si))
	t.arranged[si], t.acked[si] = t.leaveOutAcked(si, t.arranged[si])
	t.sorted[si] = shown
}

// leaveOutAcked is ar, the arranged rows of section si, without those of a risk file whose finding
// a note acknowledges when the narrowing hides them, and how many it left out. It shares ar's
// lists when it leaves none out.
func (t *tabView) leaveOutAcked(si int, ar results.Arranged) (results.Arranged, int) {
	sec := t.sections[si]
	if !t.n.hideAcked || !t.notes.hasAcks() || t.isNotes() || sec.Format != results.CSV || !schema.IsRiskFile(sec.File) {
		return ar, 0
	}
	acked := func(ri int) bool {
		e, ok := t.notes.get(results.FindingOfRow(sec, sec.Rows[ri]).Value)
		if !ok {
			return false
		}
		_, ok = notes.StatusOf(e.Text)
		return ok
	}
	if !slices.ContainsFunc(ar.Groups, func(rows []int) bool { return slices.ContainsFunc(rows, acked) }) {
		return ar, 0
	}
	out := results.Arranged{Groups: make([][]int, len(ar.Groups))}
	for gi, rows := range ar.Groups {
		kept := make([]int, 0, len(rows))
		for _, ri := range rows {
			if !acked(ri) {
				kept = append(kept, ri)
			}
		}
		out.Groups[gi] = kept
		out.Shown += len(kept)
	}
	return out, ar.Shown - out.Shown
}

// noteMatch is the predicate that passes a row of section si that shows a note whose text holds
// the filter, for results.Arrange; nil when no note's text does, or there is no filter, so that
// the rows are matched by their cells alone.
func (t *tabView) noteMatch(si int) func(gi, ri int) bool {
	if t.notes == nil || t.isNotes() || t.n.query == "" || len(t.notes.byKey) == 0 {
		return nil
	}
	matching := map[notes.Key]bool{}
	for k, e := range t.notes.byKey {
		if strings.Contains(strings.ToLower(sanitize.Squash(e.Text)), t.n.query) {
			matching[k] = true
		}
	}
	if len(matching) == 0 {
		return nil
	}
	return func(gi, ri int) bool {
		for _, e := range t.noted(ref{kind: t.parentKind(si), section: int32(si), group: int32(gi), row: int32(ri)}) {
			if k, _ := e.Value.Key(); matching[k] {
				return true
			}
		}
		return false
	}
}

// orderKey is a sort of one of a tab's sections: by column by (-1 for file order), and its
// direction.
type orderKey struct {
	section, by int
	desc        bool
}

// orderOf is the rows of section k.section in the order of the sort k, worked out the first time
// it is used and kept, so that typing a filter does not parse and sort the column again. The
// sections never change: a re-read makes a new tab.
func (t *tabView) orderOf(k orderKey) [][]int {
	order, ok := t.orders[k]
	if !ok {
		order = results.Order(t.sections[k.section], k.by, k.desc)
		t.orders[k] = order
	}
	return order
}

// showsNothing reports whether a filter or current-only leaves the tab with no row or TXT line
// shown; a problem is not a row. A tab with no files is not one: before a read it has none yet,
// and once read it is marked as empty.
func (t *tabView) showsNothing() bool {
	if (!t.n.active() && t.ackedRows() == 0) || len(t.sections) == 0 {
		return false
	}
	for si, sec := range t.sections {
		if sec.Problem == "" && t.arranged[si].Shown > 0 {
			return false
		}
	}
	return true
}

// reflow flattens the tab once its rows have been arranged again. A selection no longer shown
// moves to the nearest line that is: the selectable line of those before the change, closest by
// position in those lines, that is still shown, the one below on a tie.
func (t *tabView) reflow() {
	if t.width == 0 {
		return // never laid out: there is no selection to keep yet
	}
	lines, sel, details, was := t.lines, t.sel, t.details, t.at
	t.lines, t.sel = nil, nil // the old lines are kept for the search below
	if t.flatten() || was < 0 {
		return
	}
	shown := make(map[ident]int, len(t.sel))
	for i, li := range t.sel {
		shown[t.identOf(t.lines[li])] = i
	}
	// Scan outward from the old selection by distance in lines (not in selectable lines, as a
	// blank line or a header row may lie between two of them), taking the line below on a tie.
	base := sel[was]
	for below, above := was+1, was-1; below < len(sel) || above >= 0; {
		i := below
		if below >= len(sel) || (above >= 0 && base-sel[above] < sel[below]-base) {
			i, above = above, above-1
		} else {
			below++
		}
		id := identIn(lines[sel[i]], details)
		if at, ok := shown[id]; ok {
			t.at, t.id = at, id
			return
		}
	}
}

// renarrowAll arranges every tab for the model's narrowing, which their ∅ marks need, and
// reflows the one in view; the others reflow when they are next shown (cur). A tab a re-read
// replaced, whose selection one not yet shown is still to take (takeCarried), is arranged too, so
// that its selection moves as it would have had it stayed.
func (m *model) renarrowAll() {
	n := m.narrowing()
	for _, t := range m.tabs {
		t.arrange(n)
		t.stale = true
		if c := t.carried; c != nil {
			c.arrange(n)
			c.stale = true
		}
	}
	if m.inViewer {
		m.cur()
	}
}

// filterMode is the filter field, open over the tabs: typed text goes into it, enter closes it
// and keeps the filter, esc closes it and clears the filter, ctrl+c quits, the editing keys edit,
// and any other key does nothing. While it is open a click on a footer hint presses its key, and
// the mouse does nothing else.
var filterMode = modeSpec{
	keys: []binding{
		{keys: []string{"enter"}, label: "enter", hint: say("Apply"), act: do(func(m *model) { m.field = nil })},
		{keys: []string{"esc"}, label: "esc", hint: say("Clear"), act: do(func(m *model) {
			m.field = nil
			m.clearFilter()
		})},
		{keys: []string{"ctrl+c"}, label: "ctrl+c", hint: say("Quit"), act: quitAct},
	},
	other: func(m *model, k tea.KeyPressMsg) tea.Cmd {
		if m.field.Key(k) {
			m.setFilter()
		}
		return nil
	},
	body: (*model).tabLines,
}

// setFilter makes the open field's text the filter, sanitised.
func (m *model) setFilter() {
	if f := sanitize.Line(m.field.Text()); f != m.filter {
		m.filter = f
		m.renarrowAll()
	}
}

// clearFilter removes the filter in force.
func (m *model) clearFilter() {
	if m.filter != "" {
		m.filter = ""
		m.renarrowAll()
	}
}

// shown is the selection as what it shows, found again after a re-read by file and values
// rather than by index.
type shown struct {
	kind   lineKind // kindHeading, kindGroup, kindRow or kindText (a detail line is its row's or line's)
	file   string   // the section's fold name (tabView.foldNames)
	group  groupKey
	values map[string]string // a row's cells by column name, without current and the dates
	text   string            // a TXT line's value
}

// shownOf is what the selected line shows; false when there is no selection.
func (t *tabView) shownOf() (shown, bool) {
	r, ok := t.selected()
	if !ok {
		return shown{}, false
	}
	si := int(r.section)
	switch r.kind {
	case kindGroup:
		return shown{kind: r.kind, file: t.foldNames[si], group: t.keyOf(si, int(r.group))}, true
	case kindRow, kindText, kindDetail:
		return t.rowShown(si, int(r.row)), true
	case kindHeading, kindHeader, kindProblem, kindBlank, kindEmpty:
	}
	return shown{kind: r.kind, file: t.foldNames[si]}, true
}

// rowShown is what row or TXT line ri of section si shows.
func (t *tabView) rowShown(si, ri int) shown {
	s := shown{kind: t.parentKind(si), file: t.foldNames[si]}
	if s.kind == kindText {
		s.text = t.sections[si].Rows[ri][0].Text
	} else {
		s.values = rowValues(t.sections[si], ri)
	}
	return s
}

// rowValues are row ri's cells by column name, leaving out the columns a later run changes.
func rowValues(sec results.Section, ri int) map[string]string {
	out := map[string]string{}
	for ci, h := range sec.Header {
		if !schema.IsRunColumn(h.Text) {
			out[h.Text] = results.CellAt(sec.Rows[ri], ci).Text
		}
	}
	return out
}

// matches reports whether the selectable line r shows s.
func (t *tabView) matches(r ref, s shown) bool {
	if r.kind != s.kind || t.foldNames[int(r.section)] != s.file {
		return false
	}
	sec := t.sections[r.section]
	switch r.kind {
	case kindGroup:
		return t.keyOf(int(r.section), int(r.group)) == s.group
	case kindRow:
		return maps.Equal(rowValues(sec, int(r.row)), s.values)
	case kindText:
		return sec.Rows[r.row][0].Text == s.text
	case kindHeading, kindHeader, kindDetail, kindProblem, kindBlank, kindEmpty:
	}
	return true
}

// reselect selects the first line that shows s, or else the at-th selectable line, or the last
// when there are fewer. It reports whether it found a line that shows s.
func (t *tabView) reselect(s shown, at int) bool {
	if len(t.sel) == 0 {
		t.at = -1
		return false
	}
	i, found := min(at, len(t.sel)-1), false
	for j, li := range t.sel {
		if t.matches(t.lines[li], s) {
			i, found = j, true
			break
		}
	}
	t.at = i
	t.id = t.identOf(t.lines[t.sel[i]])
	return found
}

// carry gives the tab, as read again and arranged, the folds old had of the files and groups it
// still has and the details old had open of the rows it still has, found by what they show, and
// leaves old's selection and scroll for it to take when it is next shown (takeCarried), so that
// a re-read lays out only the tab in view. A file old did not have keeps the fold it starts with.
func (t *tabView) carry(old *tabView) {
	for si := range t.sections {
		if name := t.foldNames[si]; slices.Contains(old.foldNames, name) {
			t.folded[name] = old.folded[name]
		}
	}
	for k := range t.groupKeys() {
		if old.groupFolded[k] {
			t.groupFolded[k] = true
		}
	}
	t.carryOpen(old)
	t.carried = old
	if old.carried != nil {
		t.carried = old.carried // old was not shown, so its selection is still the one it took
	}
}

// takeCarried gives the tab, laid out, the selection of the tab it replaced (carry), found by
// what it showed, and its scroll.
func (t *tabView) takeCarried() {
	old := t.carried
	t.carried = nil
	if old.stale {
		old.stale = false
		old.reflow() // so that its selection is the one it would show
	}
	s, ok := old.shownOf()
	if !ok {
		return
	}
	t.top = old.top
	if !t.reselect(s, old.at) {
		return
	}
	// A detail line is found again in its row's detail, which carry kept open, or else its row
	// stays selected.
	if r, _ := old.selected(); r.kind == kindDetail {
		was := old.identOf(r)
		id := t.id
		id.kind, id.col, id.sub = kindDetail, was.col, was.sub
		if at, _ := t.locate(id); at >= 0 {
			t.at = at
			t.id = t.identOf(t.lines[t.sel[at]])
		}
	}
}

// carryOpen opens the details of the rows and TXT lines that show what one old had open shows.
func (t *tabView) carryOpen(old *tabView) {
	var was []shown
	for k, on := range old.open {
		if on {
			was = append(was, old.rowShown(k.section, k.row))
		}
	}
	if len(was) == 0 {
		return
	}
	for si, sec := range t.sections {
		kind := t.parentKind(si)
		var here []shown
		for _, s := range was {
			if s.file == t.foldNames[si] && s.kind == kind {
				here = append(here, s)
			}
		}
		if len(here) == 0 {
			continue
		}
		for ri := range sec.Rows {
			r := ref{kind: kind, section: int32(si), row: int32(ri)}
			if slices.ContainsFunc(here, func(s shown) bool { return t.matches(r, s) }) {
				t.open[rowKey{si, ri}] = true
			}
		}
	}
}
