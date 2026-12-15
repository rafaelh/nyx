package viewer

import (
	"iter"
	"strconv"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// lineKind is what a drawn line of a tab is.
type lineKind uint8

const (
	kindHeading lineKind = iota // a file section's heading; selectable
	kindGroup                   // a group's heading in a grouped section; selectable
	kindHeader                  // a CSV's column header row
	kindRow                     // a CSV row; selectable
	kindText                    // a TXT line; selectable
	kindDetail                  // a line of a row's detail; selectable
	kindProblem                 // the problem that replaces a section's rows
	kindBlank                   // the gap between sections
	kindEmpty                   // the message of a tab with no files
)

func (k lineKind) selectable() bool {
	return k == kindHeading || k == kindGroup || k == kindRow || k == kindText || k == kindDetail
}

// isHeading reports whether k is a section's or a group's heading, which ] and [ go to.
func (k lineKind) isHeading() bool { return k == kindHeading || k == kindGroup }

// ref names one drawn line of a tab without holding its text, which is made only when the line is
// in view.
type ref struct {
	kind    lineKind
	section int32
	group   int32 // the group of a group heading, and of a row or detail line
	row     int32
	detail  int32 // for kindDetail, the line's place in its row's detail
}

// rowKey names a CSV row of a tab.
type rowKey struct{ section, row int }

// rowKey is the key of the row r is, or belongs to.
func (r ref) rowKey() rowKey { return rowKey{int(r.section), int(r.row)} }

// groupKey names a group of a tab by its file and value, not by index, so that it holds while
// sections and groups come and go. The kind tells (none) and (no longer current) apart, as
// neither has a value.
type groupKey struct {
	file  string
	kind  results.GroupKind
	value string
}

// ident is what a selection is: it is found again after the lines are rebuilt.
type ident struct {
	kind    lineKind
	section int
	row     int
	// group is the index of the group of a group heading, or of a row or detail line, in its
	// section's Groups.
	group    int
	col, sub int // for kindDetail, the column and the line within it
}

// tabView is one tab: its sections, what is folded and opened, and the selection and scroll.
type tabView struct {
	name     string
	sections []results.Section
	version  uint64 // results.Tab.Version: another tab with the same one, but 0, has the same sections
	// foldNames are, per section, the name its folds are kept by: its file name, followed by how
	// many earlier sections share it when any do.
	foldNames []string
	empty     bool // the tab holds no files, and was read
	// findings are the current findings, which tag hosts in the Hosts tab and are the first part
	// of a row's detail.
	findings findingIndex
	// related give the parts of a row's detail that show other files' records about it, in order.
	related []relatedOf

	shapes      []secShape        // per section, made when the tab is; empty for a TXT file or a problem
	layouts     []secLayout       // per section, at width
	width       int               // the width layouts and lines were made for; 0 when stale
	folded      map[string]bool   // the folded sections, by fold name
	groupFolded map[groupKey]bool // the folded groups; an unfolded one has no entry
	nGroups     int               // the distinct keys of the groups that have a heading
	open        map[rowKey]bool
	details     map[rowKey][]detailLine // the detail of each row opened at this width
	hasParts    map[rowKey]bool         // whether each row asked so far has parts, which hold while the tab does
	// notes are the notes shown on the lines that offer their values, techs the technologies a
	// row's host shows, and noteCache the notes found so far for each row, TXT line and group
	// heading. A change to the notes clears it, with hasParts, and sets renote so that the tab
	// is laid out again, and its details made again, before it is next drawn.
	notes     *noteIndex
	techs     results.Technologies
	noteCache map[ref]lineNotes
	renote    bool

	// What the filter, current-only and the sorts leave shown, per section, and the narrowing
	// the rows were arranged for.
	arranged []results.Arranged
	acked    []int       // per section, the rows left out as a note acknowledges their finding
	sorted   []sortShown // the sort the section's heading names
	n        narrowing
	stale    bool                 // arranged again since the lines were made: reflow before drawing
	orders   map[orderKey][][]int // each section's sorts so far (orderOf)

	lines []ref
	sel   []int32 // the selectable lines, as indexes into lines
	at    int     // the selection's place in sel; -1 when there is none
	id    ident   // the selection, kept across rebuilds
	top   int     // the first line in view

	// carried is the tab this one replaced on a re-read, whose selection and scroll it takes when
	// it is next shown (takeCarried); nil when there is none to take.
	carried *tabView
}

// newTabView is the tab t with its rows arranged for n, and the files the schema marks Folded
// folded. read reports whether t was read, rather than being a fixed tab before the first read.
func newTabView(t results.Tab, read bool, n narrowing) *tabView {
	return tabViewOf(t, read, n, nil, tabEnv{})
}

// tabEnv is what a tab is shown with, besides its sections: the indexes of the records that its
// rows' details list, and the notes shown on its lines. The rows are arranged with them, as the
// filter matches a row by the notes it shows.
type tabEnv struct {
	findings findingIndex
	related  []relatedOf
	notes    *noteIndex
	techs    results.Technologies
}

// tabViewOf is newTabView with env, taking the shapes and sorts already worked out by same, when
// it is not nil: a tab whose sections are t's (results.Tab.Version).
func tabViewOf(t results.Tab, read bool, n narrowing, same *tabView, env tabEnv) *tabView {
	tv := &tabView{
		name: t.Name, sections: t.Sections, version: t.Version, empty: read && len(t.Sections) == 0, at: -1,
		findings: env.findings, related: env.related, notes: env.notes, techs: env.techs,
		shapes: make([]secShape, len(t.Sections)), foldNames: make([]string, len(t.Sections)),
		folded: map[string]bool{}, groupFolded: map[groupKey]bool{},
		open: map[rowKey]bool{}, details: map[rowKey][]detailLine{},
		orders: map[orderKey][][]int{},
	}
	seen := map[string]int{}
	for i, sec := range t.Sections {
		if same != nil {
			tv.shapes[i] = same.shapes[i]
		} else if sec.Format == results.CSV && sec.Problem == "" {
			tv.shapes[i] = shapeOf(sec)
		}
		// Two files whose names sanitise alike are drawn alike, so a later one is told apart
		// by how many earlier sections share its name.
		tv.foldNames[i] = sec.File
		if n := seen[sec.File]; n > 0 {
			tv.foldNames[i] += "\x00" + strconv.Itoa(n)
		}
		seen[sec.File]++
		if f, ok := schema.Lookup(sec.File); ok && f.Folded {
			tv.folded[tv.foldNames[i]] = true
		}
		if sec.Grouped {
			// A group's key is unique within its section: one group per value, and at most one
			// (none) and one (no longer current).
			tv.nGroups += len(sec.Groups)
		}
	}
	if same != nil {
		tv.orders = same.orders
	}
	tv.arrange(n)
	return tv
}

// keyOf is the fold key of group g of section si.
func (t *tabView) keyOf(si, g int) groupKey {
	sec := &t.sections[si]
	return groupKey{file: t.foldNames[si], kind: sec.Groups[g].Kind, value: sec.Groups[g].Value.Text}
}

// groupKeys are the fold keys of every group of the tab that has a heading, folded sections
// included.
func (t *tabView) groupKeys() iter.Seq[groupKey] {
	return func(yield func(groupKey) bool) {
		for si, sec := range t.sections {
			if !sec.Grouped {
				continue
			}
			for g := range sec.Groups {
				if !yield(t.keyOf(si, g)) {
					return
				}
			}
		}
	}
}

// isFolded reports whether the section or group heading r is folded.
func (t *tabView) isFolded(r ref) bool {
	if r.kind == kindGroup {
		return t.groupFolded[t.keyOf(int(r.section), int(r.group))]
	}
	return t.folded[t.foldNames[int(r.section)]]
}

// toggleFold folds the section or group heading r, or unfolds it.
func (t *tabView) toggleFold(r ref) {
	if r.kind != kindGroup {
		name := t.foldNames[int(r.section)]
		t.folded[name] = !t.folded[name]
		return
	}
	k := t.keyOf(int(r.section), int(r.group))
	if t.groupFolded[k] {
		delete(t.groupFolded, k)
	} else {
		t.groupFolded[k] = true
	}
}

// rebuild lays the tab out for a body of width columns, then flattens it.
func (t *tabView) rebuild(width int) {
	t.relayout(width)
	t.flatten()
}

// relayout lays every CSV section's columns out for a body of width columns, and drops the
// details made for the width before.
func (t *tabView) relayout(width int) {
	t.width, t.renote = width, false
	clear(t.details)
	t.layouts = make([]secLayout, len(t.sections))
	for si, sec := range t.sections {
		if sec.Format == results.CSV && sec.Problem == "" {
			sh := t.shapes[si]
			t.layouts[si] = sh.layout(max(width-sh.indent, 1))
		}
	}
}

// flatten makes the lines and the selectable lines of the tab as it is laid out and arranged,
// with the details of the open rows, and finds the selection again. It reports whether the
// selection was found exactly; when it was not, the line it fell back to becomes the selection.
func (t *tabView) flatten() bool {
	t.lines = t.lines[:0]
	t.sel = t.sel[:0]
	add := func(r ref) {
		if r.kind.selectable() {
			t.sel = append(t.sel, int32(len(t.lines)))
		}
		t.lines = append(t.lines, r)
	}
	if t.empty {
		add(ref{kind: kindEmpty})
	}
	for si := range t.sections {
		if si > 0 {
			add(ref{kind: kindBlank})
		}
		t.addSection(add, si)
	}
	at, exact := t.locate(t.id)
	t.at = at
	if !exact && at >= 0 {
		t.id = t.identOf(t.lines[t.sel[at]])
	}
	return exact
}

// addSection adds section si's heading and, unless it is folded, its problem or the lines of its
// shown rows. Under a filter or current-only, a group with no row shown is left out, and so is
// the header row of a file with none that the narrowing can hide rows of.
func (t *tabView) addSection(add func(ref), si int) {
	sec, s := t.sections[si], int32(si)
	heading := ref{kind: kindHeading, section: s}
	add(heading)
	if t.isFolded(heading) {
		return
	}
	if sec.Problem != "" {
		add(ref{kind: kindProblem, section: s})
		return
	}
	ar := t.arranged[si]
	if sec.Format == results.TXT {
		for _, ri := range ar.Groups[0] {
			add(ref{kind: kindText, section: s, row: int32(ri)})
			t.addDetail(add, si, 0, ri)
		}
		return
	}
	if sec.Header != nil && (ar.Shown > 0 || !t.narrows(si)) {
		add(ref{kind: kindHeader, section: s})
	}
	for gi := range sec.Groups {
		if !sec.Grouped {
			t.addRows(add, si, gi)
			continue
		}
		if len(ar.Groups[gi]) == 0 {
			continue
		}
		gh := ref{kind: kindGroup, section: s, group: int32(gi)}
		add(gh)
		if !t.isFolded(gh) {
			t.addRows(add, si, gi)
		}
	}
}

// addRows adds the rows of group gi of section si, each followed by its detail when it is open.
func (t *tabView) addRows(add func(ref), si, gi int) {
	s, gs := int32(si), int32(gi)
	for _, ri := range t.arranged[si].Groups[gi] {
		add(ref{kind: kindRow, section: s, group: gs, row: int32(ri)})
		t.addDetail(add, si, gi, ri)
	}
}

// addDetail adds the detail lines of row ri, in group gi of section si, when it is open: a CSV
// row's (detailLines), or a TXT line's, the parts of other files' records about it (partLines).
func (t *tabView) addDetail(add func(ref), si, gi, ri int) {
	key := rowKey{si, ri}
	if !t.open[key] {
		return
	}
	dl, ok := t.details[key]
	if !ok {
		sec, parts := t.sections[si], t.parts(si, gi, ri)
		if sec.Format == results.TXT {
			dl = partLines(parts, 0, t.detailAt(si), t.width)
		} else {
			dl = detailLines(sec, t.layouts[si], sec.Rows[ri], t.width, parts)
		}
		t.details[key] = dl
	}
	for di := range dl {
		add(ref{kind: kindDetail, section: int32(si), group: int32(gi), row: int32(ri), detail: int32(di)})
	}
}

// parts are the parts with items that the tab's related give row ri, in group gi of section si,
// then the notes on its values.
func (t *tabView) parts(si, gi, ri int) []detailPart {
	var out []detailPart
	for _, rel := range t.related {
		if p := rel(detailRow{sec: t.sections[si], group: gi, row: ri, notes: t.notes}); len(p.items) > 0 {
			out = append(out, p)
		}
	}
	if p := t.notePart(si, gi, ri); len(p.items) > 0 {
		out = append(out, p)
	}
	return out
}

// detailAt is the column the detail lines of section si start at. A TXT line has no layout; its
// detail starts where an ungrouped CSV row's does, as its text starts where such a row's cells do.
func (t *tabView) detailAt(si int) int {
	if t.sections[si].Format == results.TXT {
		return textCol + detailIndent
	}
	return t.layouts[si].detailAt()
}

// hasDetail reports whether the CSV row or TXT line r has a detail to show, which enter opens: a
// record of another file about it, or, for a row, a column its line does not show whole.
func (t *tabView) hasDetail(r ref) bool {
	if t.isNotes() {
		return false // a note is opened in the sidebar, which shows it whole
	}
	k := r.rowKey()
	if dl, ok := t.details[k]; ok {
		return len(dl) > 0
	}
	sec := t.sections[k.section]
	if sec.Format != results.TXT && hasColumnDetail(sec, t.layouts[k.section], sec.Rows[k.row]) {
		return true
	}
	has, ok := t.hasParts[k]
	if !ok {
		has = len(t.parts(k.section, int(r.group), k.row)) > 0
		if t.hasParts == nil {
			t.hasParts = map[rowKey]bool{}
		}
		t.hasParts[k] = has
	}
	return has
}

// parentKind is the kind of the line a detail line of section si belongs to: a TXT line or a CSV
// row.
func (t *tabView) parentKind(si int) lineKind {
	if t.sections[si].Format == results.TXT {
		return kindText
	}
	return kindRow
}

// identOf is the identity of the selectable line r.
func (t *tabView) identOf(r ref) ident { return identIn(r, t.details) }

// identIn is the identity of the selectable line r, of lines whose open details are details.
func identIn(r ref, details map[rowKey][]detailLine) ident {
	id := ident{kind: r.kind, section: int(r.section), group: int(r.group), row: int(r.row)}
	if r.kind == kindDetail {
		dl := details[rowKey{id.section, id.row}][r.detail]
		id.col, id.sub = dl.col, dl.sub
	}
	return id
}

// fallbacks are the selectable lines an identity can fall back to, as indexes into sel; -1 is none.
type fallbacks struct{ exact, sameCol, row, group, heading int }

// consider notes line i, of r, as a candidate for id.
func (t *tabView) consider(f *fallbacks, i int, r ref, id ident) {
	// Only a row, a TXT line or a detail line falls back to its row or its group's heading, so
	// that a heading not shown never lands on a row.
	ofRow := id.kind == kindRow || id.kind == kindText || id.kind == kindDetail
	switch r.kind {
	case kindHeading:
		f.heading = i
		if id.kind == kindHeading {
			f.exact = i
		}
	case kindGroup:
		if int(r.group) != id.group {
			return
		}
		if ofRow {
			f.group = i
		}
		if id.kind == kindGroup {
			f.exact = i
		}
	case kindRow, kindText:
		if !ofRow || int(r.row) != id.row {
			return
		}
		f.row = i
		if id.kind == r.kind {
			f.exact = i
		}
	case kindDetail:
		if int(r.row) != id.row || id.kind != kindDetail {
			return
		}
		if got := t.identOf(r); got.col == id.col && got.sub <= id.sub {
			f.sameCol = i
			if got.sub == id.sub {
				f.exact = i
			}
		}
	case kindHeader, kindProblem, kindBlank, kindEmpty:
	}
}

// locate finds id among the selectable lines. A line no longer shown falls back to the nearest
// one that is: a detail line to the same column's last line that remains, or else its row; a row
// to its group's heading; and anything else to its section's heading. -1 is no selection. It
// reports whether it found id itself.
func (t *tabView) locate(id ident) (int, bool) {
	if len(t.sel) == 0 {
		return -1, false
	}
	f := fallbacks{exact: -1, sameCol: -1, row: -1, group: -1, heading: -1}
	for i, li := range t.sel {
		if r := t.lines[li]; int(r.section) == id.section {
			if t.consider(&f, i, r, id); f.exact >= 0 {
				return f.exact, true
			}
		}
	}
	for _, i := range []int{f.sameCol, f.row, f.group, f.heading} {
		if i >= 0 {
			return i, false
		}
	}
	return 0, false
}

// selected is the selected line, if any.
func (t *tabView) selected() (ref, bool) {
	if t.at < 0 || t.at >= len(t.sel) {
		return ref{}, false
	}
	return t.lines[t.sel[t.at]], true
}

// selectAt selects the i-th selectable line, which must exist, and scrolls only as far as it must
// to show it in a body of room lines.
func (t *tabView) selectAt(i, room int) {
	if len(t.sel) == 0 {
		t.at = -1
		return
	}
	t.at = i
	t.id = t.identOf(t.lines[t.sel[t.at]])
	t.scroll(room)
}

// scroll keeps the top line in range and the selection in view.
func (t *tabView) scroll(room int) {
	at := -1
	if t.at >= 0 {
		at = int(t.sel[t.at])
	}
	t.top = screen.Scroll(t.top, at, len(t.lines), room)
}

// enter folds or unfolds the selected section or group heading, shows or hides the selected
// row's or TXT line's detail when it has one, and hides the detail of the selected detail line,
// selecting its row or line. It reports whether the lines changed.
func (t *tabView) enter() bool {
	r, ok := t.selected()
	if !ok {
		return false
	}
	switch r.kind {
	case kindHeading, kindGroup:
		t.toggleFold(r)
	case kindRow, kindText:
		if !t.hasDetail(r) {
			return false
		}
		key := r.rowKey()
		t.open[key] = !t.open[key]
	case kindDetail:
		delete(t.open, r.rowKey())
		t.id = t.identOf(ref{kind: t.parentKind(int(r.section)), section: r.section, group: r.group, row: r.row})
	default:
		return false
	}
	return true
}

// hasGroups reports whether any section of the tab has a group with a heading.
func (t *tabView) hasGroups() bool { return t.nGroups > 0 }

// allGroupsFolded reports whether every group of the tab that has a heading is folded; a tab with
// none has none folded. Only a folded group has an entry in groupFolded.
func (t *tabView) allGroupsFolded() bool {
	return t.nGroups > 0 && len(t.groupFolded) == t.nGroups
}

// foldSections folds every section of the tab.
func (t *tabView) foldSections() {
	for si := range t.sections {
		t.folded[t.foldNames[si]] = true
	}
}

// foldGroups folds every group of the tab, those of folded sections too, or unfolds them all
// when all are folded already. It reports false, changing nothing, when the tab has no groups.
func (t *tabView) foldGroups() bool {
	switch {
	case !t.hasGroups():
		return false
	case t.allGroupsFolded():
		clear(t.groupFolded)
	default:
		for k := range t.groupKeys() {
			t.groupFolded[k] = true
		}
	}
	return true
}

// unfoldAll unfolds every section and group of the tab.
func (t *tabView) unfoldAll() {
	clear(t.folded)
	clear(t.groupFolded)
}

// toHeading selects the next (step 1) or previous (step -1) section or group heading from the
// selection, if there is one, and scrolls the body of room lines so that it is the top line,
// unless that would leave blank lines below the last line.
func (t *tabView) toHeading(step, room int) {
	for i := t.at + step; i >= 0 && i < len(t.sel); i += step {
		if t.lines[t.sel[i]].kind.isHeading() {
			t.top = int(t.sel[i])
			t.selectAt(i, room)
			return
		}
	}
}
