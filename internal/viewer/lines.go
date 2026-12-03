package viewer

import (
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// lineKind is what a drawn line of a tab is.
type lineKind uint8

const (
	kindHeading lineKind = iota // a file section's heading; selectable
	kindHeader                  // a CSV's column header row
	kindRow                     // a CSV row; selectable
	kindText                    // a TXT line; selectable
	kindDetail                  // a line of a row's detail; selectable
	kindProblem                 // the problem that replaces a section's rows
	kindBlank                   // the gap between sections
	kindEmpty                   // the message of a tab with no files
)

func (k lineKind) selectable() bool {
	return k == kindHeading || k == kindRow || k == kindText || k == kindDetail
}

// ref names one drawn line of a tab without holding its text, which is made only when the line is
// in view.
type ref struct {
	kind    lineKind
	section int32
	row     int32
	detail  int32 // for kindDetail, the line's place in its row's detail
}

// rowKey names a CSV row of a tab.
type rowKey struct{ section, row int }

// ident is what a selection is: it is found again after the lines are rebuilt.
type ident struct {
	kind     lineKind
	section  int
	row      int
	col, sub int // for kindDetail, the column and the line within it
}

// tabView is one tab: its sections, what is folded and opened, and the selection and scroll.
type tabView struct {
	name     string
	sections []results.Section
	empty    bool // the tab holds no files, and was read

	shapes  []secShape  // per section, made when the tab is; empty for a TXT file or a problem
	layouts []secLayout // per section, at width
	width   int         // the width layouts and lines were made for; 0 when stale
	folded  map[int]bool
	open    map[rowKey]bool
	details map[rowKey][]detailLine

	lines []ref
	sel   []int32 // the selectable lines, as indexes into lines
	at    int     // the selection's place in sel; -1 when there is none
	id    ident   // the selection, kept across rebuilds
	top   int     // the first line in view
}

func newTabView(t results.Tab, read bool) *tabView {
	tv := &tabView{
		name: t.Name, sections: t.Sections, empty: read && len(t.Sections) == 0, at: -1,
		shapes: make([]secShape, len(t.Sections)),
		folded: map[int]bool{}, open: map[rowKey]bool{}, details: map[rowKey][]detailLine{},
	}
	for i, sec := range t.Sections {
		if sec.Format == results.CSV && sec.Problem == "" {
			tv.shapes[i] = shapeOf(sec)
		}
	}
	return tv
}

// rebuild lays the tab out for a body of width columns, then flattens it.
func (t *tabView) rebuild(width int) {
	t.relayout(width)
	t.flatten()
}

// relayout lays every CSV section's columns out for a body of width columns.
func (t *tabView) relayout(width int) {
	t.width = width
	rowW := max(width-rowCol, 1)
	t.layouts = make([]secLayout, len(t.sections))
	for si, sec := range t.sections {
		if sec.Format == results.CSV && sec.Problem == "" {
			t.layouts[si] = t.shapes[si].layout(rowW)
		}
	}
}

// flatten makes the lines, the details of the open rows and the selectable lines of the tab as
// it is laid out, and finds the selection again.
func (t *tabView) flatten() {
	t.details = map[rowKey][]detailLine{}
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
	for si, sec := range t.sections {
		s := int32(si)
		if si > 0 {
			add(ref{kind: kindBlank})
		}
		add(ref{kind: kindHeading, section: s})
		if t.folded[si] {
			continue
		}
		if sec.Problem != "" {
			add(ref{kind: kindProblem, section: s})
			continue
		}
		if sec.Format == results.TXT {
			for ri := range sec.Rows {
				add(ref{kind: kindText, section: s, row: int32(ri)})
			}
			continue
		}
		if sec.Header != nil {
			add(ref{kind: kindHeader, section: s})
		}
		for ri := range sec.Rows {
			add(ref{kind: kindRow, section: s, row: int32(ri)})
			key := rowKey{si, ri}
			if !t.open[key] {
				continue
			}
			dl := detailLines(sec, t.layouts[si], sec.Rows[ri], t.width)
			t.details[key] = dl
			for di := range dl {
				add(ref{kind: kindDetail, section: s, row: int32(ri), detail: int32(di)})
			}
		}
	}
	t.at = t.locate(t.id)
}

// identOf is the identity of the selectable line r.
func (t *tabView) identOf(r ref) ident {
	id := ident{kind: r.kind, section: int(r.section), row: int(r.row)}
	if r.kind == kindDetail {
		dl := t.details[rowKey{id.section, id.row}][r.detail]
		id.col, id.sub = dl.col, dl.sub
	}
	return id
}

// fallbacks are the selectable lines an identity can fall back to, as indexes into sel; -1 is none.
type fallbacks struct{ exact, sameCol, row, heading int }

// consider notes line i, of r, as a candidate for id.
func (t *tabView) consider(f *fallbacks, i int, r ref, id ident) {
	switch r.kind {
	case kindHeading:
		f.heading = i
		if id.kind == kindHeading {
			f.exact = i
		}
	case kindRow, kindText:
		if int(r.row) != id.row {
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
// one that is: a detail line to the same column's last line that remains, or else its row, and a
// row to its section's heading. -1 is no selection.
func (t *tabView) locate(id ident) int {
	if len(t.sel) == 0 {
		return -1
	}
	f := fallbacks{exact: -1, sameCol: -1, row: -1, heading: -1}
	for i, li := range t.sel {
		if r := t.lines[li]; int(r.section) == id.section {
			if t.consider(&f, i, r, id); f.exact >= 0 {
				return f.exact
			}
		}
	}
	for _, i := range []int{f.sameCol, f.row, f.heading} {
		if i >= 0 {
			return i
		}
	}
	return 0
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

// enter folds or unfolds the selected heading, shows or hides the selected row's detail, and
// hides the detail of the selected detail line, selecting its row. It reports whether the
// lines changed.
func (t *tabView) enter() bool {
	r, ok := t.selected()
	if !ok {
		return false
	}
	s := int(r.section)
	switch r.kind {
	case kindHeading:
		t.folded[s] = !t.folded[s]
	case kindRow:
		key := rowKey{s, int(r.row)}
		t.open[key] = !t.open[key]
	case kindDetail:
		delete(t.open, rowKey{s, int(r.row)})
		t.id = ident{kind: kindRow, section: s, row: int(r.row)}
	default:
		return false
	}
	return true
}
