package viewer

import (
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// notesName is the label of the part of a row's detail that lists the notes on its values.
const notesName = "notes"

// noteMarkCol is the column of the note marker: the first blank cell of a line's gutter after
// the slot the mark of a row no longer current takes.
const noteMarkCol = 2

// noteMark is the symbol that marks a line with a note on one of its values: one cell wide, so
// that it takes the place of a blank without moving the line's text, and visible without colour.
var noteMark = oneCell("✎", "*")

// oneCell is the first of symbols that measures one cell, or else the last.
func oneCell(symbols ...string) string {
	for _, s := range symbols {
		if layout.Measure(s) == 1 {
			return s
		}
	}
	return symbols[len(symbols)-1]
}

// noteIndex is the notes a viewer shows, found by the key of their value. A tab holds a pointer
// to the model's, so that a change to the notes reaches every tab at once.
type noteIndex struct {
	byKey map[notes.Key]notes.Entry
	// acks counts the notes on findings whose text gives a status, which acknowledges them.
	acks int
}

// set makes f's entries the index's; where two entries are for the same value, the first stays.
func (x *noteIndex) set(f notes.File) {
	x.byKey = make(map[notes.Key]notes.Entry, len(f.Entries))
	x.acks = 0
	for _, e := range f.Entries {
		k, ok := e.Value.Key()
		if !ok {
			continue
		}
		if _, dup := x.byKey[k]; !dup {
			x.byKey[k] = e
			if _, acked := notes.StatusOf(e.Text); acked && e.Value.Kind == notes.Finding {
				x.acks++
			}
		}
	}
}

// hasAcks reports whether a note acknowledges a finding.
func (x *noteIndex) hasAcks() bool { return x != nil && x.acks > 0 }

// get is the note on v as the viewer last read or saved it.
func (x *noteIndex) get(v notes.Value) (notes.Entry, bool) {
	if x == nil {
		return notes.Entry{}, false
	}
	k, ok := v.Key()
	if !ok {
		return notes.Entry{}, false
	}
	e, ok := x.byKey[k]
	return e, ok
}

// of are the notes on values, in the order of values.
func (x *noteIndex) of(values []notes.Value) []notes.Entry {
	if x == nil || len(x.byKey) == 0 {
		return nil
	}
	var out []notes.Entry
	for _, v := range values {
		if e, ok := x.get(v); ok {
			out = append(out, e)
		}
	}
	return out
}

// setNotes makes f the notes the viewer shows, as a save that returns it does: from the next
// frame every marker and every row's detail shows them, and the Notes tab lists them, with no
// read. Each tab drops what it worked out from the notes before, and is laid out again when it is
// next in view. Under a filter, or while acknowledged findings are left out, every tab is arranged
// again, as a note's text can change which rows match and which findings it acknowledges.
func (m *model) setNotes(f notes.File) {
	m.noteIdx.set(f)
	m.notesFile, m.notesProblem = f, f.Err()
	m.saves++
	for _, t := range m.tabs {
		if t.stale { // reflow keeps the selection only while the tab is still laid out
			t.stale = false
			t.reflow()
		}
		t.resetNotes()
		if t.carried != nil { // renarrowAll arranges it too, which must not use the old notes
			t.carried.resetNotes()
		}
	}
	m.rebuildNotesTab()
	if m.filter != "" || !m.showAcked {
		m.renarrowAll()
	}
}

// resetNotes forgets which lines have notes and the details made with them, and has the tab
// laid out again before it is next drawn, keeping its selection. Its width stays, so that a
// reflow before then still finds the nearest line to a selection no longer shown.
func (t *tabView) resetNotes() {
	t.noteCache, t.hasParts = nil, nil
	t.renote = true
}

// offersOf are the values a note can be written about on line r of the tab: a row's, with the
// findings its details list, a TXT line's, with the findings that name it, a group heading's and a
// detail line's. In the Notes tab, the note a row lists. A section heading and a Changes group
// heading offer none; a Changes row offers the values its key names.
func (t *tabView) offersOf(r ref) []notes.Value {
	sec := t.sections[r.section]
	if t.isNotes() {
		if e, ok := t.noteOf(r); ok {
			return []notes.Value{e.Value}
		}
		return nil
	}
	switch r.kind {
	case kindGroup:
		return results.GroupOffers(sec, int(r.group))
	case kindText:
		return results.WithFindings(results.LineOffers(sec, int(r.row)), t.listed(r))
	case kindRow:
		return results.WithFindings(results.RowOffers(sec, sec.Rows[r.row], t.techs), t.listed(r))
	case kindDetail:
		dl := t.details[r.rowKey()][r.detail]
		if dl.offers != nil {
			return dl.offers
		}
		return results.DetailOffers(sec, sec.Rows[r.row], dl.col, dl.text, t.techs)
	case kindHeading, kindHeader, kindProblem, kindBlank, kindEmpty:
	}
	return nil
}

// listed are the findings the detail of the row or TXT line r lists (findingIndex.listed). None
// for any other line.
func (t *tabView) listed(r ref) []results.Finding {
	if r.kind != kindRow && r.kind != kindText {
		return nil
	}
	return t.findings.listed(t.sections[r.section], int(r.group), int(r.row))
}

// showsOf are the values whose notes the group heading, row or TXT line r shows: those it offers,
// the values they imply and the findings it lists (results.RowShows, results.GroupShows).
func (t *tabView) showsOf(r ref) []notes.Value {
	sec := t.sections[r.section]
	if r.kind == kindGroup {
		return results.GroupShows(sec, int(r.group))
	}
	return results.RowShows(sec, sec.Rows[r.row], t.techs, t.listed(r))
}

// lineNotes are the notes a row, TXT line or group heading shows, and whether it offers more than
// one value, so that a mark beside each noted value says which of them a note is on.
type lineNotes struct {
	entries []notes.Entry
	several bool
}

// noted are the notes on the values the group heading, row or TXT line r shows, in the order the
// values are shown; none for any other line, and none in the Notes tab.
func (t *tabView) noted(r ref) []notes.Entry { return t.lineNotes(r).entries }

// marksValues reports whether the group heading, row or TXT line r, or a line of its detail when
// r is a row, marks each value it names that has a note: whether it has notes and offers more
// than one value.
func (t *tabView) marksValues(r ref) bool {
	ln := t.lineNotes(r)
	return ln.several && len(ln.entries) > 0
}

// lineNotes are the notes the group heading, row or TXT line r shows (noted), worked out once.
func (t *tabView) lineNotes(r ref) lineNotes {
	if t.notes == nil || len(t.notes.byKey) == 0 || t.isNotes() {
		return lineNotes{}
	}
	var key ref
	switch r.kind {
	case kindGroup:
		key = ref{kind: kindGroup, section: r.section, group: r.group}
	case kindRow, kindText:
		key = ref{kind: kindRow, section: r.section, row: r.row}
	default:
		return lineNotes{}
	}
	if ln, ok := t.noteCache[key]; ok {
		return ln
	}
	ln := lineNotes{entries: t.notes.of(t.showsOf(r))}
	if len(ln.entries) > 0 {
		ln.several = len(t.offersOf(key)) > 1
	}
	if t.noteCache == nil {
		t.noteCache = map[ref]lineNotes{}
	}
	t.noteCache[key] = ln
	return ln
}

// anyNoted reports whether one of vs has a note.
func (x *noteIndex) anyNoted(vs []notes.Value) bool {
	return slices.ContainsFunc(vs, func(v notes.Value) bool {
		_, ok := x.get(v)
		return ok
	})
}

// cellNoted reports whether column ci of row r of the tab names a value with a note, which the
// row marks beside it (marksValues).
func (t *tabView) cellNoted(r ref, ci int) bool {
	sec := t.sections[r.section]
	return t.marksValues(r) && t.notes.anyNoted(results.CellOffers(sec, sec.Rows[r.row], ci))
}

// detailNoted reports whether detail line r ends an item that names a value with a note, which
// the line marks after it: an item of one of its row's columns, or of a part that names its own
// values, such as a technology or a finding. The notes part's items are the notes themselves.
func (t *tabView) detailNoted(r ref, dl detailLine) bool {
	row := ref{kind: kindRow, section: r.section, group: r.group, row: r.row}
	if !dl.ends || !t.marksValues(row) {
		return false
	}
	sec := t.sections[r.section]
	if dl.col < len(sec.Header) {
		return t.notes.anyNoted(results.LineNames(sec, sec.Rows[r.row], dl.col, dl.item))
	}
	return t.notes.anyNoted(dl.offers)
}

// valueMark is the mark that follows a noted value, after a blank when space is true.
func (m *model) valueMark(space bool) screen.Line {
	mark := m.chrome(screen.RoleKey, noteMark)
	if space {
		return screen.Line{screen.Plain(" "), mark}
	}
	return screen.Line{mark}
}

// notePart is the part of a detail that lists the notes on the values row ri, in group gi of
// section si, shows: each item the note's text, highlighted as Markdown, in a box whose top border
// names the note's kind and value (noteLines). A note on a finding the detail lists is left out, as the findings part shows it under
// the finding. Every field is sanitised.
func (t *tabView) notePart(si, gi, ri int) detailPart {
	p := detailPart{label: notesName}
	// A TXT line is shown as a row: RowShows takes either.
	r := ref{kind: kindRow, section: int32(si), group: int32(gi), row: int32(ri)}
	var inFindings []notes.Key
	for _, f := range t.listed(r) {
		if k, ok := f.Value.Key(); ok {
			inFindings = append(inFindings, k)
		}
	}
	for _, e := range t.noted(r) {
		if k, _ := e.Value.Key(); slices.Contains(inFindings, k) {
			continue
		}
		p.items = append(p.items, detailItem{
			note:   strings.TrimRight(sanitize.Lines(e.Text), "\n "),
			noteOn: e.Value,
			offers: []notes.Value{e.Value},
		})
	}
	return p
}

// noteGap is the n blank cells of a line's gutter that start at the column after lead others,
// with the note marker in the one at noteMarkCol when the line is noted.
func (m *model) noteGap(lead, n int, noted bool) screen.Line {
	if !noted || lead+n <= noteMarkCol || lead > noteMarkCol {
		return screen.Line{screen.Plain(pad(n))}
	}
	l := screen.Line{}
	if before := noteMarkCol - lead; before > 0 {
		l = append(l, screen.Plain(pad(before)))
	}
	l = append(l, m.chrome(screen.RoleKey, noteMark))
	if after := lead + n - noteMarkCol - 1; after > 0 {
		l = append(l, screen.Plain(pad(after)))
	}
	return l
}

// noteGutter is the gutter's cells so far, then n blank cells, with the note marker in the one
// at noteMarkCol when the line is noted.
func (m *model) noteGutter(so screen.Line, n int, noted bool) screen.Line {
	return append(so, m.noteGap(so.Width(), n, noted)...)
}
