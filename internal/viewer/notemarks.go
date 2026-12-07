package viewer

import (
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
}

// set makes f's entries the index's; where two entries are for the same value, the first stays.
func (x *noteIndex) set(f notes.File) {
	x.byKey = make(map[notes.Key]notes.Entry, len(f.Entries))
	for _, e := range f.Entries {
		k, ok := e.Value.Key()
		if !ok {
			continue
		}
		if _, dup := x.byKey[k]; !dup {
			x.byKey[k] = e
		}
	}
}

// get is the note on v as the viewer last read or saved it.
func (x *noteIndex) get(v notes.Value) (notes.Entry, bool) {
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
// frame every marker and every row's detail shows them, with no read. Each tab drops what it
// worked out from the notes before, and is laid out again when it is next in view.
func (m *model) setNotes(f notes.File) {
	m.noteIdx.set(f)
	m.saves++
	for _, t := range m.tabs {
		if t.stale { // reflow keeps the selection only while the tab is still laid out
			t.stale = false
			t.reflow()
		}
		t.resetNotes()
	}
}

// useNotes makes the tab show the notes in idx on the lines that offer their values, with ts to
// find the technologies a row's host shows.
func (t *tabView) useNotes(idx *noteIndex, ts results.Technologies) {
	t.notes, t.techs = idx, ts
	t.resetNotes()
}

// resetNotes forgets which lines have notes and the details made with them, and has the tab
// laid out again before it is next drawn, keeping its selection. Its width stays, so that a
// reflow before then still finds the nearest line to a selection no longer shown.
func (t *tabView) resetNotes() {
	t.noteCache, t.hasParts = nil, nil
	t.renote = true
}

// offersOf are the values a note can be written about on line r of the tab: a row's, a TXT
// line's, a group heading's and a detail line's. A section heading and a Changes row offer none.
func (t *tabView) offersOf(r ref) []notes.Value {
	sec := t.sections[r.section]
	switch r.kind {
	case kindGroup:
		return results.GroupOffers(sec, int(r.group))
	case kindText:
		return results.LineOffers(sec, int(r.row))
	case kindRow:
		return results.RowOffers(sec, sec.Rows[r.row], t.techs)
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

// noted are the notes on the values the group heading, row or TXT line r offers, in the order
// the values are offered; none for any other line.
func (t *tabView) noted(r ref) []notes.Entry {
	if t.notes == nil || len(t.notes.byKey) == 0 {
		return nil
	}
	var key ref
	switch r.kind {
	case kindGroup:
		key = ref{kind: kindGroup, section: r.section, group: r.group}
	case kindRow, kindText:
		key = ref{kind: kindRow, section: r.section, row: r.row}
	default:
		return nil
	}
	if es, ok := t.noteCache[key]; ok {
		return es
	}
	es := t.notes.of(t.offersOf(r))
	if t.noteCache == nil {
		t.noteCache = map[ref][]notes.Entry{}
	}
	t.noteCache[key] = es
	return es
}

// notePart is the part of a detail that lists the notes on the values row ri, in group gi of
// section si, offers: each item its kind and value, then the note's text under it. Every field
// is sanitised.
func (t *tabView) notePart(si, gi, ri int) detailPart {
	p := detailPart{label: notesName}
	// A TXT line is offered as a row: RowOffers takes either.
	for _, e := range t.noted(ref{kind: kindRow, section: int32(si), group: int32(gi), row: int32(ri)}) {
		p.items = append(p.items, detailItem{
			runs: []codeRun{
				{text: sanitize.Line(e.Value.Kind.String()), role: screen.RoleFaint},
				{text: " " + sanitize.Line(e.Value.Text)},
			},
			detail: strings.TrimRight(sanitize.Lines(e.Text), "\n "),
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
