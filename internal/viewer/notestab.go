package viewer

import (
	"maps"

	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// editOnlyInNotesMD is what the viewer says of an entry or line of the Notes tab that the sidebar
// can't write: an entry of a kind this nyx doesn't know, which every save keeps byte for byte, and
// a problem in reading notes.md.
const editOnlyInNotesMD = "That can be edited only in notes.md"

// isNotes reports whether the tab is the Notes tab.
func (t *tabView) isNotes() bool { return t.name == results.NotesTabName }

// lists reports whether row of the Notes tab's section sec lists the note on v: its kind and
// value cells are v's, as the tab draws them (sanitised). The section of problems lists none.
func lists(sec results.Section, row []results.Cell, v notes.Value) bool {
	return sec.File == notes.FileName && sec.Format == results.CSV &&
		results.CellAt(row, 0).Text == v.Kind.String() && results.CellAt(row, 1).Text == sanitize.Line(v.Text)
}

// noteOf is the note that line r of the Notes tab lists: its row, or its row's detail. It is false
// for any other line, for an entry of unknown kind and for a problem, none of which the sidebar
// can write.
func (t *tabView) noteOf(r ref) (notes.Entry, bool) {
	if r.kind != kindRow && r.kind != kindDetail {
		return notes.Entry{}, false
	}
	if t.notes == nil {
		return notes.Entry{}, false
	}
	sec := t.sections[r.section]
	for _, e := range t.notes.byKey {
		if lists(sec, sec.Rows[r.row], e.Value) {
			return e, true
		}
	}
	return notes.Entry{}, false
}

// notesResults are the results as the Notes tab is built from them: the last read's files, with
// the model's own notes and problem, which a save changes without a read.
func (m *model) notesResults() results.Results {
	res := m.res
	res.Notes, res.NotesProblem = m.notesFile, m.notesProblem
	return res
}

// addShown adds keys to those the last read's lines show. A read's Shown is a new map, which the
// model owns.
func (m *model) addShown(keys map[notes.Key]bool) {
	if len(keys) == 0 {
		return
	}
	if m.res.Shown == nil {
		m.res.Shown = map[notes.Key]bool{}
	}
	maps.Copy(m.res.Shown, keys)
}

// rebuildNotesTab makes the Notes tab again from the model's notes, as a save changes them: it
// comes after the last tab when the notes now hold an entry, and goes when they hold none, the
// view moving to the tab on its left when it was in view.
func (m *model) rebuildNotesTab() {
	if !m.hasRead() {
		return // the first read makes it
	}
	at := len(m.tabs) - 1
	had := at >= 0 && m.tabs[at].isNotes()
	nt, ok := results.NotesTab(m.notesResults(), m.now().Location())
	switch {
	case ok:
		tv := tabViewOf(nt, true, m.narrowing(), nil, tabEnv{notes: &m.noteIdx})
		if had {
			tv.carry(m.tabs[at])
			m.tabs[at] = tv
		} else {
			m.tabs = append(m.tabs, tv)
		}
	case had:
		m.tabs = m.tabs[:at]
		if m.tab >= at {
			m.tab = max(at-1, 0)
		}
	}
}

// noteSavedFrom makes f, the notes as parsed after a save of the note on v, the notes shown. A
// note written from a line (fromLine) is shown by that line, so its key joins those some line
// shows, and the Notes tab finds the first note before any read. A note written from the Notes
// tab is shown by no line for that, so its status stays as the last read found it.
func (m *model) noteSavedFrom(f notes.File, v notes.Value, fromLine bool) {
	if k, ok := v.Key(); ok && fromLine {
		if m.savedKeys == nil {
			m.savedKeys = map[notes.Key]bool{}
		}
		m.savedKeys[k] = true
		m.addShown(map[notes.Key]bool{k: true})
	}
	m.setNotes(f)
}

// selectNoted selects the row of the Notes tab, in view or not, that lists the note on v. With no
// such row, as when the note was deleted, the selection stays where it is.
func (m *model) selectNoted(v notes.Value) {
	n := len(m.tabs)
	if n == 0 || !m.tabs[n-1].isNotes() {
		return
	}
	t := m.laidOut(m.tabs[n-1]) // out of view, it may not be laid out yet
	for i, li := range t.sel {
		r := t.lines[li]
		if r.kind == kindRow && lists(t.sections[r.section], t.sections[r.section].Rows[r.row], v) {
			t.selectAt(i, m.room())
			return
		}
	}
}

// openFromNotes opens the sidebar on the note that row r of the Notes tab lists, or says why not:
// an entry of unknown kind and a problem can be edited only in notes.md.
func (m *model) openFromNotes(t *tabView, r ref) {
	e, ok := t.noteOf(r)
	if !ok {
		m.notice, m.refused = "", editOnlyInNotesMD
		return
	}
	file, lead := noteOrigin(t, r)
	m.openNote(e.Value, file, lead)
}
