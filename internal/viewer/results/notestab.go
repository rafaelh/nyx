package results

import (
	"slices"
	"strconv"
	"time"

	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// NotesTabName is the name of the Notes tab, which comes last.
const NotesTabName = "Notes"

// The columns of the Notes tab's notes.md section, and of its section of problems.
var (
	noteColumns     = []string{"kind", "value", "changed", "status", "text"}
	problemsColumns = []string{"line", "problem"}
)

// The files of the Notes tab's sections: the notes, and the problems in reading them.
const (
	notesTabFile      = notes.FileName
	notesProblemsFile = notes.FileName + " problems"
)

// The status of a note, in the Notes tab's status column. An entry of unknown kind has none.
const (
	StatusFound      = "found"
	StatusNotFound   = "not found"
	StatusNotChecked = "not checked"
)

// timeLayout is how the Notes tab shows a note's last-changed time.
const timeLayout = "2006-01-02 15:04"

// unknownKind is the kind the Notes tab gives an entry of a kind this nyx doesn't know.
const unknownKind = "unknown"

// NotesTab is the Notes tab of res's notes (Notes and NotesProblem), with each note's status
// from res.Shown and the files of res.Tabs, and its changed time in loc. ok is false when there
// is no tab to show: notes.md holds no entry and could be read cleanly.
//
// The tab holds the problems first: a section of the parse problems, each with its line, or else
// a section with the read error alone. Then comes a section called notes.md with the columns
// kind, value, changed, status and text and a row for each note and each entry of unknown kind
// (kind unknown, the heading as the value, and no status), most recently changed first, those
// with no time last and those changed at the same moment in the order they are listed (the notes,
// then the entries of unknown kind). A note's text is on one line, sanitised, and whole: the
// filter matches all of it. A note's status is StatusFound when its key is in res.Shown, and else
// StatusNotChecked when a file of the schema that a tab other than Other holds failed to read
// (a section with a Problem), and StatusNotFound otherwise. The Notes tab has no Version.
func NotesTab(res Results, loc *time.Location) (tab Tab, ok bool) {
	f := res.Notes
	if len(f.Entries) == 0 && len(f.Unknown) == 0 && len(f.Problems) == 0 && res.NotesProblem == nil {
		return Tab{}, false
	}
	tab = Tab{Name: NotesTabName}
	switch {
	case len(f.Problems) > 0:
		rows := make([][]string, 0, len(f.Problems))
		for _, p := range f.Problems {
			rows = append(rows, []string{strconv.Itoa(p.Line), sanitize.Line(p.Text)})
		}
		tab.Sections = append(tab.Sections, NewCSV(notesProblemsFile, problemsColumns, rows...))
	case res.NotesProblem != nil:
		tab.Sections = append(tab.Sections, Prepare(Section{
			File: notesTabFile, Format: CSV, Problem: sanitize.Line(res.NotesProblem.Error()),
		}))
	}
	if len(f.Entries) == 0 && len(f.Unknown) == 0 {
		return tab, true
	}

	missing := StatusNotFound
	if failedToRead(res.Tabs) {
		missing = StatusNotChecked
	}
	type line struct {
		changed time.Time
		cells   []string
	}
	lines := make([]line, 0, len(f.Entries)+len(f.Unknown))
	for _, e := range f.Entries {
		status := missing
		if k, ok := e.Value.Key(); ok && res.Shown[k] {
			status = StatusFound
		}
		lines = append(lines, line{e.Changed, []string{
			e.Value.Kind.String(), sanitize.Line(e.Value.Text), changedText(e.Changed, loc), status, sanitize.Squash(e.Text),
		}})
	}
	for _, u := range f.Unknown {
		lines = append(lines, line{u.Changed, []string{
			unknownKind, sanitize.Line(u.Heading), changedText(u.Changed, loc), "", "",
		}})
	}
	slices.SortStableFunc(lines, func(a, b line) int {
		switch {
		case a.changed.IsZero() != b.changed.IsZero():
			if a.changed.IsZero() {
				return 1
			}
			return -1
		default:
			return b.changed.Compare(a.changed)
		}
	})
	rows := make([][]string, len(lines))
	for i, l := range lines {
		rows[i] = l.cells
	}
	tab.Sections = append(tab.Sections, NewCSV(notesTabFile, noteColumns, rows...))
	return tab, true
}

// changedText is t in loc as the Notes tab shows it, or "" when t is zero.
func changedText(t time.Time, loc *time.Location) string {
	if t.IsZero() {
		return ""
	}
	return t.In(loc).Format(timeLayout)
}

// failedToRead reports whether a file of the schema in a tab other than Other failed to read.
func failedToRead(tabs []Tab) bool {
	for _, tab := range tabs {
		if tab.Name == otherTab {
			continue
		}
		for _, sec := range tab.Sections {
			if sec.Problem != "" && known(sec.File) {
				return true
			}
		}
	}
	return false
}
