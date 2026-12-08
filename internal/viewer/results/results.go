// Package results finds a directory of nyx recon results and reads its output files into the
// sections nyx view shows, and arranges a section's rows as shown: sorted by a column (Order),
// then filtered by text and current-only (Arrange). It does file I/O and no terminal work: it
// lists directories, stats files and reads the .csv and .txt files directly in a results
// directory, and the notes file notes.md beside them (parsed by package notes, and in no tab),
// and never opens the state database, takes a lock or writes anything.
package results

import (
	"fmt"

	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Found is what Find found.
type Found struct {
	// Parent is the absolute directory Find was given.
	Parent string
	// Dir is the absolute results directory to open: Parent itself or its one results
	// subdirectory. It is empty when Choices is set.
	Dir string
	// Choices are the names of Parent's immediate subdirectories that are results directories,
	// in byte order, when there are several.
	Choices []string
}

// NotFoundError is Find's error: dir holds no results, or (Err set) could not be read.
type NotFoundError struct {
	Dir string // the absolute directory, or the one given when it could not be made absolute
	Err error  // why it could not be read; nil when it was read and holds no results
}

func (e *NotFoundError) Error() string {
	if e.Err == nil {
		return "no nyx recon results in " + sanitize.Line(e.Dir)
	}
	return fmt.Sprintf("cannot read %s: %s", sanitize.Line(e.Dir), sanitize.Line(e.Err.Error()))
}

func (e *NotFoundError) Unwrap() error { return e.Err }

// Format is how a section's file is laid out.
type Format int

// The formats of an output file.
const (
	CSV Format = iota
	TXT
)

// Cell is one sanitised value and its width in terminal cells.
type Cell struct {
	Text  string
	Width int
}

// Section is one file of a tab.
type Section struct {
	File   string // the file's name, sanitised
	Format Format
	Header []Cell   // a CSV's header row; nil for a TXT file and an empty CSV
	Rows   [][]Cell // a CSV's rows, or a TXT file's lines (one cell each)
	// Problem replaces the rows when the file could not be read or parsed:
	// "cannot read: <reason>" or "cannot parse: <reason>".
	Problem string

	// Grouped reports whether the rows are grouped by a column; GroupBy is that column's index
	// in Header, and means something only when Grouped is true.
	Grouped bool
	GroupBy int
	// Noted reports whether a value group's heading shows the values of a column that describes
	// the grouping value (schema File.GroupNote); NoteBy is that column's index in Header, and
	// means something only when Noted is true.
	Noted  bool
	NoteBy int
	// Groups are the section's rows in groups. A TXT file, and an ungrouped CSV section with a
	// header, has a single GroupWhole group, and a grouped one a group for each value, then
	// GroupNone and GroupOld when they have rows (none when it has no rows). A problem section
	// and a CSV with no header have none.
	Groups []Group

	// Haystack is what the filter matches, one entry per row: the row's cells other than
	// current, first_seen and last_seen, lower-cased and joined with NUL; a TXT line's value
	// lower-cased.
	Haystack []string
}

// GroupKind is what a group of a section's rows is.
type GroupKind uint8

// The kinds of group.
const (
	GroupWhole GroupKind = iota // every row of an ungrouped section; it has no heading
	GroupValue                  // the rows that share a value in the grouping column
	GroupNone                   // the current rows whose grouping value is empty
	GroupOld                    // the rows no longer current whose grouping value is empty
)

// Group is some of a section's rows.
type Group struct {
	Kind  GroupKind
	Value Cell // the grouping value of a GroupValue group
	// Note is the GroupValue group's values in the section's NoteBy column, each once, in order,
	// joined with ", ", or "" when it has none.
	Note string
	// Tag is the name of the file's GroupTag column when a row of the GroupValue group has it
	// true, as a code mention's repository that is archived, or "".
	Tag  string
	Rows []int // indexes into Section.Rows, in file order
}

// Tab is one tab and the sections of the files it shows that exist.
type Tab struct {
	Name     string
	Sections []Section
	// Version tells the tab's sections apart: two tabs with the same Version, other than 0, have
	// the same sections, which a Reader gives again for a tab whose files have not changed. A tab
	// made other than by reading has 0.
	Version uint64
}

// Results are the tabs to show: the first seven always, Other only when it has files.
type Results struct {
	Tabs []Tab
	// Notes are the notes in the directory's notes.md, as read with its results: those it could
	// read when it has problems, and none when there is no notes.md.
	Notes notes.File
	// NotesProblem is why notes.md can't be saved over, to show after a read: the error that
	// stopped it being read when it exists but can't be, or else the first of Notes.Problems, a
	// notes.Problem that names its line. It is nil when there is none.
	NotesProblem error
	// Shown are the keys of the values that some row, TXT line or group heading of a results file
	// shows (RowShows, GroupShows), worked out on each read and a new map each time. It is empty
	// when notes.md holds no entry.
	Shown map[notes.Key]bool
}
