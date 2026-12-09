package results

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Prepare returns s, a section with its file, format, header and rows (or problem), with what
// they decide filled in: its columns in the order nyx view draws them (reorder), its alike rows
// combined (combine), its groups and its haystack. Read prepares every section it reads.
func Prepare(s Section) Section { return index(groupRows(combine(reorder(s)))) }

// Cells makes a row of cells from texts that are already sanitised; no texts give nil, as Read
// leaves an empty CSV's header.
func Cells(texts []string) []Cell {
	if len(texts) == 0 {
		return nil
	}
	out := make([]Cell, len(texts))
	for i, s := range texts {
		out[i] = cell(s)
	}
	return out
}

// NewCSV is the CSV section of file with header and rows, prepared as Read leaves it. The values
// must already be sanitised.
func NewCSV(file string, header []string, rows ...[]string) Section {
	s := Section{File: file, Format: CSV, Header: Cells(header)}
	for _, r := range rows {
		s.Rows = append(s.Rows, Cells(r))
	}
	return Prepare(s)
}

// NewTXT is the TXT section of file with lines, prepared as Read leaves it. The lines must already
// be sanitised.
func NewTXT(file string, lines ...string) Section {
	s := Section{File: file, Format: TXT}
	for _, l := range lines {
		s.Rows = append(s.Rows, []Cell{cell(l)})
	}
	return Prepare(s)
}

// groupRows fills sec's Grouped, GroupBy and Groups. A file the schema groups, whose header
// has its column, is grouped by that column: severity groups in the order high, medium, low, then
// any other value, and other groups in the order their values first appear, then the current rows
// with an empty value (GroupNone) and the old ones (GroupOld; only in a file whose rows can be old,
// as CurrentColumn says). A value group whose file has a GroupNote column notes that column's
// values (Group.Note), and one whose file has a GroupTag column is tagged when a row has it true
// (Group.Tag). Any other CSV with a header, and a
// TXT file, is one GroupWhole group. A problem and a CSV with no header get no groups. Rows are
// never reordered.
func groupRows(sec Section) Section {
	if sec.Problem != "" || (sec.Format == CSV && sec.Header == nil) {
		return sec
	}
	rule := groupRuleOf(sec.File)
	by := ColumnIndex(sec.Header, rule.column)
	if rule.column == "" || by < 0 {
		all := make([]int, len(sec.Rows))
		for i := range all {
			all[i] = i
		}
		sec.Groups = []Group{{Kind: GroupWhole, Rows: all}}
		return sec
	}
	sec.Grouped, sec.GroupBy = true, by

	current := CurrentColumn(sec)
	urlCol := urlColumn(sec, rule)
	var valued []Group
	at := map[string]int{} // a value's place in valued
	none, old := Group{Kind: GroupNone}, Group{Kind: GroupOld}
	for ri, row := range sec.Rows {
		v := groupValue(row, by, urlCol)
		switch {
		case v.Text != "":
			i, ok := at[v.Text]
			if !ok {
				i = len(valued)
				at[v.Text] = i
				valued = append(valued, Group{Kind: GroupValue, Value: v})
			}
			valued[i].Rows = append(valued[i].Rows, ri)
		case oldAt(current, row):
			old.Rows = append(old.Rows, ri)
		default:
			none.Rows = append(none.Rows, ri)
		}
	}
	if schema.ColumnOf(sec.File, rule.column).Type == schema.Severity {
		slices.SortStableFunc(valued, func(a, b Group) int {
			return level.Rank(a.Value.Text) - level.Rank(b.Value.Text)
		})
	}
	if note := ColumnIndex(sec.Header, rule.note); rule.note != "" && note >= 0 {
		sec.Noted, sec.NoteBy = true, note
		for i := range valued {
			valued[i].Note = noteOf(sec, valued[i].Rows, note)
		}
	}
	if tag := ColumnIndex(sec.Header, rule.tag); rule.tag != "" && tag >= 0 {
		for i := range valued {
			if slices.ContainsFunc(valued[i].Rows, func(ri int) bool { return CellAt(sec.Rows[ri], tag).Text == "true" }) {
				valued[i].Tag = rule.tag
			}
		}
	}
	sec.Groups = valued
	for _, g := range []Group{none, old} {
		if len(g.Rows) > 0 {
			sec.Groups = append(sec.Groups, g)
		}
	}
	return sec
}

// urlColumn is the index of the URL column whose host stands in for an empty grouping value of
// sec, or -1 when it has none.
func urlColumn(sec Section, rule groupRule) int {
	if rule.fromURL == "" {
		return -1
	}
	return ColumnIndex(sec.Header, rule.fromURL)
}

// groupValue is row's grouping value: its cell in column by, or when that is empty and urlCol is
// a column, the host of its URL there.
func groupValue(row []Cell, by, urlCol int) Cell {
	v := CellAt(row, by)
	if v.Text == "" && urlCol >= 0 {
		v = hostOfURL(CellAt(row, urlCol).Text)
	}
	return v
}

// noteOf is the values of the rows of sec in column col, each list item once, in order, joined
// with ", ".
func noteOf(sec Section, rows []int, col int) string {
	return strings.Join(distinctItems(sec, rows, col), ", ")
}

// HeadingShows reports whether the heading of row's group in sec shows its column col, so that
// the row need not: the grouping column, and the GroupNote column of a row in a value group.
func HeadingShows(sec Section, row []Cell, col int) bool {
	switch {
	case !sec.Grouped:
		return false
	case col == sec.GroupBy:
		return true
	case !sec.Noted || col != sec.NoteBy:
		return false
	}
	return groupValue(row, sec.GroupBy, urlColumn(sec, groupRuleOf(sec.File))).Text != ""
}

// hostOfURL is the host of the URL in a cell, as a cell, or an empty one unless the host is a
// hostname or an address that sanitising leaves unchanged: url.Parse decodes escapes in a host,
// so a URL's host may hold what a cell never does.
func hostOfURL(u string) Cell {
	h := weburl.HostOfURL(u)
	if h == "" || sanitize.Line(h) != h {
		return Cell{}
	}
	if _, err := netip.ParseAddr(h); err != nil && !dnsname.IsHostname(h) {
		return Cell{}
	}
	return cell(h)
}

// CellAt is row's cell i, or an empty one when the row is short.
func CellAt(row []Cell, i int) Cell {
	if i >= 0 && i < len(row) {
		return row[i]
	}
	return Cell{}
}

// Value is row's cell in sec's column called name, or "" when sec has no such column.
func (s Section) Value(row []Cell, name string) string {
	return CellAt(row, ColumnIndex(s.Header, name)).Text
}

// ColumnIndex is the index of the column called name in header, or -1 when it has none.
func ColumnIndex(header []Cell, name string) int {
	return slices.IndexFunc(header, func(c Cell) bool { return c.Text == name })
}
