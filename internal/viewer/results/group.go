package results

import (
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Prepare returns s, a section with its file, format, header and rows (or problem), with what
// they decide filled in: its groups and its haystack. Read prepares every section it reads.
func Prepare(s Section) Section { return index(groupRows(s)) }

// groupRows fills sec's Grouped, GroupBy and Groups. A file the schema groups, whose header
// has its column, is grouped by that column: severity groups in the order high, medium, low, then
// any other value, and other groups in the order their values first appear, then the current rows
// with an empty value (GroupNone) and the old ones (GroupOld; only in a file whose rows can be old,
// as CurrentColumn says). Any other CSV with a header, and a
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
	urlCol := -1
	if rule.fromURL != "" {
		urlCol = ColumnIndex(sec.Header, rule.fromURL)
	}
	var valued []Group
	at := map[string]int{} // a value's place in valued
	none, old := Group{Kind: GroupNone}, Group{Kind: GroupOld}
	for ri, row := range sec.Rows {
		v := CellAt(row, by)
		if v.Text == "" && urlCol >= 0 {
			v = hostOfURL(CellAt(row, urlCol).Text)
		}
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
			return severityRank(a.Value.Text) - severityRank(b.Value.Text)
		})
	}
	sec.Groups = valued
	for _, g := range []Group{none, old} {
		if len(g.Rows) > 0 {
			sec.Groups = append(sec.Groups, g)
		}
	}
	return sec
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

// ColumnIndex is the index of the column called name in header, or -1 when it has none.
func ColumnIndex(header []Cell, name string) int {
	return slices.IndexFunc(header, func(c Cell) bool { return c.Text == name })
}
