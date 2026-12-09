package results

import (
	"cmp"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// SortKind is how a column's values compare.
type SortKind uint8

// The kinds of sort.
const (
	SortNone    SortKind = iota // the column has no non-empty cell: file order
	SortText                    // text, ignoring case
	SortNumber                  // every non-empty cell is a number
	SortDate                    // every non-empty cell is a date
	SortAddress                 // every non-empty cell is an IP address
	SortLevel                   // a severity or confidence column: high, medium, low, then others
)

// Arranged is a section's rows as shown: those that pass the filter and current-only, in the
// order of the sort (Order).
type Arranged struct {
	// Groups holds, for each of the section's Groups, the indexes into Rows of its shown rows in
	// display order.
	Groups [][]int
	// Shown is how many rows are shown in all.
	Shown int
}

// index returns s with its Haystack made from its rows, other than the run columns
// (schema.RunColumns), which the filter does not match as nearly every row would.
func index(s Section) Section {
	skip := make([]bool, len(s.Header))
	for i, h := range s.Header {
		skip[i] = schema.IsRunColumn(h.Text)
	}
	s.Haystack = make([]string, len(s.Rows))
	var sb strings.Builder
	for ri, row := range s.Rows {
		sb.Reset()
		first := true
		for ci, c := range row {
			if ci < len(skip) && skip[ci] {
				continue
			}
			if !first {
				sb.WriteByte(0)
			}
			first = false
			sb.WriteString(strings.ToLower(c.Text))
		}
		s.Haystack[ri] = sb.String()
	}
	return s
}

// CurrentColumn is the index of the column that says whether a row of sec is still current, or
// -1 when its rows cannot be old: a TXT file, a CSV with no current column, and a file the schema
// marks NeverOld (changes.csv, whose current column says whether a change still holds).
func CurrentColumn(sec Section) int {
	if f, _ := schema.Lookup(sec.File); sec.Format != CSV || f.NeverOld {
		return -1
	}
	return ColumnIndex(sec.Header, "current")
}

// IsOld reports whether row of sec is no longer current: its current cell is "false" in a file
// whose rows can be old.
func IsOld(sec Section, row []Cell) bool {
	return oldAt(CurrentColumn(sec), row)
}

func oldAt(current int, row []Cell) bool {
	return current >= 0 && CellAt(row, current).Text == "false"
}

var number = regexp.MustCompile(`^-?\d+(\.\d+)?$`)

func parseNumber(s string) (float64, bool) {
	if !number.MatchString(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

func parseDate(s string) (time.Time, bool) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, true
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

func parseAddress(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil
}

// KindOf is how column col of sec sorts, decided over all of its rows. A column the schema types
// as a severity or a confidence sorts by level; one whose every non-empty cell is a number, a
// date or an address sorts as such; any other sorts as text. A list column, or one nyx view
// combines, is judged by each cell's first item, so that combined ports still sort as numbers.
func KindOf(sec Section, col int) SortKind {
	if sec.Format == TXT {
		col = 0
	} else if schema.ColumnOf(sec.File, CellAt(sec.Header, col).Text).Type.IsLevel() {
		return SortLevel
	}
	sep := sortSep(sec, col)
	num, date, addr, seen := true, true, true, false
	for _, row := range sec.Rows {
		v := CellAt(row, col).Text
		if v == "" {
			continue
		}
		seen = true
		v = firstItem(v, sep)
		if num {
			_, num = parseNumber(v)
		}
		if date {
			_, date = parseDate(v)
		}
		if addr {
			_, addr = parseAddress(v)
		}
		if !num && !date && !addr {
			return SortText
		}
	}
	switch {
	case !seen:
		return SortNone
	case num:
		return SortNumber
	case date:
		return SortDate
	case addr:
		return SortAddress
	}
	return SortText
}

// sortSep is the separator of column col of sec when it is a list or a column nyx view combines
// (ListSeparator), or "" when it is neither or sec is a TXT file.
func sortSep(sec Section, col int) string {
	if sec.Format != CSV || col < 0 || col >= len(sec.Header) {
		return ""
	}
	return ListSeparator(sec.File, sec.Header[col].Text)
}

// firstItem is the first item of v, a list joined with sep, or v itself when sep is "" or v
// holds no item.
func firstItem(v, sep string) string {
	if items := Items(v, sep); sep != "" && len(items) > 0 {
		return items[0]
	}
	return v
}

// sortKey is one cell's value prepared for comparing.
type sortKey struct {
	text string
	num  float64
	at   time.Time
	addr netip.Addr
	rank int
}

// keyOf is v's sort key as kind. A number, date or address is v's first item when v is a list
// joined with sep, as KindOf judges it.
func keyOf(kind SortKind, v, sep string) sortKey {
	var k sortKey
	switch kind {
	case SortNumber:
		v = firstItem(v, sep)
		k.num, _ = parseNumber(v)
		k.text = v // for exact comparing when the floats tie
	case SortDate:
		k.at, _ = parseDate(firstItem(v, sep))
	case SortAddress:
		k.addr, _ = parseAddress(firstItem(v, sep))
	case SortLevel:
		if k.rank = level.Rank(v); k.rank == level.Other {
			k.text = strings.ToLower(v)
		}
	case SortNone, SortText:
		k.text = strings.ToLower(v)
	}
	return k
}

func compareKeys(kind SortKind, a, b sortKey) int {
	switch kind {
	case SortNumber:
		if c := cmp.Compare(a.num, b.num); c != 0 || a.text == b.text {
			return c
		}
		return compareDecimals(a.text, b.text)
	case SortDate:
		return a.at.Compare(b.at)
	case SortAddress:
		return a.addr.Compare(b.addr)
	case SortLevel:
		if c := cmp.Compare(a.rank, b.rank); c != 0 || a.rank < level.Other {
			return c
		}
	case SortNone, SortText:
	}
	return strings.Compare(a.text, b.text)
}

// compareDecimals compares two numbers exactly, for those a float64 cannot tell apart (beyond
// 2^53, or with many decimal places). Both are known to parse.
func compareDecimals(a, b string) int {
	x, _ := new(big.Rat).SetString(a)
	y, _ := new(big.Rat).SetString(b)
	if x == nil || y == nil {
		return 0
	}
	return x.Cmp(y)
}

// Order is the rows of each of sec's Groups sorted by column by (-1 for file order, 0 for a TXT
// file's value), descending when desc, as KindOf decides over all of the column's rows. The sort
// is stable, so ties keep file order either way, and rows with an empty cell in the column come
// last either way. It never reorders sec.Rows; in file order it shares the groups' row lists. An
// order holds whatever the filter, so the caller keeps it and arranges from it, rather than parse
// and sort the column again for every filter.
func Order(sec Section, by int, desc bool) [][]int {
	kind := SortNone
	if by >= 0 {
		if sec.Format == TXT {
			by = 0 // as KindOf decides: a TXT file has only its value
		}
		kind = KindOf(sec, by)
	}
	out := make([][]int, len(sec.Groups))
	for i, g := range sec.Groups {
		out[i] = g.Rows
		if kind != SortNone {
			out[i] = sortRows(sec, g.Rows, by, kind, desc)
		}
	}
	return out
}

// keyed is a row and its sort key.
type keyed struct {
	row int
	key sortKey
}

// sortRows is rows sorted by column by as kind, with the empty cells last.
func sortRows(sec Section, rows []int, by int, kind SortKind, desc bool) []int {
	sep := sortSep(sec, by)
	var sorted []keyed
	var empty []int
	for _, ri := range rows {
		if v := CellAt(sec.Rows[ri], by).Text; v != "" {
			sorted = append(sorted, keyed{ri, keyOf(kind, v, sep)})
		} else {
			empty = append(empty, ri)
		}
	}
	slices.SortStableFunc(sorted, func(x, y keyed) int {
		c := compareKeys(kind, x.key, y.key)
		if desc {
			return -c
		}
		return c
	})
	out := make([]int, 0, len(rows))
	for _, k := range sorted {
		out = append(out, k.row)
	}
	return append(out, empty...)
}

// Arrange is the rows of order, an Order of sec, that hold query (already lower-cased; "" is no
// filter) or for which match, when not nil, holds, and, when currentOnly, are current, in order.
// match is given each row's group, the list of order it is in, and the row. With no query, every
// row passes it and match is not called. With nothing to narrow, it shares order's lists.
func Arrange(sec Section, order [][]int, query string, currentOnly bool, match func(gi, ri int) bool) Arranged {
	current := -1
	if currentOnly {
		current = CurrentColumn(sec)
	}
	out := Arranged{Groups: make([][]int, 0, len(order))}
	for gi, rows := range order {
		if query != "" || current >= 0 {
			kept := make([]int, 0, len(rows))
			for _, ri := range rows {
				if shows(sec, gi, ri, query, current, match) {
					kept = append(kept, ri)
				}
			}
			rows = kept
		}
		out.Groups = append(out.Groups, rows)
		out.Shown += len(rows)
	}
	return out
}

// shows reports whether row ri, in group gi, of sec holds query, or match holds for it, and, when
// current is a column, is current.
func shows(sec Section, gi, ri int, query string, current int, match func(gi, ri int) bool) bool {
	if query != "" && (ri >= len(sec.Haystack) || !strings.Contains(sec.Haystack[ri], query)) &&
		(match == nil || !match(gi, ri)) {
		return false
	}
	return !oldAt(current, sec.Rows[ri])
}
