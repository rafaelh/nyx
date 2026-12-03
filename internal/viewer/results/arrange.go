package results

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
// order of the sort.
type Arranged struct {
	// Groups holds, for each of the section's Groups, the indexes into Rows of its shown rows in
	// display order; a TXT file has a single list.
	Groups [][]int
	// Shown is how many rows are shown in all.
	Shown int
}

// RunColumn reports whether name is one of the columns nyx ends every CSV with, which a later
// run changes: current, first_seen and last_seen. The filter does not match them, as nearly every
// row would, and a re-read does not compare them.
func RunColumn(name string) bool {
	return name == "current" || name == "first_seen" || name == "last_seen"
}

// Index returns s with its Haystack made from its rows. readFile calls it; a Section made by
// other means calls it before it is arranged.
func Index(s Section) Section {
	skip := make([]bool, len(s.Header))
	for i, h := range s.Header {
		skip[i] = RunColumn(h.Text)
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
// -1 when its rows cannot be old: a TXT file, a CSV with no current column, and changes.csv,
// whose current column says whether a change still holds.
func CurrentColumn(sec Section) int {
	if sec.Format != CSV || sec.File == "changes.csv" {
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

// KindOf is how column col of sec sorts, decided over all of its rows. A severity or confidence
// column sorts by level; one whose every non-empty cell is a number, a date or an address sorts
// as such; any other sorts as text.
func KindOf(sec Section, col int) SortKind {
	if sec.Format == TXT {
		col = 0
	} else if name := CellAt(sec.Header, col).Text; name == "severity" || name == "confidence" {
		return SortLevel
	}
	num, date, addr, seen := true, true, true, false
	for _, row := range sec.Rows {
		v := CellAt(row, col).Text
		if v == "" {
			continue
		}
		seen = true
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

// sortKey is one cell's value prepared for comparing.
type sortKey struct {
	text string
	num  float64
	at   time.Time
	addr netip.Addr
	rank int
}

func keyOf(kind SortKind, v string) sortKey {
	var k sortKey
	switch kind {
	case SortNumber:
		k.num, _ = parseNumber(v)
	case SortDate:
		k.at, _ = parseDate(v)
	case SortAddress:
		k.addr, _ = parseAddress(v)
	case SortLevel:
		if k.rank = SeverityRank(v); k.rank == otherLevel {
			k.text = strings.ToLower(v)
		}
	case SortNone, SortText:
		k.text = strings.ToLower(v)
	}
	return k
}

// otherLevel is SeverityRank's rank of a value that is not high, medium or low.
const otherLevel = 3

func compareKeys(kind SortKind, a, b sortKey) int {
	switch kind {
	case SortNumber:
		return cmp.Compare(a.num, b.num)
	case SortDate:
		return a.at.Compare(b.at)
	case SortAddress:
		return a.addr.Compare(b.addr)
	case SortLevel:
		if c := cmp.Compare(a.rank, b.rank); c != 0 || a.rank < otherLevel {
			return c
		}
	case SortNone, SortText:
	}
	return strings.Compare(a.text, b.text)
}

// Arrange is the rows of sec that hold query (already lower-cased; "" is no filter) and, when
// currentOnly, are current, sorted by column by (-1 for file order, 0 for a TXT file's value) as
// kind, descending when desc. kind is KindOf(sec, by), which the caller decides so that it can
// keep it across arranges rather than parse every cell of the column again. The sort is stable,
// so ties keep file order either way, and rows with an empty cell in the column come last either
// way. It never reorders sec.Rows; with nothing to narrow or sort, it shares the groups' row
// lists.
func Arrange(sec Section, query string, currentOnly bool, by int, kind SortKind, desc bool) Arranged {
	lists := make([][]int, 0, len(sec.Groups))
	if sec.Format == TXT {
		all := make([]int, len(sec.Rows))
		for i := range all {
			all[i] = i
		}
		lists = append(lists, all)
	} else {
		for _, g := range sec.Groups {
			lists = append(lists, g.Rows)
		}
	}
	a := arranger{sec: sec, query: query, current: -1, by: by, desc: desc}
	if currentOnly {
		a.current = CurrentColumn(sec)
	}
	if by >= 0 {
		a.kind = kind
	}
	var out Arranged
	for _, rows := range lists {
		if query != "" || a.current >= 0 || a.kind != SortNone {
			rows = a.rows(rows)
		}
		out.Groups = append(out.Groups, rows)
		out.Shown += len(rows)
	}
	return out
}

// arranger arranges the rows of one section.
type arranger struct {
	sec     Section
	query   string
	current int // the current column, when current-only hides old rows; else -1
	by      int
	desc    bool
	kind    SortKind
}

// shows reports whether row ri passes the filter and current-only.
func (a *arranger) shows(ri int) bool {
	sec := a.sec
	if a.query != "" && (ri >= len(sec.Haystack) || !strings.Contains(sec.Haystack[ri], a.query)) {
		return false
	}
	return !oldAt(a.current, sec.Rows[ri])
}

// keyed is a shown row and its sort key.
type keyed struct {
	row int
	key sortKey
}

// rows are those of rows that are shown, sorted, with the empty cells last.
func (a *arranger) rows(rows []int) []int {
	out := make([]int, 0, len(rows))
	if a.kind == SortNone {
		for _, ri := range rows {
			if a.shows(ri) {
				out = append(out, ri)
			}
		}
		return out
	}
	var sorted []keyed
	var empty []int
	for _, ri := range rows {
		if !a.shows(ri) {
			continue
		}
		if v := CellAt(a.sec.Rows[ri], a.by).Text; v != "" {
			sorted = append(sorted, keyed{ri, keyOf(a.kind, v)})
		} else {
			empty = append(empty, ri)
		}
	}
	slices.SortStableFunc(sorted, func(x, y keyed) int {
		c := compareKeys(a.kind, x.key, y.key)
		if a.desc {
			return -c
		}
		return c
	})
	for _, k := range sorted {
		out = append(out, k.row)
	}
	return append(out, empty...)
}
