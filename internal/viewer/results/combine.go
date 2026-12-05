package results

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// combinedSep joins the values of a combined column (schema File.Combine) that is not a list.
const combinedSep = ", "

// reorder returns sec with its columns in the order nyx view draws them: those the schema's
// ViewOrder names first, in that order, then the others in the file's order.
func reorder(sec Section) Section {
	f, ok := schema.Lookup(sec.File)
	if !ok || len(f.ViewOrder) == 0 || sec.Format != CSV || sec.Header == nil {
		return sec
	}
	var order []int
	for _, name := range f.ViewOrder {
		if i := ColumnIndex(sec.Header, name); i >= 0 && !slices.Contains(order, i) {
			order = append(order, i)
		}
	}
	for i := range sec.Header {
		if !slices.Contains(order, i) {
			order = append(order, i)
		}
	}
	move := func(cells []Cell) []Cell {
		out := make([]Cell, 0, len(cells))
		for _, i := range order {
			if i < len(cells) {
				out = append(out, cells[i])
			}
		}
		return append(out, cells[min(len(order), len(cells)):]...) // any cells past the header
	}
	sec.Header = move(sec.Header)
	rows := make([][]Cell, len(sec.Rows))
	for ri, row := range sec.Rows {
		rows[ri] = move(row)
	}
	sec.Rows = rows
	return sec
}

// combine returns sec with the rows that differ only in the columns the schema's Combine names,
// and in first_seen and last_seen, shown as one, where the first of them was (combinedRow).
func combine(sec Section) Section {
	f, ok := schema.Lookup(sec.File)
	if !ok || len(f.Combine) == 0 || sec.Problem != "" || sec.Format != CSV || sec.Header == nil {
		return sec
	}
	var cols []int
	for _, name := range f.Combine {
		if i := ColumnIndex(sec.Header, name); i >= 0 {
			cols = append(cols, i)
		}
	}
	if len(cols) == 0 {
		return sec
	}
	groups := alikeRows(sec, cols)
	if len(groups) == len(sec.Rows) {
		return sec
	}
	rows := make([][]Cell, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, combinedRow(sec, g, cols))
	}
	sec.Rows = rows
	return sec
}

// alikeRows are sec's rows in sets that differ only in the columns cols, first_seen and
// last_seen, in order of each set's first row.
func alikeRows(sec Section, cols []int) [][]int {
	skip := append(slices.Clone(cols), ColumnIndex(sec.Header, "first_seen"), ColumnIndex(sec.Header, "last_seen"))
	var groups [][]int
	at := map[string]int{}
	var key strings.Builder
	for ri, row := range sec.Rows {
		key.Reset()
		for ci := range max(len(row), len(sec.Header)) {
			if !slices.Contains(skip, ci) {
				key.WriteString(CellAt(row, ci).Text)
			}
			key.WriteByte(0)
		}
		gi, ok := at[key.String()]
		if !ok {
			gi = len(groups)
			at[key.String()] = gi
			groups = append(groups, nil)
		}
		groups[gi] = append(groups[gi], ri)
	}
	return groups
}

// combinedRow is the rows g of sec as one. It lists their values in each of the columns cols, in
// order of the first, each once: a list column's items joined with its separator, any other's
// values with combinedSep. It has the earliest first_seen and the latest last_seen.
func combinedRow(sec Section, g []int, cols []int) []Cell {
	if len(g) == 1 {
		return sec.Rows[g[0]]
	}
	g = slices.Clone(g)
	slices.SortStableFunc(g, func(a, b int) int {
		return compareValues(CellAt(sec.Rows[a], cols[0]).Text, CellAt(sec.Rows[b], cols[0]).Text)
	})
	row := slices.Clone(sec.Rows[g[0]])
	for _, ci := range cols {
		if ci < len(row) {
			row[ci] = cell(combinedValue(sec, g, ci))
		}
	}
	seen := func(name string, better func(a, b string) bool) {
		ci := ColumnIndex(sec.Header, name)
		if ci < 0 || ci >= len(row) {
			return
		}
		for _, ri := range g {
			if v := CellAt(sec.Rows[ri], ci); v.Text != "" && (row[ci].Text == "" || better(v.Text, row[ci].Text)) {
				row[ci] = v
			}
		}
	}
	seen("first_seen", func(a, b string) bool { return a < b })
	seen("last_seen", func(a, b string) bool { return a > b })
	return row
}

// combinedValue is column ci's value of the combined rows g: each of their values once, in order.
func combinedValue(sec Section, g []int, ci int) string {
	name := sec.Header[ci].Text
	sep := ListSeparator(sec.File, name)
	var items []string
	for _, ri := range g {
		v := CellAt(sec.Rows[ri], ci).Text
		for it := range strings.SplitSeq(v, sep) {
			if it != "" && !slices.Contains(items, it) {
				items = append(items, it)
			}
		}
	}
	return strings.Join(items, sep)
}

// compareValues orders two cells' values: numbers by value, before any other value, which are
// ordered as text.
func compareValues(a, b string) int {
	an, aok := parseNumber(a)
	bn, bok := parseNumber(b)
	switch {
	case aok && bok:
		return cmp.Compare(an, bn)
	case aok != bok:
		if aok {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// combines reports whether nyx view combines the column called column of file (schema
// File.Combine).
func combines(file, column string) bool {
	f, ok := schema.Lookup(file)
	return ok && slices.Contains(f.Combine, column)
}
