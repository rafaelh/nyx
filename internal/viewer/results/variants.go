package results

import (
	"net/url"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// foldVariants shows the URLs of each section of a tab whose file has a Variants column by page
// (schema File.Variants): a current row whose URL is a variant of a page that a current row of the
// PagesIn section has as its own URL moves into that row's variants column, and the other
// current rows of a page become one row. Rows no longer current, and URLs that do not parse, stay
// as they are. It gives a section it changes new rows and header, and never writes to those it
// was given, which a Reader keeps.
func foldVariants(secs []Section) {
	for si := range secs {
		f, ok := schema.Lookup(secs[si].File)
		if !ok || f.Variants == "" || !usable(secs[si], f.Variants) {
			continue
		}
		var into *Section
		for ti := range secs {
			if ti != si && f.PagesIn != "" && secs[ti].File == f.PagesIn && usable(secs[ti], f.Variants) {
				into = &secs[ti]
			}
		}
		foldSection(&secs[si], f.Variants, into)
	}
}

// usable reports whether sec is a CSV with rows and the column called col.
func usable(sec Section, col string) bool {
	return sec.Problem == "" && sec.Format == CSV && ColumnIndex(sec.Header, col) >= 0
}

// page is what a URL says about its page.
type page struct {
	key   string // the page: the lower-cased host and the path, which is "/" when empty
	own   string // the page's own URL: the scheme, host and path
	isOwn bool   // whether the URL is the page's own
}

// pageOf is the page of the absolute URL raw, or false when raw does not parse as one.
func pageOf(raw string) (page, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return page{}, false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	own := u.Scheme + "://" + u.Host + path
	return page{key: strings.ToLower(u.Host) + path, own: own, isOwn: raw == own}, true
}

// variantOf is how the variant raw shows in the variants of the row whose URL is pageURL: as its
// query, from "?", when it is pageURL with a query, and else in full.
func variantOf(raw, pageURL string) string {
	if q, ok := strings.CutPrefix(raw, pageURL); ok && strings.HasPrefix(q, "?") {
		return q
	}
	return raw
}

// foldSection folds sec's variants, into the rows of into when it is not nil (foldVariants).
func foldSection(sec *Section, col string, into *Section) {
	ci := ColumnIndex(sec.Header, col)
	targets := map[string]int{} // page key -> row of into whose URL is the page's own
	var intoCol int
	if into != nil {
		intoCol = ColumnIndex(into.Header, col)
		for ri, row := range into.Rows {
			if p, ok := pageOf(CellAt(row, intoCol).Text); ok && p.isOwn && !IsOld(*into, row) {
				if _, seen := targets[p.key]; !seen {
					targets[p.key] = ri
				}
			}
		}
	}
	moved := map[int][]string{} // row of into -> variants moved into it, in order
	var out []slot              // the rows of sec, a page's rows where its first was
	at := map[string]int{}      // page key -> its slot in out
	for ri, row := range sec.Rows {
		raw := CellAt(row, ci).Text
		p, ok := pageOf(raw)
		tr, isTarget := targets[p.key]
		switch {
		case !ok || IsOld(*sec, row):
			out = append(out, slot{rows: []int{ri}})
		case isTarget:
			moved[tr] = append(moved[tr], variantOf(raw, CellAt(into.Rows[tr], intoCol).Text))
		default:
			if i, seen := at[p.key]; seen {
				out[i].rows = append(out[i].rows, ri)
				continue
			}
			at[p.key] = len(out)
			out = append(out, slot{page: p, rows: []int{ri}, paged: true})
		}
	}

	rows := make([][]Cell, 0, len(out))
	var listed bool // whether a row of sec has variants
	for _, s := range out {
		row, variants := pageRow(*sec, ci, s)
		listed = listed || len(variants) > 0
		rows = append(rows, withVariants(row, len(sec.Header), variants))
	}
	sec.Rows = rows
	if listed {
		addVariantsColumn(sec)
	}
	if len(moved) > 0 {
		into.Rows = slices.Clone(into.Rows)
		for tr, variants := range moved {
			into.Rows[tr] = withVariants(into.Rows[tr], len(into.Header), variants)
		}
		addVariantsColumn(into)
	}
}

// slot is one row of a folded section: a row as it was, or (paged) a page's rows.
type slot struct {
	page  page
	rows  []int
	paged bool
}

// pageRow is the row s shows and the variants it lists. A page with only its own URL is that
// row as it was. Otherwise it is the page's own row, or the first row with the page's own URL,
// with every value of each list column of its rows, the earliest first_seen and the latest
// last_seen, and lists its other rows' URLs as variants.
func pageRow(sec Section, ci int, s slot) ([]Cell, []string) {
	first := sec.Rows[s.rows[0]]
	if !s.paged || len(s.rows) == 1 && s.page.isOwn {
		return first, nil
	}
	base := slices.IndexFunc(s.rows, func(ri int) bool { return CellAt(sec.Rows[ri], ci).Text == s.page.own })
	row := slices.Clone(first)
	if base >= 0 {
		row = slices.Clone(sec.Rows[s.rows[base]])
	}
	if ci < len(row) {
		row[ci] = cell(s.page.own)
	}
	var variants []string
	for i, ri := range s.rows {
		if i == base {
			continue
		}
		variants = append(variants, variantOf(CellAt(sec.Rows[ri], ci).Text, s.page.own))
	}
	for hi, h := range sec.Header {
		if hi >= len(row) {
			break
		}
		switch {
		case h.Text == "first_seen":
			row[hi] = cell(extreme(sec, s.rows, hi, -1))
		case h.Text == "last_seen":
			row[hi] = cell(extreme(sec, s.rows, hi, 1))
		case ListSeparator(sec.File, h.Text) != "":
			row[hi] = cell(combinedValue(sec, s.rows, hi))
		}
	}
	return row, variants
}

// extreme is the least (sign -1) or greatest (sign 1) non-empty value of column ci in rows.
func extreme(sec Section, rows []int, ci, sign int) string {
	out := ""
	for _, ri := range rows {
		if v := CellAt(sec.Rows[ri], ci).Text; v != "" && (out == "" || strings.Compare(v, out) == sign) {
			out = v
		}
	}
	return out
}

// withVariants is row padded to width cells, with variants as its last.
func withVariants(row []Cell, width int, variants []string) []Cell {
	out := slices.Clone(row)
	for len(out) < width {
		out = append(out, Cell{})
	}
	if len(variants) == 0 {
		return out
	}
	have := CellAt(out, width).Text
	all := strings.Join(variants, schema.VariantsColumn.Sep)
	if have != "" {
		all = have + schema.VariantsColumn.Sep + all
	}
	if len(out) == width {
		return append(out, cell(all))
	}
	out[width] = cell(all)
	return out
}

// addVariantsColumn gives sec's header the variants column, once, after its other columns, and
// every row a cell in it.
func addVariantsColumn(sec *Section) {
	if ColumnIndex(sec.Header, schema.VariantsColumn.Name) < 0 {
		sec.Header = append(slices.Clip(sec.Header), cell(schema.VariantsColumn.Name))
	}
	rows := make([][]Cell, len(sec.Rows))
	for ri, row := range sec.Rows {
		if n := len(sec.Header) - len(row); n > 0 {
			row = append(slices.Clip(row), make([]Cell, n)...)
		}
		rows[ri] = row
	}
	sec.Rows = rows
}
