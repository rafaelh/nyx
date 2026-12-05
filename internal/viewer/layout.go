package viewer

import (
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The columns of the body: the gutter holds the pointer and then the dim mark, headings start at
// headingCol, and a TXT line's and a table row's fold marker at rowCol. In a grouped section group
// headings start at groupHeadingCol, and a row's fold marker at groupRowCol. A table's header row
// and cells, and a TXT line's text (textCol), start markerWidth after the fold marker, and a row's
// or TXT line's detail lines start detailIndent further in than its cells or text.
const (
	gutterWidth     = 2
	headingCol      = 2
	rowCol          = 4
	groupHeadingCol = 4
	groupRowCol     = 6
	markerWidth     = 2
	detailIndent    = 2
	columnGap       = 2
	textCol         = rowCol + markerWidth
)

// secShape is what a CSV section's columns are whatever the width: their colour rules, how wide
// each is naturally, and which can be drawn. It is made once, so that laying the section out at
// a width does not read its rows.
type secShape struct {
	styles  []colStyle // the colour rule of each header column
	natural []int      // the width of each header column's widest cell
	cand    []int      // the columns that can be drawn: every one but current, the grouping and note columns and a detail-only one
	indent  int        // the column the header row and the rows start at
}

// shapeOf is the shape of sec's columns.
func shapeOf(sec results.Section) secShape {
	sh := secShape{
		styles: make([]colStyle, len(sec.Header)), natural: make([]int, len(sec.Header)), indent: rowCol + markerWidth,
	}
	if sec.Grouped {
		sh.indent = groupRowCol + markerWidth
	}
	for i, h := range sec.Header {
		sh.styles[i] = styleOf(sec.File, h.Text, sec.Header)
		sh.natural[i] = h.Width
		if h.Text == "current" || (sec.Grouped && i == sec.GroupBy) || (sec.Noted && i == sec.NoteBy) || sh.styles[i].detailOnly {
			continue
		}
		sh.cand = append(sh.cand, i)
	}
	for _, row := range sec.Rows {
		for i := 0; i < len(row) && i < len(sh.natural); i++ {
			sh.natural[i] = max(sh.natural[i], row[i].Width)
		}
	}
	return sh
}

// secLayout is how a CSV section's columns are drawn at one width.
type secLayout struct {
	cols   []int      // the drawn columns, as indexes into the header
	widths []int      // the width of each drawn column
	hidden int        // the columns left out for width, not counting current, the grouping and note columns or a detail-only one
	label  string     // "+N columns", or "" when none are hidden
	styles []colStyle // the colour rule of each header column
	indent int        // the column the header row and the rows start at
}

// detailAt is the column the section's detail lines start at.
func (l secLayout) detailAt() int { return l.indent + detailIndent }

// layout decides which columns are drawn, and how wide, in a body width that leaves w cells
// after the row indent. Neither the current column nor the grouping column is drawn. A column is
// as wide as its widest cell, up to a third of w; the only column drawn may take all of w. Columns are added from the
// left while each fits, and once one is left out, room is kept at the right end for "+N
// columns".
func (sh secShape) layout(w int) secLayout {
	w = max(w, 1)
	l := secLayout{styles: sh.styles, indent: sh.indent}
	cand, natural := sh.cand, sh.natural
	if len(cand) == 0 {
		return l
	}
	limit := max(w/3, 1)
	width := func(i int) int { return min(natural[i], limit) }
	if len(cand) == 1 {
		width = func(i int) int { return min(natural[i], w) }
	}
	used := 0
	for _, i := range cand {
		need := width(i)
		if len(l.cols) > 0 {
			need += columnGap
		}
		if used+need > w {
			break
		}
		used += need
		l.cols = append(l.cols, i)
		l.widths = append(l.widths, width(i))
	}
	for len(l.cols) < len(cand) {
		l.hidden = len(cand) - len(l.cols)
		l.label = "+" + layout.Count(l.hidden, "column", "columns")
		if len(l.cols) <= 1 || used+columnGap+layout.Measure(l.label) <= w {
			break
		}
		last := len(l.cols) - 1
		used -= l.widths[last] + columnGap
		l.cols, l.widths = l.cols[:last], l.widths[:last]
	}
	if len(l.cols) == 1 && len(cand) > 1 {
		l.widths[0] = min(natural[l.cols[0]], max(w-columnGap-layout.Measure(l.label), 1))
	}
	return l
}

// cut is s cut to w cells, ending a cut value with "…", and the width of what it returned. width
// is s's width in cells.
func cut(s string, width, w int) (string, int) {
	if width <= w {
		return s, width
	}
	if w <= 0 {
		return "", 0
	}
	head, used := screen.Take(s, w-1)
	return head + "…", used + 1
}

// pad is n spaces, or none when n is not positive.
func pad(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat(" ", n)
}
