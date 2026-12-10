package viewer

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// technologiesName names both a row's own technologies column and the part of its detail that
// shows the technologies from technologies.csv, which stands in for the column.
const technologiesName = "technologies"

// detailLine is one line of a CSV row's detail. The first line of a column starts with the
// column's name; the others, and the other items of a list column, hang under the value.
type detailLine struct {
	col, sub int    // the column, and this line's place among that column's lines
	name     string // the column's name on its first line, or ""
	indent   int    // cells the value starts after, when name is ""
	text     string
	role     string
	// runs, when set, draw a Code column's line in place of text and role.
	runs []codeRun
	// offers, when set, are the values a note can be written about on the line, which an item of
	// a part names itself: a technology, or a note.
	offers []notes.Value
	// ends is whether the line is the last of an item a mark follows when a value it names has a
	// note (tabView.detailNoted): one of a column's items, or a part item's heading. item is the
	// column's item it ends, whole.
	ends bool
	item string
}

// detailLines gives every non-empty column of row that its line does not already show
// (inDetail) as "name: value", in file order, whole and wrapped to a body of width columns. A
// list column has one item per line. A Code column is highlighted, and wrapped where the width
// ends. Then come parts, the records of other files about the row (relatedOf), in order
// (partLines). A column that a part with items is named like is left out: the part covers it.
func detailLines(sec results.Section, ly secLayout, row []results.Cell, width int, parts []detailPart) []detailLine {
	var out []detailLine
	for i, h := range sec.Header {
		c := results.CellAt(row, i)
		if !inDetail(sec, ly, row, i) || slices.ContainsFunc(parts, func(p detailPart) bool { return p.label == h.Text && len(p.items) > 0 }) {
			continue
		}
		items := results.Items(c.Text, results.ListSeparator(sec.File, h.Text))
		prefix := h.Width + 2
		avail := max(width-ly.detailAt()-prefix, 1)
		if st := ly.styles[i]; st.typ == schema.Code {
			out = append(out, codeLines(i, h.Text, prefix, avail, st, c.Text, row)...)
			continue
		}
		sub := 0
		for _, it := range items {
			role := ly.styles[i].role(it, row)
			wrapped := wrapValue(it, avail)
			for k, text := range wrapped {
				dl := detailLine{col: i, sub: sub, indent: prefix, text: text, role: role}
				if sub == 0 {
					dl.name = h.Text
				}
				if k == len(wrapped)-1 {
					dl.ends, dl.item = true, it
				}
				out = append(out, dl)
				sub++
			}
		}
	}
	return append(out, partLines(parts, len(sec.Header), ly.detailAt(), width)...)
}

// hasColumnDetail reports whether row has a column its line does not already show (inDetail),
// which its detail lists (detailLines).
func hasColumnDetail(sec results.Section, ly secLayout, row []results.Cell) bool {
	for i := range sec.Header {
		if inDetail(sec, ly, row, i) {
			return true
		}
	}
	return false
}

// inDetail reports whether column i of row is in its detail: it has a value that the row's line
// does not show. The line shows a column it draws whole, not cut with "…", and shows that the
// row is not current by drawing it faint and marked; "current: true" would be on nearly every
// row, so is never shown. Nor is a column the row's group heading shows (results.HeadingShows):
// the column a section is grouped by, and its note column under a value group's heading.
func inDetail(sec results.Section, ly secLayout, row []results.Cell, i int) bool {
	c := results.CellAt(row, i)
	switch {
	case c.Text == "":
		return false
	case results.HeadingShows(sec, row, i):
		return false
	case i == results.CurrentColumn(sec):
		return false
	case sec.Header[i].Text == "current" && c.Text == "true":
		return false
	}
	for j, ci := range ly.cols {
		if ci == i {
			return c.Width > ly.widths[j]
		}
	}
	return true
}

// codeLines are the detail lines of the Code column col, called name, whose value is code: it
// highlighted, as its row's path and match columns say, in a faint box after prefix, which
// starts on the name's line and is at most avail cells wide. A line wider than the box wraps
// where the width ends. With too little room for a box, the lines are drawn without one.
func codeLines(col int, name string, prefix, avail int, st colStyle, code string, row []results.Cell) []detailLine {
	lines := highlight(code, results.CellAt(row, st.byIdx).Text, results.CellAt(row, st.matchIdx).Text)
	if avail <= boxFrame {
		var runs [][]codeRun
		for _, l := range lines {
			runs = append(runs, wrapRuns(l, avail)...)
		}
		return codeDetail(col, name, prefix, runs)
	}
	return codeDetail(col, name, prefix, box(nil, lines, avail, wrapRuns))
}

// boxFrame is the cells a box's edges take on each of its lines: "│ " and " │".
const boxFrame = 4

// box is lines in a faint box as wide as the widest of them, or as its title, and at most avail
// cells wide, which must be more than boxFrame. title, when set, starts the top border, cut with
// "…" when it does not fit. wrap breaks a line wider than the box's inside.
func box(title []codeRun, lines [][]codeRun, avail int, wrap func([]codeRun, int) [][]codeRun) [][]codeRun {
	inner := 1
	for _, l := range lines {
		inner = max(inner, layout.Measure(runsText(l)))
	}
	if len(title) > 0 {
		inner = max(inner, layout.Measure(runsText(title))+2) // "─ " title " ─"
	}
	inner = min(inner, avail-boxFrame)
	faint := func(s string) codeRun { return codeRun{text: s, role: screen.RoleFaint} }
	top := []codeRun{faint("╭" + strings.Repeat("─", inner+2) + "╮")}
	if t := fitRuns(title, inner-2); len(t) > 0 {
		rest := inner - 1 - layout.Measure(runsText(t))
		top = slices.Concat([]codeRun{faint("╭─ ")}, t, []codeRun{faint(" " + strings.Repeat("─", rest) + "╮")})
	}
	runs := [][]codeRun{top}
	for _, l := range lines {
		for _, w := range wrap(l, inner) {
			fill := pad(inner - layout.Measure(runsText(w)))
			runs = append(runs, slices.Concat([]codeRun{faint("│ ")}, w, []codeRun{{text: fill}, faint(" │")}))
		}
	}
	return append(runs, []codeRun{faint("╰" + strings.Repeat("─", inner+2) + "╯")})
}

// fitRuns is runs cut to at most w cells, ending in a faint "…" where they are cut; none when w
// is less than one.
func fitRuns(runs []codeRun, w int) []codeRun {
	if w < 1 {
		return nil
	}
	if layout.Measure(runsText(runs)) <= w {
		return runs
	}
	var out []codeRun
	left := w - 1
	for _, r := range runs {
		head, n := screen.Take(r.text, left)
		if head != "" {
			out = append(out, codeRun{text: head, role: r.role, bold: r.bold})
		}
		if left -= n; head != r.text {
			break
		}
	}
	return append(out, codeRun{text: ellipsis, role: screen.RoleFaint})
}

// codeDetail are the detail lines of the Code column col, called name, that draw runs, a line
// each, after prefix.
func codeDetail(col int, name string, prefix int, runs [][]codeRun) []detailLine {
	out := make([]detailLine, 0, len(runs))
	for sub, line := range runs {
		dl := detailLine{col: col, sub: sub, indent: prefix, text: runsText(line), runs: line}
		if dl.runs == nil {
			dl.runs = []codeRun{} // an empty line of code is still drawn as code
		}
		if sub == 0 {
			dl.name = name
		}
		out = append(out, dl)
	}
	return out
}

// runsText is the text of runs.
func runsText(runs []codeRun) string {
	var b strings.Builder
	for _, r := range runs {
		b.WriteString(r.text)
	}
	return b.String()
}

// technologyRuns are tc's name, version and categories, "name version (categories)", each in
// its own role.
func technologyRuns(tc results.Technology) []codeRun {
	runs := []codeRun{{text: tc.Name, role: "technology"}}
	if tc.Version != "" {
		runs = append(runs, codeRun{text: " "}, codeRun{text: tc.Version, role: "technology-version"})
	}
	if len(tc.Categories) > 0 {
		cats := "(" + strings.Join(tc.Categories, ", ") + ")"
		runs = append(runs, codeRun{text: " "}, codeRun{text: cats, role: "technology-category"})
	}
	if tc.Name == "" && len(runs) > 1 {
		runs = runs[2:] // no name: drop it and the space after it
	}
	return runs
}

// sliceRuns are the parts of runs between the bytes from and to of their text.
func sliceRuns(runs []codeRun, from, to int) []codeRun {
	var out []codeRun
	pos := 0
	for _, r := range runs {
		lo, hi := max(from, pos), min(to, pos+len(r.text))
		if lo < hi {
			out = append(out, codeRun{text: r.text[lo-pos : hi-pos], role: r.role, bold: r.bold})
		}
		pos += len(r.text)
	}
	return out
}

// wrapValue breaks s into lines of at most w cells, at its spaces. A word wider than w is split.
// The spaces at a break are dropped, so a run of them (a CRLF the sanitiser turned into two)
// makes no blank line.
func wrapValue(s string, w int) []string {
	var lines []string
	var cur string
	curW, started := 0, false
	for word := range strings.SplitSeq(s, " ") {
		ww := layout.Measure(word)
		switch {
		case !started:
			if word == "" && len(lines) > 0 {
				continue // a space after a split word starts no line
			}
			cur, curW, started = word, ww, true
		case curW+1+ww <= w:
			cur, curW = cur+" "+word, curW+1+ww
		case word == "":
			continue // a space that does not fit is where the line breaks
		default:
			if strings.Trim(cur, " ") != "" { // leading spaces that do not fit make no blank line
				lines = append(lines, cur)
			}
			cur, curW = word, ww
		}
		for curW > w {
			head, tail := splitCells(cur, w)
			lines = append(lines, head)
			cur, curW = tail, layout.Measure(tail)
			if tail == "" {
				started = false
			}
		}
	}
	if !started && len(lines) > 0 {
		return lines // the last word was split to its end
	}
	return append(lines, cur)
}

// splitCells splits s after the longest prefix that fits w cells, and at least one rune.
func splitCells(s string, w int) (string, string) {
	head, _ := screen.Take(s, w)
	if head == "" {
		_, n := utf8.DecodeRuneInString(s)
		head = s[:n]
	}
	return head, s[len(head):]
}
