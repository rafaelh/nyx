package viewer

import (
	"strings"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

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
}

// detailLines gives every non-empty column of row as "name: value", in file order, whole and
// wrapped to a body of width columns. A list column has one item per line. A Code column is
// highlighted, and wrapped where the width ends. The current column is
// given only when it says the row is not current: "current: true" would be on nearly every row.
// Then each of fs, the findings that name the row's host, is "finding: severity what" in the
// severity's colour, with its detail hanging under it, and each of ts, the technologies seen on
// the hosts the row names, is "technology: name version (categories)".
func detailLines(sec results.Section, ly secLayout, row []results.Cell, width int, fs []results.Finding, ts []results.Technology) []detailLine {
	var out []detailLine
	for i, h := range sec.Header {
		c := results.CellAt(row, i)
		if c.Text == "" || (h.Text == "current" && c.Text == "true") {
			continue
		}
		items := []string{c.Text}
		if sep := results.ListSeparator(sec.File, h.Text); sep != "" {
			items = items[:0]
			for it := range strings.SplitSeq(c.Text, sep) {
				if it != "" {
					items = append(items, it)
				}
			}
		}
		prefix := h.Width + 2
		avail := max(width-ly.detailAt()-prefix, 1)
		if st := ly.styles[i]; st.typ == schema.Code {
			out = append(out, codeLines(i, h.Text, prefix, avail, st, c.Text, row)...)
			continue
		}
		sub := 0
		for _, it := range items {
			role := ly.styles[i].role(it, row)
			for _, text := range wrapValue(it, avail) {
				dl := detailLine{col: i, sub: sub, indent: prefix, text: text, role: role}
				if sub == 0 {
					dl.name = h.Text
				}
				out = append(out, dl)
				sub++
			}
		}
	}
	out = append(out, findingLines(fs, len(sec.Header), ly.detailAt(), width)...)
	return append(out, technologyLines(ts, len(sec.Header)+len(fs), ly.detailAt(), width)...)
}

// codeLines are the detail lines of the Code column col, called name, whose value is code: it
// highlighted, as its row's path and match columns say, and wrapped to avail cells after prefix.
func codeLines(col int, name string, prefix, avail int, st colStyle, code string, row []results.Cell) []detailLine {
	runs := highlight(code, results.CellAt(row, st.byIdx).Text, results.CellAt(row, st.matchIdx).Text)
	var out []detailLine
	for sub, line := range wrapRuns(runs, avail) {
		dl := detailLine{col: col, sub: sub, indent: prefix, text: runsText(line), runs: line}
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

// findingLines are the detail lines of fs, each finding a column numbered from col on, so that a
// selection on one is found again. They start at the column at, in a body width columns wide.
func findingLines(fs []results.Finding, col, at, width int) []detailLine {
	const name = "finding"
	prefix := len(name) + 2
	avail := max(width-at-prefix, 1)
	var out []detailLine
	for k, f := range fs {
		sub := 0
		head := strings.TrimSpace(f.Severity + " " + f.What)
		for _, it := range []struct{ text, role string }{{head, levelRole("severity-", f.Severity)}, {f.Detail, ""}} {
			if it.text == "" {
				continue
			}
			for _, text := range wrapValue(it.text, avail) {
				dl := detailLine{col: col + k, sub: sub, indent: prefix, text: text, role: it.role}
				if sub == 0 {
					dl.name = name
				}
				out = append(out, dl)
				sub++
			}
		}
	}
	return out
}

// technologyLines are the detail lines of ts, each technology a column numbered from col on, so
// that a selection on one is found again. They start at the column at, in a body width columns
// wide.
func technologyLines(ts []results.Technology, col, at, width int) []detailLine {
	const name = "technology"
	prefix := len(name) + 2
	avail := max(width-at-prefix, 1)
	var out []detailLine
	for k, tc := range ts {
		text := strings.TrimSpace(tc.Name + " " + tc.Version)
		if len(tc.Categories) > 0 {
			text += " (" + strings.Join(tc.Categories, ", ") + ")"
		}
		for sub, line := range wrapValue(text, avail) {
			dl := detailLine{col: col + k, sub: sub, indent: prefix, text: line}
			if sub == 0 {
				dl.name = name
			}
			out = append(out, dl)
		}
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
			lines = append(lines, cur)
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
