package viewer

import (
	"strings"
	"unicode/utf8"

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
}

// detailLines gives every non-empty column of row as "name: value", in file order, whole and
// wrapped to a body of width columns. A list column has one item per line.
func detailLines(sec results.Section, ly secLayout, row []results.Cell, width int) []detailLine {
	var out []detailLine
	for i, h := range sec.Header {
		c := results.CellAt(row, i)
		if c.Text == "" {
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
