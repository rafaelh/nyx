package results

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// cell makes a Cell of text that is already sanitised.
func cell(text string) Cell {
	return Cell{Text: text, Width: layout.Measure(text)}
}

// cleanCell sanitises a CSV value, then drops the quote nyx puts before a leading =, +, - or @
// so that a spreadsheet does not read a formula.
func cleanCell(raw string) Cell {
	s := sanitize.Line(raw)
	if len(s) > 1 && s[0] == '\'' && strings.IndexByte("=+-@", s[1]) >= 0 {
		s = s[1:]
	}
	return cell(s)
}

// parseCSV fills s from a CSV file's bytes, or sets its Problem.
func parseCSV(s *Section, data []byte) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(data))
	var header []Cell
	var rows [][]Cell
	for first := true; ; first = false {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.Problem = "cannot parse: " + sanitize.Line(err.Error())
			return
		}
		cells := make([]Cell, len(rec))
		for i, v := range rec {
			if first {
				cells[i] = cell(sanitize.Line(v))
			} else {
				cells[i] = cleanCell(v)
			}
		}
		if first {
			header = cells
		} else {
			rows = append(rows, cells)
		}
	}
	s.Header, s.Rows = header, rows
}

// parseTXT fills s from a TXT file's bytes, one cell per line.
func parseTXT(s *Section, data []byte) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	text := strings.TrimSuffix(string(data), "\n")
	if len(data) == 0 {
		return
	}
	for line := range strings.SplitSeq(text, "\n") {
		s.Rows = append(s.Rows, []Cell{cell(sanitize.Line(strings.TrimSuffix(line, "\r")))})
	}
}
