package results

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// cell makes a Cell of text that is already sanitised.
func cell(text string) Cell {
	return Cell{Text: text, Width: layout.Measure(text)}
}

// cleanCell sanitises a CSV value, keeping its line breaks when it is code, then drops the quote
// nyx puts before a leading =, +, - or @ so that a spreadsheet does not read a formula.
func cleanCell(raw string, code bool) Cell {
	if code {
		return cell(schema.UnquoteFormula(sanitize.Lines(raw)))
	}
	return cell(schema.UnquoteFormula(sanitize.Line(raw)))
}

// parseCSV fills s from a CSV file's bytes, or sets its Problem.
func parseCSV(s *Section, data []byte) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(data))
	var header []Cell
	var rows [][]Cell
	var code []bool // the Code columns, which keep their line breaks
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
				cells[i] = cleanCell(v, i < len(code) && code[i])
			}
		}
		if first {
			header = cells
			code = make([]bool, len(cells))
			for i, h := range cells {
				code[i] = schema.ColumnOf(s.File, h.Text).Type == schema.Code
			}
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
