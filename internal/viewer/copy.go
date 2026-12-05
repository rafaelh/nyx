package viewer

import (
	"path/filepath"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// copyBinding is y, which copies the selected line's value to the clipboard.
var copyBinding = binding{
	keys: []string{"y"}, label: "y", hint: copyHint, line2: true,
	group: "Other", help: []string{
		"Copy the selection: a file's path, a group's value,",
		"a row's values, a detail's whole value, or a line",
	},
	act: onTab(func(m *model, _ *tabView, _ string) tea.Cmd { return m.copySelection() }),
}

// copyHint is Copy while the selected line has something to copy.
func copyHint(m *model) string {
	if m.copyText() == "" {
		return ""
	}
	return "Copy"
}

// copySelection copies the selected line's value with the terminal's clipboard sequence (OSC 52),
// and says what it copied. A terminal that does not allow it ignores the sequence.
func (m *model) copySelection() tea.Cmd {
	text := m.copyText()
	if text == "" {
		return nil
	}
	m.said = "Copied " + sanitize.Squash(text)
	return tea.SetClipboard(text)
}

// copyText is what y copies from the selected line, or "" when it copies nothing:
//   - a file heading: the file's path;
//   - a group heading: the group's value, when it has one;
//   - a CSV row: its values, without the run columns, separated by tabs;
//   - a TXT line: the line;
//   - a detail line of a column: the column's whole value, every item of a list.
//
// A detail line of a record from another file copies nothing. The values were sanitised when
// they were read, so none holds a terminal control.
func (m *model) copyText() string {
	t, r, ok := m.selection()
	if !ok {
		return ""
	}
	sec := t.sections[r.section]
	switch r.kind {
	case kindHeading:
		return filepath.Join(m.dir, sec.File)
	case kindGroup:
		if g := sec.Groups[r.group]; g.Kind == results.GroupValue {
			return g.Value.Text
		}
	case kindText:
		return results.CellAt(sec.Rows[r.row], 0).Text
	case kindRow:
		return rowTSV(sec, sec.Rows[r.row])
	case kindDetail:
		dl := t.details[rowKey{int(r.section), int(r.row)}][r.detail]
		if sec.Format == results.CSV && dl.col < len(sec.Header) {
			return results.CellAt(sec.Rows[r.row], dl.col).Text
		}
	case kindHeader, kindProblem, kindBlank, kindEmpty:
	}
	return ""
}

// rowTSV is row's values in file order, other than the run columns, separated by tabs, each
// on one line.
func rowTSV(sec results.Section, row []results.Cell) string {
	var vals []string
	for i, h := range sec.Header {
		if !slices.Contains(schema.RunColumns, h.Text) {
			vals = append(vals, sanitize.Line(results.CellAt(row, i).Text))
		}
	}
	return strings.Join(vals, "\t")
}
