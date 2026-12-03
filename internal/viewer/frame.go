package viewer

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// View is the full frame; the viewer never shows a cursor.
func (m *model) View() (string, *tea.Cursor) {
	if m.width < minWidth || m.height < minHeight {
		return screen.TooSmall(tooSmallMessage, m.width), nil
	}
	room := m.room()
	pos := ""
	if m.inViewer && !m.keyList {
		pos = m.position()
	}
	lines := []string{m.headerLine(), m.tabRow(), screen.Rule(m.o.Depth, m.width, pos)}
	body := m.bodyLines(room)
	for len(body) < room {
		body = append(body, "")
	}
	lines = append(lines, body[:room]...)
	lines = append(lines, m.noticeLine())
	lines = append(lines, m.footerLines()...)
	return strings.Join(lines, "\n"), nil
}

func (m *model) headerLine() string {
	const title, gap = "nyx view", "  "
	name, path := m.title()
	room := m.width - layout.Measure(title+gap+name+gap)
	return screen.Fit(screen.Line{
		m.chromeBold(screen.RoleName, title), screen.Plain(gap), m.chrome(screen.RoleValue, name), screen.Plain(gap),
		m.chrome(screen.RoleHelp, screen.FitTail(path, room)),
	}, m.width)
}

// tabRow is the tabs with the selected one in brackets, and an empty tab marked with ∅. The
// chooser has none.
func (m *model) tabRow() string {
	if !m.inViewer {
		return ""
	}
	tabs := make([]screen.Tab, len(m.tabs))
	for i, t := range m.tabs {
		name := m.chrome(screen.RoleNameDim, t.name)
		if i == m.tab {
			name = m.chromeBold(screen.RoleName, t.name)
		}
		tabs[i].Label = screen.Line{name}
		if t.empty {
			mark := m.chrome(screen.RoleFaint, "∅")
			tabs[i].Mark = &mark
		}
	}
	return screen.Fit(screen.TabRow(m.o.Depth, tabs, m.tab), m.width)
}

// position is "n/N" when the tab draws more lines than the body holds: the selected line's place
// among the lines that can be selected, and their number.
func (m *model) position() string {
	t := m.cur()
	if t == nil || t.at < 0 || len(t.lines) <= m.room() {
		return ""
	}
	return strconv.Itoa(t.at+1) + "/" + strconv.Itoa(len(t.sel))
}

func (m *model) noticeLine() string {
	switch {
	case m.inViewer && !m.loaded:
		return screen.Fit(screen.Line{m.chrome(screen.RoleHelp, "Working…")}, m.width)
	case m.inViewer && m.notice != "":
		return screen.Fit(screen.Line{m.chrome(screen.RoleBad, m.notice)}, m.width)
	}
	return ""
}

// bodyLines are the lines of the key list, the chooser or the open tab, from the top.
func (m *model) bodyLines(room int) []string {
	switch {
	case m.keyList:
		all := m.keyListLines()
		top := max(0, min(m.keyTop, len(all)-room))
		return all[top:min(top+room, len(all))]
	case !m.inViewer:
		return m.chooserLines(room)
	}
	t := m.cur()
	if t == nil {
		return nil
	}
	var out []string
	for i := t.top; i < len(t.lines) && len(out) < room; i++ {
		out = append(out, m.line(t, i))
	}
	return out
}

// footerLines are two lines of the keys that apply.
func (m *model) footerLines() []string {
	var l1, l2 []screen.Hint
	move := screen.Hint{Keys: "↑/↓", Does: "Move"}
	keys := screen.Hint{Keys: "?", Does: "Keys"}
	switch {
	case m.keyList:
		l1 = []screen.Hint{{Keys: "↑/↓", Does: "Scroll"}, {Keys: "?/esc", Does: "Close"}}
	case !m.inViewer:
		l1 = []screen.Hint{move, {Keys: "enter", Does: "Open"}, keys, {Keys: "q/esc", Does: "Quit"}}
	default:
		leave := screen.Hint{Keys: "q", Does: "Quit"}
		if m.fromChooser() {
			leave = screen.Hint{Keys: "esc", Does: "Back"}
		}
		l1 = []screen.Hint{move, {Keys: "←/→", Does: "Switch tab"}, keys, leave}
		l2 = m.selectionHints()
	}
	return []string{m.hintLine(l1), m.hintLine(l2)}
}

func (m *model) hintLine(hs []screen.Hint) string {
	if len(hs) == 0 {
		return ""
	}
	return screen.Fit(screen.Hints(m.o.Depth, hs), m.width)
}

// selectionHints are the keys for the selected line: enter, on a heading, a CSV row or a detail
// line, and on a section or group heading the heading and fold keys too.
func (m *model) selectionHints() []screen.Hint {
	t := m.cur()
	if t == nil {
		return nil
	}
	r, ok := t.selected()
	if !ok {
		return nil
	}
	var does string
	switch r.kind {
	case kindHeading, kindGroup:
		does = screen.Pick(t.isFolded(r), "Unfold", "Fold")
	case kindRow:
		does = screen.Pick(t.open[rowKey{int(r.section), int(r.row)}], "Hide details", "Details")
	case kindDetail:
		does = "Hide details"
	case kindHeader, kindText, kindProblem, kindBlank, kindEmpty:
		return nil
	}
	hints := []screen.Hint{{Keys: "enter", Does: does}}
	if !r.kind.isHeading() {
		return hints
	}
	hints = append(hints, screen.Hint{Keys: "[/]", Does: "Heading"}, screen.Hint{Keys: "z", Does: "Fold files"})
	if t.hasGroups() {
		hints = append(hints, screen.Hint{Keys: "g", Does: screen.Pick(t.allGroupsFolded(), "Unfold groups", "Fold groups")})
	}
	return append(hints, screen.Hint{Keys: "Z", Does: "Unfold all"})
}

// line draws line i of t, with its gutter: the pointer, then the mark of a dimmed row.
func (m *model) line(t *tabView, i int) string {
	r := t.lines[i]
	selected := t.at >= 0 && int(t.sel[t.at]) == i
	pointer := screen.Plain(" ")
	if selected {
		pointer = m.chrome(screen.RolePointer, ">")
	}
	sec := results.Section{}
	if int(r.section) < len(t.sections) {
		sec = t.sections[r.section]
	}
	rowW := max(m.width-rowCol, 1)
	switch r.kind {
	case kindBlank:
		return ""
	case kindEmpty:
		return screen.Fit(screen.Line{screen.Plain(pad(headingCol)), m.chrome(screen.RoleHelp, "No files were written for "+t.name+".")}, m.width)
	case kindHeading:
		marker := screen.Pick(t.isFolded(r), "▸", "▾")
		l := screen.Line{pointer, screen.Plain(" "), m.bold("heading", marker+" "+sec.File)}
		if sec.Problem == "" {
			count := layout.Count(len(sec.Rows), "row", "rows")
			if sec.Format == results.TXT {
				count = layout.Count(len(sec.Rows), "line", "lines")
			}
			l = append(l, screen.Plain("  "), m.paint(screen.RoleFaint, count))
		}
		return screen.Fit(l, m.width)
	case kindGroup:
		return m.groupHeading(t, sec, r, pointer)
	case kindProblem:
		return screen.Fit(screen.Line{screen.Plain(pad(rowCol)), m.chrome(screen.RoleBad, sec.Problem)}, m.width)
	case kindHeader:
		return screen.Fit(m.headerRow(sec, t.layouts[r.section]), m.width)
	case kindText:
		text := sec.Rows[r.row][0]
		shown, _ := cut(text.Text, text.Width, rowW)
		return screen.Fit(screen.Line{pointer, screen.Plain(pad(rowCol - 1)), screen.Plain(shown)}, m.width)
	case kindDetail:
		return screen.Fit(m.detailRow(t, r, pointer), m.width)
	case kindRow:
		return m.rowLine(t, sec, r, pointer)
	}
	return ""
}

// groupHeading draws a group's heading: its fold marker and value in the grouping column's
// colour, never bold, and its row count, faint.
func (m *model) groupHeading(t *tabView, sec results.Section, r ref, pointer layout.Span) string {
	g := sec.Groups[r.group]
	marker := screen.Pick(t.isFolded(r), "▸", "▾")
	var label layout.Span
	switch g.Kind {
	case results.GroupNone:
		label = screen.Plain(marker + " (none)")
	case results.GroupOld:
		label = m.paint(screen.RoleFaint, marker+" (no longer current)")
	default:
		// A value group holds at least one row, whose cells a rule by type reads.
		role := t.layouts[r.section].styles[sec.GroupBy].role(g.Value.Text, sec.Rows[g.Rows[0]])
		label = m.paint(role, marker+" "+g.Value.Text)
	}
	return screen.Fit(screen.Line{
		pointer, screen.Plain(pad(groupHeadingCol - 1)), label,
		screen.Plain("  "), m.paint(screen.RoleFaint, layout.Count(len(g.Rows), "row", "rows")),
	}, m.width)
}

// rowLine draws a CSV row. A row no longer current is drawn all in faint, with a mark, except in
// changes.csv.
func (m *model) rowLine(t *tabView, sec results.Section, r ref, pointer layout.Span) string {
	ly, row := t.layouts[r.section], sec.Rows[r.row]
	dim := sec.File != "changes.csv" && ly.current >= 0 && results.CellAt(row, ly.current).Text == "false"
	mark := screen.Plain(" ")
	if dim {
		mark = m.paint(screen.RoleFaint, "·")
	}
	l := screen.Line{pointer, mark, screen.Plain(pad(ly.indent - gutterWidth))}
	for j, ci := range ly.cols {
		c, w := results.CellAt(row, ci), ly.widths[j]
		text, tw := cut(c.Text, c.Width, w)
		role := ""
		if dim {
			role = screen.RoleFaint
		} else if c.Text != "" {
			role = ly.styles[ci].role(c.Text, row)
		}
		l = append(l, m.valueSpan(role, text))
		if j < len(ly.cols)-1 {
			l = append(l, screen.Plain(pad(w-tw+columnGap)))
		}
	}
	return screen.Fit(l, m.width)
}

// headerRow is a CSV's column header row, with how many columns are hidden at its right end. The
// names are one bold span with the blanks between them.
func (m *model) headerRow(sec results.Section, ly secLayout) screen.Line {
	var names strings.Builder
	names.WriteString(pad(ly.indent - gutterWidth))
	used := 0
	for j, ci := range ly.cols {
		c, w := results.CellAt(sec.Header, ci), ly.widths[j]
		text, tw := cut(c.Text, c.Width, w)
		names.WriteString(text)
		used += w
		if j < len(ly.cols)-1 || ly.label != "" {
			names.WriteString(pad(w - tw))
		}
		if j < len(ly.cols)-1 {
			names.WriteString(pad(columnGap))
			used += columnGap
		}
	}
	l := screen.Line{screen.Plain(pad(gutterWidth)), m.bold("header", names.String())}
	if ly.label != "" {
		l = append(l, screen.Plain(pad(m.width-ly.indent-used-layout.Measure(ly.label))), m.paint(screen.RoleFaint, ly.label))
	}
	return l
}

// detailRow is a line of a row's detail: name: value, the value in its column's colour.
func (m *model) detailRow(t *tabView, r ref, pointer layout.Span) screen.Line {
	dl := t.details[rowKey{int(r.section), int(r.row)}][r.detail]
	l := screen.Line{pointer, screen.Plain(pad(t.layouts[r.section].detailAt() - 1))}
	if dl.name != "" {
		l = append(l, m.bold("header", dl.name+":"), screen.Plain(" "))
	} else {
		l = append(l, screen.Plain(pad(dl.indent)))
	}
	return append(l, m.valueSpan(dl.role, dl.text))
}
