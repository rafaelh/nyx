package viewer

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// View is the full frame, with the terminal cursor in the filter field or the note while it is open.
func (m *model) View() (string, *tea.Cursor) {
	if m.width < minWidth || m.height < minHeight {
		return screen.TooSmallFor(minWidth, minHeight, m.width), nil
	}
	room := m.room()
	pos := ""
	if md := m.mode(); md == modeTabs || md == modeFilter || md == modeNote {
		pos = m.position()
	}
	lines := []string{m.headerLine(), m.tabRow(), screen.Rule(m.o.Depth, m.width, pos)}
	var body []string
	var barCur *tea.Cursor
	if m.mode() == modeNote {
		body, barCur = m.barFrame(room) // its cursor comes from the same layout of the note
	} else {
		body = m.bodyLines(room)
	}
	for len(body) < room {
		body = append(body, "")
	}
	lines = append(lines, body[:room]...)
	notice, cursor := m.noticeLine()
	var cur *tea.Cursor
	if cursor >= 0 {
		cur = tea.NewCursor(cursor, len(lines))
	} else {
		cur = barCur
	}
	lines = append(lines, notice)
	lines = append(lines, m.footerLines()...)
	return strings.Join(lines, "\n"), cur
}

// headerLine is the title, the directory's name, the filter in force cut to a third of the width,
// and as much of the end of the path as fits.
func (m *model) headerLine() string {
	const title, gap, label = "nyx view", "  ", "filter: "
	name, path := m.title()
	l := screen.Line{m.chromeBold(screen.RoleName, title), screen.Plain(gap), m.chrome(screen.RoleValue, name), screen.Plain(gap)}
	if m.inViewer && m.filter != "" {
		text, _ := screen.Cut(m.filter, layout.Measure(m.filter), m.width/3)
		l = append(l, m.chrome(screen.RoleHelp, label), m.chrome(screen.RoleKey, text), screen.Plain(gap))
	}
	l = append(l, m.chrome(screen.RoleHelp, screen.FitTail(path, m.width-l.Width())))
	return screen.Fit(l, m.width)
}

// tabRow is the tabs with the selected one in brackets, and an empty tab marked with ∅, then
// beside nyx setup the button that shows it. The chooser has no tabs.
func (m *model) tabRow() string {
	l, _ := m.tabLine()
	return screen.Fit(l, m.width)
}

// tabLine is the tab row and the column its switch button starts at, -1 without one.
func (m *model) tabLine() (screen.Line, int) {
	var l, button screen.Line
	if m.inViewer {
		l = screen.TabRow(m.o.Depth, m.screenTabs(), m.tab, m.width)
	}
	if m.o.Switch {
		button = screen.SwitchButton(m.o.Depth, "S", "Setup")
	}
	return screen.WithButton(l, layout.Span{}, button, m.width)
}

func (m *model) screenTabs() []screen.Tab {
	tabs := make([]screen.Tab, len(m.tabs))
	for i, t := range m.tabs {
		name := m.chrome(screen.RoleNameDim, t.name)
		if i == m.tab {
			name = m.chromeBold(screen.RoleName, t.name)
		}
		tabs[i].Label = screen.Line{name}
		if t.empty || t.showsNothing() {
			mark := m.chrome(screen.RoleFaint, "∅")
			tabs[i].Mark = &mark
		}
	}
	return tabs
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

// noticeLine is the notice row and the column of the cursor in it, -1 for none. It shows the
// first of these that applies:
//   - the filter field while it is open (with Working… after it during a read);
//   - what the last action was refused for;
//   - Working… during a read;
//   - why the files could not be read;
//   - what the last action did;
//   - current rows only when that is on, and at the right when the files were last read.
//
// Working… turns a spinner before it.
func (m *model) noticeLine() (string, int) {
	const gap = "  "
	if !m.inViewer {
		return "", -1
	}
	working := screen.Spinner(m.now()) + " Working…"
	if m.field != nil {
		room := m.width - 1
		if m.reading {
			room -= layout.Measure(gap + working)
		}
		text, x := m.field.View(max(room, 1))
		l := screen.Line{m.chrome(screen.RoleKey, "/"), screen.Plain(text)}
		if m.reading {
			l = append(l, screen.Plain(gap), m.chrome(screen.RoleHelp, working))
		}
		return screen.Fit(l, m.width), 1 + x
	}
	switch {
	case m.refused != "":
		return screen.Fit(screen.Line{m.chrome(screen.RoleBad, m.refused)}, m.width), -1
	case m.reading:
		return screen.Fit(screen.Line{m.chrome(screen.RoleHelp, working)}, m.width), -1
	case m.notice != "":
		return screen.Fit(screen.Line{m.chrome(screen.RoleBad, m.notice)}, m.width), -1
	case m.said != "":
		return screen.Fit(screen.Line{m.chrome(screen.RoleHelp, m.said)}, m.width), -1
	}
	var l screen.Line
	if m.currentOnly {
		l = append(l, m.chrome(screen.RoleCaution, "current rows only"))
	}
	if m.tab < len(m.tabs) && !m.showAcked {
		if n := m.tabs[m.tab].ackedRows(); n > 0 {
			if len(l) > 0 {
				l = append(l, screen.Plain(gap))
			}
			l = append(l, m.chrome(screen.RoleFaint, layout.Count(n, "acknowledged finding", "acknowledged findings")+" hidden"))
		}
	}
	if m.hasRead() {
		at := "read " + m.readAt.Format("15:04:05")
		l = screen.RightAlign(l, m.chrome(screen.RoleFaint, at), m.width)
	}
	return screen.Fit(l, m.width), -1
}

// bodyLines are the body's lines from the top, as the mode in force draws them.
func (m *model) bodyLines(room int) []string { return modes[m.mode()].body(m, room) }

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
	switch r.kind {
	case kindBlank:
		return ""
	case kindEmpty:
		return screen.Fit(screen.Line{screen.Plain(pad(headingCol)), m.chrome(screen.RoleHelp, "No files were written for "+t.name+".")}, m.bodyWidth())
	case kindHeading:
		marker := screen.Pick(t.isFolded(r), "▸", "▾")
		l := screen.Line{pointer, screen.Plain(" "), m.bold("heading", marker+" "+sec.File)}
		if sec.Problem == "" {
			one, many := "row", "rows"
			if sec.Format == results.TXT {
				one, many = "line", "lines"
			}
			count := t.count(int(r.section), t.arranged[r.section].Shown, len(sec.Rows), one, many)
			l = append(l, screen.Plain("  "), m.paint(screen.RoleFaint, count))
			if sb := t.sorted[r.section]; sb.on {
				by := "sorted "
				if sec.Format == results.CSV {
					by += "by " + sb.col + " "
				}
				l = append(l, screen.Plain("  "), m.paint(screen.RoleFaint, by+sortArrow(sb.desc)))
			}
		}
		return screen.Fit(l, m.bodyWidth())
	case kindGroup:
		return m.groupHeading(t, sec, r, pointer)
	case kindProblem:
		return screen.Fit(screen.Line{screen.Plain(pad(rowCol)), m.chrome(screen.RoleBad, sec.Problem)}, m.bodyWidth())
	case kindHeader:
		return screen.Fit(m.headerRow(sec, t.layouts[r.section]), m.bodyWidth())
	case kindText:
		return m.textLine(t, sec, r, pointer)
	case kindDetail:
		return screen.Fit(m.detailRow(t, r, pointer), m.bodyWidth())
	case kindRow:
		return m.rowLine(t, sec, r, pointer)
	}
	return ""
}

// textLine draws a TXT line after its fold marker, faint, which shows whether its detail is
// open; a line with no detail has none. The findings that name its host tag it.
func (m *model) textLine(t *tabView, sec results.Section, r ref, pointer layout.Span) string {
	text := sec.Rows[r.row][0]
	fs := t.findings.ofHost(text.Text)
	marker := screen.Plain(" ")
	if t.hasDetail(r) {
		marker = m.paint(screen.RoleFaint, screen.Pick(t.open[r.rowKey()], "▾", "▸"))
	}
	tag, tagW := m.findingTag(fs)
	var mark screen.Line
	if t.marksValues(r) && t.notes.anyNoted(results.LineOffers(sec, int(r.row))) {
		mark = m.valueMark(true)
	}
	shown, _ := screen.Cut(text.Text, text.Width, max(m.bodyWidth()-textCol-tagW-mark.Width(), 1))
	l := append(m.noteGutter(screen.Line{pointer}, rowCol-1, len(t.noted(r)) > 0),
		marker, screen.Plain(pad(markerWidth-1)), screen.Plain(shown))
	l = append(l, mark...)
	return screen.Fit(append(l, tag...), m.bodyWidth())
}

// groupHeading draws a group's heading: its fold marker and value in the grouping column's
// colour, never bold, its note in the note column's, and its row count, faint.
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
	tag, _ := m.findingTag(t.findings.ofGroup(sec, int(r.group)))
	l := append(m.noteGutter(screen.Line{pointer}, groupHeadingCol-1, len(t.noted(r)) > 0), label)
	l = append(l, tag...)
	if g.Tag != "" {
		l = append(l, screen.Plain(" "), m.chrome(screen.RoleCaution, "("+g.Tag+")"))
	}
	if g.Note != "" {
		l = append(l, screen.Plain("  "), m.paint(t.layouts[r.section].styles[sec.NoteBy].role(g.Note, sec.Rows[g.Rows[0]]), g.Note))
	}
	return screen.Fit(append(l,
		screen.Plain("  "), m.paint(screen.RoleFaint, t.count(int(r.section), len(t.arranged[r.section].Groups[r.group]), len(g.Rows), "row", "rows")),
	), m.bodyWidth())
}

// findingTag is " (finding)", or " (N findings)", in the colour of the worst of fs's severities,
// and its width; nothing when fs is empty.
func (m *model) findingTag(fs []results.Finding) (screen.Line, int) {
	if len(fs) == 0 {
		return nil, 0
	}
	text := "(finding)"
	if len(fs) > 1 {
		text = "(" + layout.Count(len(fs), "finding", "findings") + ")"
	}
	return screen.Line{screen.Plain(" "), m.valueSpan(levelRole("severity-", results.Worst(fs)), text)}, 1 + layout.Measure(text)
}

// count is a heading's count: "3 rows", or "1 of 3 rows" when the filter or current-only can hide
// rows of section si, or acknowledged findings are left out of it.
func (t *tabView) count(si, shown, total int, one, many string) string {
	if !t.narrows(si) {
		return layout.Count(total, one, many)
	}
	return strconv.Itoa(shown) + " of " + layout.Count(total, one, many)
}

// rowLine draws a CSV row after its fold marker, faint, which shows whether its details are open;
// a row with no detail to show has none.
// A row no longer current is drawn all in faint, with a mark, except in changes.csv.
func (m *model) rowLine(t *tabView, sec results.Section, r ref, pointer layout.Span) string {
	ly, row := t.layouts[r.section], sec.Rows[r.row]
	dim := results.IsOld(sec, row)
	mark := screen.Plain(" ")
	if dim {
		mark = m.paint(screen.RoleFaint, "·")
	}
	marker := " "
	if t.hasDetail(r) {
		marker = screen.Pick(t.open[r.rowKey()], "▾", "▸")
	}
	l := append(m.noteGutter(screen.Line{pointer, mark}, ly.indent-markerWidth-gutterWidth, len(t.noted(r)) > 0),
		m.paint(screen.RoleFaint, marker), screen.Plain(pad(markerWidth-1)))
	for j, ci := range ly.cols {
		c, w := results.CellAt(row, ci), ly.widths[j]
		text, tw := screen.Cut(c.Text, c.Width, w)
		role := ""
		if dim {
			role = screen.RoleFaint
		} else if c.Text != "" {
			role = ly.styles[ci].role(c.Text, row)
		}
		l = append(l, m.valueSpan(role, text))
		if c.Text != "" && t.cellNoted(r, ci) {
			// In the column, or in the gap after it when the value fills it, leaving a blank.
			mark := m.valueMark(tw < w)
			l, tw = append(l, mark...), tw+mark.Width()
		}
		if j < len(ly.cols)-1 {
			l = append(l, screen.Plain(pad(max(w-tw+columnGap, 1))))
		}
	}
	return screen.Fit(l, m.bodyWidth())
}

// headerRow is a CSV's column header row, with how many columns are hidden at its right end. The
// names are one bold span with the blanks between them.
func (m *model) headerRow(sec results.Section, ly secLayout) screen.Line {
	var names strings.Builder
	names.WriteString(pad(ly.indent - gutterWidth))
	for j, ci := range ly.cols {
		c, w := results.CellAt(sec.Header, ci), ly.widths[j]
		text, tw := screen.Cut(c.Text, c.Width, w)
		names.WriteString(text)
		if j < len(ly.cols)-1 || ly.label != "" {
			names.WriteString(pad(w - tw))
		}
		if j < len(ly.cols)-1 {
			names.WriteString(pad(columnGap))
		}
	}
	l := screen.Line{screen.Plain(pad(gutterWidth)), m.bold("header", names.String())}
	return screen.RightAlign(l, m.paint(screen.RoleFaint, ly.label), m.bodyWidth())
}

// detailRow is a line of a row's detail: name: value, the value in its column's colour.
func (m *model) detailRow(t *tabView, r ref, pointer layout.Span) screen.Line {
	dl := t.details[r.rowKey()][r.detail]
	l := screen.Line{pointer, screen.Plain(pad(t.detailAt(int(r.section)) - 1))}
	if dl.name != "" {
		l = append(l, m.bold("header", dl.name+":"), screen.Plain(" "))
	} else {
		l = append(l, screen.Plain(pad(dl.indent)))
	}
	runs, text := dl.runs, dl.text
	var mark screen.Line
	if t.detailNoted(r, dl) {
		// The mark follows the item, which gives up its last cells to it when the line is full.
		mark = m.valueMark(true)
		room := m.bodyWidth() - l.Width() - mark.Width()
		text, _ = screen.Cut(text, layout.Measure(text), room)
		if runs != nil {
			runs = cutRuns(runs, room)
		}
	}
	if runs != nil {
		l = append(l, m.codeSpans(runs)...)
	} else {
		l = append(l, m.valueSpan(dl.role, text))
	}
	return append(l, mark...)
}

// cutRuns are runs cut to w cells, ending a cut with "…".
func cutRuns(runs []codeRun, w int) []codeRun {
	text := runsText(runs)
	if layout.Measure(text) <= w {
		return runs
	}
	head, _ := screen.Take(text, max(w-1, 0))
	return append(sliceRuns(runs, 0, len(head)), codeRun{text: "…"})
}
