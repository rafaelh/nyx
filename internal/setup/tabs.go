package setup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// Column widths: the row marks, then the name.
const (
	markW = 2
	nameW = 16
	bodyX = markW + nameW // where a row's value starts
	// setNameW is the Settings tab's name column, wide enough for http.user_agent_suffix.
	setNameW = 24
	setBodyX = markW + setNameW
)

// item holds one selectable tab row and an optional editing cursor position.
type item struct {
	lines  []line
	cursor *cursorAt
	// lead is the number of lines above the row's own, such as the Skip tab's column heading.
	lead int
}

type cursorAt struct{ line, x int }

// marks combines selection and unsaved-change indicators.
func (m *model) marks(selected, changed bool) line {
	l := line{plain(" "), plain(" ")}
	if selected {
		l[0] = m.paint(screen.RolePointer, ">")
	}
	if changed {
		l[1] = m.paint(screen.RoleCaution, "*")
	}
	return l
}

// padded styles text and adds plain padding to w cells.
func (m *model) padded(role, s string, w int) line { return screen.Padded(m.paint(role, s), w) }

// items are the rows of the active tab.
func (m *model) items(t tabID) []item {
	switch t {
	case tabKeys:
		return m.keyItems()
	case tabSettings:
		return m.settingItems()
	case tabSkip:
		return m.skipItems()
	case tabThreat:
		return m.threatItems()
	case tabCount:
	}
	return nil
}

// editing returns the active row's text field, if this row is being edited.
func (m *model) editing(t tabID, i int) *screen.Field {
	if m.mode == modeEdit && m.ed != nil && m.ed.tab == t && m.ed.row == i {
		return m.ed.f
	}
	return nil
}

// maskKey shows unset/set or the final four runes when long enough.
func maskKey(k string) string {
	r := []rune(k)
	switch {
	case len(r) == 0:
		return "not set"
	case len(r) < 12:
		return "set"
	}
	return "••••" + sanitize.Line(string(r[len(r)-4:]))
}

// head is a row's marks and its name.
func (m *model) head(selected, changed bool, name string) line {
	return m.headW(selected, changed, name, nameW)
}

// headW is head with a name column w wide.
func (m *model) headW(selected, changed bool, name string, w int) line {
	return append(m.marks(selected, changed), m.padded(screen.Pick(selected, screen.RoleName, screen.RoleNameDim), name, w)...)
}

// note supplies explanatory text beneath a value.
func (m *model) note(text string) line { return line{plain(indent()), m.paint(screen.RoleHelp, text)} }

func (m *model) keyItems() []item {
	out := make([]item, 0, len(m.keys))
	for i, r := range m.keys {
		sel := i == m.sel[tabKeys] && m.tab == tabKeys
		head := m.head(sel, r.changed(), r.src.Name)
		var it item
		if f := m.editing(tabKeys, i); f != nil {
			s, x := f.View(max(m.width-bodyX-1, 1))
			it.lines = []line{append(head, m.paint(screen.RoleValue, s)), m.note("Type or paste the key; an empty entry clears it")}
			it.cursor = &cursorAt{0, bodyX + x}
		} else {
			value := screen.Pick(sel, screen.RoleValue, screen.RoleValueDim)
			if r.cur.Blank() {
				value = screen.RoleFaint
			}
			status, role := m.keyStatus(r)
			shown := r.cur.Reveal()
			if r.cur.Blank() {
				shown = ""
			}
			if r.usesGH() {
				status, role = m.ghStatus(r)
			}
			it.lines = []line{
				append(append(head, m.padded(value, maskKey(shown), 10)...), m.paint(role, status)),
				m.note(turnsNote(r)),
			}
			it.lines = append(it.lines, m.ghNotes(r)...)
			if r.problem != "" {
				it.lines = append(it.lines, m.noteLines(screen.RoleBad, "! "+r.problem)...)
			}
		}
		out = append(out, it)
	}
	return out
}

// ghSkippedText is what a row says while the procedure that uses gh's sign-in for it is in the
// saved skip list.
func ghSkippedText(r *keyRow) string { return r.src.Name + " is skipped, so gh is not used" }

// turnsNote is the line beneath a key row saying what its key turns on, and, for a source the gh
// sign-in fills, that gh is used while the key is blank.
func turnsNote(r *keyRow) string {
	if r.src.GHSignIn {
		return r.src.Turns + " (gh cli used when empty)"
	}
	return r.src.Turns
}

// ghNotes are the lines beneath a blank row that shows gh's sign-in.
func (m *model) ghNotes(r *keyRow) []line {
	if !r.usesGH() || m.ghSkipped(r) {
		return nil
	}
	if st := r.gh.state; st != nil && st.State == GHRelay {
		why := "while a SOCKS5 relay is set"
		if st.RelayInvalid {
			why = "until the relay setting is fixed"
		}
		return m.noteLines(screen.RoleHelp, "empty: the "+r.src.Name+" procedure needs a key "+why)
	}
	if t := r.gh.token; t != nil && t.Status == TestUnknown {
		return m.noteLines(screen.RoleCaution, "gh's token: "+t.String())
	}
	return nil
}

// ghStatus is the status of a blank row that shows gh's sign-in: the test of gh's token if there
// is one, otherwise what gh answered.
func (m *model) ghStatus(r *keyRow) (string, string) {
	g := r.gh
	switch {
	case m.ghSkipped(r):
		return ghSkippedText(r), screen.RoleCaution
	case g.token != nil && g.token.Status == TestAccepted:
		return "gh's token accepted", screen.RoleGood
	case g.token != nil && g.token.Status == TestRejected:
		return "gh's token rejected", screen.RoleBad
	case g.running():
		return m.spinning("checking gh…"), screen.RoleName
	case g.state == nil:
		return "", screen.RoleHelp
	}
	switch g.state.State {
	case GHSignedIn:
		return "gh signed in to github.com", screen.RoleGood
	case GHSignedOut:
		return "gh not signed in to github.com", screen.RoleCaution
	case GHFailed:
		return "gh failed: " + g.state.Problem, screen.RoleCaution
	case GHRelay:
		if g.state.RelayInvalid {
			return "gh not used: the relay setting is invalid", screen.RoleCaution
		}
		return "gh not used: a SOCKS5 relay is set", screen.RoleCaution
	case GHMissing:
	}
	return "gh not found", screen.RoleCaution
}

// keyStatus prefers this session's result, then a visible saved result, then "not tested",
// returning the text and its colour role.
func (m *model) keyStatus(r *keyRow) (string, string) {
	switch {
	case r.testing():
		return m.spinning("testing…"), screen.RoleName
	case r.result != nil && r.result.Status == TestAccepted:
		return r.result.String(), screen.RoleGood
	case r.result != nil && r.result.Status == TestRejected:
		return r.result.String(), screen.RoleBad
	case r.result != nil:
		return m.text(r.result.String()), screen.RoleCaution
	case r.cur.Blank():
		return "", screen.RoleHelp
	}
	rec, shown := m.fileRecord(r)
	switch {
	case rec == nil:
		return RecordNotTested, screen.RoleCaution
	case !shown:
		return "", screen.RoleHelp
	case rec.Result == RecordAccepted:
		return RecordAccepted, screen.RoleGood
	case rec.Result == RecordRejected:
		return RecordRejected, screen.RoleBad
	}
	return RecordNotTested, screen.RoleCaution
}

func (m *model) settingItems() []item {
	out := make([]item, 0, len(m.sets))
	for i, r := range m.sets {
		sel := i == m.sel[tabSettings] && m.tab == tabSettings
		head := m.headW(sel, r.changed(), r.key, setNameW)
		var it item
		if f := m.editing(tabSettings, i); f != nil {
			s, x := f.View(max(m.width-setBodyX-1, 1))
			it.lines = []line{append(head, m.paint(screen.RoleValue, s))}
			it.cursor = &cursorAt{0, setBodyX + x}
		} else {
			value := screen.Pick(sel, screen.RoleValue, screen.RoleValueDim)
			if r.set {
				it.lines = []line{append(head, m.paint(value, m.text(r.text)))}
			} else {
				it.lines = []line{append(head, m.paint(value, m.text(r.orig.Default)), m.paint(screen.RoleFaint, " (default)"))}
			}
			if rel := r.relative(); rel != "" {
				it.lines = append(it.lines, m.noteLines(screen.RoleHelp, rel)...)
			}
			if r.problem != "" {
				it.lines = append(it.lines, m.noteLines(screen.RoleBad, "! "+r.problem)...)
			}
		}
		out = append(out, it)
	}
	if c := m.info.Completion; c != "" && len(out) > 0 {
		last := &out[len(out)-1] // as threatFoot does: it scrolls with the last row
		last.lines = append(append(last.lines, line{plain("")}), m.noteLines(screen.RoleHelp, c)...)
	}
	return out
}

// The Skip tab's columns: the run box, the refresh box under its wider heading, then the name.
const (
	runX     = markW                       // the run box
	refreshX = runX + len("Run  ")         // the refresh box
	skipName = refreshX + len("Refresh  ") // the procedure's name
)

// skipItems marks each procedure [x] in the Run column unless it is skipped, and in the Refresh
// column unless no_refresh holds it, under a heading on the first row. A skipped procedure is
// dimmed. Its description wraps at its own column. Invalid entries of either list follow.
func (m *model) skipItems() []item {
	var out []item
	nameCol := 0
	for _, s := range m.info.Procedures {
		nameCol = max(nameCol, layout.Measure(s.Name))
	}
	descX := skipName + nameCol + 2
	for i, s := range m.info.Procedures {
		sel := i == m.sel[tabSkip] && m.tab == tabSkip
		skipped := slices.Contains(m.skip.on, s.Name)
		kept := slices.Contains(m.noRefresh.on, s.Name)
		changed := skipped != slices.Contains(m.skip.origOn, s.Name) || kept != slices.Contains(m.noRefresh.origOn, s.Name)
		name, does := screen.Pick(sel, screen.RoleName, screen.RoleNameDim), screen.RoleHelp
		if skipped {
			name = screen.Pick(sel, screen.RoleHelp, screen.RoleFaint)
			does = name
		}
		l := m.marks(sel, changed)
		l = append(l, m.padded(name, checkbox(!skipped), refreshX-runX)...)
		l = append(l, m.padded(name, checkbox(!kept), skipName-refreshX)...)
		l = append(l, m.padded(name, s.Name, descX-skipName)...)
		it := item{}
		if i == 0 {
			it.lines, it.lead = []line{{plain(strings.Repeat(" ", runX)), m.paint(screen.RoleHelp, "Run  Refresh")}}, 1
		}
		for j, text := range wrap(s.Does, m.width-descX, 0) {
			if j > 0 {
				l = line{plain(strings.Repeat(" ", descX))}
			}
			it.lines = append(it.lines, append(l, m.paint(does, text)))
		}
		out = append(out, it)
	}
	for j, x := range m.skipExtras() {
		sel := len(m.info.Procedures)+j == m.sel[tabSkip] && m.tab == tabSkip
		text := named(x.l.key, x.l.list)
		if x.entry >= 0 {
			p := x.l.problems[x.entry]
			text = p.Entry + ": " + p.Message
		}
		out = append(out, item{lines: []line{append(m.marks(sel, false), m.paint(screen.RoleBad, "[!] "+m.text(text)))}})
	}
	return out
}

// checkbox is a ticked or empty box.
func checkbox(on bool) string { return screen.Pick(on, "[x]", "[ ]") }

// threatItems formats each list's name, source, date, count, active copy, notes and latest
// update result. Source credit and update-unavailable reasons follow the list.
func (m *model) threatItems() []item {
	out := make([]item, 0, len(m.threat))
	for i, r := range m.threat {
		sel := i == m.sel[tabThreat] && m.tab == tabThreat
		l := r.list
		provenance := "built in"
		if l.Downloaded {
			provenance = "downloaded"
		}
		value := screen.Pick(sel, screen.RoleValue, screen.RoleValueDim)
		head := append(m.head(sel, false, m.text(l.List)), m.padded(value, m.text(l.Source), 10)...)
		head = append(head, m.paint(value, m.text(l.Date)))
		lines := []line{
			head,
			{plain(indent()), m.paint(value, fmt.Sprintf("%d entries, %s", l.Entries, provenance))},
		}
		if l.Note != "" {
			lines = append(lines, m.noteLines(screen.RoleCaution, l.Note)...)
		}
		switch {
		case m.updatingList(l):
			lines = append(lines, m.noteLines(screen.RoleName, m.spinning("updating…"))...)
		case r.text != "":
			lines = append(lines, m.noteLines(threatRole(r.outcome), r.text)...)
		}
		out = append(out, item{lines: lines})
	}
	foot := m.threatFoot()
	switch {
	case len(foot) == 0:
	case len(out) == 0:
		out = append(out, item{lines: foot})
	default:
		last := &out[len(out)-1]
		last.lines = append(last.lines, foot...)
	}
	return out
}

// threatRole styles each list's update status.
func threatRole(o ThreatOutcome) string {
	switch o {
	case ThreatUpdated:
		return screen.RoleGood
	case ThreatSkipped:
		return screen.RoleCaution
	case ThreatFailed:
		return screen.RoleBad
	case ThreatCurrent:
	}
	return screen.RoleHelp
}

// threatFoot shows the first available copyright/terms credit, then any reason updates are
// unavailable.
func (m *model) threatFoot() []line {
	var out []line
	if i := slices.IndexFunc(m.threat, func(r threatEntry) bool { return r.list.Copyright != "" || r.list.Terms != "" }); i >= 0 {
		for _, s := range []string{m.threat[i].list.Copyright, m.threat[i].list.Terms} {
			if s != "" {
				out = append(out, m.noteLines(screen.RoleHelp, s)...)
			}
		}
	}
	if why := m.info.ThreatUnavailable; why != "" {
		out = append(out, m.noteLines(screen.RoleCaution, why)...)
	}
	if len(out) > 0 {
		out = append([]line{{plain("")}}, out...)
	}
	return out
}

// noteLines wraps notes into at most two lines beyond row indicators.
func (m *model) noteLines(role, text string) []line {
	lines := wrap(m.text(text), m.width-markW, 0)
	if len(lines) > 2 {
		lines = []string{lines[0], lines[1] + "…"}
	}
	out := make([]line, len(lines))
	for i, l := range lines {
		out[i] = line{plain(strings.Repeat(" ", markW)), m.paint(role, l)}
	}
	return out
}

func indent() string { return strings.Repeat(" ", bodyX) }

// bodyHeight reserves an extra row for two-line notices.
func (m *model) bodyHeight() int { return max(m.height-screen.ChromeLines-max(len(m.notice)-1, 0), 1) }

// fixScroll moves only enough to keep selection visible.
func (m *model) fixScroll() {
	n := m.rows(m.tab)
	m.sel[m.tab] = max(0, min(m.sel[m.tab], max(n-1, 0)))
	items := m.items(m.tab)
	sel, top, room := m.sel[m.tab], m.top[m.tab], m.bodyHeight()
	top = max(0, min(top, sel))
	for top < sel && heights(items[top:sel+1]) > room {
		top++
	}
	m.top[m.tab] = top
}

func heights(items []item) int {
	n := 0
	for _, it := range items {
		n += len(it.lines)
	}
	return n
}

// position is "3/37" when the tab does not fit.
func (m *model) position() string {
	items := m.items(m.tab)
	if heights(items) <= m.bodyHeight() {
		return ""
	}
	return fmt.Sprintf("%d/%d", m.sel[m.tab]+1, len(items))
}
