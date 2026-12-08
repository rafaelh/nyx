package viewer

import (
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// minSideWidth is the narrowest the note sidebar is.
const minSideWidth = 40

// noVersionRemark says what a note on a technology with no version means.
const noVersionRemark = "applies only where no version is known"

// noteBinding is +, which starts a note on a value the selection names. The footer drops its hint
// first when line 2 has no room for it.
var noteBinding = binding{
	keys: []string{"+"}, label: "+", hint: noteHint, line2: true, spare: true,
	group: "Other", help: []string{"Write or open a note on a value the selection names"},
	act: onTab(startNote),
}

// noteHint is Note while there is a line selected.
func noteHint(m *model) string {
	if _, _, ok := m.selection(); ok {
		return "Note"
	}
	return ""
}

// startNote starts a note on the value the selected line names: it opens the sidebar at once for
// one value, lists several to choose from, and for none says why there is nothing to note. A line
// that shows notes opens the note it shows instead, or lists the values of the notes it shows.
func startNote(m *model, t *tabView, _ string) tea.Cmd {
	r, ok := t.selected()
	if !ok {
		return nil
	}
	values := t.offersOf(r)
	noted := t.notedValues(r, values)
	if len(noted) > 0 {
		values = noted
	}
	if len(values) == 0 {
		if t.isNotes() && r.kind == kindRow {
			m.refused = editOnlyInNotesMD
		} else {
			m.said = nothingToNote(r.kind)
		}
		return nil
	}
	file, lead := noteOrigin(t, r)
	if len(values) == 1 {
		m.openNote(values[0], file, lead)
	} else {
		m.pick = &notePick{values: values, file: file, lead: lead, noted: len(noted) > 0}
		m.scrollPick()
	}
	return nil
}

// notedValues are the values of line r of the tab that have a note, which + opens in place of a
// new note: those of offers, the values it offers, or failing those, the values of the notes a
// row, TXT line or group heading shows (noted) on the values it implies.
func (t *tabView) notedValues(r ref, offers []notes.Value) []notes.Value {
	var out []notes.Value
	for _, v := range offers {
		if _, ok := t.notes.get(v); ok {
			out = append(out, v)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, e := range t.noted(r) {
		out = append(out, e.Value)
	}
	return out
}

// nothingToNote is why the selected line of kind k can't start a note.
func nothingToNote(k lineKind) string {
	switch k {
	case kindHeading:
		return "A file heading names no value to note"
	case kindGroup:
		return "This group names no value to note"
	case kindHeader, kindProblem, kindBlank, kindEmpty, kindRow, kindText, kindDetail:
	}
	return "Nothing on this line names a value to note"
}

// noteOrigin is the file of the selected line, and its leading value: a group's value, a TXT
// line, or the first cell a row draws, which a detail line shares with its row.
func noteOrigin(t *tabView, r ref) (file, lead string) {
	sec := t.sections[r.section]
	switch {
	case t.isNotes():
		return results.NotesTabName, ""
	case r.kind == kindGroup:
		lead = sec.Groups[r.group].Value.Text
	case sec.Format == results.TXT:
		lead = results.CellAt(sec.Rows[r.row], 0).Text
	default:
		col := 0
		if ly := t.layouts[r.section]; len(ly.cols) > 0 {
			col = ly.cols[0]
		}
		lead = results.CellAt(sec.Rows[r.row], col).Text
	}
	return sanitize.Line(sec.File), sanitize.Line(lead)
}

// noteLabel is a value as the picker and the sidebar's header name it: its kind and value, a
// technology's version after a space as nyx draws it. It is sanitised.
func noteLabel(v notes.Value) string {
	if name, version, ok := strings.Cut(v.Text, ":"); ok && v.Kind == notes.Technology && version != "" {
		return sanitize.Line(v.Kind.String() + " " + name + " " + version)
	}
	return sanitize.Line(v.String())
}

// notePick is the list + opens when the selected line names several values, or shows several
// notes, when it lists only the values of those (noted).
type notePick struct {
	values     []notes.Value
	file, lead string
	noted      bool
	at, top    int
}

// notePickMode is the picker, open over the tabs. Its keys are the sort list's.
var notePickMode = modeSpec{
	keys: []binding{
		{keys: moveKeys, label: "↑/↓", hint: say("Move"), act: func(m *model, key string) tea.Cmd {
			p := m.pick
			p.at, _ = screen.Move(key, p.at, len(p.values)-1, screen.Page(m.listRoom()))
			m.scrollPick()
			return nil
		}},
		{keys: []string{"enter"}, label: "enter", hint: say("Note"), act: do((*model).choosePick)},
		{keys: []string{"esc"}, label: "esc", hint: say("Cancel"), act: do(func(m *model) { m.pick = nil })},
		{keys: []string{"q", "ctrl+c"}, act: quitAct},
	},
	wheel: func(m *model, delta int) {
		p := m.pick
		p.top, p.at = screen.ScrollList(p.top, p.at, len(p.values), m.listRoom(), delta)
	},
	click: func(m *model, row int) tea.Cmd {
		p := m.pick
		if i := p.top + row - 1; row > 0 && i < len(p.values) {
			p.at = i
			m.choosePick()
		}
		return nil
	},
	body: func(m *model, _ int) []string { return m.pickLines() },
}

// scrollPick keeps the selected value in view.
func (m *model) scrollPick() {
	p := m.pick
	p.top = screen.Scroll(p.top, p.at, len(p.values), m.listRoom())
}

// choosePick closes the list and starts a note on the selected value.
func (m *model) choosePick() {
	p := m.pick
	m.pick = nil
	m.openNote(p.values[p.at], p.file, p.lead)
}

// pickLabel is how the list names v: its kind and value, and what a technology with no version
// applies to.
func pickLabel(v notes.Value) string {
	s := noteLabel(v)
	if v.Unversioned() {
		s += " (" + noVersionRemark + ")"
	}
	return s
}

// pickLines are the list's title, which says whether it lists notes to open, and the values in
// view, the selected one with the pointer.
func (m *model) pickLines() []string {
	p := m.pick
	title := screen.Pick(p.noted, "Open the note on", "Write a note about")
	out := []string{screen.Fit(screen.Line{screen.Plain("  "), m.chromeBold(screen.RoleName, title)}, m.width)}
	for i := p.top; i < len(p.values) && len(out) <= m.listRoom(); i++ {
		pointer, name := m.listItem(pickLabel(p.values[i]), i == p.at)
		out = append(out, screen.Fit(screen.Line{pointer, screen.Plain("   "), name}, m.width))
	}
	return out
}

// barState is what the sidebar is doing.
type barState int

const (
	barEditing  barState = iota
	barSaving            // a save is under way, and editing is frozen
	barAsk               // asking whether to save before closing or quitting, as after says
	barConflict          // the note changed on disk: overwrite it, or go back
)

// afterSave is what a save that succeeds goes on to do.
type afterSave int

const (
	thenClose afterSave = iota
	thenQuit
)

// noteBar is the sidebar: the note being written, and the state it is in.
type noteBar struct {
	value notes.Value
	// file and lead say where the note was started from, for this session only.
	file, lead string
	area       *screen.Area
	// loaded is the text the area held when the sidebar opened, with its controls removed. The
	// note has unsaved changes when the area holds something else.
	loaded string
	// snap is the note's entry as a save expects to find it on disk, from the notes as read.
	snap  notes.Snapshot
	state barState
	// after is what a save goes on to do, and what the question asks before.
	after afterSave
	// disk shows the note's text on disk in a conflict, and onDisk is its entry.
	disk   *screen.Area
	onDisk notes.Snapshot
	// err is why the last save failed, sanitised.
	err string
	// lexed is the text last drawn, and runs its Markdown, so that the text is lexed again only
	// once it changes.
	lexed string
	runs  []codeRun
}

// noteRows are the rows of area, which shows the note being written or the note on disk, with its
// Markdown highlighted.
func (m *model) noteRows(area *screen.Area) []screen.Line {
	b := m.bar
	if t := area.Text(); t != b.lexed {
		b.lexed, b.runs = t, markdownRuns(t)
	}
	return area.DrawStyled(m.codeSpans(b.runs))
}

// unsaved reports whether the text differs from what was loaded.
func (b *noteBar) unsaved() bool { return b.area.Text() != b.loaded }

// noteSaved is the result of a save.
type noteSaved struct {
	file notes.File
	err  error
}

// openNote opens the sidebar on the note for v, started from the leading value lead of file.
func (m *model) openNote(v notes.Value, file, lead string) {
	b := &noteBar{value: v, file: file, lead: lead}
	e, ok := m.noteIdx.get(v)
	b.snap = notes.SnapshotOf(e, ok)
	b.loaded = sanitize.Lines(e.Text)
	b.area = screen.NewArea(b.loaded, 1, 1)
	m.bar = b
	m.cur()
}

// closeBar closes the sidebar, laying the results out to the whole window again.
func (m *model) closeBar() {
	m.bar = nil
	m.cur()
}

// sideWidth is how wide the sidebar is: a third of the window, and at least minSideWidth.
func (m *model) sideWidth() int { return max(minSideWidth, m.width/3) }

// barRequest is the save of the note's text as it is now.
func (m *model) barRequest(overwrite bool) notes.Request {
	b := m.bar
	return notes.Request{
		Dir: m.dir, Value: b.value, Text: b.area.Text(), Snapshot: b.snap, Overwrite: overwrite, Now: m.now(),
	}
}

// save starts saving the note, which then goes on to after. Text unchanged since the sidebar
// opened is not saved. Overwrite saves over the note on disk after a conflict.
func (m *model) save(after afterSave, overwrite bool) tea.Cmd {
	b := m.bar
	if !overwrite && !b.unsaved() {
		return m.finish(after)
	}
	b.state, b.after, b.err = barSaving, after, ""
	save, ctx, r := m.o.Save, m.ctx, m.barRequest(overwrite)
	if save == nil {
		save = notes.Save
	}
	return func() tea.Msg {
		f, err := save(ctx, r)
		return noteSaved{file: f, err: err}
	}
}

// finish does what the sidebar was asked to once it needs no save: closes, or closes and quits.
// The sidebar closes before quitting too, as beside nyx setup the quit may be cancelled there and
// the viewer shown again, which must not find the sidebar saving or asking still.
func (m *model) finish(after afterSave) tea.Cmd {
	m.closeBar()
	if after == thenQuit {
		return m.quit()
	}
	return nil
}

// onNoteSaved handles a save's result. A save that worked makes its file the notes shown and goes
// on; a conflict shows the note on disk; any other error stays with the text.
func (m *model) onNoteSaved(msg noteSaved) tea.Cmd {
	b := m.bar
	if b == nil || b.state != barSaving {
		return nil
	}
	var conflict *notes.ConflictError
	switch {
	case msg.err == nil:
		m.noteSavedFrom(msg.file, b.value, b.file != results.NotesTabName)
		cmd := m.finish(b.after)
		m.selectNoted(b.value) // the note may have moved, and the Notes tab's selection follows it
		return cmd
	case errors.As(msg.err, &conflict):
		b.state, b.onDisk = barConflict, conflict.Disk
		b.disk = screen.NewArea(sanitize.Lines(conflict.Disk.Text), max(m.sideWidth()-3, 1), 1)
		b.disk.Scroll(-1 << 30) // read from the top, not from the end the cursor starts at
	default:
		b.state, b.err = barEditing, sanitize.Line(msg.err.Error())
	}
	return nil
}

// leave closes the sidebar and goes on to after, first asking whether to save unsaved changes.
func (m *model) leave(after afterSave) tea.Cmd {
	if b := m.bar; b.unsaved() {
		b.state, b.after = barAsk, after
		return nil
	}
	return m.finish(after)
}

// noteMode is the sidebar, open beside the tabs.
var noteMode = modeSpec{
	other: (*model).barKey,
	body:  (*model).barBody,
}

// The sidebar's bindings in each state. A state with none ignores keys.
var (
	barEditKeys = []binding{
		{keys: []string{"ctrl+s"}, label: "ctrl+s", hint: say("Save"), act: func(m *model, _ string) tea.Cmd { return m.save(thenClose, false) }},
		{keys: []string{"esc"}, label: "esc", hint: say("Close"), act: func(m *model, _ string) tea.Cmd { return m.leave(thenClose) }},
		{keys: []string{"ctrl+c"}, label: "ctrl+c", hint: say("Quit"), act: func(m *model, _ string) tea.Cmd { return m.leave(thenQuit) }},
	}
	barAskKeys = []binding{
		{keys: []string{"s"}, label: "s", hint: func(m *model) string {
			return screen.Pick(m.bar.after == thenQuit, "Save and quit", "Save and close")
		}, act: func(m *model, _ string) tea.Cmd { return m.save(m.bar.after, false) }},
		{keys: []string{"d"}, label: "d", hint: say("Discard"), act: func(m *model, _ string) tea.Cmd { return m.finish(m.bar.after) }},
		{keys: []string{"esc"}, label: "esc", hint: say("Stay"), act: do(func(m *model) { m.bar.state = barEditing })},
	}
	barConflictKeys = []binding{
		{keys: []string{"o"}, label: "o", hint: say("Overwrite"), act: func(m *model, _ string) tea.Cmd { return m.save(m.bar.after, true) }},
		{keys: []string{"esc"}, label: "esc", hint: say("Go back"), act: do(func(m *model) {
			b := m.bar
			b.snap, b.disk, b.state = b.onDisk, nil, barEditing
		})},
	}
)

// bindings are the sidebar's bindings for the state it is in.
func (b *noteBar) bindings() []binding {
	switch b.state {
	case barEditing:
		return barEditKeys
	case barAsk:
		return barAskKeys
	case barConflict:
		return barConflictKeys
	case barSaving:
	}
	return nil
}

// barKey is a key no binding takes: it edits the note, unless a save is under way or a question
// is open.
func (m *model) barKey(k tea.KeyPressMsg) tea.Cmd {
	if b := m.bar; b.state == barEditing && b.area.Key(k) {
		b.err = ""
	}
	return nil
}

// barPaste inserts pasted text into the note.
func (m *model) barPaste(s string) {
	if b := m.bar; b.state == barEditing {
		b.area.Paste(s)
		b.err = ""
	}
}

// barWheel scrolls the side the pointer at column x is over: the sidebar's text, or the results.
func (m *model) barWheel(x, delta int) {
	if x < m.bodyWidth() {
		wheelTab(m, delta)
		return
	}
	b := m.bar
	switch b.state {
	case barConflict:
		b.disk.Scroll(delta)
	case barEditing:
		b.area.Scroll(delta)
	case barSaving, barAsk:
	}
}

// barBody is the results on the left, the sidebar's border and the sidebar on the right.
func (m *model) barBody(room int) []string {
	out, _ := m.barFrame(room)
	return out
}

// barFrame is barBody, and the terminal cursor in the frame when the note is being edited.
func (m *model) barFrame(room int) ([]string, *tea.Cursor) {
	left := m.tabLines(room)
	bw := m.bodyWidth()
	side, x, y, ok := m.barLines(room)
	border := screen.Fit(screen.Line{m.chrome(screen.RoleFaint, "│")}, 1)
	out := make([]string, room)
	for i := range out {
		l := ""
		if i < len(left) {
			l = left[i]
		}
		out[i] = layout.PadRight(l, bw) + border + side[i]
	}
	var cur *tea.Cursor
	if ok {
		cur = tea.NewCursor(x, screen.BodyTop+y)
	}
	return out, cur
}

// barLines are the room rows of the sidebar's part of the body, from just after its border, and
// the cell of the cursor in the body when the note is being edited. The text area takes the rows
// the header and the status leave.
func (m *model) barLines(room int) (rows []string, x, y int, ok bool) {
	b := m.bar
	sw := m.sideWidth()
	cw := max(sw-3, 1)
	head := m.barHead(cw)
	var above, below []screen.Line
	area := b.area
	switch b.state {
	case barSaving:
		below = m.barText(screen.RoleHelp, "Saving…", cw, 1)
	case barAsk:
		then := screen.Pick(b.after == thenQuit, "quitting", "closing")
		below = m.barText(screen.RoleCaution, "You have unsaved changes. Save them before "+then+"?", cw, 3)
	case barConflict:
		area = b.disk
		msg := "The note changed on disk since you opened it. It now reads:"
		if !b.onDisk.Exists {
			msg = "The note was deleted on disk since you opened it."
		}
		above = m.barText(screen.RoleCaution, msg, cw, 3)
	case barEditing:
		if b.err != "" {
			below = m.barText(screen.RoleBad, b.err, cw, 3)
		}
	}
	h := max(room-len(head)-len(above)-len(below), 1)
	area.SetSize(cw, h)
	lines := append(append([]screen.Line{}, head...), above...)
	lines = append(lines, m.noteRows(area)...)
	lines = append(lines, below...)
	rows = make([]string, room)
	for i := range rows {
		if i < len(lines) {
			rows[i] = screen.Fit(append(screen.Line{screen.Plain(" ")}, lines[i]...), sw-1)
		}
	}
	if b.state == barEditing {
		cx, cy := area.Cursor()
		x, y = m.bodyWidth()+2+cx, len(head)+len(above)+cy
		ok = y < room
	}
	return rows, x, y, ok
}

// barHead is the sidebar's header: the value's kind and value cut to the width, then where the
// note was started from, wrapped, and what a note on a technology with no version applies to.
func (m *model) barHead(cw int) []screen.Line {
	b := m.bar
	label := noteLabel(b.value)
	label, _ = screen.Cut(label, layout.Measure(label), cw)
	head := []screen.Line{{m.chromeBold(screen.RoleName, label)}}
	from := "from " + b.file + ": " + b.lead
	if b.file == results.NotesTabName {
		from = "from " + b.file // started from the Notes tab, which has no leading value
	}
	head = append(head, m.barText(screen.RoleHelp, from, cw, 2)...)
	if b.value.Unversioned() {
		head = append(head, m.barText(screen.RoleHelp, "("+noVersionRemark+")", cw, 2)...)
	}
	return head
}

// barText is s in role, wrapped to w cells, in at most most lines, the last cut with … when
// there is more.
func (m *model) barText(role, s string, w, most int) []screen.Line {
	parts := wrapValue(s, w)
	if len(parts) > most {
		last := strings.Join(parts[most-1:], " ")
		last, _ = screen.Cut(last, layout.Measure(last), w)
		parts = append(parts[:most-1], last)
	}
	out := make([]screen.Line, len(parts))
	for i, p := range parts {
		out[i] = screen.Line{m.chrome(role, p)}
	}
	return out
}
