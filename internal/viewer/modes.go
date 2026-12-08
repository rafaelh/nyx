package viewer

import (
	"cmp"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// mode is what the viewer shows and takes keys for. One is in force at a time: the filter field,
// the sort list and the note list open over the tabs, and the key list over the tabs or the
// chooser, never one over another, and each closes back to what is beneath it. The note sidebar
// opens beside the tabs.
type mode int

const (
	modeChooser  mode = iota // the results directories found, to open one
	modeTabs                 // the open results directory's tabs
	modeFilter               // the filter field, over the tabs
	modeSort                 // the sort list, over the tabs
	modeKeys                 // the key list
	modeNotePick             // the list of values a note can start on, over the tabs
	modeNote                 // the note sidebar, beside the tabs
)

// mode is the mode in force.
func (m *model) mode() mode {
	switch {
	case m.field != nil:
		return modeFilter
	case m.list != nil:
		return modeSort
	case m.pick != nil:
		return modeNotePick
	case m.bar != nil:
		return modeNote
	case m.keyList:
		return modeKeys
	case m.inViewer:
		return modeTabs
	}
	return modeChooser
}

// modeSpec is what a mode does: the keys it takes, what the wheel and a click on the body do, and
// what the body shows.
type modeSpec struct {
	keys  []binding
	other func(m *model, k tea.KeyPressMsg) tea.Cmd // a key no binding takes; nil ignores it
	wheel func(m *model, delta int)                 // nil ignores the wheel
	click func(m *model, row int) tea.Cmd           // a left click on body row row; nil ignores it
	body  func(m *model, room int) []string         // the body's lines from the top, at most room
}

// modes are the modes' specs, each written beside the mode it is for.
var modes = [...]modeSpec{
	modeChooser:  chooserMode,
	modeTabs:     tabsMode,
	modeFilter:   filterMode,
	modeSort:     sortMode,
	modeKeys:     keyListMode,
	modeNotePick: notePickMode,
	modeNote:     noteMode,
}

// binding is one action of a mode: the keys that press it, how the key list and the footer name
// them, and what it does. The one table of a mode's bindings drives its keys, its footer and,
// for the tabs, the key list.
type binding struct {
	keys  []string // the key names that press it
	label string   // the keys as the key list writes them
	short string   // the keys as the footer writes them; "" is label
	// hint is what the footer says the action does now, or "" to leave it out; nil never shows it.
	hint  func(m *model) string
	line2 bool     // the hint goes on the footer's second line, which follows the selection
	spare bool     // the footer drops the hint, when it is last, if its line is too long
	group string   // the key list's group; "" leaves it out of the key list
	help  []string // what the key list says it does, a line each
	act   func(m *model, key string) tea.Cmd
}

// moveKeys are the keys screen.Move takes.
var moveKeys = []string{"up", "down", "k", "j", "pgup", "pgdown", "home", "end"}

// say is a hint that always says does.
func say(does string) func(*model) string { return func(*model) string { return does } }

// do is an action that needs no key and starts no command.
func do(f func(*model)) func(*model, string) tea.Cmd {
	return func(m *model, _ string) tea.Cmd {
		f(m)
		return nil
	}
}

// quitAct quits.
func quitAct(m *model, _ string) tea.Cmd { return m.quit() }

// toggleKeyList opens the key list at its top, or closes it.
func (m *model) toggleKeyList() { m.keyList, m.keyTop = !m.keyList, 0 }

// onKey handles the key k with the binding of the mode in force that names it, or else as the
// mode takes other keys.
func (m *model) onKey(k tea.KeyPressMsg) tea.Cmd {
	if cmd, ok := m.press(k.String()); ok {
		return cmd
	}
	if spec := modes[m.mode()]; spec.other != nil {
		return spec.other(m, k)
	}
	return nil
}

// press runs the first binding of the mode in force that names key, and reports whether there
// was one. Pressing a key or clicking its footer hint both come here, after dismissing what the
// last action said or was refused for, and a re-read's problem outside the filter field.
func (m *model) press(key string) (tea.Cmd, bool) {
	m.said, m.refused = "", ""
	if m.hasRead() && m.mode() != modeFilter {
		m.notice = "" // a re-read's problem passes on the next key once it has been seen
	}
	for _, b := range m.bindings() {
		if slices.Contains(b.keys, key) {
			return b.act(m, key), true
		}
	}
	return nil, false
}

// bindings are the bindings of the mode in force; the sidebar's depend on what it is doing.
func (m *model) bindings() []binding {
	if md := m.mode(); md != modeNote {
		return modes[md].keys
	}
	return m.bar.bindings()
}

// footerLine is the hints of one footer line, and whether each is spare.
type footerLine struct {
	hints []screen.Hint
	spare []bool
}

// footer is the footer's two lines of the hints of the mode in force that apply now. A line
// without its last hint while that is spare and the line is wider than the window drops it, so
// what is drawn and what a click finds are the same.
func (m *model) footer() [2]footerLine {
	var lines [2]footerLine
	for _, b := range m.bindings() {
		if b.hint == nil {
			continue
		}
		if does := b.hint(m); does != "" {
			l := &lines[0]
			if b.line2 {
				l = &lines[1]
			}
			l.hints = append(l.hints, screen.Hint{Keys: cmp.Or(b.short, b.label), Does: does})
			l.spare = append(l.spare, b.spare)
		}
	}
	for i := range lines {
		l := &lines[i]
		for n := len(l.hints); n > 0 && l.spare[n-1] && screen.Hints(m.o.Depth, l.hints).Width() > m.width; n-- {
			l.hints, l.spare = l.hints[:n-1], l.spare[:n-1]
		}
	}
	return lines
}

// footerLines are the footer's two lines as drawn; a line still too wide is cut with "…".
func (m *model) footerLines() []string {
	lines := m.footer()
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = screen.Fit(screen.Hints(m.o.Depth, l.hints), m.width)
	}
	return out
}

// hintArrows are the key names of the arrows a footer hint draws.
var hintArrows = map[string]string{"↑": "up", "↓": "down", "←": "left", "→": "right"}

// hintKey is the name of the key a footer hint draws as drawn: an arrow's name, or else the key
// as drawn, such as "[", "esc" or "ctrl+s".
func hintKey(drawn string) string { return cmp.Or(hintArrows[drawn], drawn) }

// clickFooter presses the key of the hint under column x of footer line line, 0 or 1.
func (m *model) clickFooter(line, x int) tea.Cmd {
	hint, drawn := screen.HintAt(m.footer()[line].hints, m.width, x)
	if hint < 0 {
		return nil
	}
	cmd, _ := m.press(hintKey(drawn))
	return cmd
}
