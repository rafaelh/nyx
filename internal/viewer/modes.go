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

// onKey handles the key k with the binding of the mode in force that names it.
func (m *model) onKey(k tea.KeyPressMsg) tea.Cmd {
	md := m.mode()
	m.said, m.refused = "", ""
	if m.hasRead() && md != modeFilter {
		m.notice = "" // a re-read's problem passes on the next key once it has been seen
	}
	spec, s := modes[md], k.String()
	for _, b := range m.bindings() {
		if slices.Contains(b.keys, s) {
			return b.act(m, s)
		}
	}
	if spec.other != nil {
		return spec.other(m, k)
	}
	return nil
}

// bindings are the bindings of the mode in force; the sidebar's depend on what it is doing.
func (m *model) bindings() []binding {
	if md := m.mode(); md != modeNote {
		return modes[md].keys
	}
	return m.bar.bindings()
}

// footerLines are two lines of the hints of the mode in force that apply now.
func (m *model) footerLines() []string {
	var lines [2][]screen.Hint
	var spare [2][]bool
	for _, b := range m.bindings() {
		if b.hint == nil {
			continue
		}
		if does := b.hint(m); does != "" {
			i := 0
			if b.line2 {
				i = 1
			}
			lines[i] = append(lines[i], screen.Hint{Keys: cmp.Or(b.short, b.label), Does: does})
			spare[i] = append(spare[i], b.spare)
		}
	}
	return []string{m.hintLine(lines[0], spare[0]), m.hintLine(lines[1], spare[1])}
}

// hintLine is the hints hs as a footer line, without the last one while it is spare and the line
// is wider than the window; a line still too wide is cut with "…".
func (m *model) hintLine(hs []screen.Hint, spare []bool) string {
	for n := len(hs); n > 0 && spare[n-1] && screen.Hints(m.o.Depth, hs[:n]).Width() > m.width; n-- {
		hs = hs[:n-1]
	}
	if len(hs) == 0 {
		return ""
	}
	return screen.Fit(screen.Hints(m.o.Depth, hs), m.width)
}
