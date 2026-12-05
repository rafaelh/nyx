package viewer

import (
	"cmp"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// mode is what the viewer shows and takes keys for. One is in force at a time: the filter field
// and the sort list open over the tabs, and the key list over the tabs or the chooser, never one
// over another, and each closes back to what is beneath it.
type mode int

const (
	modeChooser mode = iota // the results directories found, to open one
	modeTabs                // the open results directory's tabs
	modeFilter              // the filter field, over the tabs
	modeSort                // the sort list, over the tabs
	modeKeys                // the key list
)

// mode is the mode in force.
func (m *model) mode() mode {
	switch {
	case m.field != nil:
		return modeFilter
	case m.list != nil:
		return modeSort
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
	modeChooser: chooserMode,
	modeTabs:    tabsMode,
	modeFilter:  filterMode,
	modeSort:    sortMode,
	modeKeys:    keyListMode,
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
	m.said = ""
	if m.hasRead() && md != modeFilter {
		m.notice = "" // a re-read's problem passes on the next key once it has been seen
	}
	spec, s := modes[md], k.String()
	for _, b := range spec.keys {
		if slices.Contains(b.keys, s) {
			return b.act(m, s)
		}
	}
	if spec.other != nil {
		return spec.other(m, k)
	}
	return nil
}

// footerLines are two lines of the hints of the mode in force that apply now.
func (m *model) footerLines() []string {
	var lines [2][]screen.Hint
	for _, b := range modes[m.mode()].keys {
		if b.hint == nil {
			continue
		}
		if does := b.hint(m); does != "" {
			i := 0
			if b.line2 {
				i = 1
			}
			lines[i] = append(lines[i], screen.Hint{Keys: cmp.Or(b.short, b.label), Does: does})
		}
	}
	return []string{m.hintLine(lines[0]), m.hintLine(lines[1])}
}

func (m *model) hintLine(hs []screen.Hint) string {
	if len(hs) == 0 {
		return ""
	}
	return screen.Fit(screen.Hints(m.o.Depth, hs), m.width)
}
