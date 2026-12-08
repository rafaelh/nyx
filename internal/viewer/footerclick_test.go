package viewer

import (
	"cmp"
	"reflect"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// fcArrows are the key names of the arrows the footer draws.
var fcArrows = map[string]string{"↑": "up", "↓": "down", "←": "left", "→": "right"}

// fcHit is one key of a footer hint as the frame draws it: where to click it and the key it
// stands for. A hint for two keys, such as "↑/↓ Move", is two: the first key alone, and the
// second key with the description.
type fcHit struct {
	line  int    // the footer line, 0 or 1
	x     int    // the part's last column
	drawn string // the key as the footer draws it
	key   string // the key's name
}

func (p fcHit) String() string { return p.drawn + " on footer line " + string(rune('1'+p.line)) }

// fcHits are the keys of every hint the plain footer draws. A "/" between keys separates them,
// but a leading one is the key itself.
func fcHits(h *vt) []fcHit {
	l1, l2 := h.footer()
	var out []fcHit
	for i, l := range []string{l1, l2} {
		col := 0
		for j, hint := range strings.Split(strings.TrimRight(l, " "), "  ") {
			if hint == "" {
				continue
			}
			if j > 0 {
				col += 2
			}
			keys, _, _ := strings.Cut(hint, " ")
			parts := []string{keys}
			if !strings.HasPrefix(keys, "/") {
				parts = strings.Split(keys, "/")
			}
			at := col
			for k, p := range parts {
				w := layout.Measure(p)
				x := at + w - 1
				if k == len(parts)-1 {
					x = col + layout.Measure(hint) - 1
				}
				out = append(out, fcHit{line: i, x: x, drawn: p, key: cmp.Or(fcArrows[p], p)})
				at += w + 1
			}
			col += layout.Measure(hint)
		}
	}
	return out
}

// fcClickAt is a left click on footer line line at column x.
func fcClickAt(h *vt, line, x int) tea.Cmd {
	return h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: x, Y: h.h - 2 + line})
}

// fcClick clicks the last cell of the footer hint that reads hint, and returns the command.
func fcClick(t *testing.T, h *vt, hint string) tea.Cmd {
	t.Helper()
	l1, l2 := h.footer()
	for i, l := range []string{l1, l2} {
		if c := colOf(l, hint); c >= 0 {
			return fcClickAt(h, i, c+layout.Measure(hint)-1)
		}
	}
	t.Fatalf("the footer has no %q: %q / %q", hint, l1, l2)
	return nil
}

// fcDrive runs cmd and sends the model the messages it gives, and runs and sends on what those
// return, a few rounds deep. It returns every message, a quit included.
func fcDrive(h *vt, cmd tea.Cmd) []tea.Msg {
	var all []tea.Msg
	for range 4 {
		msgs := collect(cmd)
		all = append(all, msgs...)
		var next []tea.Cmd
		for _, msg := range msgs {
			if _, quit := msg.(tea.QuitMsg); quit {
				continue
			}
			if c := h.send(msg); c != nil {
				next = append(next, c)
			}
		}
		if len(next) == 0 {
			break
		}
		cmd = tea.Batch(next...)
	}
	return all
}

func fcQuits(msgs []tea.Msg) bool {
	return slices.ContainsFunc(msgs, func(m tea.Msg) bool { _, ok := m.(tea.QuitMsg); return ok })
}

// fcChoices are the chooser's results directories, each with five Scope rows.
var fcChoices = []string{"alpha", "bravo", "charlie"}

func fcChooser(t *testing.T) *vt {
	t.Helper()
	res := build(tabs{"Scope": {scopeRows(5)}})
	h := choose(t, fcChoices, map[string]results.Results{"alpha": res, "bravo": res, "charlie": res})
	h.press("down")
	return h
}

// fcRow is the Scope tab with its third of five rows selected.
func fcRow(t *testing.T) *vt {
	t.Helper()
	h := open(t, build(tabs{"Scope": {scopeRows(5)}, "Hosts": {results.NewTXT("subdomains.txt", "www.example.com")}}))
	nbSelect(t, h, hostN(3))
	return h
}

// fcState is a state of the viewer to click the footer in.
type fcState struct {
	name  string
	setup func(t *testing.T) *vt
	want  []string // hints the footer must draw, which show the state is the one meant
	// dead are the keys of two-key hints that a click can't press, because the column they are
	// drawn at differs when the arrows before them are drawn two cells wide.
	dead []string
}

var fcStates = []fcState{
	{"the chooser", fcChooser, []string{"↑/↓ Move", "enter Open", "? Keys", "q/esc Quit"}, []string{"q"}},
	{"a row", fcRow, []string{"↑/↓ Move", "←/→ Tabs", "/ Filter", "s Sort", "c Current", "r Re-read", "? Keys", "q Quit", "y Copy", "+ Note"}, []string{"←"}},
	{"a heading in a grouped tab", func(t *testing.T) *vt {
		h := grpOpen(t, grpFindings())
		grpSelect(t, h, "▾ low") // fold a group, so Z has something to unfold
		h.press("enter")
		grpSelect(t, h, "▾ medium")
		return h
	}, []string{"[/] Heading", "z Fold files", "g Fold groups", "Z Unfold all", "y Copy"}, []string{"←"}},
	{"the tabs opened from the chooser", func(t *testing.T) *vt {
		h := fcChooser(t)
		h.run(h.press("enter"))
		nbSelect(t, h, hostN(3))
		return h
	}, []string{"esc Back"}, []string{"←"}},
	{"current rows only", func(t *testing.T) *vt {
		h := fcRow(t)
		h.press("c")
		return h
	}, []string{"c All rows"}, []string{"←"}},
	{"the filter field", func(t *testing.T) *vt {
		h := fcRow(t)
		h.press("/")
		h.typeText("h3")
		return h
	}, []string{"enter Apply", "esc Clear", "ctrl+c Quit"}, nil},
	{"the sort list", func(t *testing.T) *vt {
		h := fcRow(t)
		h.press("s", "down")
		return h
	}, []string{"↑/↓ Move", "enter Sort", "esc Close"}, nil},
	{"the key list, scrolled", func(t *testing.T) *vt {
		h := fcRow(t)
		h.press("?", "down", "down")
		return h
	}, []string{"↑/↓ Scroll", "?/esc Close"}, []string{"?"}},
	{"the note picker", func(t *testing.T) *vt {
		ports := nbSchemaCSV(t, "open-ports.csv",
			map[string]string{"ip": "192.0.2.10", "port": "443", "hostnames": "www.example.com", "source": "shodan", "technologies": "Apache:2.4.57"})
		h := nbPicker(t, build(tabs{"Services": {ports}}), "Services", "443", "IP 192.0.2.10", 80, 16)
		h.press("down")
		return h
	}, []string{"↑/↓ Move", "enter Note", "esc Cancel"}, nil},
	{"the sidebar, editing", func(t *testing.T) *vt {
		h := nbOpenWWW(t, nbDiskOf(), nil)
		h.typeText("mine")
		return h
	}, []string{"ctrl+s Save", "esc Close", "ctrl+c Quit"}, nil},
	{"the sidebar, asking about unsaved changes", func(t *testing.T) *vt {
		h := nbOpenWWW(t, nbDiskOf(), nil)
		h.typeText("mine")
		h.press("esc")
		return h
	}, []string{"s Save and close", "d Discard", "esc Stay"}, nil},
	{"the sidebar, at a conflict", func(t *testing.T) *vt {
		h, _, _ := nbConflict(t)
		return h
	}, []string{"o Overwrite", "esc Go back"}, nil},
}

// Clicking each key of each footer hint does what pressing the key does: the same messages, and
// the same frame afterwards. Each one does something, unless it quits.
func TestFooterClick_DoesWhatTheKeyDoes(t *testing.T) {
	t.Parallel()
	for _, st := range fcStates {
		t.Run(st.name, func(t *testing.T) {
			t.Parallel()
			h := st.setup(t)
			l1, l2 := h.footer()
			screentest.MustHave(t, l1+"  "+l2, st.want...)
			for _, p := range fcHits(h) {
				clicked, pressed := st.setup(t), st.setup(t)
				before := clicked.raw()
				ccmd := fcClickAt(clicked, p.line, p.x)
				if slices.Contains(st.dead, p.drawn) {
					if ccmd != nil || clicked.raw() != before {
						t.Errorf("a click on %s did something, want nothing", p)
					}
					continue
				}
				changed := ccmd != nil || clicked.raw() != before
				cm := fcDrive(clicked, ccmd)
				pm := fcDrive(pressed, pressed.press(p.key))
				if !reflect.DeepEqual(cm, pm) {
					t.Errorf("a click on %s gave %#v, and %s gave %#v", p, cm, p.key, pm)
				}
				if clicked.raw() != pressed.raw() {
					t.Errorf("after a click on %s the frame is\n%s\nand after %s\n%s", p, nbFrame(clicked), p.key, nbFrame(pressed))
				}
				if !changed && !fcQuits(cm) {
					t.Errorf("a click on %s did nothing", p)
				}
			}
		})
	}
}

// Clicking + Note on a row starts a note on its value, as + does.
func TestFooterClick_NoteStartsANote(t *testing.T) {
	t.Parallel()
	h := open(t, nbHosts([]string{nbWWW, "other.example.com"}))
	h.toTab("Hosts")
	nbSelect(t, h, nbWWW)
	fcClick(t, h, "+ Note")
	if nbSideLine(h, "hostname "+nbWWW) == "" {
		t.Errorf("a click on + Note did not open a note on %s:\n%s", nbWWW, nbFrame(h))
	}
}

// With unsaved text in the sidebar, clicking esc Close or ctrl+c Quit asks first and keeps the
// text, and clicking ctrl+s Save writes it.
func TestFooterClick_TheSidebarKeepsUnsavedText(t *testing.T) {
	t.Parallel()
	for _, hint := range []string{"esc Close", "ctrl+c Quit"} {
		d := nbDiskOf()
		h := nbOpenWWW(t, d, nil)
		h.typeText("mine")
		if quit := nbDrive(h, fcClick(t, h, hint)); quit {
			t.Errorf("a click on %s with unsaved text quit", hint)
		}
		if !nbAsks(h) {
			t.Errorf("a click on %s with unsaved text did not ask about it:\n%s", hint, nbFrame(h))
		}
		if len(d.requests()) != 0 {
			t.Errorf("a click on %s saved %d times", hint, len(d.requests()))
		}
		h.press("esc") // stay
		if !strings.Contains(nbSide(h), "mine") {
			t.Errorf("after a click on %s and staying, the text is gone:\n%s", hint, nbSide(h))
		}
	}
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("mine")
	nbDrive(h, fcClick(t, h, "ctrl+s Save"))
	if got := d.last(t).Text; got != "mine" {
		t.Errorf("a click on ctrl+s Save saved %q, want mine", got)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("a click on ctrl+s Save did not close the sidebar:\n%s", nbFrame(h))
	}
}

// Every key of every hint a mode can show, the sidebar's states included, presses a key of its
// own binding, and that binding is the first of the mode to take the key.
func TestFooterClick_EveryHintedKeyPressesItsBinding(t *testing.T) {
	t.Parallel()
	lists := []struct {
		name string
		keys []binding
	}{
		{"the chooser", modes[modeChooser].keys},
		{"the tabs", modes[modeTabs].keys},
		{"the filter field", modes[modeFilter].keys},
		{"the sort list", modes[modeSort].keys},
		{"the key list", modes[modeKeys].keys},
		{"the note picker", modes[modeNotePick].keys},
		{"the sidebar, editing", barEditKeys},
		{"the sidebar, asking", barAskKeys},
		{"the sidebar, at a conflict", barConflictKeys},
	}
	for _, l := range lists {
		for _, b := range l.keys {
			if b.hint != nil {
				fcCheckBinding(t, l.name, l.keys, b)
			}
		}
	}
}

// fcCheckBinding checks that every key the footer draws for b, alone on a line, presses a key of
// b that no binding before it in keys takes.
func fcCheckBinding(t *testing.T, mode string, keys []binding, b binding) {
	t.Helper()
	drawn := cmp.Or(b.short, b.label)
	hs := []screen.Hint{{Keys: drawn, Does: "Does"}}
	var parts []string
	for x := range layout.Measure(drawn) + len(" Does") {
		if i, part := screen.HintAt(hs, 80, x); i == 0 && !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	want := 1
	if !strings.HasPrefix(drawn, "/") {
		want = strings.Count(drawn, "/") + 1
	}
	if len(parts) != want {
		t.Errorf("%s: the hint %q has the keys %q, want %d", mode, drawn, parts, want)
	}
	for _, part := range parts {
		key := hintKey(part)
		if !slices.Contains(b.keys, key) {
			t.Errorf("%s: %q in the hint %q presses %q, which is not one of %q", mode, part, drawn, key, b.keys)
			continue
		}
		first := slices.IndexFunc(keys, func(o binding) bool { return slices.Contains(o.keys, key) })
		if o := keys[first]; o.label != b.label || !slices.Equal(o.keys, b.keys) {
			t.Errorf("%s: %q in the hint %q presses %q, which the binding %q takes first", mode, part, drawn, key, o.label)
		}
	}
}

// A click's release keeps what the click said, as a key does.
func TestFooterClick_TheReleaseKeepsWhatTheClickSaid(t *testing.T) {
	t.Parallel()
	pressed := fcRow(t)
	pressed.run(pressed.press("y"))
	want := pressed.notice()
	if !strings.Contains(want, "Copied") {
		t.Fatalf("y did not say what it copied: %q", want)
	}
	h := fcRow(t)
	l1, l2 := h.footer()
	c := colOf(l2, "y Copy")
	if c < 0 {
		t.Fatalf("the footer has no y Copy: %q / %q", l1, l2)
	}
	x, y := c+len("y Copy")-1, h.h-1
	h.run(h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: x, Y: y}))
	h.send(tea.MouseReleaseMsg{Button: tea.MouseLeft, X: x, Y: y})
	if got := h.notice(); got != want {
		t.Errorf("after a click on y Copy and its release the notice row is %q, want %q as after y", got, want)
	}
}

// At 80 columns a group heading's hints leave no room for + Note, so nothing after the last hint
// on line 2 can be clicked, where + Note would be; + still starts a note.
func TestFooterClick_ACutOffHintCantBeClicked(t *testing.T) {
	t.Parallel()
	h := open(t, nbWebServices(t), atSize(80, 16))
	h.toTab("Web")
	nbSelect(t, h, "app.example.com")
	_, l2 := h.footer()
	if strings.Contains(l2, "Note") || !strings.Contains(l2, "g Fold groups") || !strings.Contains(l2, "y Copy") {
		t.Fatalf("footer line 2 on a group heading = %q, want the fold hints and y Copy, and no Note", l2)
	}
	before := h.raw()
	for x := layout.Measure(strings.TrimRight(l2, " ")); x < h.w; x++ {
		if cmd := fcClickAt(h, 1, x); cmd != nil || h.raw() != before {
			t.Errorf("a click at column %d of footer line 2, after its last hint, did something", x)
		}
	}
	h.press("+")
	if l1, _ := h.footer(); !strings.Contains(l1, "Note") && !strings.Contains(l1, "Save") {
		t.Errorf("+ did not start a note on the heading; the footer is %q", l1)
	}
}

// The key list says a footer hint can be clicked.
func TestFooterClick_TheKeyListSaysHintsCanBeClicked(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}), atSize(80, 80))
	h.press("?")
	if !strings.Contains(h.bodyText(), "footer hint") {
		t.Errorf("the key list's click row does not mention footer hints:\n%s", h.bodyText())
	}
}
