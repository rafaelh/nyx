// Package viewer is the full-screen Results Viewer of nyx view: a Bubble Tea model that shows a
// results directory's output files as themed tabs of aligned, coloured tables, with a chooser
// when several results directories were found. It gets its reading through Options.Read and
// does no other I/O.
package viewer

import (
	"context"
	"io"
	"path/filepath"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// Options are what Run needs from the command.
type Options struct {
	In  io.Reader
	Out io.Writer
	Env []string

	Depth         palette.Depth
	Width, Height int

	// OnProgram receives a function that kills the program, for a second signal.
	OnProgram func(kill func())

	// Read reads a results directory; nil means results.Read.
	Read func(ctx context.Context, dir string) (results.Results, error)
}

// Run shows f until the user quits or ctx ends.
func Run(ctx context.Context, f results.Found, o Options) error {
	m := newModel(ctx, f, o)
	defer m.stop()
	return screen.Run(ctx, m, screen.Options{
		In: o.In, Out: o.Out, Env: o.Env, Depth: o.Depth,
		Width: o.Width, Height: o.Height, OnProgram: o.OnProgram,
	})
}

// The smallest window the viewer draws in.
const (
	minWidth  = 80
	minHeight = 16

	tooSmallMessage = "Make the terminal at least 80×16"

	// chromeLines are the header, tab row, rule, notice row and two footer lines.
	chromeLines = 6
)

// readDone is a read's result. gen says which open it was for.
type readDone struct {
	gen int
	res results.Results
	err error
}

// model is the viewer's state: a chooser over several results directories, or one results
// directory open in tabs.
type model struct {
	ctx  context.Context
	o    Options
	read func(ctx context.Context, dir string) (results.Results, error)

	width, height int

	// The chooser: the directory it lists, the names as read and as drawn, and the selection.
	parent    string
	choices   []string
	names     []string
	chosen    int
	chooseTop int

	// The open results directory.
	inViewer   bool
	dir        string
	gen        int // the open that a read's result must carry to be used
	cancelRead context.CancelFunc
	readCtx    context.Context
	loaded     bool
	tabs       []*tabView
	tab        int
	notice     string // why the files could not be read; "Working…" is drawn while not loaded

	keyList bool
	keyTop  int
}

func newModel(ctx context.Context, f results.Found, o Options) *model {
	m := &model{ctx: ctx, o: o, read: o.Read, width: o.Width, height: o.Height, parent: f.Parent, choices: f.Choices}
	if m.read == nil {
		m.read = results.Read
	}
	for _, c := range f.Choices {
		m.names = append(m.names, sanitize.Line(c))
	}
	if f.Dir != "" {
		m.begin(f.Dir)
	}
	return m
}

// stop cancels a read that is still running.
func (m *model) stop() {
	if m.cancelRead != nil {
		m.cancelRead()
	}
}

// fromChooser reports whether the viewer was started on a list of results directories, so that
// esc returns to it.
func (m *model) fromChooser() bool { return len(m.choices) > 0 }

// begin opens the results directory dir with nothing read yet. A read still running for an
// earlier open is cancelled, and its result will be dropped.
func (m *model) begin(dir string) {
	m.stop()
	m.gen++
	m.readCtx, m.cancelRead = context.WithCancel(m.ctx)
	m.inViewer, m.dir = true, dir
	m.loaded, m.notice, m.tab = false, "", 0
	m.tabs = m.tabs[:0]
	for _, name := range results.FixedTabs() {
		m.tabs = append(m.tabs, newTabView(results.Tab{Name: name}, false))
	}
}

// back leaves the open results directory for the chooser, and drops its read.
func (m *model) back() {
	m.stop()
	m.gen++
	m.inViewer, m.loaded, m.tabs, m.notice = false, false, nil, ""
}

// readCmd reads the open directory. Its result carries the open's generation.
func (m *model) readCmd() tea.Cmd {
	gen, ctx, dir, read := m.gen, m.readCtx, m.dir, m.read
	return func() tea.Msg {
		res, err := read(ctx, dir)
		return readDone{gen: gen, res: res, err: err}
	}
}

// Init starts the read when a results directory was found.
func (m *model) Init() tea.Cmd {
	if m.inViewer {
		return m.readCmd()
	}
	return nil
}

// Update handles a key, a resize or a read's result.
func (m *model) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.fit()
	case tea.KeyPressMsg:
		return m.onKey(msg.String())
	case readDone:
		m.onRead(msg)
	}
	return nil
}

// room is the body's height.
func (m *model) room() int { return max(m.height-chromeLines, 1) }

// fit lays the open tab out again for the window's size.
func (m *model) fit() {
	if m.inViewer {
		m.cur()
	} else {
		m.scrollChooser()
	}
}

// onRead shows a read's result, unless it is for an open that was left.
func (m *model) onRead(msg readDone) {
	if msg.gen != m.gen {
		return
	}
	m.loaded = true
	if msg.err != nil {
		// The tabs stay as they were drawn, with nothing in them.
		m.notice = "Could not read the results: " + sanitize.Line(msg.err.Error())
		return
	}
	m.tabs = m.tabs[:0]
	for _, t := range msg.res.Tabs {
		m.tabs = append(m.tabs, newTabView(t, true))
	}
	if m.tab >= len(m.tabs) {
		m.tab = 0
	}
	m.cur()
}

// cur is the selected tab, laid out for the window.
func (m *model) cur() *tabView {
	if len(m.tabs) == 0 {
		return nil
	}
	t := m.tabs[m.tab]
	if t.width != m.width {
		t.rebuild(m.width)
	}
	t.scroll(m.room())
	return t
}

func (m *model) quit() tea.Cmd {
	m.stop()
	return tea.Quit
}

// onKey handles the key s. q and ctrl+c always quit; esc closes the key list, else goes back to
// the chooser from a directory opened from it, else quits.
func (m *model) onKey(s string) tea.Cmd {
	switch s {
	case "q", "ctrl+c":
		return m.quit()
	case "?":
		m.keyList, m.keyTop = !m.keyList, 0
		return nil
	case "esc":
		switch {
		case m.keyList:
			m.keyList = false
		case m.inViewer && m.fromChooser():
			m.back()
		default:
			return m.quit()
		}
		return nil
	}
	switch {
	case m.keyList:
		m.scrollKeyList(s)
	case !m.inViewer:
		return m.chooserKey(s)
	default:
		return m.viewerKey(s)
	}
	return nil
}

// viewerKey handles a key in the open results directory.
func (m *model) viewerKey(s string) tea.Cmd {
	n := len(m.tabs)
	if n == 0 {
		return nil
	}
	switch s {
	case "right", "tab":
		m.tab = (m.tab + 1) % n
		m.cur()
		return nil
	case "left", "shift+tab":
		m.tab = (m.tab + n - 1) % n
		m.cur()
		return nil
	}
	t, room := m.cur(), m.room()
	if to, moved := screen.Move(s, t.at, len(t.sel)-1, screen.Page(room)); moved {
		t.selectAt(to, room)
		return nil
	}
	changed := false
	switch s {
	case "enter":
		changed = t.enter()
	case "z":
		t.foldSections()
		changed = true
	case "g":
		changed = t.foldGroups()
	case "Z":
		t.unfoldAll()
		changed = true
	case "]":
		t.toHeading(1, room)
	case "[":
		t.toHeading(-1, room)
	}
	if changed {
		t.flatten()
		t.scroll(room)
	}
	return nil
}

// Scrub removes nothing: the viewer holds no secret.
func (m *model) Scrub(s string) string { return s }

// title is the results directory's name and path as drawn, for the open one or else the
// chooser's.
func (m *model) title() (name, path string) {
	dir := m.parent
	if m.inViewer {
		dir = m.dir
	}
	return sanitize.Line(filepath.Base(dir)), sanitize.Line(dir)
}
