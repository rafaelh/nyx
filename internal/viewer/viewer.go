// Package viewer is the full-screen Results Viewer of nyx view: a Bubble Tea model that shows a
// results directory's output files as themed tabs of aligned, coloured tables, with a chooser
// when several results directories were found. It gets its reading through Options.Read and
// does no other I/O.
package viewer

import (
	"context"
	"io"
	"path/filepath"
	"time"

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

	// Now is the local time, shown as when the files were last read; nil means time.Now.
	Now func() time.Time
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
	reading    bool      // a read is under way
	readAt     time.Time // when the last read that succeeded was applied; zero before one has
	tabs       []*tabView
	tab        int
	// notice is why the files could not be read. A re-read's passes on the next key press; a
	// failed first read's stays until a read succeeds.
	notice string

	// What narrows the rows shown, for every tab: the filter in force (sanitised), current-only,
	// and each file's sort by foldName.
	filter      string
	currentOnly bool
	sorts       map[string]sortBy

	field *screen.Field // the filter field, while it is open
	list  *sortList     // the sort list, while it is open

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

// begin opens the results directory dir with nothing read yet, with no filter, current-only or
// sort. A read still running for an earlier open is cancelled, and its result will be dropped.
func (m *model) begin(dir string) {
	m.restart()
	m.inViewer, m.dir = true, dir
	m.readAt, m.notice, m.tab = time.Time{}, "", 0
	m.filter, m.currentOnly, m.sorts, m.field, m.list = "", false, map[string]sortBy{}, nil, nil
	m.tabs = m.tabs[:0]
	for _, name := range results.FixedTabs() {
		m.tabs = append(m.tabs, newTabView(results.Tab{Name: name}, false, m.narrowing()))
	}
}

// restart starts a new read of the open directory: a read still under way is cancelled, and its
// result will be dropped.
func (m *model) restart() {
	m.stop()
	m.gen++
	m.readCtx, m.cancelRead = context.WithCancel(m.ctx)
	m.reading = true
}

// back leaves the open results directory for the chooser, and drops its read.
func (m *model) back() {
	m.stop()
	m.gen++
	m.inViewer, m.reading, m.tabs, m.notice = false, false, nil, ""
	m.scrollChooser() // the window may have been resized since the chooser was last drawn
}

// hasRead reports whether a read of the open directory has succeeded.
func (m *model) hasRead() bool { return !m.readAt.IsZero() }

// now is the local time.
func (m *model) now() time.Time {
	if m.o.Now != nil {
		return m.o.Now()
	}
	return time.Now()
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

// Update handles a key, a mouse event, a paste, a resize or a read's result.
func (m *model) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.fit()
	case tea.KeyPressMsg:
		return m.onKey(msg)
	case tea.MouseMsg:
		return m.onMouse(msg)
	case tea.PasteMsg:
		if m.field != nil {
			m.field.Insert(sanitize.Line(msg.Content))
			m.setFilter()
		}
	case readDone:
		m.onRead(msg)
	}
	return nil
}

// room is the body's height.
func (m *model) room() int { return max(m.height-chromeLines, 1) }

// fit lays the open tab out again for the window's size, and keeps the key list's scroll in range.
func (m *model) fit() {
	m.keyTop = screen.Scroll(m.keyTop, -1, keyListLen, m.room())
	if m.inViewer {
		m.cur()
		if m.list != nil {
			m.scrollSortList()
		}
	} else {
		m.scrollChooser()
	}
}

// onRead shows a read's result, unless it is for an open that was left or a read since started.
// Each tab keeps, from the one of the same name, its folds, selection and scroll, and the tab in
// view stays in view, or its neighbour when it has gone. A read that failed leaves the tabs as they were.
func (m *model) onRead(msg readDone) {
	if msg.gen != m.gen {
		return
	}
	m.reading = false
	if msg.err != nil {
		m.notice = "Could not read the results: " + sanitize.Line(msg.err.Error())
		return
	}
	m.notice, m.readAt, m.list = "", m.now(), nil
	old := map[string]*tabView{}
	for _, t := range m.tabs {
		old[t.name] = t
	}
	n := m.narrowing()
	tabs := make([]*tabView, 0, len(msg.res.Tabs))
	for _, t := range msg.res.Tabs {
		tv := newTabView(t, true, n)
		if o := old[t.Name]; o != nil {
			if o.stale {
				o.reflow() // so that its selection is the one it would show
			}
			tv.carry(o, m.width)
		}
		tabs = append(tabs, tv)
	}
	// The tabs keep their order and only the last, Other, can go, so the tab in view keeps its
	// place, or gives way to its neighbour.
	m.tab = max(0, min(m.tab, len(tabs)-1))
	m.tabs = tabs
	m.cur()
}

// cur is the selected tab, laid out for the window.
func (m *model) cur() *tabView {
	if len(m.tabs) == 0 {
		return nil
	}
	t := m.tabs[m.tab]
	if t.stale {
		t.stale = false
		t.reflow()
	}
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

// onKey handles the key k. An open filter field takes every key, and an open sort list every
// key but q and ctrl+c, which otherwise always quit. esc closes the key list, else clears a filter
// in force, else goes back to the chooser from a directory opened from it, else quits.
func (m *model) onKey(k tea.KeyPressMsg) tea.Cmd {
	if m.hasRead() && m.field == nil {
		m.notice = "" // a re-read's problem passes on the next key once it has been seen
	}
	s := k.String()
	switch {
	case m.field != nil:
		return m.fieldKey(k)
	case m.list != nil:
		return m.listKey(s)
	}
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
		case m.inViewer && m.filter != "":
			m.clearFilter()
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

// fieldKey handles a key while the filter field is open: typed text goes into it, enter closes
// it and keeps the filter, esc closes it and clears the filter, ctrl+c quits, the editing keys
// edit, and any other key does nothing.
func (m *model) fieldKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		m.field = nil
	case "esc":
		m.field = nil
		m.clearFilter()
	case "ctrl+c":
		return m.quit()
	default:
		if m.field.Key(k) {
			m.setFilter()
		}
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
	case "/":
		m.field = screen.NewField(false, m.filter)
		return nil
	case "c":
		m.currentOnly = !m.currentOnly
		m.renarrowAll()
		return nil
	case "s":
		m.openSortList()
		return nil
	case "r":
		m.restart()
		return m.readCmd()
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
