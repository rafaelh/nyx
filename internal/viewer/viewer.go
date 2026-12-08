// Package viewer is the full-screen Results Viewer of nyx view: a Bubble Tea model that shows a
// results directory's output files as themed tabs of aligned, coloured tables, with a chooser
// when several results directories were found. It gets its reading through Options.Read and
// Options.Stamp and does no other I/O.
package viewer

import (
	"context"
	"io"
	"path/filepath"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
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

	// Read reads a results directory; nil means a results.Reader's Read, which parses again only
	// the files that have changed.
	Read func(ctx context.Context, dir string) (results.Results, error)

	// Stamp sums up what Read would read in a results directory, and changes when that does
	// (results.Stamp). While the terminal has focus, the viewer asks for it every WatchEvery and
	// reads the files again when it has changed. nil turns watching off.
	Stamp func(ctx context.Context, dir string) (string, error)
	// WatchEvery is how often Stamp is asked; zero means defaultWatchEvery.
	WatchEvery time.Duration

	// Now is the local time, shown as when the files were last read; nil means time.Now.
	Now func() time.Time

	// Save writes one note to the results directory's notes.md and returns the file as parsed
	// after the write; nil means notes.Save.
	Save func(ctx context.Context, r notes.Request) (notes.File, error)

	// Switch is whether the viewer runs beside nyx setup under a screen.Switcher: S, or the
	// button at the right of the tab row, shows setup, and quitting asks it about unsaved changes.
	Switch bool
}

// Run shows f until the user quits or ctx ends.
func Run(ctx context.Context, f results.Found, o Options) error {
	m := New(ctx, f, o)
	defer m.Stop()
	return screen.Run(ctx, m, screen.Options{
		In: o.In, Out: o.Out, Env: o.Env, Depth: o.Depth,
		Width: o.Width, Height: o.Height, OnProgram: o.OnProgram,
	})
}

// The smallest window the viewer draws in.
const (
	minWidth  = 80
	minHeight = 16
)

// readDone is a read's result. gen says which open it was for, stamp is the directory's stamp
// from just before the read, and saves how many notes had been saved when it started.
type readDone struct {
	gen   int
	res   results.Results
	err   error
	stamp string
	saves int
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
	// said is what the last action did, such as a copy. It passes on the next key press or mouse
	// event, movement included.
	said string
	// refused is what the last action was refused for, such as writing over an entry of unknown
	// kind. It passes like said, but shows over Working…: it answers the key or click just made.
	refused string

	// Watching: the stamp before the last read that came back, whether a watchTick or a stamp
	// is on its way, and whether the terminal has lost focus.
	stamp    string
	watching bool
	blurred  bool

	// What narrows the rows shown, for every tab: the filter in force (sanitised), current-only,
	// and each file's sort by fold name.
	filter      string
	currentOnly bool
	sorts       map[string]sortBy

	field *screen.Field // the filter field, while it is open
	list  *sortList     // the sort list, while it is open
	pick  *notePick     // the list of values a note can start on, while it is open
	bar   *noteBar      // the note sidebar, while it is open

	keyList bool
	keyTop  int

	// noteIdx is the notes shown on the lines that offer their values (setNotes), and saves how
	// many saves have set them, so that a read begun before a save doesn't undo it.
	noteIdx noteIndex
	saves   int
	// The model's own copy of what the Notes tab is built from (D7): the notes file and the
	// problem reading it, as last read or saved; the last read's results, for the files the
	// notes are found in, whose Shown also holds each saved note's key; and the keys saved since
	// the last read that began after the latest save, which a read begun before them doesn't hold.
	notesFile    notes.File
	notesProblem error
	res          results.Results
	savedKeys    map[notes.Key]bool
}

func newModel(ctx context.Context, f results.Found, o Options) *model {
	m := &model{ctx: ctx, o: o, read: o.Read, width: o.Width, height: o.Height, parent: f.Parent, choices: f.Choices}
	if m.read == nil {
		m.read = new(results.Reader).Read
	}
	for _, c := range f.Choices {
		m.names = append(m.names, sanitize.Line(c))
	}
	if f.Dir != "" {
		m.begin(f.Dir)
	}
	return m
}

// New is the viewer's screen on f, for screen.Run or a screen.Switcher. Stop it when the Program
// ends.
func New(ctx context.Context, f results.Found, o Options) screen.Screen { return newModel(ctx, f, o) }

// Stop implements screen.Screen.
func (m *model) Stop() { m.stop() }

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
	m.readAt, m.notice, m.said, m.refused, m.stamp, m.tab = time.Time{}, "", "", "", "", 0
	m.filter, m.currentOnly, m.sorts, m.field, m.list, m.pick, m.bar = "", false, map[string]sortBy{}, nil, nil, nil, nil
	m.tabs = m.tabs[:0]
	m.res, m.notesFile, m.notesProblem, m.savedKeys = results.Results{}, notes.File{}, nil, nil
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
	m.inViewer, m.reading, m.tabs, m.notice, m.said, m.refused, m.pick, m.bar = false, false, nil, "", "", "", nil, nil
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

// readCmd reads the open directory. Its result carries the open's generation, and the stamp
// from before the read when watching.
func (m *model) readCmd() tea.Cmd {
	gen, ctx, dir, read, stamp, saves := m.gen, m.readCtx, m.dir, m.read, m.o.Stamp, m.saves
	return func() tea.Msg {
		d := readDone{gen: gen, saves: saves}
		if stamp != nil {
			d.stamp = stampOf(stamp(ctx, dir))
		}
		d.res, d.err = read(ctx, dir)
		return d
	}
}

// Init starts the read when a results directory was found, and the watching.
func (m *model) Init() tea.Cmd {
	var read tea.Cmd
	if m.inViewer {
		read = m.readCmd()
	}
	return tea.Batch(read, m.nextWatch())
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
		switch {
		case m.field != nil:
			m.field.Insert(sanitize.Line(msg.Content))
			m.setFilter()
		case m.bar != nil:
			m.barPaste(msg.Content)
		}
	case noteSaved:
		return m.onNoteSaved(msg)
	case readDone:
		m.onRead(msg)
	case watchTick:
		return m.onWatchTick()
	case watched:
		return m.onWatched(msg)
	case tea.FocusMsg:
		return m.onFocus()
	case tea.BlurMsg:
		m.blurred = true
	case screen.SwitchFailedMsg:
		m.notice = "Can't open nyx setup: " + sanitize.Line(msg.Err.Error())
	}
	return nil
}

// room is the body's height.
func (m *model) room() int { return max(m.height-screen.ChromeLines, 1) }

// fit lays the open tab out again for the window's size, and keeps the key list's scroll in range.
func (m *model) fit() {
	m.keyTop = screen.Scroll(m.keyTop, -1, keyListLen, m.room())
	if m.inViewer {
		m.cur()
		if m.list != nil {
			m.scrollSortList()
		}
		if m.pick != nil {
			m.scrollPick()
		}
	} else {
		m.scrollChooser()
	}
}

// onRead shows a read's result, unless it is for an open that was left or a read since started.
// Each tab keeps, from the one of the same name, its folds, and its selection and scroll once it
// is shown, and the sorts it worked out when its sections are the same. The tab in view stays in
// view, or its neighbour when it has gone. A read that failed leaves the tabs as they were.
func (m *model) onRead(msg readDone) {
	if msg.gen != m.gen {
		return
	}
	m.reading, m.stamp = false, msg.stamp
	if msg.err != nil {
		m.notice = "Could not read the results: " + sanitize.Line(msg.err.Error())
		return
	}
	m.notice, m.readAt, m.list, m.pick = "", m.now(), nil, nil
	old := map[string]*tabView{}
	for _, t := range m.tabs {
		old[t.name] = t
	}
	n := m.narrowing()
	// The indexes of related records are made once a read; each tab's row details ask them in
	// this order.
	ts := results.TechnologiesOf(msg.res.Tabs)
	found, techs := results.FindingsOf(msg.res.Tabs), technologiesRelated(ts)
	// The old tabs are replaced below, so need no setNotes. A read begun before a save may hold
	// the notes from before it, so the saved notes stay until the next read; the stamp from before
	// that read makes watching read again. The keys the saved notes were written from stay shown
	// until then too.
	m.res = msg.res
	if msg.saves == m.saves {
		m.noteIdx.set(msg.res.Notes)
		m.notesFile, m.notesProblem = msg.res.Notes, msg.res.NotesProblem
		m.savedKeys = nil
	} else {
		m.addShown(m.savedKeys)
	}
	// The notice tells of the notes shown, which are the save's rather than this read's when a
	// save came after the read began.
	if m.notesProblem != nil {
		m.notice = sanitize.Line(m.notesProblem.Error())
	}
	all := slices.Clone(msg.res.Tabs)
	if nt, ok := results.NotesTab(m.notesResults(), m.now().Location()); ok {
		all = append(all, nt)
	}
	tabs := make([]*tabView, 0, len(all))
	for _, t := range all {
		o := old[t.Name]
		var same *tabView
		if o != nil && t.Version != 0 && o.version == t.Version {
			same = o
		}
		env := tabEnv{notes: &m.noteIdx}
		if t.Name != results.NotesTabName {
			env.findings = findingIndex{all: found, hosts: t.Name == schema.TabHosts}
			env.related, env.techs = []relatedOf{env.findings.related, techs}, ts
		}
		tv := tabViewOf(t, true, n, same, env)
		if o != nil {
			tv.carry(o)
		}
		tabs = append(tabs, tv)
	}
	// The tab in view stays in view by its name: Other can come or go before Notes, and Notes
	// can go. When it has gone, the tab before it is shown, or the one before that.
	m.tab = keptTab(tabs, m.tabs, m.tab)
	m.tabs = tabs
	m.cur()
}

// keptTab is the place in tabs of the tab that was in view at place at of the old tabs: the one
// of the same name, or else the nearest one before it that is still there, or the first.
func keptTab(tabs, old []*tabView, at int) int {
	for i := min(at, len(old)-1); i >= 0; i-- {
		if j := slices.IndexFunc(tabs, func(t *tabView) bool { return t.name == old[i].name }); j >= 0 {
			return j
		}
	}
	return 0
}

// cur is the selected tab, laid out for the window.
func (m *model) cur() *tabView {
	if len(m.tabs) == 0 {
		return nil
	}
	t := m.laidOut(m.tabs[m.tab])
	t.scroll(m.room())
	return t
}

// laidOut lays t out for the window, as it is when shown: arranged again, laid out for the body's
// width, and holding the selection of the tab it replaced.
func (m *model) laidOut(t *tabView) *tabView {
	if t.stale {
		t.stale = false
		t.reflow()
	}
	if t.width != m.bodyWidth() || t.renote {
		t.rebuild(m.bodyWidth())
	}
	if t.carried != nil && t.width != 0 {
		t.takeCarried()
	}
	return t
}

// quit ends the viewer. Beside nyx setup it asks the Switcher to, which first shows setup when it
// has unsaved changes; the Switcher's Stop then stops the viewer.
func (m *model) quit() tea.Cmd {
	if m.o.Switch {
		return screen.Quit
	}
	m.stop()
	return tea.Quit
}

// Scrub removes nothing: the viewer holds no secret.
func (m *model) Scrub(s string) string { return s }

// Status is the window title, which names the results directory, and busy while a read is under
// way, for Working…'s spinner. A read is too quick, and comes too often while watching, to show
// the terminal's progress indicator.
func (m *model) Status() screen.Status {
	name, _ := m.title()
	return screen.Status{Title: "nyx view · " + name, Busy: m.reading, Motion: m.said != ""}
}

// title is the results directory's name and path as drawn, for the open one or else the
// chooser's.
func (m *model) title() (name, path string) {
	dir := m.parent
	if m.inViewer {
		dir = m.dir
	}
	return sanitize.Line(filepath.Base(dir)), sanitize.Line(dir)
}
