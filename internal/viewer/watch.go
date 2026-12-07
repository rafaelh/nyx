package viewer

import (
	"cmp"
	"time"

	tea "charm.land/bubbletea/v2"
)

// defaultWatchEvery is how often the open directory's stamp is asked for when Options.WatchEvery
// is zero.
const defaultWatchEvery = 2 * time.Second

// watchTick is the time to ask for the open directory's stamp again.
type watchTick struct{}

// watched is the open directory's stamp. gen says which open it was for.
type watched struct {
	gen   int
	stamp string
}

// stampOf is a stamp, or a stamp that stands for err, so that a directory that cannot be
// stamped is read again, to show why, when it first cannot be, and again when it can.
func stampOf(stamp string, err error) string {
	if err != nil {
		return "!" + err.Error()
	}
	return stamp
}

// nextWatch is the next watchTick, or nil, which ends the watching, when there is no Stamp, the
// terminal has lost focus or no directory is open. One watchTick or stamp is on its way at a time.
func (m *model) nextWatch() tea.Cmd {
	if m.o.Stamp == nil || m.blurred || !m.inViewer {
		m.watching = false
		return nil
	}
	m.watching = true
	return tea.Tick(cmp.Or(m.o.WatchEvery, defaultWatchEvery), func(time.Time) tea.Msg { return watchTick{} })
}

// canReread reports whether a change found by watching may read the files again: a directory is
// open and none of its reads is under way. The sort list and the note list close when the files
// are read, so they are not read under them.
func (m *model) canReread() bool { return m.inViewer && !m.reading && m.list == nil && m.pick == nil }

// onWatchTick asks for the open directory's stamp, or waits for the next tick while a read
// could not start. The stamp is asked under the open's read context, so that leaving the
// directory or quitting cancels it.
func (m *model) onWatchTick() tea.Cmd {
	if m.blurred || !m.canReread() {
		return m.nextWatch()
	}
	gen, ctx, dir, stamp := m.gen, m.readCtx, m.dir, m.o.Stamp
	return func() tea.Msg {
		return watched{gen: gen, stamp: stampOf(stamp(ctx, dir))}
	}
}

// onWatched reads the files again when the directory's stamp is not the one from before the last
// read, and goes on watching.
func (m *model) onWatched(w watched) tea.Cmd {
	if w.gen == m.gen && m.canReread() && w.stamp != m.stamp {
		m.restart()
		return tea.Batch(m.readCmd(), m.nextWatch())
	}
	return m.nextWatch()
}

// onFocus starts watching again when it stopped while the terminal had lost focus, and looks at
// once for what changed meanwhile.
func (m *model) onFocus() tea.Cmd {
	m.blurred = false
	return m.resumeWatch()
}

// resumeWatch starts watching again when it has stopped, looking at once for a change, or
// waiting for the next tick while a read is under way.
func (m *model) resumeWatch() tea.Cmd {
	if m.o.Stamp == nil || m.watching {
		return nil
	}
	m.watching = true
	return m.onWatchTick()
}
