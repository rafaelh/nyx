package viewer

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// wtStamps is a directory's stamp, which a test changes.
type wtStamps struct {
	mu    sync.Mutex
	stamp string
	err   error
}

func (s *wtStamps) set(stamp string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stamp, s.err = stamp, err
}

func (s *wtStamps) get(context.Context, string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stamp, s.err
}

// stamping makes stamps the viewer's Stamp, asked for every millisecond.
func stamping(s *wtStamps) vtOpt {
	return func(c *vtConfig) { c.o.Stamp, c.o.WatchEvery = s.get, time.Millisecond }
}

// wtOpen opens testDir watching, its first read giving first at stamp "1".
func wtOpen(t *testing.T, first results.Results) (*vt, *rrSource, *wtStamps) {
	t.Helper()
	st := &wtStamps{stamp: "1"}
	h, src := rrOpen(t, first, stamping(st))
	return h, src, st
}

// deliver runs each command, sends the messages they give, and returns the commands those give.
func (h *vt) deliver(cmds ...tea.Cmd) []tea.Cmd {
	var next []tea.Cmd
	for _, c := range cmds {
		for _, msg := range collect(c) {
			if cmd := h.send(msg); cmd != nil {
				next = append(next, cmd)
			}
		}
	}
	return next
}

// tick sends a watchTick and delivers what it starts, a stamp and any read, and returns the
// commands left, the next tick's.
func (h *vt) tick() []tea.Cmd {
	h.t.Helper()
	return h.deliver(h.deliver(h.send(watchTick{}))...)
}

// A stamp that has changed since the last read reads the files again, and one that has not
// reads nothing.
func TestWatch_AChangeReadsTheFilesAgain(t *testing.T) {
	t.Parallel()
	h, src, st := wtOpen(t, build(tabs{"Scope": {candidates(hostN(1))}}))
	h.tick()
	if got := len(h.readDirs()); got != 1 {
		t.Fatalf("an unchanged stamp read the files: %d reads", got)
	}
	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2))}}), nil)
	st.set("2", nil)
	h.tick()
	if got := len(h.readDirs()); got != 2 {
		t.Fatalf("a changed stamp made %d reads in all, want 2", got)
	}
	screentest.MustHave(t, h.bodyText(), hostN(2))
	h.tick()
	if got := len(h.readDirs()); got != 2 {
		t.Errorf("the stamp of the last read read the files again: %d reads", got)
	}
}

// Watching stops while the terminal has lost focus, and looks at once when it has it again.
func TestWatch_StopsWithoutFocus(t *testing.T) {
	t.Parallel()
	h, src, st := wtOpen(t, build(tabs{"Scope": {candidates(hostN(1))}}))
	h.send(tea.BlurMsg{})
	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2))}}), nil)
	st.set("2", nil)
	if cmd := h.send(watchTick{}); cmd != nil {
		t.Fatal("a tick without focus goes on watching")
	}
	if got := len(h.readDirs()); got != 1 {
		t.Fatalf("a tick without focus read the files: %d reads", got)
	}
	h.deliver(h.deliver(h.send(tea.FocusMsg{}))...)
	if got := len(h.readDirs()); got != 2 {
		t.Fatalf("regaining focus made %d reads in all, want 2", got)
	}
	screentest.MustHave(t, h.bodyText(), hostN(2))
	if cmd := h.send(tea.FocusMsg{}); cmd != nil {
		t.Error("focus while watching starts a second watch")
	}
}

// A change found while the sort list is open waits, since a read closes the list.
func TestWatch_WaitsForTheSortList(t *testing.T) {
	t.Parallel()
	h, _, st := wtOpen(t, build(tabs{"Scope": {candidates(hostN(1))}}))
	h.press("down", "s")
	if h.m.mode() != modeSort {
		t.Fatal("s did not open the sort list")
	}
	st.set("2", nil)
	h.tick()
	if got := len(h.readDirs()); got != 1 || h.m.mode() != modeSort {
		t.Errorf("with the sort list open: %d reads, mode %d; want 1 and the sort list", got, h.m.mode())
	}
	h.press("esc")
	h.tick()
	if got := len(h.readDirs()); got != 2 {
		t.Errorf("once the sort list closed: %d reads, want 2", got)
	}
}

// A directory that cannot be stamped is read once, to show why, and not again until that
// changes.
func TestWatch_AStampThatFailsReadsOnce(t *testing.T) {
	t.Parallel()
	h, src, st := wtOpen(t, build(tabs{"Scope": {candidates(hostN(1))}}))
	st.set("", errors.New("gone"))
	src.set(results.Results{}, errors.New("no such directory"))
	h.tick()
	screentest.MustHave(t, h.notice(), "no such directory")
	h.tick()
	if got := len(h.readDirs()); got != 2 {
		t.Errorf("a stamp that keeps failing made %d reads in all, want 2", got)
	}
}

// The chooser watches nothing; a directory opened from it is watched until it is left, and
// again when one is opened.
func TestWatch_OnlyWhileADirectoryIsOpen(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {candidates(hostN(1))}})
	h := newVT(t, results.Found{Parent: testParent, Choices: []string{"a"}},
		func(string) results.Results { return res }, stamping(&wtStamps{stamp: "1"}))
	if msgs := collect(h.m.Init()); len(msgs) != 0 {
		t.Fatalf("the chooser starts %v", msgs)
	}
	ticks := func(cmd tea.Cmd) int {
		n := 0
		for _, msg := range collect(cmd) {
			if _, ok := msg.(watchTick); ok {
				n++
			}
			h.send(msg)
		}
		return n
	}
	if got := ticks(h.press("enter")); got != 1 {
		t.Fatalf("opening a directory started %d watches, want 1", got)
	}
	h.press("esc")
	if cmd := h.send(watchTick{}); cmd != nil {
		t.Error("the chooser goes on watching once the directory is left")
	}
	if got := ticks(h.press("enter")); got != 1 {
		t.Errorf("opening a directory again started %d watches, want 1", got)
	}
}

// Without a Stamp nothing is watched.
func TestWatch_OffWithoutAStamp(t *testing.T) {
	t.Parallel()
	h := opening(t)
	if cmd := h.m.nextWatch(); cmd != nil {
		t.Error("a viewer without a Stamp watches")
	}
	if cmd := h.send(tea.FocusMsg{}); cmd != nil {
		t.Error("focus starts watching without a Stamp")
	}
}

// The window title names the results directory, and the viewer is busy while it reads.
func TestStatus_TitleAndBusy(t *testing.T) {
	t.Parallel()
	h := opening(t)
	st := h.m.Status()
	if st.Title != "nyx view · acme" || !st.Busy || st.Progress {
		t.Errorf("Status while reading = %+v, want the title, busy and no progress", st)
	}
	h.send(readDone{gen: h.m.gen})
	if st := h.m.Status(); st.Busy {
		t.Errorf("Status once read = %+v, want not busy", st)
	}
}
