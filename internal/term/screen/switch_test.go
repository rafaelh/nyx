package screen

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/palette"
)

// fakeScreen is a fakeModel that can be stopped and can hold unsaved work.
type fakeScreen struct {
	fakeModel
	stopped int
	unsaved bool
}

func (f *fakeScreen) Stop()         { f.stopped++ }
func (f *fakeScreen) Unsaved() bool { return f.unsaved }

// got is the messages f has been sent.
func (f *fakeScreen) got() []tea.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tea.Msg(nil), f.updates...)
}

func (f *fakeScreen) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = nil
}

type ownMsg struct{}

func TestSwitcher_OpensTheOtherScreenOnceAndRoutesMessages(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{view: "first"}
	second := &fakeScreen{view: "second"}
	inited, opened := 0, 0
	second.initFn = func() tea.Cmd { inited++; return nil }
	sw := NewSwitcher(first, func() (Screen, error) { opened++; return second, nil }, nil)
	size := tea.WindowSizeMsg{Width: 90, Height: 30}
	sw.Update(size)
	sw.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if v, _ := sw.View(); v != "first" || opened != 0 {
		t.Fatalf("view %q, opened %d times before a switch", v, opened)
	}

	sw.Update(SwitchMsg{})
	if v, _ := sw.View(); v != "second" || opened != 1 || inited != 1 {
		t.Fatalf("after a switch: view %q, opened %d, inited %d", v, opened, inited)
	}
	if got, want := second.got(), []tea.Msg{size, tea.FocusMsg{}}; !reflect.DeepEqual(got, want) {
		t.Errorf("the opened screen got %#v, want the window's size and focus", got)
	}
	if got := first.got(); !reflect.DeepEqual(got[len(got)-1], tea.BlurMsg{}) {
		t.Errorf("the screen left got %#v last, want a blur", got[len(got)-1])
	}

	first.reset()
	second.reset()
	sw.Update(tea.KeyPressMsg{Code: 'b', Text: "b"})
	sw.Update(ownMsg{})
	if got := first.got(); !reflect.DeepEqual(got, []tea.Msg{ownMsg{}}) {
		t.Errorf("the hidden screen got %#v, want only the message neither input nor focus", got)
	}
	if got := second.got(); len(got) != 2 {
		t.Errorf("the screen shown got %#v, want the key and the message", got)
	}

	sw.Update(SwitchMsg{})
	if v, _ := sw.View(); v != "first" || opened != 1 || inited != 1 {
		t.Errorf("switching back: view %q, opened %d, inited %d", v, opened, inited)
	}
	sw.Stop()
	if first.stopped != 1 || second.stopped != 1 {
		t.Errorf("stopped %d and %d times, want each once", first.stopped, second.stopped)
	}
}

func TestSwitcher_AScreenThatCannotOpenIsReportedToTheOneShown(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{view: "first"}
	bad := errors.New("no results")
	sw := NewSwitcher(first, func() (Screen, error) { return nil, bad }, nil)
	sw.Update(SwitchMsg{})
	if v, _ := sw.View(); v != "first" {
		t.Fatalf("view %q", v)
	}
	if got := first.got(); !reflect.DeepEqual(got, []tea.Msg{SwitchFailedMsg{Err: bad}}) {
		t.Errorf("got %#v", got)
	}
	sw.Stop() // the screen never opened is not stopped
}

func TestSwitcher_QuitShowsAHiddenScreenWithUnsavedWork(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{view: "first"}
	second := &fakeScreen{view: "second"}
	sw := NewSwitcher(first, func() (Screen, error) { return second, nil }, nil)
	if cmd := sw.Update(QuitMsg{}); !isQuit(cmd) {
		t.Fatal("QuitMsg with the other screen unopened did not quit")
	}
	sw.Update(SwitchMsg{})
	sw.Update(SwitchMsg{})
	first.unsaved = false
	second.unsaved = true
	second.reset()
	if cmd := sw.Update(QuitMsg{}); isQuit(cmd) {
		t.Fatal("quit with unsaved work on the hidden screen")
	}
	if v, _ := sw.View(); v != "second" {
		t.Errorf("view %q, want the screen with unsaved work", v)
	}
	if got := second.got(); !reflect.DeepEqual(got[len(got)-1], QuitMsg{}) {
		t.Errorf("the screen with unsaved work got %#v last, want the QuitMsg", got[len(got)-1])
	}
	second.unsaved = false
	if cmd := sw.Update(QuitMsg{}); !isQuit(cmd) {
		t.Error("QuitMsg with nothing unsaved did not quit")
	}
}

// lineText is l's text without its styles.
func lineText(l Line) string {
	var b strings.Builder
	for _, sp := range l {
		b.WriteString(sp.Text)
	}
	return b.String()
}

func TestWithButton_PutsTheButtonAtTheRightAfterTheEndText(t *testing.T) {
	t.Parallel()
	button := SwitchButton(palette.None, "V", "View")
	l, at := WithButton(Line{Plain("tabs")}, Plain("3/9"), button, 30)
	if got, want := lineText(l), "tabs               3/9  V View"; got != want {
		t.Errorf("row %q, want %q", got, want)
	}
	if at != 30-len("V View") {
		t.Errorf("button at %d", at)
	}
	if l, at := WithButton(Line{Plain("a long row of tabs")}, Plain("3/9"), button, 24); at != -1 || lineText(l) != "a long row of tabs   3/9" {
		t.Errorf("a narrow row is %q with the button at %d, want the end text alone and -1", lineText(l), at)
	}
}
