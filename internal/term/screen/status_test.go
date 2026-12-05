package screen

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/palette"
)

// The view carries the model's title, sanitised, asks for focus reports, and shows the progress
// indicator only while the model asks for it.
func TestRoot_ViewCarriesTheStatus(t *testing.T) {
	t.Parallel()
	m := &fakeModel{view: "body"}
	r := NewRoot(m)
	m.setStatus(Status{Title: "nyx view · acme\x1b]0;evil\x07\n"})
	v := r.View()
	if v.WindowTitle != "nyx view · acme" {
		t.Errorf("WindowTitle = %q, want the title without its controls", v.WindowTitle)
	}
	if !v.ReportFocus {
		t.Error("the view does not ask for focus reports")
	}
	if v.ProgressBar != nil {
		t.Errorf("ProgressBar = %v with no work the user waits on", v.ProgressBar)
	}
	m.setStatus(Status{Progress: true})
	if v := r.View(); v.ProgressBar == nil || v.ProgressBar.State != tea.ProgressBarIndeterminate {
		t.Errorf("ProgressBar = %v, want an indeterminate one", v.ProgressBar)
	}
}

// A busy model is redrawn every spinEvery, with one redraw pending at a time, and the redraws stop
// once it is no longer busy. The model never sees them.
func TestRoot_ABusyModelIsRedrawnUntilItIsNot(t *testing.T) {
	t.Parallel()
	m := &fakeModel{}
	r := NewRoot(m)
	if _, cmd := r.Update("idle"); cmd != nil {
		t.Fatal("an idle model gets a command")
	}
	m.setStatus(Status{Busy: true})
	_, cmd := r.Update("start")
	if cmd == nil {
		t.Fatal("a busy model gets no redraw")
	}
	if _, again := r.Update("more"); again != nil {
		t.Error("a second redraw is pending while one is")
	}
	began := time.Now()
	msg := cmd()
	if _, ok := msg.(spinMsg); !ok {
		t.Fatalf("the redraw gave %T, want spinMsg", msg)
	}
	if time.Since(began) < spinEvery/2 {
		t.Error("the redraw came at once, not after spinEvery")
	}
	if _, next := r.Update(msg); next == nil {
		t.Error("a model still busy gets no next redraw")
	}
	m.setStatus(Status{})
	if _, next := r.Update(spinMsg{}); next != nil {
		t.Error("a model no longer busy gets another redraw")
	}
	for _, got := range m.received() {
		if _, ok := got.(spinMsg); ok {
			t.Error("the model was given a redraw")
		}
	}
	m.setStatus(Status{Busy: true})
	if r.Init() == nil {
		t.Error("a model busy from the start gets no redraw")
	}
}

// The spinner turns once every spinEvery and wraps round, and a time before 1970 has a frame too.
func TestSpinner_TurnsWithTheClock(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 1, 9, 30, 15, 0, time.UTC)
	seen := map[string]bool{}
	for i := range spinFrames {
		f := Spinner(at.Add(time.Duration(i) * spinEvery))
		if seen[f] {
			t.Errorf("frame %d, %q, repeats an earlier one", i, f)
		}
		seen[f] = true
	}
	if Spinner(at) != Spinner(at.Add(time.Duration(len(spinFrames))*spinEvery)) {
		t.Error("the spinner does not wrap round")
	}
	if Spinner(at) != Spinner(at.Add(spinEvery/2)) {
		t.Error("the spinner turns within spinEvery")
	}
	if Spinner(time.Unix(-1, 0)) == "" {
		t.Error("a time before 1970 has no frame")
	}
}

// Run saves the terminal's title before the Program starts and restores it after the Program
// has stopped, which clears the title it set.
func TestRun_TheTitleIsSavedAndRestored(t *testing.T) {
	t.Parallel()
	m := quitter()
	m.setStatus(Status{Title: "nyx test"})
	s := startRun(t, m, palette.None)
	s.waitOut("from the model")
	s.send("q")
	if err := s.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := s.out.String()
	if !strings.HasPrefix(out, pushTitle) || !strings.HasSuffix(out, popTitle) {
		t.Errorf("the output does not start by saving the title and end by restoring it:\n%q", out)
	}
	if !strings.Contains(out, "nyx test") {
		t.Errorf("the title is not set:\n%q", out)
	}
}
