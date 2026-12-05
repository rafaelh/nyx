package viewer

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// While the files are still being read, the frame is drawn in full and says so.
func TestWorking_TheFirstFrameHasTheChromeAndWorking(t *testing.T) {
	t.Parallel()
	h := opening(t)
	checkChrome(t, h)
	if got := strings.TrimSpace(h.notice()); got != working {
		t.Errorf("notice row = %q, want %q", got, working)
	}
	if got := strings.TrimRight(h.header(), " "); got != "nyx view  acme  "+testDir {
		t.Errorf("header = %q", got)
	}
	row := h.tabRow()
	if !strings.HasPrefix(row, "[Scope]") {
		t.Errorf("tab row %q does not select Scope", row)
	}
	screentest.MustHave(t, row, tabOrder[:7]...)
}

func TestWorking_QAndCtrlCQuitWhileReading(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"q", "ctrl+c"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			h := opening(t)
			if !quits(h.press(key)) {
				t.Errorf("%s does not quit while the files are being read", key)
			}
		})
	}
}

// Keys act on what is shown meanwhile: tabs switch, and the empty body ignores movement and
// enter. The notice goes once the result arrives.
func TestWorking_TabsSwitchWhileReading(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(2)}})
	h := newVT(t, results.Found{Parent: testDir, Dir: testDir}, func(string) results.Results { return res })
	read := h.m.Init()
	h.snap()
	h.press("right")
	if !strings.Contains(h.tabRow(), "[Hosts]") {
		t.Errorf("right while reading: tab row %q, want Hosts selected", h.tabRow())
	}
	h.press("left")
	if !strings.HasPrefix(h.tabRow(), "[Scope]") {
		t.Errorf("left while reading: tab row %q, want Scope selected", h.tabRow())
	}
	before := h.raw()
	for _, k := range []string{"down", "up", "pgdown", "end", "enter"} {
		if quits(h.press(k)) {
			t.Errorf("%s quit while reading", k)
		}
	}
	if h.raw() != before {
		t.Errorf("movement and enter changed the frame while reading:\n%s\nwas\n%s", h.raw(), before)
	}
	if got := strings.TrimSpace(h.notice()); got != working {
		t.Errorf("notice row = %q, want %q", got, working)
	}
	h.run(read)
	if got := strings.TrimSpace(h.notice()); got != readStamp {
		t.Errorf("notice row = %q once read, want %q", got, readStamp)
	}
	screentest.MustHave(t, h.bodyText(), "candidates.csv", hostN(2))
}

// blockedRead reads every directory at once, except alpha, which waits for release.
func blockedRead(release <-chan struct{}, byName map[string]results.Results) vtOpt {
	return reading(func(ctx context.Context, dir string) (results.Results, error) {
		name := dir[strings.LastIndex(dir, "/")+1:]
		if name == "alpha" {
			select {
			case <-release:
			case <-ctx.Done():
				return results.Results{}, ctx.Err()
			}
		}
		return byName[name], nil
	})
}

// namedScope is results whose Scope tab holds candidates.csv, a file that is not grouped, with
// one row for host.
func namedScope(host string) results.Results {
	return build(tabs{"Scope": {results.NewCSV("candidates.csv", candidateCols,
		current("hostname", host, "crt", "1", "low"))}})
}

// A read that returns after esc went back to the chooser is dropped: the viewer then open
// shows its own directory.
func TestWorking_AStaleReadIsDropped(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	byName := map[string]results.Results{"alpha": namedScope("alpha.example.com"), "bravo": namedScope("bravo.example.com")}
	h := choose(t, []string{"alpha", "bravo"}, byName, blockedRead(release, byName))
	stale := make(chan []tea.Msg, 1)
	readAlpha := h.press("enter")
	go func() { stale <- collect(readAlpha) }()
	if got := strings.TrimSpace(h.notice()); got != working {
		t.Errorf("notice row = %q while alpha is read, want %q", got, working)
	}
	h.press("esc")
	h.press("down")
	h.run(h.press("enter"))
	screentest.MustHave(t, h.header(), "bravo")
	close(release)
	for _, msg := range <-stale {
		h.send(msg)
	}
	head := h.header()
	body := h.bodyText()
	screentest.MustHave(t, head, "bravo")
	screentest.MustHave(t, body, "bravo.example.com")
	screentest.MustNotHave(t, body, "alpha.example.com")
	if got := strings.TrimSpace(h.notice()); got != readStamp {
		t.Errorf("notice row = %q, want %q", got, readStamp)
	}
}

func TestWorking_AStaleReadDoesNotLeaveTheChooser(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	byName := map[string]results.Results{"alpha": namedScope("alpha.example.com"), "bravo": namedScope("bravo.example.com")}
	h := choose(t, []string{"alpha", "bravo"}, byName, blockedRead(release, byName))
	readAlpha := h.press("enter")
	stale := make(chan []tea.Msg, 1)
	go func() { stale <- collect(readAlpha) }()
	h.press("esc")
	chooser := h.raw()
	close(release)
	for _, msg := range <-stale {
		h.send(msg)
	}
	if h.raw() != chooser {
		t.Errorf("a stale read changed the chooser:\n%s\nwas\n%s", h.raw(), chooser)
	}
	l1, _ := h.footer()
	screentest.MustHave(t, l1, "enter Open")
	screentest.MustNotHave(t, h.bodyText(), "alpha.example.com", "▾")
}

func TestWorking_AFailedReadSaysSo(t *testing.T) {
	t.Parallel()
	h := open(t, results.Results{}, reading(func(context.Context, string) (results.Results, error) {
		return results.Results{}, errors.New("boom\x1b[2J")
	}))
	if got := strings.TrimSpace(h.notice()); got != "Could not read the results: boom" {
		t.Errorf("notice row = %q", got)
	}
	checkChrome(t, h)
	h.press("right", "enter", "down", "end", "tab", "shift+tab")
	checkChrome(t, h)
}

// A Read that gives no tabs at all leaves a frame the keys can't break.
func TestWorking_ResultsWithNoTabsDrawTheChrome(t *testing.T) {
	t.Parallel()
	h := open(t, results.Results{})
	h.press("right", "left", "enter", "down", "end", "?", "esc")
	if len(h.lines()) != h.h {
		t.Errorf("the frame has %d lines, want %d", len(h.lines()), h.h)
	}
}
