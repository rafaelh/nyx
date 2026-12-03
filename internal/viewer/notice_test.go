package viewer

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/results"
)

// ntcClock is an Options.Now the test can move.
type ntcClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *ntcClock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *ntcClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// ntcAt makes c the viewer's clock.
func ntcAt(c *ntcClock) vtOpt { return func(o *vtConfig) { o.o.Now = c.get } }

// ntcReread presses r and returns the read it starts, which stays under way until the test
// runs it.
func ntcReread(t *testing.T, h *vt) func() {
	t.Helper()
	cmd := h.press("r")
	if cmd == nil {
		t.Fatal("r started no read")
	}
	return func() { h.run(cmd) }
}

func ntcNotice(h *vt) string { return strings.TrimSpace(h.notice()) }

// The notice row's precedence: the open field, followed by Working… while a read is under way;
// otherwise Working…; otherwise the standing state, whose read time is the one Options.Now
// gave when the read was applied.
func TestNotice_Precedence(t *testing.T) {
	t.Parallel()
	clock := &ntcClock{now: readAt}
	h := open(t, build(tabs{"Scope": {fltHosts("one.example.com", "two.example.com")}}), ntcAt(clock))
	if got := ntcNotice(h); got != readStamp {
		t.Errorf("standing notice = %q, want %q", got, readStamp)
	}
	if n := h.notice(); colOf(n, readStamp) < h.w/2 {
		t.Errorf("the read time is not at the right of the notice row %q", n)
	}
	clock.set(time.Date(2026, 11, 1, 10, 45, 0, 0, time.UTC))
	h.press("down", "up")
	if got := ntcNotice(h); got != readStamp {
		t.Errorf("after keys with the clock moved on, the notice = %q, want the read's time %q", got, readStamp)
	}

	h.press("/")
	h.typeText("ab")
	if got := ntcNotice(h); got != "/ab" {
		t.Errorf("with the field open the notice = %q, want /ab", got)
	}
	h.press("esc")

	land := ntcReread(t, h)
	if got := ntcNotice(h); got != working {
		t.Errorf("during a re-read the notice = %q, want %q", got, working)
	}
	h.press("/")
	if got := ntcNotice(h); got != "/  "+working {
		t.Errorf("with the field open during a re-read the notice = %q, want %q", got, "/  "+working)
	}
	h.typeText("x")
	if got := ntcNotice(h); got != "/x  "+working {
		t.Errorf("with the field open during a re-read the notice = %q, want %q", got, "/x  "+working)
	}
	h.press("enter")
	if got := ntcNotice(h); got != working {
		t.Errorf("once the field closes during a re-read the notice = %q, want %q", got, working)
	}
	h.press("c")
	if got := ntcNotice(h); got != working {
		t.Errorf("with current-only on during a re-read the notice = %q, want %q", got, working)
	}
	land()
	if got := ntcNotice(h); !strings.HasPrefix(got, "current rows only") || !strings.HasSuffix(got, "read 10:45:00") {
		t.Errorf("once the re-read lands the notice = %q, want current rows only and read 10:45:00", got)
	}
}

// A failed first read's problem stays after key presses, gives way to Working… while a read
// is under way, and goes once a read succeeds.
func TestNotice_AFailedFirstReadStaysUntilAReadSucceeds(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	fail.Store(true)
	res := build(tabs{"Scope": {fltHosts("one.example.com")}})
	h := open(t, results.Results{}, reading(func(context.Context, string) (results.Results, error) {
		if fail.Load() {
			return results.Results{}, errors.New("boom")
		}
		return res, nil
	}))
	const problem = "Could not read the results: boom"
	if got := ntcNotice(h); got != problem {
		t.Fatalf("notice = %q, want %q", got, problem)
	}
	h.press("down", "right", "left", "c", "c")
	if got := ntcNotice(h); got != problem {
		t.Errorf("after key presses the notice = %q, want the problem to stay", got)
	}
	fail.Store(false)
	land := ntcReread(t, h)
	if got := ntcNotice(h); got != working {
		t.Errorf("during a read after the failure the notice = %q, want %q", got, working)
	}
	h.press("/")
	if got := ntcNotice(h); got != "/  "+working {
		t.Errorf("with the field open during the read the notice = %q, want %q", got, "/  "+working)
	}
	h.press("esc")
	land()
	if got := ntcNotice(h); got != readStamp {
		t.Errorf("once a read succeeds the notice = %q, want %q", got, readStamp)
	}
}

// While a re-read is under way q and ctrl+c quit.
func TestNotice_QAndCtrlCQuitDuringARead(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"q", "ctrl+c"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			h := open(t, build(tabs{"Scope": {fltHosts("one.example.com")}}))
			ntcReread(t, h)
			if !quits(h.press(key)) {
				t.Errorf("%s during a re-read did not quit", key)
			}
		})
	}
}

// While a re-read is under way the other keys act on the tabs shown.
func TestNotice_KeysActOnTheShownTabsDuringARead(t *testing.T) {
	t.Parallel()
	cols := dated("type", "value", "sources", "evidence_count", "confidence")
	res := build(tabs{
		"Scope": {csvFile("candidates.csv", cols,
			current("hostname", "one.example.com", "crt", "1", "low"),
			current("hostname", "two.example.com", "crt", "1", "low"),
			curOld("hostname", "old.example.com", "crt", "1", "low"))},
		"Hosts": {txtFile("subdomains.txt", "a.example.net")},
	})
	h := open(t, res)
	ntcReread(t, h)
	h.press("right")
	if !strings.Contains(h.tabRow(), "[Hosts]") {
		t.Errorf("right during a re-read: tab row %q, want Hosts selected", h.tabRow())
	}
	h.press("left", "down")
	if _, l := h.selected(); !strings.Contains(l, "one.example.com") {
		t.Errorf("down during a re-read selected %q, want the first row", l)
	}
	h.press("enter")
	mustHave(t, fltBody(h), "first_seen:")
	h.press("up", "enter")
	mustHave(t, fltBody(h), "▸ candidates.csv")
	h.press("enter", "c")
	fltShows(t, h, "c during a re-read", []string{"one.example.com"}, []string{"old.example.com"})
	nrwFilter(h, "two")
	fltShows(t, h, "a filter during a re-read", []string{"two.example.com"}, []string{"one.example.com", "old.example.com"})
	if got := ntcNotice(h); got != working {
		t.Errorf("notice = %q, want %q throughout the re-read", got, working)
	}
}

// A re-read that fails while the filter field is open keeps its problem until the field has
// closed and it has been shown: keys typed into the field do not clear it, the key after does.
func TestNotice_AProblemHiddenByTheFieldShowsOnceItCloses(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	res := build(tabs{"Scope": {fltHosts("one.example.com")}})
	h := open(t, results.Results{}, reading(func(context.Context, string) (results.Results, error) {
		if fail.Load() {
			return results.Results{}, errors.New("boom")
		}
		return res, nil
	}))
	const problem = "Could not read the results: boom"
	fail.Store(true)
	land := ntcReread(t, h)
	h.press("/")
	land()
	h.typeText("on")
	if got := ntcNotice(h); got != "/on" {
		t.Errorf("with the field open the notice = %q, want /on", got)
	}
	h.press("enter")
	if got := ntcNotice(h); got != problem {
		t.Errorf("once the field closes the notice = %q, want %q", got, problem)
	}
	h.press("down")
	if got := ntcNotice(h); got == problem {
		t.Errorf("after the next key the problem %q is still shown", got)
	}
}
