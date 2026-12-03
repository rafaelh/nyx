package viewer

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

var abc = []string{"alpha", "bravo", "charlie"}

func byNameOf(names ...string) map[string]results.Results {
	out := map[string]results.Results{}
	for _, n := range names {
		out[n] = namedScope(n + ".example.com")
	}
	return out
}

const chooserFooter = "↑/↓ Move  enter Open  ? Keys  q/esc Quit"

func TestChooser_ListsTheNamesInOrderWithOneSelected(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	checkChooser(t, h)
	at := -1
	for _, n := range abc {
		i := h.find(n)
		if i <= at {
			t.Errorf("%s is missing or out of order:\n%s", n, strings.Join(h.body(), "\n"))
		}
		at = i
	}
	if _, l := h.selected(); !strings.Contains(l, "alpha") {
		t.Errorf("selected %q, want alpha", l)
	}
	h.press("down")
	if _, l := h.selected(); !strings.Contains(l, "bravo") {
		t.Errorf("after down selected %q, want bravo", l)
	}
	h.press("up")
	if _, l := h.selected(); !strings.Contains(l, "alpha") {
		t.Errorf("after up selected %q, want alpha", l)
	}
	if n := len(h.readDirs()); n != 0 {
		t.Errorf("the chooser read %d directories before one was opened", n)
	}
}

// checkChooser checks the chooser's frame: the viewer's header for the given directory, a
// blank tab row, a rule and the chooser's footer.
func checkChooser(t *testing.T, h *vt) {
	t.Helper()
	if len(h.lines()) != h.h {
		t.Errorf("the chooser has %d lines, want %d", len(h.lines()), h.h)
	}
	if got, want := strings.TrimRight(h.header(), " "), "nyx view  results  "+testParent; got != want {
		t.Errorf("header = %q, want %q", got, want)
	}
	if got := strings.TrimSpace(h.tabRow()); got != "" {
		t.Errorf("tab row = %q, want blank", got)
	}
	if got := h.rule(); !strings.HasPrefix(got, "───") {
		t.Errorf("rule = %q", got)
	}
	if l1, _ := h.footer(); strings.TrimRight(l1, " ") != chooserFooter {
		t.Errorf("footer = %q, want %q", l1, chooserFooter)
	}
}

func TestChooser_Scrolls(t *testing.T) {
	t.Parallel()
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("dir%02d", i))
	}
	h := choose(t, names, byNameOf(names...))
	body := strings.Join(h.body(), "\n")
	mustHave(t, body, "dir00")
	mustNotHave(t, body, "dir19")
	h.repeat("down", 19)
	body = strings.Join(h.body(), "\n")
	if _, l := h.selected(); !strings.Contains(l, "dir19") {
		t.Errorf("after 19 downs selected %q, want dir19", l)
	}
	mustNotHave(t, body, "dir00")
	checkChooser(t, h)
}

// enter opens the selected directory, and esc returns with it still selected.
func TestChooser_EnterOpensAndEscReturns(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	h.press("down")
	h.run(h.press("enter"))
	if got, want := h.readDirs(), []string{filepath.Join(testParent, "bravo")}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
	if got, want := strings.TrimRight(h.header(), " "), "nyx view  bravo  "+filepath.Join(testParent, "bravo"); got != want {
		t.Errorf("header = %q, want %q", got, want)
	}
	mustHave(t, strings.Join(h.body(), "\n"), "bravo.example.com")
	l1, _ := h.footer()
	if !strings.HasPrefix(l1, "↑/↓ Move  ←/→ Switch tab  ? Keys") || !strings.HasSuffix(strings.TrimRight(l1, " "), "esc Back") {
		t.Errorf("footer line 1 = %q, want esc Back in a viewer opened from the chooser", l1)
	}
	mustNotHave(t, l1, "q Quit")
	if quits(h.press("esc")) {
		t.Fatal("esc in a viewer opened from the chooser quit")
	}
	checkChooser(t, h)
	if _, l := h.selected(); !strings.Contains(l, "bravo") {
		t.Errorf("back in the chooser selected %q, want bravo", l)
	}
}

// Each open reads again and starts fresh.
func TestChooser_EachOpenStartsFresh(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	h.run(h.press("enter"))
	h.press("enter") // fold
	mustHave(t, strings.Join(h.body(), "\n"), "▸ candidates.csv")
	h.press("esc")
	h.run(h.press("enter"))
	if got := len(h.readDirs()); got != 2 {
		t.Errorf("two opens read %d times, want 2", got)
	}
	mustHave(t, strings.Join(h.body(), "\n"), "▾ candidates.csv", "alpha.example.com")
	if _, l := h.selected(); !strings.Contains(l, "▾ candidates.csv") {
		t.Errorf("selected %q, want the first heading", l)
	}
}

func TestChooser_QEscAndCtrlCQuit(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"q", "esc", "ctrl+c"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			h := choose(t, abc, byNameOf(abc...))
			h.press("down")
			if !quits(h.press(key)) {
				t.Errorf("%s does not quit the chooser", key)
			}
		})
	}
	h := choose(t, abc, byNameOf(abc...))
	for _, k := range []string{"down", "up"} {
		if quits(h.press(k)) {
			t.Errorf("%s quit the chooser", k)
		}
	}
	if len(h.body()) == 0 {
		t.Error("no frame")
	}
}

// In the chooser, ? opens the key list and esc closes it before it quits.
func TestChooser_KeyList(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	chooser := h.raw()
	h.press("?")
	l1, l2 := h.footer()
	if got := strings.TrimSpace(l1 + " " + l2); got != "↑/↓ Scroll  ?/esc Close" {
		t.Errorf("the key list's footer is %q / %q", l1, l2)
	}
	mustNotHave(t, strings.Join(h.body(), "\n"), "charlie")
	if quits(h.press("esc")) {
		t.Fatal("esc in the chooser's key list quit")
	}
	if h.raw() != chooser {
		t.Errorf("after esc the frame is\n%s\nwant the chooser\n%s", h.raw(), chooser)
	}
	h.press("?")
	h.press("?")
	if h.raw() != chooser {
		t.Errorf("after ? the frame is\n%s\nwant the chooser\n%s", h.raw(), chooser)
	}
	if !quits(h.press("esc")) {
		t.Error("esc in the chooser did not quit")
	}
}

func TestChooser_TooSmallShowsOnlyTheMessage(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...), atSize(79, 16))
	if got := strings.TrimSpace(h.raw()); got != sizeMessage {
		t.Errorf("frame = %q, want only %q", got, sizeMessage)
	}
	h.resize(80, 16)
	checkChooser(t, h)
}

// A directory name is drawn without the terminal controls it holds, in the chooser and in the
// header; the read still gets its real name.
func TestChooser_NamesAreDrawnWithoutTerminalControls(t *testing.T) {
	t.Parallel()
	evil := "evil\x1b[2J\x1b]0;pwned\x07\u202eright\u2066\nname\x07"
	controls := []string{"\x1b", "\x07", "\u202e", "\u2066"}
	h := choose(t, []string{evil, "plain"}, map[string]results.Results{evil: namedScope("e.example.com"), "plain": namedScope("p.example.com")})
	f := h.raw()
	mustNotHave(t, f, controls...)
	checkChooser(t, h)
	if _, l := h.selected(); !strings.Contains(l, "evil") || !strings.Contains(l, "name") {
		t.Errorf("the selected name is drawn %q", l)
	}
	h.run(h.press("enter"))
	if got, want := h.readDirs(), []string{filepath.Join(testParent, evil)}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
	f = h.raw()
	mustNotHave(t, f, controls...)
	if len(h.lines()) != h.h {
		t.Errorf("the frame has %d lines, want %d", len(h.lines()), h.h)
	}
	mustHave(t, h.header(), "evil", "name")
	mustHave(t, strings.Join(h.body(), "\n"), "e.example.com")

	dir := "/work/" + evil
	d := newVT(t, results.Found{Parent: dir, Dir: dir}, func(string) results.Results { return namedScope("d.example.com") }, atDepth(palette.None))
	d.run(d.m.Init())
	mustNotHave(t, d.raw(), controls...)
	mustHave(t, d.header(), "nyx view  evil", "name")
	if len(d.lines()) != d.h {
		t.Errorf("the frame has %d lines, want %d", len(d.lines()), d.h)
	}
}
