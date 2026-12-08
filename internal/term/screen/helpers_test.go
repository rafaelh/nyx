package screen_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
)

func TestPaintInAndStrongIn_UseTheGroupGiven(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	p := screen.PaintIn(d, palette.Viewer, "host", "x")
	if p.Text != "x" || p.Style("x") != d.Text(palette.Viewer, "host", "x") {
		t.Errorf("PaintIn is not x in the viewer host role: %q", p.Style("x"))
	}
	s := screen.StrongIn(d, palette.Viewer, "heading", "x")
	if s.Text != "x" || s.Style("x") != d.BoldText(palette.Viewer, "heading", "x") {
		t.Errorf("StrongIn is not x in the viewer heading role and bold: %q", s.Style("x"))
	}
}

func TestTake_IsTheLongestPrefixThatFits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in         string
		room       int
		head       string
		wantedUsed int
	}{
		{"abc", 5, "abc", 3},
		{"abc", 2, "ab", 2},
		{"abc", 0, "", 0},
		{"日本語", 5, "日本", 4},
		{"日本語", 1, "", 0},
		{"", 3, "", 0},
		{"a\u2764\ufe0fb", 3, "a\u2764\ufe0f", 3},
		{"a\u2764\ufe0fb", 2, "a\u2764", 2},
		{"\U0001f44d\U0001f3fdx", 2, "\U0001f44d\U0001f3fd", 2},
	} {
		if head, used := screen.Take(c.in, c.room); head != c.head || used != c.wantedUsed {
			t.Errorf("Take(%q, %d) = %q, %d; want %q, %d", c.in, c.room, head, used, c.head, c.wantedUsed)
		}
	}
}

func TestMove_ClampsEveryMovementKey(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		key      string
		at, last int
		want     int
		moved    bool
	}{
		{"down", 2, 5, 3, true},
		{"j", 5, 5, 5, true},
		{"up", 2, 5, 1, true},
		{"k", 0, 5, 0, true},
		{"pgdown", 2, 10, 6, true},
		{"pgdown", 8, 10, 10, true},
		{"pgup", 2, 10, 0, true},
		{"pgup", 8, 10, 4, true},
		{"home", 7, 10, 0, true},
		{"end", 3, 10, 10, true},
		{"end", 3, -1, 0, true},
		{"x", 3, 10, 3, false},
		{"x", 30, 10, 10, false},
		{"enter", -4, 10, 0, false},
	} {
		if got, moved := screen.Move(c.key, c.at, c.last, 4); got != c.want || moved != c.moved {
			t.Errorf("Move(%q, %d, %d, 4) = %d, %v; want %d, %v", c.key, c.at, c.last, got, moved, c.want, c.moved)
		}
	}
}

func TestPage_IsOneLessThanTheBodyAndAtLeastOne(t *testing.T) {
	t.Parallel()
	for room, want := range map[int]int{10: 9, 2: 1, 1: 1, 0: 1} {
		if got := screen.Page(room); got != want {
			t.Errorf("Page(%d) = %d, want %d", room, got, want)
		}
	}
}

func TestScroll_KeepsALineInViewAndMovesOnlyAsFarAsItMust(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		top, at, n, room, want int
	}{
		{0, 3, 20, 5, 0},
		{0, 5, 20, 5, 1},
		{10, 4, 20, 5, 4},
		{10, 12, 20, 5, 10},
		{18, 19, 20, 5, 15},
		{4, -1, 20, 5, 4},
		{9, -1, 12, 5, 7},
		{3, 0, 2, 5, 0},
	} {
		if got := screen.Scroll(c.top, c.at, c.n, c.room); got != c.want {
			t.Errorf("Scroll(%d, %d, %d, %d) = %d, want %d", c.top, c.at, c.n, c.room, got, c.want)
		}
	}
}

func TestScrubbedPanic_ScrubsTextAndStackOrLeavesThemWhenThereIsNoScrub(t *testing.T) {
	t.Parallel()
	hide := func(s string) string { return strings.ReplaceAll(s, "secret", "***") }
	got := screen.ScrubbedPanic(hide, "a secret", []byte("at secret.go"))
	if got.Value != "a ***" || string(got.Stack) != "at ***.go" {
		t.Errorf("ScrubbedPanic with a scrub = %v, %q", got.Value, got.Stack)
	}
	got = screen.ScrubbedPanic(nil, "a secret", []byte("at secret.go"))
	if got.Value != "a secret" || string(got.Stack) != "at secret.go" {
		t.Errorf("ScrubbedPanic with no scrub = %v, %q", got.Value, got.Stack)
	}
}

func TestScrubbedPanic_AScrubThatPanicsKeepsNeitherTextNorStack(t *testing.T) {
	t.Parallel()
	got := screen.ScrubbedPanic(func(string) string { panic("scrub failed") }, "a secret", []byte("at secret.go"))
	if got == nil || strings.Contains(fmt.Sprint(got.Value), "secret") || len(got.Stack) != 0 {
		t.Errorf("ScrubbedPanic with a panicking scrub = %v", got)
	}
}

func TestTabAt_AColumnLeftBlankByACutWideRuneIsNoTab(t *testing.T) {
	t.Parallel()
	tabs := []screen.Tab{{Label: screen.Line{screen.Plain("ab")}}, {Label: screen.Line{screen.Plain("日本")}}}
	// The full row is "[ab]  日本 ", 11 cells, so at 7 the compact row "[ab]|日本" is drawn. Fit
	// cuts it to "[ab]|…" and a blank, as 日 does not fit before the ellipsis.
	if got := screen.TabAt(tabs, 0, 7, 3); got != 0 {
		t.Errorf("TabAt over the first tab's closing bracket = %d, want 0", got)
	}
	for _, x := range []int{5, 6} {
		if got := screen.TabAt(tabs, 0, 7, x); got != -1 {
			t.Errorf("TabAt(%d) over the cut = %d, want -1", x, got)
		}
	}
	if got := screen.TabAt(tabs, 0, 12, 5); got != 1 {
		t.Errorf("TabAt over the second tab's opening blank = %d, want 1", got)
	}
	if got := screen.TabAt(tabs, 0, 12, 10); got != 1 {
		t.Errorf("TabAt over the second tab's closing blank = %d, want 1", got)
	}
	if got := screen.TabAt(tabs, 0, 12, 11); got != -1 {
		t.Errorf("TabAt past a row that fits = %d, want -1", got)
	}
}

func TestPick_ChoosesByTheCondition(t *testing.T) {
	t.Parallel()
	if screen.Pick(true, "on", "off") != "on" || screen.Pick(false, "on", "off") != "off" {
		t.Error("Pick does not choose on for true and off for false")
	}
}
func TestCut_EndsACutValueWithAnEllipsisWithinTheWidth(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in    string
		w     int
		want  string
		empty bool
	}{
		{"abcdef", 6, "abcdef", false},
		{"abcdefg", 6, "abcde…", false},
		{"日本語ホ", 5, "日本…", false},
		{"abc", 0, "", true},
	} {
		got, width := screen.Cut(c.in, layout.Measure(c.in), c.w)
		if got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.w, got, c.want)
		}
		if want := layout.Measure(got); width != want {
			t.Errorf("Cut(%q, %d) gives the width %d, want %d", c.in, c.w, width, want)
		}
	}
}

func TestRightAlign_EndsAtTheWidthAfterABlank(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		l, end string
		w      int
		want   string
	}{
		{"ab", "xy", 7, "ab   xy"},
		{"ab", "xy", 5, "ab xy"},
		{"", "xy", 4, "  xy"},
		{"ab", "日本", 7, "ab 日本"},
		// Without room for a blank between them, the line is left alone.
		{"ab", "xy", 4, "ab"},
		{"ab", "xy", 2, "ab"},
		{"ab", "xy", 0, "ab"},
		{"ab", "", 7, "ab"},
	} {
		got := drawn(screen.RightAlign(screen.Line{screen.Plain(c.l)}, screen.Plain(c.end), c.w))
		if got != c.want {
			t.Errorf("RightAlign(%q, %q, %d) = %q, want %q", c.l, c.end, c.w, got, c.want)
		}
	}
	end := screen.Paint(palette.TrueColor, "help", "xy")
	if got, want := drawn(screen.RightAlign(nil, end, 4)), "  "+tc("help", "xy"); got != want {
		t.Errorf("RightAlign keeps the end's style: %q, want %q", got, want)
	}
}

func TestPadded_FillsTheSpanToTheWidthWithPlainBlanks(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		s    string
		w    int
		want string
	}{
		{"ab", 5, tc("key", "ab") + "   "},
		{"日本", 5, tc("key", "日本") + " "},
		{"abc", 3, tc("key", "abc")},
		{"abcd", 3, tc("key", "abcd")},
		{"", 2, "  "},
	} {
		l := screen.Padded(screen.Paint(palette.TrueColor, "key", c.s), c.w)
		if got := drawn(l); got != c.want {
			t.Errorf("Padded(%q, %d) = %q, want %q", c.s, c.w, got, c.want)
		}
	}
}

func TestCycleTab_WrapsRoundAtEitherEnd(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ tab, n, step, want int }{
		{0, 4, 1, 1},
		{3, 4, 1, 0},
		{0, 4, -1, 3},
		{2, 4, -1, 1},
		{0, 1, 1, 0},
		{0, 1, -1, 0},
		{0, 0, 1, 0},
	} {
		if got := screen.CycleTab(c.tab, c.n, c.step); got != c.want {
			t.Errorf("CycleTab(%d, %d, %d) = %d, want %d", c.tab, c.n, c.step, got, c.want)
		}
	}
}

func TestTooSmallFor_AsksForTheMinimumSize(t *testing.T) {
	t.Parallel()
	if got, want := screen.TooSmallFor(80, 16, 100), "Make the terminal at least 80×16"; got != want {
		t.Errorf("TooSmallFor(80, 16, 100) = %q, want %q", got, want)
	}
	if got := screen.TooSmallFor(60, 16, 20); !strings.Contains(got, "\n") {
		t.Errorf("TooSmallFor at 20 cells is not wrapped: %q", got)
	}
	if got := screen.TooSmallFor(60, 16, 0); got != "" {
		t.Errorf("TooSmallFor at no width = %q, want empty", got)
	}
}
