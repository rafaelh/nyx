package screen_test

import (
	"strings"
	"testing"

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

func TestPick_ChoosesByTheCondition(t *testing.T) {
	t.Parallel()
	if screen.Pick(true, "on", "off") != "on" || screen.Pick(false, "on", "off") != "off" {
		t.Error("Pick does not choose on for true and off for false")
	}
}
