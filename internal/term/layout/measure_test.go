package layout_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

func TestMeasure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want int
	}{
		{"empty", "", 0},
		{"ascii", "hello", 5},
		{"sgr counts zero", "\x1b[38;2;1;2;3mhi\x1b[0m", 2},
		{"bold sgr", "\x1b[1mhi\x1b[0m", 2},
		{"badge", palette.TrueColor.Value(palette.Severity, "high"), 10},
		{"wide CJK counts two", "日本語", 6},
		{"fullwidth counts two", "ＡＢ", 4},
		{"combining mark counts zero", "e\u0301", 1},
		{"enclosing mark counts zero", "a\u20dd", 1},
		{"zero width space and joiners", "a\u200b\u200c\u200db", 2},
		{"variation selector", "a\ufe0f", 1},
		{"ambiguous counts one", "±§°", 3},
		{"box drawing counts one", "┌─┐", 3},
		{"mixed", "ab日\x1b[1mc\x1b[0m", 5},
		{"unfinished escape counts nothing", "a\x1b[1", 1},
		{"osc hyperlink counts its text", "\x1b]8;;http://x\x1b\\link\x1b]8;;\x07", 4},
		{"escape ends an unfinished osc", "\x1b]8;;http://x\x1b[1mab\x1b[0m", 2},
		{"two-byte escapes count nothing", "\x1b7a\x1b(Bb", 2},
		{"word joiner and bom count zero", "a\u2060\ufeffb", 2},
		{"selector widens a narrow emoji", "\u2764\ufe0f", 2},
		{"narrow emoji without a selector", "\u2764", 1},
		{"selector widens a keycap", "1\ufe0f\u20e3", 2},
		{"selector after a wide emoji", "\U0001f600\ufe0f", 2},
		{"selector after a styled emoji", "\x1b[1m\u26a0\x1b[0m\ufe0f", 2},
		{"skin tone draws inside the emoji", "\U0001f44d\U0001f3fd", 2},
		{"joined emoji draw as one", "\U0001f468\u200d\U0001f469\u200d\U0001f467", 2},
		{"joined emoji with a selector", "\u2764\ufe0f\u200d\U0001f525", 2},
		{"joined emoji with a narrow part", "\U0001f441\ufe0f\u200d\U0001f5e8\ufe0f", 2},
		{"joiner between letters", "a\u200db", 2},
		{"joiner between wide letters", "日\u200d本", 4},
		{"flag", "\U0001f1e6\U0001f1fa", 2},
		{"emoji in a sentence", "I \u2764\ufe0f nyx", 8},
	}
	for _, c := range cases {
		if got := layout.Measure(c.in); got != c.want {
			t.Errorf("%s: Measure(%q) = %d, want %d", c.name, c.in, got, c.want)
		}
	}
}

func TestPad(t *testing.T) {
	t.Parallel()
	if got := layout.PadRight("日", 4); got != "日  " {
		t.Errorf("PadRight = %q", got)
	}
	if got := layout.PadLeft("7", 3); got != "  7" {
		t.Errorf("PadLeft = %q", got)
	}
	if got := layout.PadLeft("1234", 3); got != "1234" {
		t.Errorf("PadLeft of a wider string = %q", got)
	}
	styled := palette.Color16.Bold("ab")
	if got := layout.PadRight(styled, 4); got != styled+"  " {
		t.Errorf("PadRight counts escapes as zero: %q", got)
	}
}

func TestWidest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		lines []string
		want  int
	}{
		{nil, 0},
		{[]string{""}, 0},
		{[]string{"ab", "\x1b[1mabcd\x1b[0m", "abc"}, 4},
		{[]string{"日本", "abc"}, 4},
	} {
		if got := layout.Widest(c.lines); got != c.want {
			t.Errorf("Widest(%q) = %d; want %d", c.lines, got, c.want)
		}
	}
}
