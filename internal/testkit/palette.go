package testkit

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// paletteSequences enumerates allowed SGR output across palette functions/tables at one depth.
func paletteSequences(d palette.Depth) map[string]bool {
	set := map[string]bool{}
	add := func(s string) {
		for _, m := range fixture.SGR.FindAllString(s, -1) {
			set[m] = true
		}
	}
	add(d.Bold("x"))
	for _, c := range palette.Categories() {
		for _, l := range palette.Labels(c) {
			add(d.Badge(c, l))
			add(d.Value(c, l))
			add(d.BadgeText(c, l, "x"))
		}
		add(d.Value(c, "no-such-label"))
		add(d.BadgeText(c, "no-such-label", "x"))
	}
	for _, g := range palette.Groups() {
		for _, n := range palette.Names(g) {
			add(d.Text(g, n, "x"))
			add(d.BoldText(g, n, "x"))
		}
	}
	return set
}

// OnlyPaletteEscapes rejects escapes outside the selected palette depth, plus non-newline
// controls (C0 and C1) and the bidi overrides and marks that sanitize.Text strips.
func OnlyPaletteEscapes(t *testing.T, d palette.Depth, out string) {
	t.Helper()
	allowed := paletteSequences(d)
	found := fixture.SGR.FindAllString(out, -1)
	for _, m := range found {
		if !allowed[m] {
			t.Errorf("depth %d: %q is not a sequence the palette writes", d, m)
		}
	}
	if n := strings.Count(out, "\x1b"); n != len(found) {
		t.Errorf("depth %d: %d escape bytes, %d of them in palette sequences", d, n, len(found))
	}
	for _, p := range displayControls(fixture.SGR.ReplaceAllString(out, "")) {
		t.Errorf("depth %d: %s in the output", d, p)
	}
}

// displayControls describes each control, bidi override or mark, and invalid UTF-8 byte in s,
// other than a newline. An invalid byte is reported because a raw 0x9b is the 8-bit CSI, which
// ranging over the string would only show as U+FFFD; sanitize.Text never writes one.
func displayControls(s string) []string {
	var out []string
	for i, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				out = append(out, fmt.Sprintf("invalid UTF-8 byte %#x", s[i]))
				continue
			}
		}
		if r != '\n' && (unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) ||
			r == 0x200e || r == 0x200f || r == 0x061c) {
			out = append(out, fmt.Sprintf("control character %U", r))
		}
	}
	return out
}
