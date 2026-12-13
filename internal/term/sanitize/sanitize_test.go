package sanitize_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/sanitize"
)

func TestSquash(t *testing.T) {
	t.Parallel()
	if got := sanitize.Squash("  a\x1b[31m\r\n\tb   c \u202e "); got != "a b c" {
		t.Errorf("Squash = %q, want %q", got, "a b c")
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	in := "ok\x1b[31m red\x1b]0;title\x07 \x00bell\x07 tab\there \u202e\u061c bidi"
	got := sanitize.Text(in)
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\t", "\u202e", "\u061c", "[31m", "title"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q survived in %q", bad, got)
		}
	}
	for _, want := range []string{"ok", "red", "bell", "tab here", "bidi"} {
		if !strings.Contains(got, want) {
			t.Errorf("visible text %q lost: %q", want, got)
		}
	}
}

func TestLine(t *testing.T) {
	t.Parallel()
	if got, want := sanitize.Line("a\vb\fc\u0085d\u2028e\u2029f"), "a b c d e f"; got != want {
		t.Errorf("Line = %q, want %q", got, want)
	}
}

// Lines keeps line breaks as "\n", cleaning each line as Line does.
func TestLines(t *testing.T) {
	t.Parallel()
	if got, want := sanitize.Lines("a\r\n\tb\x1b[31m\nc\rd e"), "a\n b\nc d e"; got != want {
		t.Errorf("Lines = %q, want %q", got, want)
	}
}

// Paste cleans text as the viewer's editor cleans a paste: each line ending and the Unicode line
// and paragraph separators become "\n", a tab becomes four spaces, other control characters and
// bidi controls are dropped, and "\n" and visible text are kept.
func TestPaste(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, in, want string }{
		{"line endings", "a\r\nb\rc\nd", "a\nb\nc\nd"},
		{"unicode separators", "a\u2028b\u2029c", "a\nb\nc"},
		{"blank lines kept", "a\r\n\r\nb\n\nc", "a\n\nb\n\nc"},
		{"tab", "a\tb\t", "a    b    "},
		{"controls", "a\x1bb\x07c\x00d\x7fe\vf\fg\u0085h", "abcdefgh"},
		{"bidi controls", "a\u202ab\u202ec\u2066d\u2069e\u200ef\u200fg\u061ch", "abcdefgh"},
		{"visible text", "café 🇦🇺 — ok", "café 🇦🇺 — ok"},
	} {
		if got := sanitize.Paste(c.in); got != c.want {
			t.Errorf("%s: Paste(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}
