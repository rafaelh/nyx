package layout

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// Measure counts terminal cells, ignoring ANSI control sequences, combining marks and
// zero-width modifiers. Wide/fullwidth runes count two; other runes, including ambiguous-width
// characters, count one. An emoji is two cells: U+FE0F widens a narrow emoji base (such as
// "❤️" or a keycap), and a skin-tone modifier or an emoji joined by U+200D draws inside the
// emoji before it. Other complex emoji may be approximate.
func Measure(s string) int {
	var c Counter
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = escapeEnd(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		n += c.Next(r)
		i += size
	}
	return n
}

// Widest is the cell width, as Measure counts it, of the widest of lines.
func Widest(lines []string) int {
	w := 0
	for _, l := range lines {
		w = max(w, Measure(l))
	}
	return w
}

// escapeEnd returns the index just past the escape sequence that starts at s[i]: a CSI, an
// OSC ended by BEL or ESC \, or ESC with intermediate bytes and a final byte. An unfinished
// sequence runs to the end of s.
func escapeEnd(s string, i int) int {
	j := i + 1
	switch {
	case j < len(s) && s[j] == '[':
		j++
		for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
			j++
		}
		return min(j+1, len(s))
	case j < len(s) && s[j] == ']':
		for j < len(s) && s[j] != 0x07 && s[j] != 0x1b {
			j++
		}
		switch {
		case j < len(s) && s[j] == 0x07:
			return j + 1
		case j+1 < len(s) && s[j+1] == '\\':
			return j + 2
		}
		return j // any other ESC ends the OSC and begins the next sequence
	}
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
		j++
	}
	if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
		j++
	}
	return j
}

// Counter measures plain text one rune at a time by Measure's rules, for code that cuts text
// at a cell width. The zero value starts a text.
type Counter struct {
	prev   rune // the last rune that was not zero-width
	prevW  int  // the cells prev added
	emoji  bool // the last cluster is a two-cell emoji
	joined bool // a U+200D follows that emoji
}

// Next returns the cells r adds to the text counted so far. A rune that adds none, or a U+FE0F,
// draws as part of the rune before it, so text cut at a cell width should not separate them.
func (c *Counter) Next(r rune) int {
	switch {
	case r == 0xfe0f:
		if c.prevW == 1 && emojiBase(c.prev) {
			c.prevW, c.emoji = 2, true
			return 1
		}
		return 0
	case r == 0x200d:
		c.joined = c.emoji
		return 0
	case c.emoji && r >= 0x1f3fb && r <= 0x1f3ff: // a skin-tone modifier
		return 0
	case c.joined && pictographic(r):
		c.joined, c.prev, c.prevW = false, r, 0
		return 0
	}
	w := runeWidth(r)
	if w == 0 {
		return 0
	}
	c.prev, c.prevW = r, w
	c.emoji, c.joined = w == 2 && pictographic(r), false
	return w
}

// emojiBase reports whether r, drawn as one cell, can begin an emoji variation sequence that
// U+FE0F widens to two: the keycap bases, © and ®, and the symbols from U+203C up.
func emojiBase(r rune) bool {
	return r == '#' || r == '*' || r >= '0' && r <= '9' || r == 0xa9 || r == 0xae || r >= 0x203c
}

// pictographic approximates Extended_Pictographic: the emoji planes and the symbol blocks
// that hold the rest.
func pictographic(r rune) bool {
	return r >= 0x1f000 && r <= 0x1faff || r >= 0x2190 && r <= 0x2bff ||
		r == 0x3030 || r == 0x303d || r == 0x3297 || r == 0x3299 || r == 0xa9 || r == 0xae
}

func runeWidth(r rune) int {
	switch {
	case r < 0x300:
		return 1 // ASCII, Latin-1 and the Latin extensions: the common case
	case r >= 0x200b && r <= 0x200d, r >= 0x2060 && r <= 0x2064, r == 0xfeff, r >= 0xfe00 && r <= 0xfe0f:
		return 0
	case unicode.In(r, unicode.Mn, unicode.Me):
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	default:
		return 1
	}
}

// PadRight left-aligns s to w cells without truncating wider strings.
func PadRight(s string, w int) string {
	if n := Measure(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

// PadLeft right-aligns s to w cells without truncating wider strings.
func PadLeft(s string, w int) string {
	if n := Measure(s); n < w {
		return strings.Repeat(" ", w-n) + s
	}
	return s
}
