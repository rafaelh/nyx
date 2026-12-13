// Package sanitize removes display controls from target text before terminal/viewer output.
package sanitize

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	ansiCSI = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSC = regexp.MustCompile(`\x1b\][^\x07\x1b]*(\x07|\x1b\\)?`)
)

// lineBreaks preserves word boundaries when Line removes line endings.
var lineBreaks = strings.NewReplacer("\n", " ", "\r", " ", "\v", " ", "\f", " ", "\u0085", " ", "\u2028", " ", "\u2029", " ")

// Line also replaces line breaks with spaces for single-line display.
func Line(s string) string { return Text(lineBreaks.Replace(s)) }

// Lines is Line applied to each line of s, so that its line breaks are kept as "\n". A "\r"
// before a "\n" is dropped; any other line break is replaced as Line replaces it.
func Lines(s string) string {
	parts := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, p := range parts {
		parts[i] = Line(p)
	}
	return strings.Join(parts, "\n")
}

// Squash is Line with each run of whitespace collapsed to one space and the ends trimmed, so
// that terminal wrapping and plain layout see the same words.
func Squash(s string) string { return strings.Join(strings.Fields(Line(s)), " ") }

// Text removes terminal escapes, controls and bidi overrides, replacing tabs with spaces.
func Text(s string) string {
	if strings.IndexByte(s, 0x1b) >= 0 { // every escape sequence starts with ESC
		s = ansiOSC.ReplaceAllString(s, "")
		s = ansiCSI.ReplaceAllString(s, "")
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case dropped(r):
			return -1
		}
		return r
	}, s)
}

// dropped reports whether r is a control character or a bidi control, which Text drops.
func dropped(r rune) bool {
	return unicode.IsControl(r) || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

// Paste cleans text to be held as typed text, as the viewer's editor cleans a paste: "\r\n", "\r"
// and the Unicode line and paragraph separators become "\n", a tab becomes four spaces, and other
// control characters and bidi controls are dropped. "\n" is kept.
func Paste(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && dropped(r) {
			return -1
		}
		return r
	}, pasteBreaks.Replace(s))
}

// pasteBreaks turns the line breaks and tabs of pasted text into what the editor holds.
var pasteBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n", "\t", "    ")
