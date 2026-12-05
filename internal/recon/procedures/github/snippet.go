package github

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// The snippet window, in runes: how much of the line before the match is kept, and the most of
// the line kept in all. A line cut at either end shows "…" there, as GitHub's results do.
const (
	snippetBefore = 40
	snippetMax    = 160
)

// snippet is the line of it's first content fragment that holds root, as GitHub shows a match:
// the one line, without its indentation, cut to a window around the first match of root, matched
// regardless of ASCII case. It is "" when no content fragment holds root, as when only the path
// matched. GitHub's own match indices are not used, as they do not count bytes.
func snippet(root string, it match) string {
	for _, tm := range it.TextMatches {
		if tm.Property != "" && tm.Property != "content" {
			continue
		}
		if i := indexFold(tm.Fragment, root); i >= 0 {
			return cutLine(tm.Fragment, i, i+len(root))
		}
	}
	return ""
}

// cutLine is the line of s that holds s[from:to], trimmed and cut to the snippet window, then
// sanitised.
func cutLine(s string, from, to int) string {
	start := strings.LastIndexByte(s[:from], '\n') + 1
	end := len(s)
	if j := strings.IndexByte(s[to:], '\n'); j >= 0 {
		end = to + j
	}
	before := strings.TrimLeftFunc(s[start:from], unicode.IsSpace)
	after := strings.TrimRightFunc(s[to:end], unicode.IsSpace)
	head := ""
	if n := utf8.RuneCountInString(before); n > snippetBefore {
		before = strings.TrimLeftFunc(dropRunes(before, n-snippetBefore), unicode.IsSpace)
		head = "…"
	}
	tail := ""
	room := max(snippetMax-utf8.RuneCountInString(before)-utf8.RuneCountInString(s[from:to]), 0)
	if utf8.RuneCountInString(after) > room {
		after = strings.TrimRightFunc(keepRunes(after, room), unicode.IsSpace)
		tail = "…"
	}
	return strings.TrimSpace(sanitize.Text(head + before + s[from:to] + after + tail))
}

// dropRunes is s without its first n runes.
func dropRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[i:]
		}
		n--
	}
	return ""
}

// keepRunes is the first n runes of s.
func keepRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// indexFold is the byte index of the first match of sub in s, comparing ASCII letters regardless
// of case and every other byte exactly, or -1.
func indexFold(s, sub string) int {
	if sub == "" {
		return -1
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if asciiEqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

func asciiEqualFold(a, b string) bool {
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
