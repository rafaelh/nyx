package github

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// The snippet window, in runes: how much of the matched line before the match is kept, and the
// most of any line kept in all. A line cut at either end shows "…" there, as GitHub's results do.
// snippetContext is how many lines either side of the matched line are kept, as many as the
// fragment holds, and tabWidth how many spaces a tab is drawn as.
const (
	snippetBefore  = 40
	snippetMax     = 160
	snippetContext = 3
	tabWidth       = 4
)

// snippet is the lines of the first content fragment that holds root around the line it is on:
// up to snippetContext lines either side, as many as the fragment holds, without the blank lines
// at either end or the indentation they all share. root is matched regardless of ASCII case. It
// is "" when no content fragment holds root, as when only the path matched. GitHub's own match
// indices are not used, as they do not count bytes.
func snippet(root string, it match) string {
	for _, tm := range it.TextMatches {
		if tm.Property != "" && tm.Property != "content" {
			continue
		}
		fr := strings.ReplaceAll(tm.Fragment, "\t", strings.Repeat(" ", tabWidth))
		if i := indexFold(fr, root); i >= 0 {
			return block(fr, i, i+len(root))
		}
	}
	return ""
}

// block is the lines of s around the one that holds s[from:to], which has no line break, joined
// by "\n". The matched line is cut to the snippet window around the match; every other line is
// cut at its end. Each line is sanitised.
func block(s string, from, to int) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRightFunc(l, unicode.IsSpace) // and a CRLF's "\r"
	}
	k := strings.Count(s[:from], "\n")
	at := from - (strings.LastIndexByte(s[:from], '\n') + 1)
	lo, hi := max(k-snippetContext, 0), min(k+snippetContext, len(lines)-1)
	for lo < k && lines[lo] == "" {
		lo++
	}
	for hi > k && lines[hi] == "" {
		hi--
	}
	window := lines[lo : hi+1]
	indent := len(lines[k])
	for _, l := range window {
		if l != "" {
			indent = min(indent, len(l)-len(strings.TrimLeft(l, " ")))
		}
	}
	out := make([]string, len(window))
	for i, l := range window {
		l = l[min(indent, len(l)):]
		if lo+i == k {
			out[i] = cutAround(l, at-indent, at-indent+to-from)
		} else {
			out[i] = cutEnd(l)
		}
	}
	return strings.Join(out, "\n")
}

// cutAround is line, which holds line[from:to], cut to the snippet window around it, then
// sanitised.
func cutAround(line string, from, to int) string {
	before, after := line[:from], line[to:]
	head := ""
	if n := utf8.RuneCountInString(before); n > snippetBefore {
		before = strings.TrimLeftFunc(dropRunes(before, n-snippetBefore), unicode.IsSpace)
		head = "…"
	}
	tail := ""
	room := max(snippetMax-utf8.RuneCountInString(before)-utf8.RuneCountInString(line[from:to]), 0)
	if utf8.RuneCountInString(after) > room {
		after = strings.TrimRightFunc(keepRunes(after, room), unicode.IsSpace)
		tail = "…"
	}
	return strings.TrimRightFunc(sanitize.Text(head+before+line[from:to]+after+tail), unicode.IsSpace)
}

// cutEnd is line cut to snippetMax runes, with "…" where it was cut, then sanitised.
func cutEnd(line string) string {
	if utf8.RuneCountInString(line) > snippetMax {
		line = strings.TrimRightFunc(keepRunes(line, snippetMax), unicode.IsSpace) + "…"
	}
	return strings.TrimRightFunc(sanitize.Text(line), unicode.IsSpace)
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
