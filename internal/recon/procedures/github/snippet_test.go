package github

import (
	"strings"
	"testing"
)

// fragments is a match whose content fragments are frs.
func fragments(frs ...string) match {
	var m match
	for _, fr := range frs {
		m.TextMatches = append(m.TextMatches, struct {
			Property string `json:"property"`
			Fragment string `json:"fragment"`
		}{Fragment: fr})
	}
	return m
}

// The snippet is the line that holds the root with up to three lines either side, as many as
// the fragment holds, without the indentation they share or blank lines at either end.
func TestSnippet_IsTheMatchedLineInContext(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 200)
	for _, c := range []struct{ name, fragment, want string }{
		{"one line", `see https://example.com/x`, `see https://example.com/x`},
		{"indented, in context", "{\n    \"email\": \"mailto:support@example.com\"\n},", "{\n    \"email\": \"mailto:support@example.com\"\n},"},
		{"shared indentation", "    a:\n      b: example.com\n    c", "a:\n  b: example.com\nc"},
		{"three either side", "1\n2\n3\n4\n5 example.com\n6\n7\n8\n9", "2\n3\n4\n5 example.com\n6\n7\n8"},
		{"blank ends", "\n\nx\n\nexample.com\n\n", "x\n\nexample.com"},
		{"CRLF and tabs", "a\r\n\tb example.com c\r\nd", "a\n    b example.com c\nd"},
		{"any ASCII case", "Visit WWW.Example.COM today", "Visit WWW.Example.COM today"},
		{"first of two", "one example.com\ntwo example.com", "one example.com\ntwo example.com"},
		{"cut before", strings.Repeat("a ", 30) + "example.com", "…" + strings.Repeat("a ", 20) + "example.com"},
		{"cut after", "example.com " + long, "example.com " + strings.Repeat("x", snippetMax-len("example.com ")) + "…"},
		{"context cut", long + "\nexample.com", strings.Repeat("x", snippetMax) + "…\nexample.com"},
		{"sanitised", "\x1b[2Jx\na\x1b[31mred\x1b[0m example.com", "x\nared example.com"},
		{"not held", "nothing here", ""},
	} {
		if got := snippet("example.com", fragments(c.fragment)); got != c.want {
			t.Errorf("%s: snippet = %q, want %q", c.name, got, c.want)
		}
	}
}

// A path fragment is not code: only content fragments give a snippet, the first that holds the
// root.
func TestSnippet_ComesFromContent(t *testing.T) {
	t.Parallel()
	m := fragments("conf/example.com.yml", "nothing", "host: app.example.com")
	m.TextMatches[0].Property = "path"
	m.TextMatches[1].Property = "content"
	if got := snippet("example.com", m); got != "host: app.example.com" {
		t.Errorf("snippet = %q, want the content line", got)
	}
}

// A long line keeps a window around the match, cut on rune boundaries.
func TestSnippet_WindowKeepsRunes(t *testing.T) {
	t.Parallel()
	got := snippet("example.com", fragments(strings.Repeat("é", 100)+"example.com"+strings.Repeat("ü", 300)))
	if want := "…" + strings.Repeat("é", snippetBefore) + "example.com" + strings.Repeat("ü", snippetMax-snippetBefore-len("example.com")) + "…"; got != want {
		t.Errorf("snippet = %q\nwant %q", got, want)
	}
}
