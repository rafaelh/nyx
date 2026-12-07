package viewer

import (
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// keyListText scrolls through the open key list and returns every body line it showed.
func keyListText(h *vt) []string {
	seen := map[string]bool{}
	var out []string
	for range 60 {
		for _, l := range h.body() {
			if t := strings.TrimSpace(l); t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
		h.press("down")
	}
	return out
}

// The key list names every key and what it does.
func TestKeyList_ListsEveryKey(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
	h.press("?")
	text := strings.Join(keyListText(h), "\n")
	screentest.MustNotHave(t, text, "▾ candidates.csv")
	screentest.MustHave(t, text, "←", "→", "↑", "↓", "shift+tab", "ctrl+c", "?")
	for _, word := range []string{"tab", "k", "j", "pgup", "pg(dn|down)", "home", "end", "enter", "esc", "q"} {
		if !regexp.MustCompile(`(^|[^a-z+])` + word + `($|[^a-z])`).MatchString(text) {
			t.Errorf("the key list does not name %s:\n%s", word, text)
		}
	}
	lower := strings.ToLower(text)
	for _, does := range []string{"fold", "detail", "quit", "tab"} {
		if !strings.Contains(lower, does) {
			t.Errorf("the key list does not say what a key does with %q:\n%s", does, text)
		}
	}
}

// ? or esc closes the key list, and its footer says so.
func TestKeyList_OpensAndCloses(t *testing.T) {
	t.Parallel()
	for _, closer := range []string{"?", "esc"} {
		t.Run(closer, func(t *testing.T) {
			t.Parallel()
			h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
			viewer := h.raw()
			h.press("?")
			l1, l2 := h.footer()
			if got := strings.TrimSpace(l1 + " " + l2); got != "↑/↓ Scroll  ?/esc Close" {
				t.Errorf("the key list's footer is %q / %q", l1, l2)
			}
			screentest.MustNotHave(t, h.bodyText(), "candidates.csv")
			if quits(h.press(closer)) {
				t.Errorf("%s in the key list quit", closer)
			}
			if h.raw() != viewer {
				t.Errorf("after %s the frame is\n%s\nwant the viewer as it was\n%s", closer, h.raw(), viewer)
			}
		})
	}
}

// The key list scrolls when it is taller than the body.
func TestKeyList_Scrolls(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}})
	tall := open(t, res, atSize(80, 60))
	tall.press("?")
	var full []string
	for _, l := range tall.body() {
		if s := strings.TrimSpace(l); s != "" {
			full = append(full, s)
		}
	}
	if len(full) == 0 {
		t.Fatal("the key list is empty")
	}
	h := open(t, res)
	h.press("?")
	screentest.MustHave(t, h.bodyText(), full[0])
	h.repeat("down", len(full))
	screentest.MustHave(t, h.bodyText(), full[len(full)-1])
}

// Footer line 1 always holds ? Keys; line 2 follows the kind of line selected. On a heading it
// starts with enter's hint, and the keys that act on headings may follow it.
func TestFooter_FollowsTheSelectedLine(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{
		"Scope": {scopeRows(2)},
		"Hosts": {results.NewTXT("subdomains.txt", "a.example.com", "b.example.com")},
	}))
	for _, step := range []struct {
		keys    []string
		want    string
		heading bool
	}{
		{nil, "enter Fold", true},
		{[]string{"enter"}, "enter Unfold", true},
		{[]string{"enter"}, "enter Fold", true},
		{[]string{"down"}, "enter Details  y Copy  + Note", false},
		{[]string{"enter"}, "enter Hide details  y Copy  + Note", false},
		{[]string{"down"}, "enter Hide details  y Copy  + Note", false}, // a detail line
		{[]string{"right"}, "enter Fold", true},
		{[]string{"down"}, "y Copy  + Note", false}, // a TXT line
		{[]string{"right"}, "", false},              // an empty tab
	} {
		h.press(step.keys...)
		l1, l2 := h.footer()
		got := strings.TrimSpace(l2)
		if got != step.want && (!step.heading || !strings.HasPrefix(got, step.want+"  ")) {
			t.Errorf("after %v footer line 2 = %q, want %q", step.keys, got, step.want)
		}
		if strings.TrimRight(l1, " ") != findKeysFooter {
			t.Errorf("after %v footer line 1 = %q", step.keys, l1)
		}
	}
}

func TestKeyList_ScrollsByPageAndToTheEnds(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	h.press("?")
	first := h.body()[0]
	h.press("end")
	last := h.bodyText()
	screentest.MustHave(t, last, "Quit")
	h.press("pgup")
	if h.bodyText() == last {
		t.Error("pgup did not scroll the key list")
	}
	h.press("home")
	if h.body()[0] != first {
		t.Errorf("home shows %q first, want %q", h.body()[0], first)
	}
	h.press("pgdown")
	if h.body()[0] == first {
		t.Error("pgdown did not scroll the key list")
	}
	h.press("j", "k", "up", "up", "up", "up", "up", "up", "up", "up", "up", "up", "up")
	if h.body()[0] != first {
		t.Errorf("the key list is not back at its top: %q", h.body()[0])
	}
}

// keyListLen counts the key list's lines without drawing them.
func TestKeyList_LenIsItsLineCount(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	if got := len(h.m.keyListLines()); got != keyListLen {
		t.Errorf("the key list has %d lines, keyListLen is %d", got, keyListLen)
	}
}
