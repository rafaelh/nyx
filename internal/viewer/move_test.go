package viewer

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The key names the viewer matches are the ones Bubble Tea gives.
func TestKeys_NamesAreBubbleTeas(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"up", "down", "left", "right", "tab", "shift+tab", "pgup", "pgdown", "home", "end", "enter", "esc", "ctrl+c", "?", "q", "j", "k"} {
		if got := screentest.Key(name).String(); got != name {
			t.Errorf("key %q reads as %q", name, got)
		}
	}
}

func posN(t *testing.T, h *vt) int {
	t.Helper()
	p := h.pos()
	n, _, ok := strings.Cut(p, "/")
	i, err := strconv.Atoi(n)
	if !ok || err != nil {
		t.Fatalf("no position at the end of the rule %q", h.rule())
	}
	return i
}

// A candidates.csv of 40 rows gives 41 selectable lines: its heading and its rows.
func TestMove_EachMovementKey(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(40)}}))
	if got := h.pos(); got != "1/41" {
		t.Errorf("position at open = %q, want 1/41", got)
	}
	if _, l := h.selected(); !strings.Contains(l, "▾ candidates.csv") {
		t.Errorf("selection at open is %q, want the heading", l)
	}
	for _, step := range []struct{ key, want string }{
		{"down", "2/41"}, {"j", "3/41"}, {"k", "2/41"}, {"up", "1/41"}, {"end", "41/41"}, {"home", "1/41"},
	} {
		h.press(step.key)
		if got := h.pos(); got != step.want {
			t.Errorf("after %s the position is %q, want %s", step.key, got, step.want)
		}
	}
	h.press("down")
	if _, l := h.selected(); !strings.Contains(l, hostN(1)) {
		t.Errorf("the selected line is %q, want the first row", l)
	}
	h.press("end")
	if _, l := h.selected(); !strings.Contains(l, hostN(40)) {
		t.Errorf("after end the selected line is %q, want the last row in view", l)
	}
	h.press("home")
	h.press("pgdown")
	page := posN(t, h) - 1
	if page < 5 || page > 10 {
		t.Errorf("pgdown moved %d lines in a 10-line body, want about a page", page)
	}
	h.press("pgdown")
	if got := posN(t, h); got != 1+2*page {
		t.Errorf("a second pgdown is at %d, want %d", got, 1+2*page)
	}
	h.press("pgup")
	h.press("pgup")
	if got := h.pos(); got != "1/41" {
		t.Errorf("two pgup back is at %q, want 1/41", got)
	}
	h.press("end")
	h.press("pgup")
	if got := posN(t, h); got != 41-page {
		t.Errorf("pgup from the end is at %d, want %d", got, 41-page)
	}
}

// The body scrolls only as much as it must to keep the selection in view.
func TestMove_TheBodyScrollsOnlyAsMuchAsItMust(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(40)}}))
	h.press("end")
	unpoint := func(ls []string) string {
		var out []string
		for _, l := range ls {
			if rest, ok := strings.CutPrefix(l, ">"); ok {
				l = " " + rest
			}
			out = append(out, l)
		}
		return strings.Join(out, "\n")
	}
	before := unpoint(h.body())
	h.press("up")
	if got := unpoint(h.body()); got != before {
		t.Errorf("moving up within the view scrolled the body:\n%s\nwas\n%s", got, before)
	}
	if i, l := h.selected(); i < 0 || !strings.Contains(l, hostN(39)) {
		t.Errorf("selected %q, want the row before the last", l)
	}
}

func TestMove_TabsWrapBothWays(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	for _, step := range []struct{ key, want string }{
		{"left", "Changes"}, {"right", "Scope"}, {"tab", "Hosts"}, {"shift+tab", "Scope"}, {"shift+tab", "Changes"}, {"tab", "Scope"},
	} {
		h.press(step.key)
		if !strings.Contains(h.tabRow(), "["+step.want+"]") {
			t.Errorf("after %s the tab row is %q, want %s selected", step.key, h.tabRow(), step.want)
		}
	}
	h = open(t, build(tabs{"Scope": {scopeRows(1)}, "Other": {results.NewTXT("zulu.txt", "y")}}))
	h.press("left")
	if !strings.Contains(h.tabRow(), "[Other]") {
		t.Errorf("left from Scope selects %q, want Other", h.tabRow())
	}
	h.press("right")
	if !strings.Contains(h.tabRow(), "[Scope]") {
		t.Errorf("right from Other selects %q, want Scope", h.tabRow())
	}
}

// The position shows only when the tab draws more lines than the body holds, and counts the
// selectable lines shown: headings, rows and detail lines, not folded content.
func TestMove_PositionIndicator(t *testing.T) {
	t.Parallel()
	// A heading, a header row and 8 rows fill a 10-line body exactly.
	h := open(t, build(tabs{"Scope": {scopeRows(8)}}))
	if got := h.rule(); got != strings.Repeat("─", 80) {
		t.Errorf("with 10 drawn lines in a 10-line body the rule is %q, want no position", got)
	}
	// A heading, a header row and 9 rows draw 11.
	h = open(t, build(tabs{"Scope": {scopeRows(9)}}))
	if got := h.pos(); got != "1/10" {
		t.Errorf("position = %q, want 1/10", got)
	}
	if r := strings.TrimRight(h.rule(), " "); !strings.HasSuffix(r, "1/10") || !strings.HasPrefix(r, "──") {
		t.Errorf("rule %q does not end with the position", r)
	}
	h.press("down", "enter") // the first row's detail: the dates, the only columns its line does not draw
	if got := h.pos(); got != "2/12" {
		t.Errorf("with a row's detail open the position is %q, want 2/12", got)
	}

	var rows [][]string
	for i := range 12 {
		rows = append(rows, current(fmt.Sprintf("c%d.example.com", i), "out of scope"))
	}
	other := results.NewCSV("excluded.csv", dated("value", "reason"), rows...)
	h = open(t, build(tabs{"Scope": {scopeRows(9), other}}))
	if got := h.pos(); got != "1/23" {
		t.Errorf("position = %q, want 1/23", got)
	}
	h.press("enter") // fold candidates.csv
	if got := h.pos(); got != "1/14" {
		t.Errorf("with candidates.csv folded the position is %q, want 1/14", got)
	}
}

func TestMove_EachTabKeepsItsSelectionAndScroll(t *testing.T) {
	t.Parallel()
	var lines []string
	for i := range 30 {
		lines = append(lines, fmt.Sprintf("s%d.example.com", i))
	}
	h := open(t, build(tabs{"Scope": {scopeRows(40)}, "Hosts": {results.NewTXT("subdomains.txt", lines...)}}))
	h.repeat("down", 15)
	scope := h.body()
	if got := h.pos(); got != "16/41" {
		t.Fatalf("position = %q, want 16/41", got)
	}
	h.press("right")
	if got := h.pos(); got != "1/31" {
		t.Errorf("Hosts opens at %q, want 1/31", got)
	}
	h.repeat("down", 3)
	hosts := h.body()
	h.press("left")
	if got := h.pos(); got != "16/41" {
		t.Errorf("back on Scope the position is %q, want 16/41", got)
	}
	if h.bodyText() != strings.Join(scope, "\n") {
		t.Errorf("back on Scope the body is\n%s\nwant\n%s", h.bodyText(), strings.Join(scope, "\n"))
	}
	h.press("right")
	if h.bodyText() != strings.Join(hosts, "\n") {
		t.Errorf("back on Hosts the body is\n%s\nwant\n%s", h.bodyText(), strings.Join(hosts, "\n"))
	}
}

// esc closes the key list, then quits a viewer that was not opened from the chooser.
// q and ctrl+c quit in every state, except that in the field q is text.
func TestQuit_QAndCtrlCQuitEverywhereButQInTheField(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}})
	for _, state := range []struct {
		name  string
		keys  []string
		qText bool
	}{
		{"on a heading", nil, false},
		{"on a row", []string{"down"}, false},
		{"in a detail", []string{"down", "enter", "down"}, false},
		{"on an empty tab", []string{"right"}, false},
		{"in the key list", []string{"?"}, false},
		{"the field open", []string{"/", "h"}, true},
		{"a filter in force", []string{"/", "h", "enter"}, false},
		{"current-only on", []string{"c"}, false},
		{"the sort list open", []string{"s"}, false},
		{"a re-read under way", []string{"r"}, false},
	} {
		for _, key := range []string{"q", "ctrl+c"} {
			t.Run(state.name+" "+key, func(t *testing.T) {
				t.Parallel()
				h := open(t, res)
				for _, k := range state.keys {
					if quits(h.press(k)) {
						t.Fatalf("%s quit while setting up %s", k, state.name)
					}
				}
				got := quits(h.press(key))
				if want := key == "ctrl+c" || !state.qText; got != want {
					t.Errorf("%s with %s quits: %v, want %v", key, state.name, got, want)
				}
			})
		}
	}
}

// Movement keys don't quit.
func TestQuit_OtherKeysDoNotQuit(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
	for _, k := range []string{"down", "up", "j", "k", "pgdown", "pgup", "end", "home", "right", "left", "tab", "shift+tab", "enter", "?", "?"} {
		if quits(h.press(k)) {
			t.Errorf("%s quit", k)
		}
	}
	if len(h.body()) == 0 {
		t.Error("no frame")
	}
}
