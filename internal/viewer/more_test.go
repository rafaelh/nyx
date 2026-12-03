package viewer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func TestWrapValue_BreaksAtSpacesAndSplitsAWordThatCannotFit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   string
		w    int
		want []string
	}{
		{"one two three", 7, []string{"one two", "three"}},
		{"abcdefghij", 4, []string{"abcd", "efgh", "ij"}},
		{"ab abcdefghij cd", 4, []string{"ab", "abcd", "efgh", "ij", "cd"}},
		{"日本語", 4, []string{"日本", "語"}},
		{"", 5, []string{""}},
	} {
		got := wrapValue(c.in, c.w)
		if !slices.Equal(got, c.want) {
			t.Errorf("wrapValue(%q, %d) = %q, want %q", c.in, c.w, got, c.want)
		}
		for _, l := range got {
			if layout.Measure(l) > c.w {
				t.Errorf("wrapValue(%q, %d) has the line %q wider than %d", c.in, c.w, l, c.w)
			}
		}
	}
}

func TestCut_EndsACutValueWithAnEllipsisWithinTheWidth(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in    string
		w     int
		want  string
		empty bool
	}{
		{"abcdef", 6, "abcdef", false},
		{"abcdefg", 6, "abcde…", false},
		{"日本語ホ", 5, "日本…", false},
		{"abc", 0, "", true},
	} {
		got, width := cut(c.in, layout.Measure(c.in), c.w)
		if got != c.want {
			t.Errorf("cut(%q, %d) = %q, want %q", c.in, c.w, got, c.want)
		}
		if want := layout.Measure(got); width != want {
			t.Errorf("cut(%q, %d) gives the width %d, want %d", c.in, c.w, width, want)
		}
	}
}

func TestRoles_StatusLevelsTypesAndContent(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"200": "status-2xx", "301": "status-3xx", "404": "status-4xx", "503": "status-5xx", "100": "", "20": "", "2xx": "", "600": ""} {
		if got := statusRole(in); got != want {
			t.Errorf("statusRole(%q) = %q, want %q", in, got, want)
		}
	}
	if got := levelRole("severity-", "medium"); got != "severity-medium" {
		t.Errorf("levelRole = %q", got)
	}
	if got := levelRole("severity-", "critical"); got != "" {
		t.Errorf("levelRole(critical) = %q, want plain", got)
	}
	for in, want := range map[string]string{
		"hostname": "host", "root": "host", "cidr": "address", "netblock": "address", "asn": "address", "A": "address", "AAAA": "address", "ip": "",
		"A-historical": "address", "AAAA-historical": "address", "address": "address", "CNAME": "", "finding": "",
	} {
		if got := roleOfType(in); got != want {
			t.Errorf("roleOfType(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"192.0.2.1": "address", "2001:db8::/32": "address", "AS64500": "address", "AS": "", "ASx1": "",
		"a.example.com": "host", "A.Example.COM": "host", "localhost": "", "a..b": "", "-a.example": "", "a b.example": "",
	} {
		if got := roleOfContent(in); got != want {
			t.Errorf("roleOfContent(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every role column is found again by roleColumns, and a file-qualified rule is not in every file.
func TestRoles_AFileRuleAppliesOnlyToItsFile(t *testing.T) {
	t.Parallel()
	hdr := cellsOf([]string{"type", "value", "confidence"})
	if s := styleOf("scope.csv", "value", hdr); s.spec.rule != ruleByType || s.byIdx != 0 {
		t.Errorf("scope.csv value = %+v, want a rule by type, from column 0", s)
	}
	if s := styleOf("notes.csv", "value", hdr); s.spec.rule != ruleFixed || s.spec.role != "" {
		t.Errorf("notes.csv value = %+v, want plain", s)
	}
	if s := styleOf("notes.csv", "confidence", hdr); s.spec.role != "" || s.spec.rule != ruleFixed {
		t.Errorf("notes.csv confidence = %+v, want plain", s)
	}
	if s := styleOf("scope.csv", "value", cellsOf([]string{"value"})); s.byIdx != -1 || s.role("x.example.com", nil) != "" {
		t.Errorf("a file without a type column gives %+v", s)
	}
}

func TestChooser_PagesAndEnds(t *testing.T) {
	t.Parallel()
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("dir%02d", i))
	}
	h := choose(t, names, byNameOf(names...))
	for _, step := range []struct{ key, want string }{
		{"pgdown", "dir09"}, {"end", "dir29"}, {"pgup", "dir20"}, {"home", "dir00"}, {"up", "dir00"}, {"j", "dir01"}, {"k", "dir00"},
	} {
		h.press(step.key)
		if _, l := h.selected(); !strings.Contains(l, step.want) {
			t.Errorf("after %s selected %q, want %s", step.key, l, step.want)
		}
	}
	h.press("end")
	h.resize(80, 30)
	if _, l := h.selected(); !strings.Contains(l, "dir29") {
		t.Errorf("after a resize the selection is %q, want dir29 in view", l)
	}
}

func TestKeyList_ScrollsByPageAndToTheEnds(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	h.press("?")
	first := h.body()[0]
	h.press("end")
	last := strings.Join(h.body(), "\n")
	mustHave(t, last, "Quit")
	h.press("pgup")
	if strings.Join(h.body(), "\n") == last {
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

func TestWorking_AFailedReadSaysSo(t *testing.T) {
	t.Parallel()
	h := open(t, results.Results{}, reading(func(context.Context, string) (results.Results, error) {
		return results.Results{}, errors.New("boom\x1b[2J")
	}))
	if got := strings.TrimSpace(h.notice()); got != "Could not read the results: boom" {
		t.Errorf("notice row = %q", got)
	}
	checkChrome(t, h)
	h.press("right", "enter", "down", "end", "tab", "shift+tab")
	checkChrome(t, h)
}

// A Read that gives no tabs at all leaves a frame the keys can't break.
func TestWorking_ResultsWithNoTabsDrawTheChrome(t *testing.T) {
	t.Parallel()
	h := open(t, results.Results{})
	h.press("right", "left", "enter", "down", "end", "?", "esc")
	if len(h.lines()) != h.h {
		t.Errorf("the frame has %d lines, want %d", len(h.lines()), h.h)
	}
}

func TestContent_AProblemReplacesTheRowsAndAShortRowIsPadded(t *testing.T) {
	t.Parallel()
	bad := results.Section{File: "bad.csv", Format: results.CSV, Problem: "cannot parse: record on line 2: wrong number of fields"}
	short := csvFile("notes.csv", []string{"a", "b", "current"}, []string{"x"}, []string{"y", "z", "false"})
	h := open(t, build(tabs{"Scope": {bad, short}}))
	body := strings.Join(h.body(), "\n")
	mustHave(t, body, "▾ bad.csv\n", "cannot parse: record on line 2: wrong number of fields", "▾ notes.csv  2 rows")
	if l := headingLine(h, "bad.csv"); strings.Contains(l, "rows") {
		t.Errorf("a heading with a problem shows a count: %q", l)
	}
	h.press("enter")
	mustHave(t, strings.Join(h.body(), "\n"), "▸ bad.csv")
	mustNotHave(t, strings.Join(h.body(), "\n"), "cannot parse")
}
func TestModel_ScrubReturnsItsInput(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	if got := h.m.Scrub("secret"); got != "secret" {
		t.Errorf("Scrub = %q", got)
	}
}

// The layout holds for any width, down to the one before the window's size is known.
func TestLayout_AnyWidthDrawsAtLeastOneColumn(t *testing.T) {
	t.Parallel()
	sec := csvFile("notes.csv", dated("alpha", "beta", "gamma"), current("aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"))
	for w := range 100 {
		l := shapeOf(sec).layout(w)
		if len(l.cols) == 0 || len(l.cols) != len(l.widths) {
			t.Fatalf("width %d draws columns %v with widths %v", w, l.cols, l.widths)
		}
		if slices.Contains(l.cols, l.current) {
			t.Errorf("width %d draws the current column", w)
		}
		if got := len(l.cols) + l.hidden; got != 5 {
			t.Errorf("width %d draws %d and hides %d of 5 columns", w, len(l.cols), l.hidden)
		}
	}
}
