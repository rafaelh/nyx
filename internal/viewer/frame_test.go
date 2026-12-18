package viewer

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// checkChrome checks the frame's six chrome lines around a body, at h's size.
func checkChrome(t *testing.T, h *vt) {
	t.Helper()
	ls := h.lines()
	if len(ls) != h.h {
		t.Fatalf("frame has %d lines, want %d:\n%s", len(ls), h.h, strings.Join(ls, "\n"))
	}
	for i, l := range ls {
		if w := layout.Measure(l); w > h.w {
			t.Errorf("line %d is %d cells, wider than %d: %q", i, w, h.w, l)
		}
	}
	if !strings.HasPrefix(h.header(), "nyx view  ") {
		t.Errorf("header %q does not start with nyx view", h.header())
	}
	if !strings.Contains(h.tabRow(), "[") {
		t.Errorf("tab row %q has no selected tab", h.tabRow())
	}
	if r := h.rule(); !strings.HasPrefix(r, "───") || layout.Measure(r) != h.w {
		t.Errorf("rule %q is not a rule %d cells wide", r, h.w)
	}
	if l1, _ := h.footer(); !strings.Contains(l1, "? Keys") {
		t.Errorf("footer %q has no ? Keys", l1)
	}
}

func TestFrame_SixChromeLinesAroundTheBody(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}), atDepth(palette.Color16))
	checkChrome(t, h)
	if got, want := strings.TrimRight(h.header(), " "), "nyx view  acme  "+testDir; got != want {
		t.Errorf("header = %q, want %q", got, want)
	}
	if !regexp.MustCompile(`\x1b\[1(;[0-9;]*)?mnyx view`).MatchString(h.rawLines()[0]) {
		t.Errorf("nyx view is not bold in the header %q", h.rawLines()[0])
	}
	if got, want := h.rule(), strings.Repeat("─", 80); got != want {
		t.Errorf("rule = %q, want a plain rule as the tab fits the body", got)
	}
	body := h.body()
	if len(body) != 10 {
		t.Errorf("body has %d lines at 80×16, want 10", len(body))
	}
	screentest.MustHave(t, strings.Join(body, "\n"), "▾ candidates.csv  3 rows", hostN(1), hostN(3))
	if n := strings.TrimSpace(h.notice()); n != readStamp {
		t.Errorf("notice row = %q, want %q once read", n, readStamp)
	}
	l1, _ := h.footer()
	if got := strings.TrimRight(l1, " "); got != findKeysFooter {
		t.Errorf("footer line 1 = %q, want %q", l1, findKeysFooter)
	}
	screentest.MustNotHave(t, l1, "esc Back")
}

func TestFrame_LongPathIsCutAtItsStart(t *testing.T) {
	t.Parallel()
	dir := "/work/" + strings.Repeat("deeper/", 20) + "acme"
	h := newVT(t, results.Found{Parent: dir, Dir: dir}, func(string) results.Results { return build(tabs{"Scope": {scopeRows(1)}}) })
	h.run(h.m.Init())
	head := strings.TrimRight(h.header(), " ")
	if !strings.HasPrefix(head, "nyx view  acme  …") {
		t.Errorf("header %q does not cut the path at its start", head)
	}
	if !strings.HasSuffix(head, "deeper/deeper/acme") {
		t.Errorf("header %q does not keep the path's end", head)
	}
	if w := layout.Measure(head); w > 80 {
		t.Errorf("header is %d cells", w)
	}
}

func TestFrame_TooSmallShowsOnlyTheMessage(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}})
	for _, size := range [][2]int{{79, 16}, {80, 15}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			t.Parallel()
			h := open(t, res, atSize(size[0], size[1]))
			if got := strings.TrimSpace(h.raw()); got != sizeMessage {
				t.Errorf("frame = %q, want only %q", got, sizeMessage)
			}
			h.resize(80, 16)
			checkChrome(t, h)
			screentest.MustHave(t, h.bodyText(), "candidates.csv")
		})
	}
	t.Run("shrinking", func(t *testing.T) {
		t.Parallel()
		h := open(t, res, atSize(100, 30))
		screentest.MustHave(t, h.header(), "nyx view")
		h.resize(79, 16)
		if got := strings.TrimSpace(h.raw()); got != sizeMessage {
			t.Errorf("frame = %q, want only %q", got, sizeMessage)
		}
	})
}

func TestFrame_ResizeRedrawsAtTheNewWidth(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
	checkChrome(t, h)
	h.resize(120, 30)
	checkChrome(t, h)
	if w := layout.Measure(h.rule()); w != 120 {
		t.Errorf("rule is %d cells after a resize to 120", w)
	}
	h.resize(90, 20)
	checkChrome(t, h)
}

// everyTab has a file in each of the eight tabs, several in some.
func everyTab() (results.Results, map[string][]string) {
	files := map[string][]string{
		"Scope":         {"scope.csv", "candidates.csv", "excluded.csv"},
		"Hosts":         {"subdomains.txt", "unresolved.txt", "wildcard-excluded.txt", "resolutions.csv", "ips.csv", "provider-hosts.csv"},
		"Web":           {"web-services.csv", "urls.csv"},
		"Services":      {"open-ports.csv", "email-posture.csv"},
		"Third parties": {"third-parties.csv", "code-mentions.csv"},
		"Findings":      {"risk-takeover.csv", "risk-storage.csv", "risk-sensitive-paths.csv", "risk-email.csv", "risk-ports.csv", "risk-certificates.csv", "risk-web-posture.csv", "risk-eol-software.csv", "risk-origin-exposure.csv", "risk-abusive-network.csv", "risk-zz-later.csv", "storage-unattributed.csv"},
		"Changes":       {"changes.csv"},
		"Other":         {"alpha.csv", "notes.txt"},
	}
	ts := tabs{}
	for tab, names := range files {
		for i, name := range names {
			if strings.HasSuffix(name, ".txt") {
				ts[tab] = append(ts[tab], newTXT(name, fmt.Sprintf("line%d.example.com", i)))
				continue
			}
			ts[tab] = append(ts[tab], results.NewCSV(name, dated("value"), current(fmt.Sprintf("cell%d", i))))
		}
	}
	return build(ts), files
}

func TestTabs_EveryTabAndFileInOrder(t *testing.T) {
	t.Parallel()
	res, files := everyTab()
	h := open(t, res, atSize(80, 60))
	if !strings.HasPrefix(h.tabRow(), "[Scope]") {
		t.Errorf("the viewer opens on %q, want Scope", h.tabRow())
	}
	row := h.tabRow()
	at := -1
	for _, name := range tabOrder {
		i := strings.Index(row, name)
		if i <= at {
			t.Errorf("tab %q is missing or out of order in %q", name, row)
		}
		at = i
	}
	for _, name := range tabOrder {
		h.toTab(name)
		var got []string
		for _, l := range h.body() {
			if _, rest, ok := strings.Cut(l, "▾ "); ok {
				f, _, _ := strings.Cut(rest, " ")
				got = append(got, f)
			}
		}
		if strings.Join(got, " ") != strings.Join(files[name], " ") {
			t.Errorf("%s shows %q, want %q", name, got, files[name])
		}
	}
}

func TestTabs_OtherIsShownOnlyWhenTheResultsHaveIt(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	screentest.MustHave(t, h.tabRow(), "Changes")
	screentest.MustNotHave(t, h.tabRow(), "Other")
	h = open(t, build(tabs{"Scope": {scopeRows(1)}, "Other": {results.NewCSV("alpha.csv", []string{"a"}, []string{"x"}), newTXT("zulu.txt", "y")}}))
	if !strings.HasSuffix(strings.TrimRight(h.tabRow(), " "), "Other") {
		t.Errorf("tab row %q does not end with Other", h.tabRow())
	}
	h.toTab("Other")
	body := h.bodyText()
	screentest.MustHave(t, body, "alpha.csv", "zulu.txt")
	if strings.Index(body, "alpha.csv") > strings.Index(body, "zulu.txt") {
		t.Errorf("Other's files are out of order:\n%s", body)
	}
}

// With Scope alone holding a file, every other tab is marked empty: the marker takes a
// non-selected tab's closing blank and follows the selected tab's bracket. The button that shows
// nyx setup ends the row.
func TestTabs_EmptyTabsAreMarked(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}))
	if got, want := h.tabRow(), "[Scope]  Hosts∅  Web∅  Services∅  Third parties∅  Findings∅  Changes∅    S Setup"; got != want {
		t.Errorf("tab row = %q\nwant       %q", got, want)
	}
	h.press("right")
	if got, want := h.tabRow(), " Scope  [Hosts]∅  Web∅  Services∅  Third parties∅  Findings∅  Changes∅   S Setup"; got != want {
		t.Errorf("tab row = %q\nwant       %q", got, want)
	}
	body := h.bodyText()
	if !strings.Contains(strings.ToLower(body), "no files") {
		t.Errorf("the empty tab's body does not say no files were written for it:\n%s", body)
	}
	screentest.MustNotHave(t, body, "▾", "▸", "candidates.csv")
	if _, l2 := h.footer(); strings.TrimSpace(l2) != "" {
		t.Errorf("footer line 2 on an empty tab = %q, want blank", l2)
	}
}

// Eight tabs, seven of them empty, fit in 80 columns whichever is selected.
func TestTabs_EightTabsFitEightyColumns(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Other": {results.NewCSV("alpha.csv", []string{"a"}, []string{"x"})}}))
	for i, name := range tabOrder {
		row := h.tabRow()
		if !strings.Contains(row, "["+name+"]") {
			t.Errorf("selection %d: tab row %q does not select %s", i, row, name)
		}
		want := 78 // the selected empty tab's marker follows its bracket
		if name == "Other" {
			want = 77
		}
		if w := layout.Measure(row); w != want {
			t.Errorf("with %s selected the tab row is %d cells, want %d: %q", name, w, want, row)
		}
		if strings.Count(row, "∅") != 7 {
			t.Errorf("with %s selected the tab row has %d empty markers, want 7: %q", name, strings.Count(row, "∅"), row)
		}
		h.press("right")
	}
}
