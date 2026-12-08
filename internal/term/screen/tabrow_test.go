package screen_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
)

const (
	// viewerMinWidth is the narrowest window nyx view draws in.
	viewerMinWidth = 80
	// setupMinWidth is the narrowest window nyx setup draws in.
	setupMinWidth = 60
	// compactMost is the most cells nine tabs with every mark may take in the compact layout.
	compactMost = 78
)

// viewerNames are every tab nyx view can show, in order, with Other and Notes both present.
var viewerNames = []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes", "Other", "Notes"}

// namedTabs are tabs named names, painted as the viewer paints them, with a ∅ mark on each tab
// marked says is empty.
func namedTabs(d palette.Depth, names []string, marked func(string) bool) []screen.Tab {
	mark := screen.Paint(d, "faint", "∅")
	tabs := make([]screen.Tab, len(names))
	for i, n := range names {
		tabs[i] = screen.Tab{Label: screen.Line{screen.Paint(d, "name-dim", n)}}
		if marked(n) {
			tabs[i].Mark = &mark
		}
	}
	return tabs
}

func everyTab(string) bool { return true }

// markSets are the ways the viewer's nine tabs are marked in these tests: every tab empty, and
// Other and Notes holding something while the rest are empty.
var markSets = []struct {
	name   string
	marked func(string) bool
}{
	{"every tab marked", everyTab},
	{"Other and Notes unmarked", func(n string) bool { return n != "Other" && n != "Notes" }},
}

// compactPieces are what each tab draws in the compact layout at no colour: its name and mark
// with no blank around them, and the selected one's name in brackets before its mark.
func compactPieces(names []string, marked func(string) bool, selected int) []string {
	pieces := make([]string, len(names))
	for i, n := range names {
		p := n
		if i == selected {
			p = "[" + n + "]"
		}
		if marked(n) {
			p += "∅"
		}
		pieces[i] = p
	}
	return pieces
}

// fullRow is the full layout at no colour: the tabs joined by a space, the selected one in
// brackets, the others between blanks, and a mark in place of the closing blank or after "]".
func fullRow(labels []string, marked func(string) bool, selected int) string {
	pieces := make([]string, len(labels))
	for i, n := range labels {
		open, end := " ", " "
		if i == selected {
			open, end = "[", "]"
		}
		switch {
		case !marked(n):
			pieces[i] = open + n + end
		case i == selected:
			pieces[i] = open + n + end + "∅"
		default:
			pieces[i] = open + n + "∅"
		}
	}
	return strings.Join(pieces, " ")
}

func TestTabRow_NineTabsWithEveryMarkFitTheViewersMinimumWidthInTheCompactLayout(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		tabs := namedTabs(d, viewerNames, everyTab)
		for sel, name := range viewerNames {
			l := screen.TabRow(d, tabs, sel, viewerMinWidth)
			if got := l.Width(); got > compactMost {
				t.Errorf("depth %d, %s selected: the tab row takes %d cells, want at most %d", d, name, got, compactMost)
			}
			if got := layout.Measure(drawn(l)); got > compactMost {
				t.Errorf("depth %d, %s selected: the drawn tab row takes %d cells, want at most %d", d, name, got, compactMost)
			}
			if fitted := screen.Fit(l, viewerMinWidth); strings.Contains(fitted, "…") {
				t.Errorf("depth %d, %s selected: the tab row is cut at %d cells: %q", d, name, viewerMinWidth, fitted)
			}
		}
	}
}

func TestTabRow_TheCompactLayoutHasNoBlanksAroundNamesAndOneCellBetweenTabs(t *testing.T) {
	t.Parallel()
	for _, ms := range markSets {
		tabs := namedTabs(palette.None, viewerNames, ms.marked)
		for sel, name := range viewerNames {
			got := drawn(screen.TabRow(palette.None, tabs, sel, viewerMinWidth))
			pieces := compactPieces(viewerNames, ms.marked, sel)
			rest, ok := strings.CutPrefix(got, pieces[0])
			if !ok {
				t.Errorf("%s, %s selected: the row %q does not start with %q", ms.name, name, got, pieces[0])
				continue
			}
			r, _ := utf8.DecodeRuneInString(rest)
			sep := string(r)
			if r == utf8.RuneError || r == ' ' || layout.Measure(sep) != 1 {
				t.Errorf("%s, %s selected: the separator after the first tab is %q, want one cell that is not a blank, in %q", ms.name, name, sep, got)
				continue
			}
			if want := strings.Join(pieces, sep); got != want {
				t.Errorf("%s, %s selected: the compact tab row =\n %q\nwant\n %q", ms.name, name, got, want)
			}
			// "Third parties" holds the only blank, so it doesn't read as two tabs.
			if n := strings.Count(got, " "); n != 1 {
				t.Errorf("%s, %s selected: the compact tab row %q holds %d blanks, want only the one in Third parties", ms.name, name, got, n)
			}
		}
	}
}

func TestTabRow_EightTabsThatIncludeNotesKeepTheFullLayout(t *testing.T) {
	t.Parallel()
	names := []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes", "Notes"}
	for sel, name := range names {
		tabs := namedTabs(palette.None, names, everyTab)
		l := screen.TabRow(palette.None, tabs, sel, viewerMinWidth)
		if got, want := drawn(l), fullRow(names, everyTab, sel); got != want {
			t.Errorf("%s selected: the tab row at %d cells =\n %q\nwant the full layout\n %q", name, viewerMinWidth, got, want)
		}
		if got := l.Width(); got > viewerMinWidth {
			t.Errorf("%s selected: the tab row takes %d cells, more than %d", name, got, viewerMinWidth)
		}
		colour := namedTabs(palette.TrueColor, names, everyTab)
		if got, want := drawn(screen.TabRow(palette.TrueColor, colour, sel, viewerMinWidth)), drawn(screen.TabRow(palette.TrueColor, colour, sel, 1000)); got != want {
			t.Errorf("%s selected: at 24-bit colour the tab row at %d cells =\n %q\nwant the full layout\n %q", name, viewerMinWidth, got, want)
		}
	}
}

func TestTabRow_TheCompactLayoutIsUsedOnlyWhenTheFullRowDoesNotFit(t *testing.T) {
	t.Parallel()
	tabs := namedTabs(palette.None, viewerNames, everyTab)
	for sel, name := range viewerNames {
		full := fullRow(viewerNames, everyTab, sel)
		w := layout.Measure(full)
		if got := drawn(screen.TabRow(palette.None, tabs, sel, w)); got != full {
			t.Errorf("%s selected: at %d cells, where the full row just fits, the tab row =\n %q\nwant\n %q", name, w, got, full)
		}
		if got := drawn(screen.TabRow(palette.None, tabs, sel, 120)); got != full {
			t.Errorf("%s selected: at 120 cells the tab row =\n %q\nwant\n %q", name, got, full)
		}
		if got := screen.TabRow(palette.None, tabs, sel, w-1).Width(); got > compactMost {
			t.Errorf("%s selected: at %d cells, one short of the full row, the tab row takes %d cells, want the compact layout's %d at most", name, w-1, got, compactMost)
		}
	}
}

func TestTabAt_FindsEachTabInTheCompactLayoutAndTheSeparatorIsNoTab(t *testing.T) {
	t.Parallel()
	for _, ms := range markSets {
		tabs := namedTabs(palette.None, viewerNames, ms.marked)
		for sel, name := range viewerNames {
			want := make([]int, viewerMinWidth)
			for x := range want {
				want[x] = -1
			}
			x := 0
			for i, p := range compactPieces(viewerNames, ms.marked, sel) {
				for range layout.Measure(p) {
					want[x] = i
					x++
				}
				x++ // the separator, or past the last tab
			}
			for x, w := range want {
				if got := screen.TabAt(tabs, sel, viewerMinWidth, x); got != w {
					t.Errorf("%s, %s selected: TabAt(%d) = %d, want %d", ms.name, name, x, got, w)
				}
			}
		}
	}
}

// setupLabels are Setup's four tabs, each holding an unsaved change and an invalid value, the
// widest its tab row gets.
var setupLabels = []string{"Keys*!", "Settings*!", "Skip*!", "Threat data*!"}

func TestTabRow_SetupsTabsKeepTheFullLayoutAtSetupsMinimumWidth(t *testing.T) {
	t.Parallel()
	never := func(string) bool { return false }
	tabs := make([]screen.Tab, len(setupLabels))
	for i, s := range setupLabels {
		tabs[i] = screen.Tab{Label: screen.Line{screen.Plain(s)}}
	}
	for sel := range setupLabels {
		full := fullRow(setupLabels, never, sel)
		if got := drawn(screen.TabRow(palette.None, tabs, sel, setupMinWidth)); got != full {
			t.Errorf("%s selected: Setup's tab row at %d cells =\n %q\nwant\n %q", setupLabels[sel], setupMinWidth, got, full)
		}
		x := 0
		for i, s := range setupLabels {
			for range layout.Measure(s) + 2 {
				if got := screen.TabAt(tabs, sel, setupMinWidth, x); got != i {
					t.Errorf("%s selected: TabAt(%d) = %d, want %d", setupLabels[sel], x, got, i)
				}
				x++
			}
			if got := screen.TabAt(tabs, sel, setupMinWidth, x); got != -1 {
				t.Errorf("%s selected: TabAt(%d) over the gap or past the row = %d, want -1", setupLabels[sel], x, got)
			}
			x++
		}
	}
}
