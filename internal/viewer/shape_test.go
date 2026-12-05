package viewer

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func TestShapeOf_HoldsWhatDoesNotChangeWithTheWidth(t *testing.T) {
	t.Parallel()
	sec := csvFile("notes.csv", []string{"name", "current", "note"},
		[]string{"a", "true", "a longer note"}, []string{"much longer name", "false"})
	sh := shapeOf(sec)
	if want := []int{16, 7, 13}; !slices.Equal(sh.natural, want) {
		t.Errorf("natural widths = %v, want %v", sh.natural, want)
	}
	if want := []int{0, 2}; !slices.Equal(sh.cand, want) {
		t.Errorf("candidates = %v, want %v", sh.cand, want)
	}
	if len(sh.styles) != 3 {
		t.Errorf("%d styles, want 3", len(sh.styles))
	}
}

func TestTabView_EnterFlattensWithoutLayingTheSectionsOutAgain(t *testing.T) {
	t.Parallel()
	sec := csvFile("notes.csv", dated("name"), current("alpha"), current("beta"))
	tv := newTabView(results.Tab{Name: "Other", Sections: []results.Section{sec}}, true, narrowing{})
	tv.rebuild(30) // too narrow for last_seen, so a row has a detail
	if len(tv.layouts) != 1 || len(tv.layouts[0].cols) == 0 {
		t.Fatalf("layouts after rebuild = %+v, want one with columns", tv.layouts)
	}
	before := len(tv.lines)
	tv.layouts[0].label = "kept" // a layout made again would lose it
	tv.selectAt(2, 10)           // the first row
	if !tv.enter() {
		t.Fatal("enter on a row did not change the lines")
	}
	tv.flatten()
	if tv.layouts[0].label != "kept" {
		t.Error("flatten laid the sections out again")
	}
	if len(tv.lines) <= before || len(tv.details) != 1 {
		t.Errorf("flatten gave %d lines (was %d) and %d open details, want more lines and one open", len(tv.lines), before, len(tv.details))
	}
}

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
		{"hello  world", 5, []string{"hello", "world"}},
		{"abc   ", 3, []string{"abc"}},
		{"日本", 1, []string{"日", "本"}}, // a character wider than w still gets a line of its own
		{"abcd", 2, []string{"ab", "cd"}},
	} {
		got := wrapValue(c.in, c.w)
		if !slices.Equal(got, c.want) {
			t.Errorf("wrapValue(%q, %d) = %q, want %q", c.in, c.w, got, c.want)
		}
		for _, l := range got {
			if layout.Measure(l) > c.w && layout.Measure(l) > 2 {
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

// The layout holds for any width, down to the one before the window's size is known.
func TestLayout_AnyWidthDrawsAtLeastOneColumn(t *testing.T) {
	t.Parallel()
	sec := csvFile("notes.csv", dated("alpha", "beta", "gamma"), current("aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"))
	for w := range 100 {
		l := shapeOf(sec).layout(w)
		if len(l.cols) == 0 || len(l.cols) != len(l.widths) {
			t.Fatalf("width %d draws columns %v with widths %v", w, l.cols, l.widths)
		}
		if slices.Contains(l.cols, results.ColumnIndex(sec.Header, "current")) {
			t.Errorf("width %d draws the current column", w)
		}
		if got := len(l.cols) + l.hidden; got != 5 {
			t.Errorf("width %d draws %d and hides %d of 5 columns", w, len(l.cols), l.hidden)
		}
	}
}
