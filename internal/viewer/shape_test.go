package viewer

import (
	"slices"
	"testing"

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
	if want := []int{0, 2}; !slices.Equal(sh.cand, want) || sh.current != 1 {
		t.Errorf("candidates = %v and current = %d, want %v and 1", sh.cand, sh.current, want)
	}
	if len(sh.styles) != 3 {
		t.Errorf("%d styles, want 3", len(sh.styles))
	}
}

func TestTabView_EnterFlattensWithoutLayingTheSectionsOutAgain(t *testing.T) {
	t.Parallel()
	sec := csvFile("notes.csv", dated("name"), current("alpha"), current("beta"))
	tv := newTabView(results.Tab{Name: "Other", Sections: []results.Section{sec}}, true)
	tv.rebuild(100)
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
