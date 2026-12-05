package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

// sortListFooter is the footer while the sort list is open.
const sortListFooter = "↑/↓ Move  enter Sort  esc Close"

// escStep presses esc, failing when it quits.
func escStep(t *testing.T, h *vt, step string) {
	t.Helper()
	if quits(h.press("esc")) {
		t.Fatalf("esc %s quit", step)
	}
}

// esc does the first that applies: closes the field and clears its filter; closes the sort
// list; closes the key list; clears a filter in force; returns to the chooser; quits.
func TestEscChain_EachStepInTurn(t *testing.T) {
	t.Parallel()
	h := choose(t, abc, byNameOf(abc...))
	h.run(h.press("enter"))
	screentest.MustHave(t, h.bodyText(), "alpha.example.com")

	h.press("/")
	h.typeText("zz")
	screentest.MustNotHave(t, h.bodyText(), "alpha.example.com")
	escStep(t, h, "in the field")
	if c := fltCursor(h); c != nil {
		t.Error("the field is still open after esc")
	}
	screentest.MustHave(t, h.bodyText(), "alpha.example.com")
	screentest.MustNotHave(t, h.header(), "filter:")
	screentest.MustHave(t, h.header(), "nyx view  alpha")

	nrwFilter(h, "alpha")
	screentest.MustHave(t, h.header(), "filter: alpha")

	h.press("s")
	if l1, _ := h.footer(); strings.TrimRight(l1, " ") != sortListFooter {
		t.Fatalf("s did not open the sort list: footer %q", l1)
	}
	escStep(t, h, "in the sort list")
	if l1, _ := h.footer(); strings.TrimRight(l1, " ") == sortListFooter {
		t.Error("esc did not close the sort list")
	}
	screentest.MustHave(t, h.header(), "filter: alpha")
	screentest.MustHave(t, h.bodyText(), "alpha.example.com")

	h.press("?")
	if l1, _ := h.footer(); !strings.Contains(l1, "?/esc Close") {
		t.Fatalf("? did not open the key list: footer %q", l1)
	}
	escStep(t, h, "in the key list")
	screentest.MustHave(t, h.bodyText(), "▾ candidates.csv")
	screentest.MustHave(t, h.header(), "filter: alpha")

	escStep(t, h, "with a filter in force")
	screentest.MustNotHave(t, h.header(), "filter:")
	screentest.MustHave(t, h.header(), "nyx view  alpha")
	if got := curHeading(h, "candidates.csv"); got != "▾ candidates.csv  1 row" {
		t.Errorf("once the filter is cleared the heading is %q, want the plain count", got)
	}

	escStep(t, h, "in the viewer")
	checkChooser(t, h)

	if !quits(h.press("esc")) {
		t.Error("esc in the chooser did not quit")
	}
}

// In a viewer not opened from a chooser, esc clears a filter in force, then quits.
func TestEscChain_ClearsAFilterThenQuits(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {candidates("one.example.com", "two.example.com")}}))
	nrwFilter(h, "two")
	escStep(t, h, "with a filter in force")
	screentest.MustNotHave(t, h.header(), "filter:")
	screentest.MustHave(t, h.bodyText(), "one.example.com", "two.example.com")
	if !quits(h.press("esc")) {
		t.Error("esc with no filter did not quit")
	}
}

// esc never folds or unfolds: clearing the field's filter or a filter in force leaves the
// folds as they were.
func TestEscChain_NeverChangesAFold(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, build(tabs{"Findings": {nrwEmail(), nrwPorts()}}), atSize(80, 40))
	grpSelect(t, h, "▾ medium")
	h.press("enter")
	grpSelect(t, h, "▾ risk-ports.csv")
	h.press("enter")
	folded := grpHeadings(h)
	if !slices.Contains(folded, "▸ medium  2 rows") || !slices.Contains(folded, "▸ risk-ports.csv  4 rows") {
		t.Fatalf("headings once folded = %q", folded)
	}
	h.press("/")
	h.typeText("spf")
	escStep(t, h, "in the field")
	if got := grpHeadings(h); !slices.Equal(got, folded) {
		t.Errorf("after esc in the field the headings are %q, want %q", got, folded)
	}
	nrwFilter(h, "spf")
	escStep(t, h, "with a filter in force")
	if got := grpHeadings(h); !slices.Equal(got, folded) {
		t.Errorf("after esc cleared the filter the headings are %q, want %q", got, folded)
	}
}

// esc never folds: with a section folded or a detail open it still quits.
func TestEsc_NeverFolds(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {scopeRows(3)}})
	h := open(t, res)
	h.press("down", "enter")
	if !strings.Contains(h.bodyText(), "first_seen:") {
		t.Fatalf("enter on a row showed no detail:\n%s", h.bodyText())
	}
	if !quits(h.press("esc")) {
		t.Error("esc with a detail open did not quit")
	}
	h = open(t, res)
	h.press("enter")
	if !strings.Contains(h.bodyText(), "▸ candidates.csv") {
		t.Fatalf("enter on the heading did not fold it:\n%s", h.bodyText())
	}
	if !quits(h.press("esc")) {
		t.Error("esc with a section folded did not quit")
	}
}
