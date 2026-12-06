package setup

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

// skipRow is a procedure's row on the Skip tab from its Run box to its name: whether it runs, and
// whether a re-run refreshes it.
func skipRow(run, refresh bool, name string) string {
	return fmt.Sprintf("%-5s%-9s%s", checkbox(run), checkbox(refresh), name)
}

func TestSkipTab_OffersTheSkippableProceduresWithTheirDescriptions(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake())
	h.press("tab", "tab")
	f := h.view()
	for _, s := range testInfo().Procedures {
		screentest.MustHave(t, lineWith(f, skipRow(true, true, s.Name)), s.Does)
	}
	screentest.MustNotHave(t, f, "] resolve", " resolve ")
}

func TestSkipTab_ALongDescriptionWrapsAtItsColumn(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.info.Procedures[0].Does = "resolves hostnames and then keeps on going with a very long description that ends here"
	h := newTH(t, b, atSize(60, 16))
	h.press("tab", "tab")
	f := h.view()
	screentest.MustHave(t, f, "ends here")
	if maxWidth(f) > 60 {
		t.Errorf("a line is %d cells wide:\n%s", maxWidth(f), f)
	}
	first := lineWith(f, "resolves hostnames")
	col := strings.Index(first, "resolves")
	for l := range strings.SplitSeq(f, "\n") {
		if strings.Contains(l, "ends here") && (len(l) <= col || strings.TrimSpace(l[:col]) != "" || l[col] == ' ') {
			t.Errorf("the description's last line does not start at its column %d:\n%s", col, f)
		}
	}
}

func TestSkipTab_TogglingProceduresBuildsTheWholeListInOrder(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.Skip = []string{"web", "dns"}
	h := newTH(t, b)
	h.press("tab", "tab")
	screentest.MustHave(t, h.view(), skipRow(false, true, "web"), skipRow(false, true, "dns"), skipRow(true, true, "ports"))
	h.press("down", "enter") // initial skipped procedure
	h.press("up", "enter")   // initial enabled procedure
	screentest.MustHave(t, h.view(), skipRow(true, true, "dns"), skipRow(false, true, "ports"))
	h.press("ctrl+s")
	if h.m.changes() != 0 {
		t.Fatalf("not saved: %v", h.view())
	}
	if got, want := b.save(t, 0).Skip, []string{"web", "ports"}; !slices.Equal(got, want) {
		t.Errorf("Skip = %v, want %v", got, want)
	}
}

func TestSkipTab_ProblemEntriesAreRemovedOneAtATime(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.Skip = []string{"dns"}
	b.snap.SkipProblems = []SkipProblem{{Entry: "foo", Message: `unknown procedure "foo"`}, {Entry: "resolve", Message: `procedure "resolve" cannot be skipped`}}
	h := newTH(t, b)
	h.press("tab", "tab")
	screentest.MustHave(t, h.view(), "Skip!", "foo", "resolve")
	h.press("ctrl+s")
	if n, _, _ := b.counts(); n != 0 {
		t.Fatal("saved with problem entries still listed")
	}
	h.goTo(2, 4) // unknown entry
	h.press("x")
	f := h.view()
	screentest.MustNotHave(t, f, `unknown procedure "foo"`)
	screentest.MustHave(t, f, `procedure "resolve" cannot be skipped`, skipRow(false, true, "dns"))
	h.press("ctrl+s") // retain unrelated invalid entry
	if n, _, _ := b.counts(); n != 0 {
		t.Fatal("saved with one problem entry left")
	}
	h.press("delete")
	screentest.MustNotHave(t, h.view(), "cannot be skipped")
	h.press("ctrl+s")
	if len(b.saves) != 1 || !slices.Equal(b.save(t, 0).Skip, []string{"dns"}) {
		t.Fatalf("saved %+v: dns is kept", b.saves)
	}
}

func TestSkipTab_AWholeListProblemIsClearedByXOrByEditing(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"x", "toggle"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			b := newFake()
			b.snap.Skip = []string{"dns"}
			b.snap.SkipListProblem = `skip: "none" cannot be combined with procedure names`
			h := newTH(t, b)
			h.press("tab", "tab")
			screentest.MustHave(t, h.view(), `"none" cannot be combined`)
			if how == "x" {
				h.goTo(2, 4)
				h.press("x")
			} else {
				h.goTo(2, 1)
				h.press("enter")
			}
			screentest.MustNotHave(t, h.view(), "cannot be combined")
			h.press("ctrl+s")
			if len(b.saves) != 1 || b.save(t, 0).Skip == nil {
				t.Fatalf("saved %+v: the list is rewritten", b.saves)
			}
			for _, s := range b.save(t, 0).Skip {
				if s == "none" {
					t.Error("none was written")
				}
			}
		})
	}
}

func TestSkipTab_TogglingBackIsNoChangeAndEmptyingTheListWritesAnEmptyList(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.Skip = []string{"dns"}
	h := newTH(t, b)
	h.press("tab", "tab", "down", "enter", "enter")
	if h.m.changes() != 0 {
		t.Errorf("toggled and toggled back is %d changes", h.m.changes())
	}
	h.press("up", "enter") // empty list enables DNS again
	if h.m.changes() != 1 {
		t.Fatalf("changes = %d", h.m.changes())
	}
	h.press("ctrl+s")
	if b.save(t, 0).Skip == nil || len(b.save(t, 0).Skip) != 0 {
		t.Errorf("Skip = %#v, want an empty non-nil list", b.save(t, 0).Skip)
	}
}

func TestSkipTab_ScrollsToKeepTheSelectionVisible(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.info.Procedures = nil
	for i := range 37 {
		b.info.Procedures = append(b.info.Procedures, Procedure{Name: fmt.Sprintf("proc%02d", i), Does: "does a thing"})
	}
	h := newTH(t, b, atSize(60, 16))
	h.press("tab", "tab")
	for i := range 37 {
		f := h.view()
		if lineCount(f) > 16 {
			t.Fatalf("frame is %d lines", lineCount(f))
		}
		sel := "> " + skipRow(true, true, fmt.Sprintf("proc%02d", i))
		screentest.MustHave(t, f, sel)
		h.press("down")
	}
	// Scroll back to the earlier row.
	for i := 36; i >= 0; i-- {
		screentest.MustHave(t, h.view(), fmt.Sprintf("proc%02d", i))
		h.press("up")
	}
}

func TestSkipTab_ToggledBackEntriesKeepTheirFileOrder(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.Skip = []string{"ports", "web"}
	h := newTH(t, b)
	h.goTo(2, 1)
	h.press("enter", "enter") // ports off and on again
	h.goTo(2, 0)
	h.press("enter", "ctrl+s") // dns on
	if got, want := b.save(t, 0).Skip, []string{"ports", "web", "dns"}; !slices.Equal(got, want) {
		t.Errorf("Skip = %v, want %v", got, want)
	}
}

func TestSkipTab_EnterOnEachProblemRowSaysWhatXDoes(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.SkipProblems = []SkipProblem{{Entry: "foo", Message: `unknown procedure "foo"`}}
	b.snap.SkipListProblem = `skip: "none" cannot be combined with procedure names`
	h := newTH(t, b)
	h.goTo(2, 4)
	h.press("enter")
	screentest.MustHave(t, h.view(), "Press x to remove this entry")
	h.goTo(2, 5)
	h.press("enter")
	f := h.view()
	screentest.MustHave(t, f, "Press x to clear this problem")
	screentest.MustNotHave(t, f, "remove this entry")
}

func TestSkipTab_RTogglesWhetherARerunRefreshesAProcedure(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.NoRefresh = []string{"archived-pages"} // the default, for a procedure the tab doesn't list
	h := newTH(t, b)
	h.press("tab", "tab")
	screentest.MustHave(t, h.view(), "Run  Refresh", skipRow(true, true, "web"))
	h.goTo(2, 2)
	h.press("r")
	screentest.MustHave(t, h.view(), skipRow(true, false, "web"), "1 unsaved change")
	h.press("r")
	if h.m.changes() != 0 {
		t.Fatalf("toggled and toggled back is %d changes", h.m.changes())
	}
	h.press("r", "ctrl+s")
	if got, want := b.save(t, 0).NoRefresh, []string{"archived-pages", "web"}; !slices.Equal(got, want) {
		t.Errorf("NoRefresh = %v, want %v", got, want)
	}
	if b.save(t, 0).Skip != nil {
		t.Errorf("Skip = %v, want it unchanged", b.save(t, 0).Skip)
	}
}

func TestSkipTab_TheRefreshListIsSavedAsNoneWhenEmptyAndRemovedAtItsDefault(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		file []string
		want []string
	}{
		{"emptied", []string{"web"}, []string{"none"}},
		{"back to the default", []string{"archived-pages", "web"}, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := newFake()
			b.snap.NoRefresh = c.file
			h := newTH(t, b)
			h.goTo(2, 2)
			h.press("r", "ctrl+s")
			if got := b.save(t, 0).NoRefresh; got == nil || !slices.Equal(got, c.want) {
				t.Errorf("NoRefresh = %#v, want %#v", got, c.want)
			}
		})
	}
}

func TestSkipTab_RefreshListProblemsFollowSkipsAndAreRemovedByX(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.SkipProblems = []SkipProblem{{Entry: "foo", Message: `unknown procedure "foo"`}}
	b.snap.NoRefresh = []string{"web"}
	b.snap.NoRefreshProblems = []SkipProblem{{Entry: "bar", Message: `unknown procedure "bar" for --no-refresh or the no_refresh setting`}}
	b.snap.NoRefreshListProblem = `no_refresh: "none" cannot be combined with procedure names`
	h := newTH(t, b)
	h.press("tab", "tab")
	f := h.view()
	screentest.MustHave(t, f, "Skip!", `[!] foo: unknown procedure "foo"`, `[!] bar: unknown procedure "bar"`, `[!] no_refresh: "none"`)
	h.press("ctrl+s")
	if n, _, _ := b.counts(); n != 0 {
		t.Fatal("saved with problem entries still listed")
	}
	h.goTo(2, 5) // bar
	h.press("x")
	h.goTo(2, 5) // the list problem, now in bar's place
	h.press("x")
	h.goTo(2, 4)
	h.press("x", "ctrl+s")
	if len(b.saves) != 1 {
		t.Fatalf("saved %d times:\n%s", len(b.saves), h.view())
	}
	if got, want := b.save(t, 0).NoRefresh, []string{"web"}; !slices.Equal(got, want) {
		t.Errorf("NoRefresh = %v, want %v", got, want)
	}
	if got := b.save(t, 0).Skip; got == nil || len(got) != 0 {
		t.Errorf("Skip = %#v, want an empty list", got)
	}
}
