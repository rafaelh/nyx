package viewer

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// rrSource is a results directory whose contents a test changes between reads.
type rrSource struct {
	mu  sync.Mutex
	res results.Results
	err error
}

// set makes the next reads give res, or fail with err when it is not nil.
func (s *rrSource) set(res results.Results, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.res, s.err = res, err
}

func (s *rrSource) read(context.Context, string) (results.Results, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.res, s.err
}

// rrOpen opens testDir at 80×30, its first read giving first.
func rrOpen(t *testing.T, first results.Results, opts ...vtOpt) (*vt, *rrSource) {
	t.Helper()
	src := &rrSource{res: first}
	h := open(t, results.Results{}, append([]vtOpt{atSize(80, 30), reading(src.read)}, opts...)...)
	return h, src
}

// rrReread presses r and delivers the read it starts.
func rrReread(h *vt) {
	h.t.Helper()
	h.run(h.press("r"))
}

func rrExcluded(values ...string) results.Section {
	var rows [][]string
	for _, v := range values {
		rows = append(rows, current(v, "out of scope"))
	}
	return results.NewCSV("excluded.csv", dated("value", "reason"), rows...)
}

// rrSelected is the selected body line, failing the test unless it holds want.
func rrSelected(t *testing.T, h *vt, want string) (int, string) {
	t.Helper()
	i, l := h.selected()
	if !strings.Contains(l, want) {
		t.Errorf("the selection is %q (body line %d), want the line holding %q:\n%s", l, i, want, h.bodyText())
	}
	return i, l
}

// r shows the files and rows that have appeared and removes those that have gone, marking a tab
// that has lost its files with ∅; a third read gives the first frame back.
func TestReread_ShowsWhatAppearedAndRemovesWhatWent(t *testing.T) {
	t.Parallel()
	first := build(tabs{"Scope": {candidates(hostN(1), hostN(2)), rrExcluded("x.example.net")}})
	h, src := rrOpen(t, first)
	at := h.raw()
	screentest.MustHave(t, h.tabRow(), "Hosts∅")

	src.set(build(tabs{
		"Scope": {candidates(hostN(1), hostN(2), hostN(3))},
		"Hosts": {results.NewTXT("subdomains.txt", "s.example.com")},
	}), nil)
	rrReread(h)
	body := h.bodyText()
	screentest.MustHave(t, body, hostN(1), hostN(3))
	screentest.MustNotHave(t, body, "excluded.csv", "x.example.net")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	screentest.MustNotHave(t, h.tabRow(), "Hosts∅")
	h.toTab("Hosts")
	screentest.MustHave(t, h.bodyText(), "subdomains.txt", "s.example.com")

	src.set(first, nil)
	h.toTab("Scope")
	rrReread(h)
	if h.raw() != at {
		t.Errorf("reading the first files again does not give the first frame:\n%s\nwas\n%s", h.raw(), at)
	}
	if got := h.readDirs(); len(got) != 3 || got[1] != testDir || got[2] != testDir {
		t.Errorf("the reads were of %q, want testDir three times", got)
	}
}

// The tab in view stays in view.
func TestReread_KeepsTheTab(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1))}, "Findings": {grpEmail()}}))
	h.toTab("Findings")
	src.set(build(tabs{"Scope": {candidates(hostN(1))}, "Findings": {grpEmail(), grpPorts()}}), nil)
	rrReread(h)
	screentest.MustHave(t, h.tabRow(), "[Findings]")
	screentest.MustHave(t, h.bodyText(), "risk-ports.csv", "p1")
}

// The filter in force narrows what was read, rows new and old.
func TestReread_KeepsTheFilter(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates("alpha.example.com", "beta.example.com")}}))
	h.press("/")
	h.typeText("beta")
	h.press("enter")
	src.set(build(tabs{"Scope": {candidates("alpha.example.com", "beta.example.com", "beta2.example.com", "gamma.example.com")}}), nil)
	rrReread(h)
	body := h.bodyText()
	screentest.MustHave(t, body, "beta.example.com", "beta2.example.com")
	screentest.MustNotHave(t, body, "alpha.example.com", "gamma.example.com")
	screentest.MustHave(t, h.header(), "filter: beta")
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  2 of 4 rows"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
}

// Current-only stays on: a row no longer current is hidden, a new current row shown.
func TestReread_KeepsCurrentOnly(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2))}}))
	h.press("c")
	src.set(build(tabs{"Scope": {results.NewCSV("candidates.csv", candidateCols, candidateRow(hostN(1)), oldCandidateRow(hostN(2)), candidateRow(hostN(3)))}}), nil)
	rrReread(h)
	body := h.bodyText()
	screentest.MustHave(t, body, hostN(1), hostN(3))
	screentest.MustNotHave(t, body, hostN(2))
	screentest.MustHave(t, h.notice(), "current rows only")
}

// The sorts stay, a TXT file's and those of a tab not in view too, and place new rows.
func TestReread_KeepsTheSorts(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {slCandidates()}, "Hosts": {slSubdomains()}}))
	slChoose(t, h, "candidates.csv", "evidence_count")
	slChoose(t, h, "candidates.csv", "evidence_count")
	h.toTab("Hosts")
	slChoose(t, h, "subdomains.txt", "descending")
	h.toTab("Scope")

	cands := results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "b.example.com", "crt", "10", "low"),
		current("hostname", "a.example.com", "crt", "9", "high"),
		current("hostname", "c.example.com", "crt", "100", "medium"),
		current("hostname", "d.example.com", "crt", "50", "low"))
	subs := results.NewTXT("subdomains.txt", "b.example.com", "a.example.com", "c.example.com", "d.example.com")
	src.set(build(tabs{"Scope": {cands}, "Hosts": {subs}}), nil)
	rrReread(h)
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  4 rows  sorted by evidence_count ↓"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "candidates.csv by evidence_count descending", "c.example.com", "d.example.com", "b.example.com", "a.example.com")
	h.toTab("Hosts")
	if got, want := slHeading(h, "subdomains.txt"), "▾ subdomains.txt  4 lines  sorted ↓"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "subdomains.txt descending", "d.example.com", "c.example.com", "b.example.com", "a.example.com")
}

// A re-read decides a sort's kind again: a column that held only numbers and now holds text
// sorts as text.
func TestReread_DecidesASortsKindAgain(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {slCandidates()}}))
	slChoose(t, h, "candidates.csv", "evidence_count")
	slInOrder(t, h, "by evidence_count as numbers", "a.example.com", "b.example.com", "c.example.com")

	cands := results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "b.example.com", "crt", "10", "low"),
		current("hostname", "a.example.com", "crt", "9", "high"),
		current("hostname", "c.example.com", "crt", "100", "medium"),
		current("hostname", "d.example.com", "crt", "n/a", "low"))
	src.set(build(tabs{"Scope": {cands}}), nil)
	rrReread(h)
	slInOrder(t, h, "by evidence_count as text", "b.example.com", "c.example.com", "a.example.com", "d.example.com")
}

// A sort by a column the file no longer has is file order.
func TestReread_ASortByAColumnThatHasGoneIsFileOrder(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {slCandidates()}}))
	slChoose(t, h, "candidates.csv", "evidence_count")
	src.set(build(tabs{"Scope": {results.NewCSV("candidates.csv", dated("type", "value"),
		current("hostname", "b.example.com"),
		current("hostname", "a.example.com"),
		current("hostname", "c.example.com"))}}), nil)
	rrReread(h)
	if got, want := slHeading(h, "candidates.csv"), "▾ candidates.csv  3 rows"; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	slInOrder(t, h, "in file order", "b.example.com", "a.example.com", "c.example.com")
}

// Section and group folds stay, in the tab in view and in another.
func TestReread_KeepsTheFolds(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2)), rrExcluded("x.example.net")}, "Findings": {grpEmail()}}))
	h.toTab("Findings")
	grpSelect(t, h, "▾ medium")
	h.press("enter")
	h.toTab("Scope")
	grpSelect(t, h, "▾ excluded.csv")
	h.press("enter")

	email := results.NewCSV("risk-email.csv", grpEmailCols,
		current("low", "short.example", "t3", "d3"),
		current("high", "a.example.com", "t1", "d1"),
		current("medium", "longer-root.example.com", "t2", "d2"),
		current("high", "b.example.com", "t4", "d4"),
		current("medium", "m.example.com", "t6", "d6"))
	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3)), rrExcluded("x.example.net", "y.example.net")}, "Findings": {email}}), nil)
	rrReread(h)
	body := h.bodyText()
	screentest.MustHave(t, body, hostN(3), "▸ excluded.csv  2 rows", "▾ candidates.csv")
	screentest.MustNotHave(t, body, "x.example.net", "y.example.net")
	h.toTab("Findings")
	want := []string{"▾ risk-email.csv  5 rows", "▾ high  2 rows", "▸ medium  2 rows", "▾ low  1 row"}
	if got := grpHeadings(h); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("the headings after r are\n%q\nwant\n%q", got, want)
	}
	screentest.MustNotHave(t, h.bodyText(), " t2 ", " t6 ")
}

// A fold of a group that has gone is forgotten, so that g still folds the groups that are left
// when not all of them are folded, and unfolds them when all are.
func TestReread_ForgetsTheFoldOfAGroupThatHasGone(t *testing.T) {
	t.Parallel()
	// risk-email.csv without its medium row, and with another high one.
	noMedium := build(tabs{"Findings": {results.NewCSV("risk-email.csv", grpEmailCols,
		current("low", "short.example", "t3", "d3"),
		current("high", "a.example.com", "t1", "d1"),
		current("high", "b.example.com", "t4", "d4"),
		current("high", "c.example.com", "t5", "d5"))}})

	t.Run("some folded", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, build(tabs{"Findings": {grpEmail()}}))
		h.toTab("Findings")
		grpSelect(t, h, "▾ high")
		h.press("enter")
		grpSelect(t, h, "▾ medium")
		h.press("enter")
		src.set(noMedium, nil)
		rrReread(h)
		want := []string{"▾ risk-email.csv  4 rows", "▸ high  3 rows", "▾ low  1 row"}
		if got := grpHeadings(h); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("the headings after r are\n%q\nwant\n%q", got, want)
		}
		grpSelect(t, h, "risk-email.csv")
		if _, l2 := h.footer(); !strings.Contains(l2, "g Fold groups") {
			t.Errorf("footer line 2 = %q, want g Fold groups while low is unfolded", l2)
		}
		h.press("g")
		want = []string{"▾ risk-email.csv  4 rows", "▸ high  3 rows", "▸ low  1 row"}
		if got := grpHeadings(h); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("after g the headings are\n%q\nwant\n%q", got, want)
		}
	})

	t.Run("all folded", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, build(tabs{"Findings": {grpEmail()}}))
		h.toTab("Findings")
		h.press("g")
		src.set(noMedium, nil)
		rrReread(h)
		want := []string{"▾ risk-email.csv  4 rows", "▸ high  3 rows", "▸ low  1 row"}
		if got := grpHeadings(h); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("the headings after r are\n%q\nwant\n%q", got, want)
		}
		grpSelect(t, h, "risk-email.csv")
		if _, l2 := h.footer(); !strings.Contains(l2, "g Unfold groups") {
			t.Errorf("footer line 2 = %q, want g Unfold groups while every group is folded", l2)
		}
		h.press("g")
		want = []string{"▾ risk-email.csv  4 rows", "▾ high  3 rows", "▾ low  1 row"}
		if got := grpHeadings(h); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("after g the headings are\n%q\nwant\n%q", got, want)
		}
	})
}

// The selected row is found again in its own file by its values, though its dates changed and
// it moved, and though another file above has a row with the same values.
func TestReread_FindsTheSelectedRowAgain(t *testing.T) {
	t.Parallel()
	cols := dated("name", "note")
	row := func(name string) []string { return current(name, "x") }
	alpha := results.NewCSV("alpha.csv", cols, row("k1"), row("k2"))
	h, src := rrOpen(t, build(tabs{"Other": {alpha, results.NewCSV("bravo.csv", cols, row("k1"), row("k2"), row("k3"))}}))
	h.toTab("Other")
	grpSelect(t, h, "bravo.csv")
	h.press("down", "down")
	rrSelected(t, h, "k2")

	// k2 is now the last row, after k1 has taken its place.
	moved := []string{"k2", "x", "true", "2026-08-01", "2026-11-01"}
	src.set(build(tabs{"Other": {alpha, results.NewCSV("bravo.csv", cols, row("k3"), row("k1"), row("k4"), moved)}}), nil)
	rrReread(h)
	i, _ := rrSelected(t, h, "k2")
	if bravo := h.find("bravo.csv"); i <= bravo {
		t.Errorf("the selection is at body line %d, above bravo.csv's heading at %d:\n%s", i, bravo, h.bodyText())
	}
	screentest.MustHave(t, h.bodyText(), "k4")
}

// A row is found by its values by column name, though the file's columns have moved.
func TestReread_FindsARowWhoseColumnsMoved(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}))
	grpSelect(t, h, hostN(2))
	cols := dated("value", "type", "sources", "evidence_count", "confidence")
	row := func(host string) []string { return current(host, "hostname", "crt", "1", "low") }
	src.set(build(tabs{"Scope": {results.NewCSV("candidates.csv", cols, row(hostN(3)), row(hostN(1)), row(hostN(2)))}}), nil)
	rrReread(h)
	slInOrder(t, h, "as read again", hostN(3), hostN(1), hostN(2))
	rrSelected(t, h, hostN(2))
}

// A selected section heading, group heading, TXT line or detail line is found again where it has
// moved; a detail line's row is selected, as open details are closed.
func TestReread_FindsHeadingsLinesAndDetailsAgain(t *testing.T) {
	t.Parallel()
	// risk-email.csv with two more high rows, which move every later heading down.
	moreHigh := results.NewCSV("risk-email.csv", grpEmailCols,
		current("high", "e.example.com", "t7", "d7"),
		current("high", "f.example.com", "t8", "d8"),
		current("low", "short.example", "t3", "d3"),
		current("high", "a.example.com", "t1", "d1"),
		current("medium", "longer-root.example.com", "t2", "d2"),
		current("high", "b.example.com", "t4", "d4"))

	t.Run("group heading", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, grpFindings())
		h.toTab("Findings")
		grpSelect(t, h, "▾ medium")
		src.set(build(tabs{"Findings": {moreHigh, grpPorts()}}), nil)
		rrReread(h)
		screentest.MustHave(t, h.bodyText(), " t7 ")
		if got := grpSel(h); got != "▾ medium  1 row" {
			t.Errorf("the selection is %q, want ▾ medium  1 row:\n%s", got, h.bodyText())
		}
	})

	t.Run("section heading", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, grpFindings())
		h.toTab("Findings")
		grpSelect(t, h, "▾ risk-ports.csv")
		src.set(build(tabs{"Findings": {moreHigh, grpPorts()}}), nil)
		rrReread(h)
		screentest.MustHave(t, h.bodyText(), " t7 ")
		if got := grpSel(h); got != "▾ risk-ports.csv  3 rows" {
			t.Errorf("the selection is %q, want ▾ risk-ports.csv  3 rows:\n%s", got, h.bodyText())
		}
	})

	t.Run("text line", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, build(tabs{"Hosts": {slSubdomains()}}))
		h.toTab("Hosts")
		grpSelect(t, h, "a.example.com")
		src.set(build(tabs{"Hosts": {results.NewTXT("subdomains.txt", "x.example.com", "y.example.com", "b.example.com", "a.example.com", "c.example.com")}}), nil)
		rrReread(h)
		screentest.MustHave(t, h.bodyText(), "x.example.com")
		rrSelected(t, h, "a.example.com")
	})

	t.Run("detail line", func(t *testing.T) {
		t.Parallel()
		h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}))
		grpSelect(t, h, hostN(2))
		h.press("enter", "down")
		screentest.MustHave(t, h.bodyText(), "first_seen:")
		src.set(build(tabs{"Scope": {candidates(hostN(0), hostN(1), hostN(2), hostN(3))}}), nil)
		rrReread(h)
		i, _ := rrSelected(t, h, "first_seen:")
		if row := strings.Split(h.bodyText(), "\n")[i-1]; !strings.Contains(row, "▾ hostname  "+hostN(2)) {
			t.Errorf("the selected detail line is under %q, want %s's open row:\n%s", row, hostN(2), h.bodyText())
		}
	})
}

// The details open before a re-read stay open on the rows that show the same values, wherever
// those rows now are, and a row that has gone takes its open detail with it.
func TestReread_KeepsTheOpenDetails(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}))
	grpSelect(t, h, hostN(1))
	h.press("enter")
	grpSelect(t, h, hostN(3))
	h.press("enter")
	if got := strings.Count(h.bodyText(), "first_seen:"); got != 2 {
		t.Fatalf("%d details are open before r, want 2:\n%s", got, h.bodyText())
	}

	src.set(build(tabs{"Scope": {candidates(hostN(0), hostN(2), hostN(3))}}), nil)
	rrReread(h)
	body := h.bodyText()
	if got := strings.Count(body, "first_seen:"); got != 1 {
		t.Errorf("%d details are open after r, want 1, %s's:\n%s", got, hostN(3), body)
	}
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if strings.Contains(l, hostN(3)) && !strings.Contains(l, "hostname") {
			if i+1 >= len(lines) || !strings.Contains(strings.Join(lines[i+1:], "\n"), "first_seen:") {
				t.Errorf("%s's detail is not open after r:\n%s", hostN(3), body)
			}
			if !strings.Contains(l, "▾") {
				t.Errorf("%s's row is not marked open after r: %q", hostN(3), l)
			}
		}
	}
}

// When the selected row has gone, the selection keeps its place among the selectable lines, or
// the last of them when there are fewer.
func TestReread_ARowThatHasGoneKeepsTheSelectionsPlace(t *testing.T) {
	t.Parallel()
	five := build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3), hostN(4), hostN(5))}})

	h, src := rrOpen(t, five)
	grpSelect(t, h, hostN(3))
	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(4), hostN(5))}}), nil)
	rrReread(h)
	rrSelected(t, h, hostN(4))

	h, src = rrOpen(t, five)
	grpSelect(t, h, hostN(5))
	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}), nil)
	rrReread(h)
	rrSelected(t, h, hostN(3))
}

// A row now hidden by current-only is not selected: the selection keeps its place.
func TestReread_ARowNowHiddenByCurrentOnlyIsNotSelected(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}))
	h.press("c")
	grpSelect(t, h, hostN(2))
	src.set(build(tabs{"Scope": {results.NewCSV("candidates.csv", candidateCols, candidateRow(hostN(1)), oldCandidateRow(hostN(2)), candidateRow(hostN(3)))}}), nil)
	rrReread(h)
	screentest.MustNotHave(t, h.bodyText(), hostN(2))
	rrSelected(t, h, hostN(3))
}

// Every tab's selection is found again, not only the one in view.
func TestReread_KeepsEveryTabsSelection(t *testing.T) {
	t.Parallel()
	cols := dated("name", "note")
	row := func(name string) []string { return current(name, "x") }
	h, src := rrOpen(t, build(tabs{
		"Scope": {candidates(hostN(1), hostN(2), hostN(3))},
		"Other": {results.NewCSV("alpha.csv", cols, row("k1"), row("k2"), row("k3"))},
	}))
	grpSelect(t, h, hostN(2))
	h.toTab("Other")
	grpSelect(t, h, "k2")
	src.set(build(tabs{
		"Scope": {candidates(hostN(4), hostN(3), hostN(1), hostN(2))},
		"Other": {results.NewCSV("alpha.csv", cols, row("k3"), row("k1"), row("k2"))},
	}), nil)
	rrReread(h)
	slInOrder(t, h, "alpha.csv as read again", "k3", "k1", "k2")
	rrSelected(t, h, "k2")
	h.toTab("Scope")
	slInOrder(t, h, "candidates.csv as read again", hostN(4), hostN(3), hostN(1), hostN(2))
	rrSelected(t, h, hostN(2))
}

// A tab out of view whose selection a filter hides after a re-read moves it to the nearest row
// still shown, as it would without the re-read, rather than to the same place in the list.
func TestReread_AFilterAfterTheReadMovesATabsSelectionToTheNearestRow(t *testing.T) {
	t.Parallel()
	h, _ := rrOpen(t, build(tabs{"Scope": {candidates("alpha.test", "beta.test", "gamma.test", "delta.test", "omega.test", "zeta.test")}}))
	grpSelect(t, h, "gamma.test")
	h.toTab("Hosts")
	rrReread(h)
	h.press("/")
	h.typeText("ta") // beta, delta and zeta
	h.press("enter")
	h.toTab("Scope")
	rrSelected(t, h, "delta.test")
}

// When Other has gone while it is in view, Changes is shown.
func TestReread_OtherGoneShowsChanges(t *testing.T) {
	t.Parallel()
	changes := func(keys ...string) results.Section {
		var rows [][]string
		for _, k := range keys {
			rows = append(rows, []string{"added", "host", k})
		}
		return results.NewCSV("changes.csv", []string{"change", "kind", "key"}, rows...)
	}
	h, src := rrOpen(t, build(tabs{"Changes": {changes("a.example.com")}, "Other": {results.NewTXT("notes.txt", "a note")}}))
	h.toTab("Other")
	src.set(build(tabs{"Changes": {changes("a.example.com", "b.example.com")}}), nil)
	rrReread(h)
	row := h.tabRow()
	screentest.MustHave(t, row, "[Changes]")
	screentest.MustNotHave(t, row, "Other")
	body := h.bodyText()
	screentest.MustHave(t, body, "changes.csv", "b.example.com")
	screentest.MustNotHave(t, body, "notes.txt")
}

// A re-read that fails leaves what was last read, with the problem in the notice row until the
// next key press, and the time of the last read that succeeded.
func TestReread_AFailedReadKeepsTheLastRead(t *testing.T) {
	t.Parallel()
	clk := &clock{now: readAt}
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2))}}), clk.opt())
	grpSelect(t, h, hostN(2))
	body, row, head := h.body(), h.tabRow(), h.header()

	clk.set(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC))
	src.set(results.Results{}, errors.New("open /work/results/acme: permission denied\x1b[2J"))
	rrReread(h)
	if got, want := strings.TrimSpace(h.notice()), "Could not read the results: open /work/results/acme: permission denied"; got != want {
		t.Errorf("notice row = %q, want %q", got, want)
	}
	if h.bodyText() != strings.Join(body, "\n") || h.tabRow() != row || h.header() != head {
		t.Errorf("a failed re-read changed what is shown:\n%s\nwas\n%s", h.bodyText(), strings.Join(body, "\n"))
	}
	h.press("up")
	notice := h.notice()
	screentest.MustNotHave(t, notice, "Could not read")
	screentest.MustHave(t, notice, readStamp)
	rrSelected(t, h, hostN(1))

	src.set(build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}), nil)
	rrReread(h)
	screentest.MustHave(t, h.bodyText(), hostN(3))
	screentest.MustHave(t, h.notice(), "read 10:00:00")
}

// r after a first read that failed reads again, and shows the files.
func TestReread_RAfterAFailedFirstReadRecovers(t *testing.T) {
	t.Parallel()
	src := &rrSource{err: errors.New("boom")}
	h := open(t, results.Results{}, atSize(80, 30), reading(src.read))
	if got := strings.TrimSpace(h.notice()); got != "Could not read the results: boom" {
		t.Fatalf("notice row after the failed first read = %q", got)
	}
	src.set(build(tabs{"Scope": {candidates(hostN(1))}}), nil)
	rrReread(h)
	screentest.MustHave(t, h.bodyText(), "candidates.csv", hostN(1))
	notice := h.notice()
	screentest.MustNotHave(t, notice, "Could not read")
	screentest.MustHave(t, notice, readStamp)
}

// The notice row gives the local time of the last read, from Options.Now when it is applied.
func TestReread_TakesTheReadTimeFromNow(t *testing.T) {
	t.Parallel()
	clk := &clock{now: readAt}
	h, _ := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1))}}), clk.opt())
	screentest.MustHave(t, h.notice(), readStamp)
	clk.set(time.Date(2026, 11, 1, 23, 4, 5, 0, time.UTC))
	rrReread(h)
	notice := h.notice()
	screentest.MustHave(t, notice, "read 23:04:05")
	screentest.MustNotHave(t, notice, readStamp)
}

// r twice gives the same frame, which is the frame before it when nothing changed on disk: the
// selection, scroll, sort and folds all stay.
func TestReread_TwiceGivesTheSameFrame(t *testing.T) {
	t.Parallel()
	var hosts []string
	for i := range 30 {
		hosts = append(hosts, hostN(i+1))
	}
	h, _ := rrOpen(t, build(tabs{"Scope": {candidates(hosts...), rrExcluded("x.example.net")}}), atSize(80, 16))
	slChoose(t, h, "candidates.csv", "value")
	slChoose(t, h, "candidates.csv", "value")
	// Fold excluded.csv, then select a row of candidates.csv scrolled into view.
	h.press("end", "up", "enter", "up", "up", "up")
	screentest.MustHave(t, h.bodyText(), "▸ excluded.csv")
	before := h.raw()
	rrReread(h)
	once := h.raw()
	rrReread(h)
	if got := h.readDirs(); len(got) != 3 {
		t.Fatalf("the directory was read %d times, want 3", len(got))
	}
	if once != before {
		t.Errorf("r with nothing changed changed the frame:\n%s\nwas\n%s", once, before)
	}
	if h.raw() != once {
		t.Errorf("a second r gave another frame:\n%s\nwas\n%s", h.raw(), once)
	}
}

// rrGated is a Read whose call number gate (counting from 1) waits until its context ends or
// release closes, closing cancelled when it saw its context end, and then gives gated. The calls
// before it give before at once, and those after it after.
type rrGated struct {
	gate                 int
	before, gated, after results.Results
	release              chan struct{}
	cancelled            chan struct{}

	mu    sync.Mutex
	calls int
}

func newRRGated(gate int, before, gated, after results.Results) *rrGated {
	return &rrGated{gate: gate, before: before, gated: gated, after: after, release: make(chan struct{}), cancelled: make(chan struct{})}
}

func (g *rrGated) read(ctx context.Context, _ string) (results.Results, error) {
	g.mu.Lock()
	g.calls++
	n := g.calls
	g.mu.Unlock()
	switch {
	case n < g.gate:
		return g.before, nil
	case n > g.gate:
		return g.after, nil
	}
	select {
	case <-ctx.Done():
		close(g.cancelled)
	case <-g.release:
	}
	return g.gated, nil
}

// wait waits for the gated read to see its context end, failing the test when it does not
// within two seconds, and then lets it return.
func (g *rrGated) wait(t *testing.T) {
	t.Helper()
	select {
	case <-g.cancelled:
	case <-time.After(2 * time.Second):
		t.Error("r did not cancel the read under way")
	}
	close(g.release)
}

// rrStale runs cmd in the background, for its messages to be delivered later.
func rrStale(cmd tea.Cmd) <-chan []tea.Msg {
	ch := make(chan []tea.Msg, 1)
	go func() { ch <- collect(cmd) }()
	return ch
}

// r while the first read is under way cancels it and reads again; the first read's result is
// dropped, whether it arrives before the second's or after it.
func TestReread_RDuringTheFirstReadRestartsIt(t *testing.T) {
	t.Parallel()
	g := newRRGated(1, results.Results{}, namedScope("first.example.com"), namedScope("second.example.com"))
	h := newVT(t, results.Found{Parent: testDir, Dir: testDir}, nil, reading(g.read))
	stale := rrStale(h.m.Init())
	h.snap()
	again := h.press("r")
	if again == nil {
		t.Fatal("r during the first read returned no command")
	}
	g.wait(t)
	old := <-stale
	for _, msg := range old {
		h.send(msg)
	}
	screentest.MustNotHave(t, h.bodyText(), "first.example.com")
	screentest.MustNotHave(t, h.notice(), "Could not read")
	h.run(again)
	screentest.MustHave(t, h.bodyText(), "second.example.com")
	for _, msg := range old {
		h.send(msg)
	}
	body := h.bodyText()
	screentest.MustHave(t, body, "second.example.com")
	screentest.MustNotHave(t, body, "first.example.com")
	if got := h.readDirs(); len(got) != 2 {
		t.Errorf("the directory was read %d times, want twice", len(got))
	}
}

// While a re-read is under way the tabs last read stay shown; r again cancels it and reads
// again, and its result is dropped.
func TestReread_RDuringAReReadRestartsIt(t *testing.T) {
	t.Parallel()
	g := newRRGated(2, namedScope("first.example.com"), namedScope("middle.example.com"), namedScope("last.example.com"))
	h, _ := rrOpen(t, results.Results{}, reading(g.read))
	screentest.MustHave(t, h.bodyText(), "first.example.com")
	stale := rrStale(h.press("r"))
	screentest.MustHave(t, h.bodyText(), "first.example.com")
	again := h.press("r")
	if again == nil {
		t.Fatal("r during a re-read returned no command")
	}
	g.wait(t)
	old := <-stale
	for _, msg := range old {
		h.send(msg)
	}
	screentest.MustNotHave(t, h.bodyText(), "middle.example.com")
	h.run(again)
	screentest.MustHave(t, h.bodyText(), "last.example.com")
	for _, msg := range old {
		h.send(msg)
	}
	body := h.bodyText()
	screentest.MustHave(t, body, "last.example.com")
	screentest.MustNotHave(t, body, "middle.example.com", "first.example.com")
	if got := h.readDirs(); len(got) != 3 {
		t.Errorf("the directory was read %d times, want 3", len(got))
	}
}

// A sort list open when a read lands is closed.
func TestReread_ASortListOpenWhenTheReadLandsCloses(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {slCandidates()}}))
	src.set(build(tabs{"Scope": {slCandidates(), rrExcluded("x.example.net")}}), nil)
	read := h.press("r")
	h.press("s")
	slList(t, h, "candidates.csv")
	h.run(read)
	body := h.bodyText()
	screentest.MustNotHave(t, body, "Sort candidates.csv by")
	screentest.MustHave(t, body, "▾ candidates.csv", "x.example.net")
	if l1, _ := h.footer(); strings.TrimSpace(l1) == slFooter {
		t.Errorf("footer line 1 is still the sort list's: %q", l1)
	}
}

// The viewer reads the directory once when it opens, and again only on r.
func TestReread_NeverRereadsOnItsOwn(t *testing.T) {
	t.Parallel()
	h, _ := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2))}, "Findings": {grpEmail()}}))
	for _, k := range []string{"down", "enter", "up", "right", "left", "z", "Z", "g", "?", "?", "c", "c", "/", "x", "enter", "s", "esc", "]", "["} {
		h.run(h.press(k))
	}
	h.resize(100, 40)
	if got := h.readDirs(); len(got) != 1 {
		t.Errorf("the directory was read %d times without r, want once", len(got))
	}
	rrReread(h)
	if got := h.readDirs(); len(got) != 2 {
		t.Errorf("after r the directory was read %d times, want twice", len(got))
	}
}

// tabNamed is the model's tab called name, failing the test when there is none.
func tabNamed(t *testing.T, h *vt, name string) *tabView {
	t.Helper()
	for _, tv := range h.m.tabs {
		if tv.name == name {
			return tv
		}
	}
	t.Fatalf("no tab called %s", name)
	return nil
}

// A re-read lays out only the tab in view; another takes its selection when it is next shown,
// even after more re-reads while it was not.
func TestReread_LaysOutATabWhenItIsNextShown(t *testing.T) {
	t.Parallel()
	h, src := rrOpen(t, build(tabs{"Scope": {candidates(hostN(1), hostN(2), hostN(3))}}))
	grpSelect(t, h, hostN(2))
	h.toTab("Hosts")
	for _, order := range [][]int{{4, 3, 1, 2}, {2, 5, 4, 3, 1}} {
		var hosts []string
		for _, n := range order {
			hosts = append(hosts, hostN(n))
		}
		src.set(build(tabs{"Scope": {candidates(hosts...)}}), nil)
		rrReread(h)
		if tv := tabNamed(t, h, "Scope"); tv.width != 0 || tv.lines != nil {
			t.Fatalf("after a re-read Scope, not in view, is laid out at width %d", tv.width)
		}
	}
	h.toTab("Scope")
	slInOrder(t, h, "candidates.csv as read again", hostN(2), hostN(5), hostN(4), hostN(3), hostN(1))
	rrSelected(t, h, hostN(2))
}

// A tab read again with the same Version keeps the sorts it worked out; one with another Version
// works them out again.
func TestReread_ATabWithTheSameVersionKeepsItsSorts(t *testing.T) {
	t.Parallel()
	read := func(version uint64) results.Results {
		r := build(tabs{"Scope": {candidates(hostN(1), hostN(2))}})
		r.Tabs[0].Version = version
		return r
	}
	h, src := rrOpen(t, read(1))
	marker := orderKey{section: 99}
	tabNamed(t, h, "Scope").orders[marker] = nil

	rrReread(h)
	if _, ok := tabNamed(t, h, "Scope").orders[marker]; !ok {
		t.Errorf("a re-read with the same Version did not keep the tab's sorts")
	}
	src.set(read(2), nil)
	rrReread(h)
	if _, ok := tabNamed(t, h, "Scope").orders[marker]; ok {
		t.Errorf("a re-read with another Version kept the tab's sorts")
	}
}
