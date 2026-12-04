package web

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// The budget is warned about when the run ends.
var _ run.EndWarner = (*textBudget)(nil)

// hostsFrom returns n distinct names below example.com, from the index from on.
func hostsFrom(prefix string, from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%05d.example.com", prefix, from+i)
	}
	return out
}

// numberRun is a number as a warning may write it, with or without thousands separators.
var numberRun = regexp.MustCompile(`\d{1,3}(?:,\d{3})+|\d+`)

// hasNumber reports whether s writes the number n, grouped by commas or not.
func hasNumber(s string, n int) bool {
	for _, m := range numberRun.FindAllString(s, -1) {
		if v, err := strconv.Atoi(strings.ReplaceAll(m, ",", "")); err == nil && v == n {
			return true
		}
	}
	return false
}

const budgetUnit = "https://www.example.com"

// checkWarning checks that a warning names the unit, the cap and the number left out.
func checkWarning(t *testing.T, w string, left int) {
	t.Helper()
	if !strings.Contains(w, budgetUnit) || !strings.Contains(w, "1,000") || !hasNumber(w, left) {
		t.Errorf("EndWarning() = %q, want the unit %s, the cap 1,000 and %d left out", w, budgetUnit, left)
	}
	if strings.Contains(w, "more than") {
		t.Errorf("EndWarning() = %q, want the exact number %d", w, left)
	}
}

func TestTextNames_KeepsDistinctNamesInOrder(t *testing.T) {
	t.Parallel()
	var c textNames
	for _, n := range []string{"b.example.com", "a.example.com", "b.example.com", "c.example.com", "a.example.com"} {
		if !c.add(n) {
			t.Fatalf("add(%q) stopped the scan of a small set", n)
		}
	}
	if want := []string{"b.example.com", "a.example.com", "c.example.com"}; !slices.Equal(c.names, want) {
		t.Errorf("names = %v, want %v", c.names, want)
	}
	if c.over {
		t.Error("a small set is over")
	}
}

// The set holds the cap plus the names counted as left out, and the next new name passes it.
func TestTextNames_BoundSetsOver(t *testing.T) {
	t.Parallel()
	if maxTextNames != 1000 || maxLeftOut != 10000 {
		t.Fatalf("maxTextNames, maxLeftOut = %d, %d, want 1000, 10000", maxTextNames, maxLeftOut)
	}
	var c textNames
	names := hostsFrom("h", 0, maxTextNames+maxLeftOut)
	for _, n := range names {
		if !c.add(n) {
			t.Fatalf("add(%q) stopped the scan within the bound", n)
		}
	}
	if len(c.names) != maxTextNames+maxLeftOut || c.over {
		t.Fatalf("at the bound: %d names, over %v; want %d, false", len(c.names), c.over, maxTextNames+maxLeftOut)
	}
	if !c.add(names[0]) || c.over {
		t.Error("a name already in the set at the bound stopped the scan")
	}
	past := "past.example.com"
	if c.add(past) {
		t.Error("the first new name past the bound did not stop the scan")
	}
	if !c.over {
		t.Error("the first new name past the bound did not set over")
	}
	if len(c.names) != maxTextNames+maxLeftOut || slices.Contains(c.names, past) {
		t.Errorf("past the bound: %d names (holds %s: %v), want %d without it",
			len(c.names), past, slices.Contains(c.names, past), maxTextNames+maxLeftOut)
	}
}

// underExample lets through the names below example.com.
func underExample(n string) bool { return strings.HasSuffix(n, ".example.com") }

// The names keep does not take and later lets through are kept for a root added later: once
// each, in the order first read, never a name that was taken, and up to maxLaterNames.
func TestTextNames_KeepsNamesForLater(t *testing.T) {
	t.Parallel()
	later := func(n string) bool { return !underExample(n) && dnsname.BelowPublicDomain(n) }
	c := textNames{later: later}
	c.read(egress.Response{Status: 200, Body: []byte(
		`api.other.net e.target.value www.example.com cdn.other.org api.other.net this.props.children other.net`)}, underExample)
	if want := []string{"www.example.com"}; !slices.Equal(c.names, want) {
		t.Errorf("names = %v, want %v", c.names, want)
	}
	if want := []string{"api.other.net", "cdn.other.org"}; !slices.Equal(c.laterNames, want) {
		t.Errorf("laterNames = %v, want %v", c.laterNames, want)
	}

	var many []string
	for i := range maxLaterNames + 5 {
		many = append(many, fmt.Sprintf("h%05d.other.net", i))
	}
	full := textNames{later: later}
	full.read(egress.Response{Status: 200, Body: []byte(strings.Join(many, " ") + " late.example.com")}, underExample)
	if len(full.laterNames) != maxLaterNames || full.laterNames[maxLaterNames-1] != many[maxLaterNames-1] {
		t.Errorf("kept %d names for later, want the first %d", len(full.laterNames), maxLaterNames)
	}
	if !slices.Equal(full.names, []string{"late.example.com"}) {
		t.Errorf("a full later list stopped the names being taken: %v", full.names)
	}

	var none textNames
	none.read(egress.Response{Status: 200, Body: []byte("api.other.net")}, underExample)
	if len(none.laterNames) != 0 {
		t.Errorf("a collector without a later rule kept %v", none.laterNames)
	}
}

// A response is read header values first, by sorted header key, then the body; the names of
// headers are not read.
func TestTextNames_ReadsHeaderValuesThenTheBody(t *testing.T) {
	t.Parallel()
	resp := egress.Response{
		Status: 200,
		Header: map[string][]string{
			"X-B":             {"b.example.com"},
			"A-Policy":        {"https://a.example.com other.net", "*.a2.example.com"},
			"Api.example.com": {"1"},
		},
		Body: []byte("<!-- body.example.com and a.example.com, not api.other.net --> end"),
	}
	var c textNames
	c.read(resp, underExample)
	want := []string{"a.example.com", "a2.example.com", "b.example.com", "body.example.com"}
	if !slices.Equal(c.names, want) {
		t.Errorf("names = %v, want %v", c.names, want)
	}
	if slices.Contains(c.names, "api.example.com") {
		t.Error("the name of a header was read")
	}
	if c.over {
		t.Error("one response of four names is over")
	}
}

// Header values are read by header key in sorted order, whatever order the map gives and whatever
// the names' own order, so a job that reaches its bound in the headers keeps the names of the keys
// that sort first.
func TestTextNames_ReadsHeaderKeysInSortedOrder(t *testing.T) {
	t.Parallel()
	const n = 40
	header := map[string][]string{}
	var want []string
	for i := range n {
		// The names sort the other way from their keys.
		name := fmt.Sprintf("h%02d.example.com", n-1-i)
		header[fmt.Sprintf("X-%02d", i)] = []string{name}
		want = append(want, name)
	}
	resp := egress.Response{Status: 200, Header: header}
	for range 5 { // each read ranges over the map in a fresh order
		var c textNames
		c.read(resp, underExample)
		if !slices.Equal(c.names, want) {
			t.Fatalf("names = %v,\nwant %v", c.names, want)
		}
	}

	const room = 10
	var c textNames
	for _, f := range hostsFrom("fill", 0, maxTextNames+maxLeftOut-room) {
		c.add(f)
	}
	c.read(resp, underExample)
	if got := c.names[maxTextNames+maxLeftOut-room:]; !slices.Equal(got, want[:room]) {
		t.Errorf("at the bound the headers gave %v, want those of the first %d keys %v", got, room, want[:room])
	}
	if !c.over {
		t.Error("a response with more names than the room left did not set over")
	}
}

// Once a job's collector passes its bound it stops scanning: nothing more of that response is
// read, and no later response is, so the take rule is asked of no name after the one that passed.
func TestTextNames_StopsScanningPastTheBound(t *testing.T) {
	t.Parallel()
	var c textNames
	fill := hostsFrom("fill", 0, maxTextNames+maxLeftOut)
	for _, f := range fill {
		c.add(f)
	}
	var asked []string
	keep := func(n string) bool {
		asked = append(asked, n)
		return underExample(n)
	}
	resp := egress.Response{
		Status: 200,
		Header: map[string][]string{
			"A": {fill[0] + " past1.example.com past2.example.com"},
			"B": {"past3.example.com"},
		},
		Body: []byte("past4.example.com"),
	}
	c.read(resp, keep)
	if want := []string{"past1.example.com"}; !slices.Equal(asked, want) {
		t.Errorf("the take rule was asked of %v, want only %v: the scan went on past the bound", asked, want)
	}
	if !c.over || len(c.names) != len(fill) {
		t.Errorf("over %v with %d names, want true with %d", c.over, len(c.names), len(fill))
	}

	asked = nil
	c.read(egress.Response{Status: 200, Header: map[string][]string{"A": {"later1.example.com"}}, Body: []byte("later2.example.com")}, keep)
	if len(asked) != 0 {
		t.Errorf("a response after the bound was read: the take rule was asked of %v", asked)
	}
}

// A body that the cap cut gives no name for the text that runs into the cut; an uncut body does.
func TestTextNames_ReadDropsTheNameAtACut(t *testing.T) {
	t.Parallel()
	body := []byte("see www.example.com and tail.example.com")
	var cut textNames
	cut.read(egress.Response{Status: 200, Body: body, Truncated: true}, underExample)
	if want := []string{"www.example.com"}; !slices.Equal(cut.names, want) {
		t.Errorf("truncated body: names = %v, want %v", cut.names, want)
	}
	var whole textNames
	whole.read(egress.Response{Status: 200, Body: body}, underExample)
	if want := []string{"www.example.com", "tail.example.com"}; !slices.Equal(whole.names, want) {
		t.Errorf("whole body: names = %v, want %v", whole.names, want)
	}
}

func TestTextBudget_TakesUpToTheCap(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, nil)
	names := hostsFrom("h", 0, maxTextNames+1)
	kept := b.admit(names, false)
	if len(kept) != maxTextNames {
		t.Errorf("kept %d of %d new names, want %d", len(kept), len(names), maxTextNames)
	}
	if last := names[maxTextNames]; slices.Contains(kept, last) {
		t.Errorf("the 1,001st new name %s was kept", last)
	}
	checkWarning(t, b.EndWarning(), 1)
}

func TestTextBudget_NothingLeftOutWarnsNothing(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, 400))
	if kept := b.admit(hostsFrom("h", 0, 600), false); len(kept) != 600 {
		t.Errorf("kept %d of 600 names under the cap", len(kept))
	}
	if w := b.EndWarning(); w != "" {
		t.Errorf("EndWarning() at the cap with nothing left out = %q, want none", w)
	}
}

// The names already taken count against the cap.
func TestTextBudget_SeedCounts(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, maxTextNames-10))
	if kept := b.admit(hostsFrom("h", 0, 20), false); len(kept) != 10 {
		t.Errorf("kept %d of 20 new names with 990 taken, want 10", len(kept))
	}
	checkWarning(t, b.EndWarning(), 10)
}

// A name already taken, from the seed or by an earlier job, is kept when the cap is full.
func TestTextBudget_KeepsATakenNameAtTheCap(t *testing.T) {
	t.Parallel()
	seed := hostsFrom("seed", 0, maxTextNames)
	b := newTextBudget(budgetUnit, seed)
	if kept := b.admit([]string{seed[5], "new.example.com"}, false); !slices.Equal(kept, []string{seed[5]}) {
		t.Errorf("at the cap kept %v, want only the seeded %s", kept, seed[5])
	}
	checkWarning(t, b.EndWarning(), 1)

	b = newTextBudget(budgetUnit, nil)
	names := hostsFrom("h", 0, maxTextNames)
	b.admit(names, false)
	if kept := b.admit([]string{names[0]}, false); !slices.Equal(kept, []string{names[0]}) {
		t.Errorf("at the cap kept %v, want the name taken earlier %s", kept, names[0])
	}
	if w := b.EndWarning(); w != "" {
		t.Errorf("EndWarning() = %q with nothing left out", w)
	}
}

// A name left out by several jobs counts once.
func TestTextBudget_CountsDistinctNamesLeftOut(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, maxTextNames))
	b.admit([]string{"x.example.com"}, false)
	b.admit([]string{"x.example.com", "y.example.com"}, false)
	checkWarning(t, b.EndWarning(), 2)
}

func TestTextBudget_ExactAtTenThousand(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, maxTextNames))
	b.admit(hostsFrom("h", 0, maxLeftOut), false)
	checkWarning(t, b.EndWarning(), maxLeftOut)
}

func TestTextBudget_MoreThanTenThousand(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, maxTextNames))
	b.admit(hostsFrom("h", 0, maxLeftOut+1), false)
	if w := b.EndWarning(); !strings.Contains(w, "more than 10,000") || !strings.Contains(w, budgetUnit) {
		t.Errorf("EndWarning() past 10,000 = %q, want the unit and \"more than 10,000\"", w)
	}
}

// A collector that passed its bound left out more names than it counted.
func TestTextBudget_OverIsMoreThanTenThousand(t *testing.T) {
	t.Parallel()
	b := newTextBudget(budgetUnit, hostsFrom("seed", 0, maxTextNames))
	b.admit([]string{"x.example.com"}, true)
	if w := b.EndWarning(); !strings.Contains(w, "more than 10,000") || !strings.Contains(w, budgetUnit) {
		t.Errorf("EndWarning() after over = %q, want the unit and \"more than 10,000\"", w)
	}
}

// Jobs admitting overlapping names at once never take more than the cap between them, and every
// name is either taken or left out.
func TestTextBudget_ConcurrentJobsKeepTheCap(t *testing.T) {
	t.Parallel()
	const jobs, step, total = 50, 34, 1700 // each name is admitted by two jobs
	pool := hostsFrom("h", 0, total)
	b := newTextBudget(budgetUnit, nil)
	var (
		mu   sync.Mutex
		kept = map[string]bool{}
		wg   sync.WaitGroup
	)
	for i := range jobs {
		names := make([]string, 0, 2*step)
		for j := range 2 * step {
			names = append(names, pool[(i*step+j)%total])
		}
		wg.Go(func() {
			got := b.admit(names, false)
			mu.Lock()
			defer mu.Unlock()
			for _, n := range got {
				kept[n] = true
			}
		})
	}
	wg.Wait()
	if len(kept) != maxTextNames {
		t.Errorf("jobs took %d distinct names between them, want %d", len(kept), maxTextNames)
	}
	checkWarning(t, b.EndWarning(), total-maxTextNames)
}

// newTextBudget returns the budget of a web service, with the names already taken from it.
func newTextBudget(service string, seed []string) *textBudget {
	return budgetOf(textUnit{name: service, per: perService, taken: seed})
}
