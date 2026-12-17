package query_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// loggedRun is a logged run started on day (YYYY-MM-DD) with changes written as
// "change kind key".
func loggedRun(id int64, day string, baseline bool, changes ...string) store.LoggedRun {
	r := store.LoggedRun{ID: id, Started: day + "T09:00:00Z", Baseline: baseline}
	for _, c := range changes {
		f := strings.SplitN(c, " ", 3)
		r.Changes = append(r.Changes, store.LoggedChange{Change: f[0], Kind: f[1], Key: f[2], Scope: "in-scope"})
	}
	return r
}

// changed is the list's changes as "change kind key", in order.
func changed(l *query.ChangeList) []string {
	var out []string
	for _, c := range l.Changes {
		out = append(out, c.Change+" "+c.Kind+" "+c.Key)
	}
	return out
}

func runIDs(l *query.ChangeList) []int64 {
	var out []int64
	for _, r := range l.Runs {
		out = append(out, r.Run)
	}
	return out
}

var log4 = []store.LoggedRun{
	loggedRun(1, "2026-11-01", false),
	loggedRun(2, "2026-11-08", true, "new hostname a.example.com", "gone hostname old.example.com", "new hostname flap.example.com"),
	loggedRun(3, "2026-11-15", true, "gone hostname a.example.com", "gone hostname flap.example.com", "new finding dns|caa-missing|example.com"),
	loggedRun(4, "2026-11-22", true, "returned hostname flap.example.com", "returned hostname old.example.com", "new hostname b.example.com"),
}

// With no --since, the list is the last run's changes as it logged them.
func TestChanges_DefaultIsTheLastRun(t *testing.T) {
	t.Parallel()
	l, err := query.Changes(log4, query.Since{}, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"new hostname b.example.com", "returned hostname flap.example.com", "returned hostname old.example.com"}
	if got := changed(l); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
	if got := runIDs(l); !slices.Equal(got, []int64{4}) || len(l.Log) != 4 || l.Note != "" {
		t.Errorf("runs %v, log %d, note %q", got, len(l.Log), l.Note)
	}
}

// Combined runs report the difference between the output before the first and after the last: an
// entry that went and came back is no change, one that came and went is none either, and one
// absent before keeps the kind of change it first had.
func TestChanges_SinceARunNetsTheRunsAfterIt(t *testing.T) {
	t.Parallel()
	l, err := query.Changes(log4, query.Since{Run: 1}, "1")
	if err != nil {
		t.Fatal(err)
	}
	// a.example.com came and went; old.example.com went and came back. flap.example.com was new
	// in run 2, so it is new however often it went since.
	want := []string{"new finding dns|caa-missing|example.com", "new hostname b.example.com", "new hostname flap.example.com"}
	if got := changed(l); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
	if got := runIDs(l); !slices.Equal(got, []int64{2, 3, 4}) {
		t.Errorf("runs = %v", got)
	}

	l, err = query.Changes(log4, query.Since{Run: 2}, "2")
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"new finding dns|caa-missing|example.com", "new hostname b.example.com", "returned hostname old.example.com", "gone hostname a.example.com"}
	if got := changed(l); !slices.Equal(got, want) {
		t.Errorf("since run 2: changes = %q, want %q", got, want)
	}
}

// A date selects the runs started on or after it.
func TestChanges_SinceADate(t *testing.T) {
	t.Parallel()
	l, err := query.Changes(log4, query.Since{Date: "2026-11-15"}, "2026-11-15")
	if err != nil {
		t.Fatal(err)
	}
	if got := runIDs(l); !slices.Equal(got, []int64{3, 4}) {
		t.Errorf("runs = %v, want 3 and 4", got)
	}
	l, err = query.Changes(log4, query.Since{Date: "2026-12-01"}, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Runs) != 0 || len(l.Changes) != 0 || l.Note != "no run has started since 2026-12-01" {
		t.Errorf("a date after every run: %+v", l)
	}
}

// When the runs start at a first run, or before the log does, the note says where the comparison
// really starts.
func TestChanges_NotesWhereTheComparisonStarts(t *testing.T) {
	t.Parallel()
	only, err := query.Changes(log4[:1], query.Since{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if only.Note != "run 1 was the engagement's first, so it had nothing to compare with" || len(only.Changes) != 0 {
		t.Errorf("a first run alone: %+v", only)
	}
	all, err := query.Changes(log4, query.Since{Date: "2026-10-01"}, "2026-10-01")
	if err != nil {
		t.Fatal(err)
	}
	if all.Note != "run 1 was the engagement's first, so these are the changes since its output" {
		t.Errorf("from a first run: note %q", all.Note)
	}
	// An engagement older than the log: its first logged run had a baseline.
	older := log4[1:]
	l, err := query.Changes(older, query.Since{Date: "2026-10-01"}, "2026-10-01")
	if err != nil {
		t.Fatal(err)
	}
	if l.Note != "the change log starts at run 2 on 2026-11-08; changes before then were not logged" {
		t.Errorf("before the log: note %q", l.Note)
	}
	none, err := query.Changes(nil, query.Since{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(none.Note, "no run has logged its changes") || none.Runs == nil || none.Changes == nil {
		t.Errorf("no log: %+v", none)
	}
}

// A run the log doesn't hold is an error that names the runs it does.
func TestChanges_UnknownRun(t *testing.T) {
	t.Parallel()
	_, err := query.Changes(log4, query.Since{Run: 9}, "9")
	if u, ok := errors.AsType[*query.UnknownRunError](err); !ok || u.Error() != "run 9 is not in the change log, which holds runs 1 to 4" {
		t.Errorf("err = %v", err)
	}
	_, err = query.Changes(nil, query.Since{Run: 1}, "1")
	if u, ok := errors.AsType[*query.UnknownRunError](err); !ok || u.Available != "no runs" {
		t.Errorf("err with no log = %v", err)
	}
}

func TestParseSince(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]query.Since{"3": {Run: 3}, "2026-11-01": {Date: "2026-11-01"}} {
		if got, err := query.ParseSince(in); err != nil || got != want {
			t.Errorf("ParseSince(%q) = %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"0", "-1", "yesterday", "2026-13-01", "2026/11/01"} {
		if _, err := query.ParseSince(in); err == nil {
			t.Errorf("ParseSince(%q) accepted it", in)
		}
	}
}
