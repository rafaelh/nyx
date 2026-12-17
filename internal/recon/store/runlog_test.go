package store_test

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// runsAt reads the change log through a read-only view of the database at p.
func runsAt(t *testing.T, p string) []store.LoggedRun {
	t.Helper()
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var runs []store.LoggedRun
	if err := ro.View(func(r store.Reader) (err error) { runs, err = r.Runs(); return err }); err != nil {
		t.Fatal(err)
	}
	return runs
}

// Each run is logged with its start and whether it had a baseline, and a later save of a run's
// changes replaces the earlier one with the baseline, leaving other runs' changes alone.
func TestRunLog_SavesEachRunsChanges(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	first, err := s.LogRun(false)
	if err != nil {
		t.Fatal(err)
	}
	rows := []store.ShownRow{{Kind: "hostname", Key: "a.example.com", Scope: "in-scope"}}
	if err := s.SaveShownLogging(rows, store.RunLog{Run: first.ID}); err != nil {
		t.Fatal(err)
	}
	c.advance(24 * time.Hour)
	second, err := s.LogRun(true)
	if err != nil {
		t.Fatal(err)
	}
	newB := store.LoggedChange{Change: "new", Kind: "hostname", Key: "b.example.com", Scope: "in-scope"}
	goneA := store.LoggedChange{Change: "gone", Kind: "hostname", Key: "a.example.com", Scope: "in-scope"}
	rows = []store.ShownRow{{Kind: "hostname", Key: "b.example.com", Scope: "in-scope"}}
	if err := s.SaveShownLogging(rows, store.RunLog{Run: second.ID, Changes: []store.LoggedChange{newB}}); err != nil {
		t.Fatal(err)
	}
	// The same baseline with more changes is still saved, as a later render of the run would.
	if err := s.SaveShownLogging(rows, store.RunLog{Run: second.ID, Changes: []store.LoggedChange{goneA, newB}}); err != nil {
		t.Fatal(err)
	}
	want := []store.LoggedRun{
		{ID: 1, Started: "2026-11-01T10:00:00Z", Baseline: false},
		{ID: 2, Started: "2026-11-02T10:00:00Z", Baseline: true, Changes: []store.LoggedChange{goneA, newB}},
	}
	if got := runsAt(t, p); !reflect.DeepEqual(got, want) {
		t.Errorf("runs\n got %+v\nwant %+v", got, want)
	}
}

// A version 1 database read without opening it for writing has no change log, and reads as
// having logged no runs.
func TestRunLog_OlderDatabaseHasNoRuns(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p)
	if got := runsAt(t, p); len(got) != 0 {
		t.Errorf("runs = %+v, want none", got)
	}
}
