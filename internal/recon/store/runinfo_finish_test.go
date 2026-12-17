package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// Finishing a run records its end time in the same transaction, so a run that completed has an
// end time even when the process stops before the run's own end is recorded (EndRun). A reader
// sees the run as finished, with that end.
func TestFinishRun_RecordsTheEnd(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, p := open(t, c, nil)
	started := c.t
	mustStart(t, s, []string{"dns"}, store.RunSettings{Ports: []int{443}, Skip: []string{}})
	c.advance(7 * time.Minute)
	if err := s.FinishRun(nil); err != nil {
		t.Fatal(err)
	}

	wantRunTime(t, s, "run_started_at", started)
	wantRunTime(t, s, "run_ended_at", c.t)
	rec := readRunInfo(t, p)
	if want := c.t.UTC().Format(time.RFC3339); rec.Ended != want || rec.Unfinished {
		t.Errorf("a run finished with no EndRun reads %+v, want ended %s and not unfinished", rec, want)
	}
}

// A run that was started and neither finished nor ended, as when its process dies, has no end
// time, and reads as unfinished.
func TestStartRunWith_AnUnendedRunHasNoEnd(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, p := open(t, c, nil)
	mustStart(t, s, nil, store.RunSettings{Ports: []int{443}, Skip: []string{}})
	c.advance(7 * time.Minute)

	wantUnset(t, s, "run_ended_at")
	if rec := readRunInfo(t, p); rec.Ended != "" || !rec.Unfinished {
		t.Errorf("a run never finished nor ended reads %+v, want no end and unfinished", rec)
	}
}

// Starting a run that keeps the refresh bookkeeping, as a verify run does, records its start and
// settings and clears the last end, but leaves an unfinished run unfinished, its refresh marks due
// and the backlog as it was; after a finished run, it leaves the run finished.
func TestStartRunKeeping_LeavesTheRefreshAsItWas(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, _ := open(t, c, nil)
	mustStart(t, s, []string{"dns", "ports"}, store.RunSettings{Ports: []int{443}, Skip: []string{}})
	mustEnd(t, s) // cut short: still unfinished, with both refreshes due
	c.advance(time.Hour)
	settings := store.RunSettings{Ports: []int{443}, Skip: []string{"crtsh"}}
	if err := s.StartRunKeeping(settings); err != nil {
		t.Fatal(err)
	}
	wantRunTime(t, s, "run_started_at", c.t)
	wantRunSettings(t, s, settings)
	wantUnset(t, s, "run_ended_at")
	if unfinished, err := s.RunUnfinished(); err != nil || !unfinished {
		t.Errorf("after an unfinished run, RunUnfinished = %v, %v; want true", unfinished, err)
	}
	for _, p := range []string{"dns", "ports"} {
		if due, err := s.RefreshDue(p); err != nil || !due {
			t.Errorf("RefreshDue(%s) = %v, %v; want true", p, due, err)
		}
	}

	if err := s.FinishRun([]string{"ports"}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartRunKeeping(settings); err != nil {
		t.Fatal(err)
	}
	if unfinished, err := s.RunUnfinished(); err != nil || unfinished {
		t.Errorf("after a finished run, RunUnfinished = %v, %v; want false", unfinished, err)
	}
	if backlog, err := s.Backlog(); err != nil || !slices.Equal(backlog, []string{"ports"}) {
		t.Errorf("Backlog = %v, %v; want [ports]", backlog, err)
	}
}
