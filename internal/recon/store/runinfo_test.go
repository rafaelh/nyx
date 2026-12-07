package store_test

import (
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// aedt is a clock zone other than UTC, so the tests see that run times are stored in UTC.
var aedt = time.FixedZone("AEDT", 11*60*60)

func runClock() *clock { return &clock{t: time.Date(2026, 11, 1, 21, 30, 0, 0, aedt)} }

// wantRunTime checks that the metadata key holds want as an RFC 3339 time in UTC.
func wantRunTime(t *testing.T, s *store.Store, key string, want time.Time) {
	t.Helper()
	v, found, err := s.Meta(key)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Errorf("%s is not set, want %s", key, want.UTC().Format(time.RFC3339))
		return
	}
	got, err := time.Parse(time.RFC3339, v)
	if err != nil {
		t.Errorf("%s = %q, not an RFC 3339 time: %v", key, v, err)
		return
	}
	if _, offset := got.Zone(); offset != 0 {
		t.Errorf("%s = %q, not in UTC", key, v)
	}
	if !got.Equal(want) {
		t.Errorf("%s = %q, want %s", key, v, want.UTC().Format(time.RFC3339))
	}
}

func wantUnset(t *testing.T, s *store.Store, key string) {
	t.Helper()
	if v, found, err := s.Meta(key); err != nil || found {
		t.Errorf("%s = %q (found %v, err %v), want it unset", key, v, found, err)
	}
}

// wantRunSettings checks that run_settings is a JSON object with exactly the keys ports and skip,
// holding want.
func wantRunSettings(t *testing.T, s *store.Store, want store.RunSettings) {
	t.Helper()
	v, found, err := s.Meta("run_settings")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Errorf("run_settings is not set, want %+v", want)
		return
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v), &fields); err != nil {
		t.Errorf("run_settings = %q, not a JSON object: %v", v, err)
		return
	}
	if keys := slices.Sorted(maps.Keys(fields)); !slices.Equal(keys, []string{"ports", "skip"}) {
		t.Errorf("run_settings keys = %v, want [ports skip]", keys)
	}
	var got store.RunSettings
	if err := json.Unmarshal([]byte(v), &got); err != nil {
		t.Errorf("run_settings = %q: %v", v, err)
		return
	}
	if !slices.Equal(got.Ports, want.Ports) || !slices.Equal(got.Skip, want.Skip) {
		t.Errorf("run_settings = %s, want %+v", v, want)
	}
}

func mustStart(t *testing.T, s *store.Store, refresh []string, settings store.RunSettings) {
	t.Helper()
	if err := s.StartRunWith(refresh, settings); err != nil {
		t.Fatal(err)
	}
}

func mustEnd(t *testing.T, s *store.Store) {
	t.Helper()
	if err := s.EndRun(); err != nil {
		t.Fatal(err)
	}
}

// Starting a run records its start time and settings, marks the
// run unfinished and each procedure given as due a refresh.
func TestStartRunWith_RecordsTheStartAndSettings(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, _ := open(t, c, nil)
	settings := store.RunSettings{Ports: []int{80, 443}, Skip: []string{"ports"}}
	mustStart(t, s, []string{"dns"}, settings)

	wantRunTime(t, s, "run_started_at", c.t)
	wantRunSettings(t, s, settings)
	wantUnset(t, s, "run_ended_at")
	if unfinished, err := s.RunUnfinished(); err != nil || !unfinished {
		t.Errorf("RunUnfinished = %v, %v; want true", unfinished, err)
	}
	if due, err := s.RefreshDue("dns"); err != nil || !due {
		t.Errorf("RefreshDue(dns) = %v, %v; want true", due, err)
	}
}

// Ending a run records its end time and leaves the run unfinished, so a run cut short reads as not
// finished. FinishRun keeps the run's times and settings.
func TestEndRun_RecordsTheEnd(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, _ := open(t, c, nil)
	started := c.t
	settings := store.RunSettings{Ports: []int{22}, Skip: []string{}}
	mustStart(t, s, nil, settings)
	c.advance(5 * time.Minute)
	mustEnd(t, s)

	wantRunTime(t, s, "run_started_at", started)
	wantRunTime(t, s, "run_ended_at", c.t)
	if unfinished, err := s.RunUnfinished(); err != nil || !unfinished {
		t.Errorf("after EndRun alone, RunUnfinished = %v, %v; want true", unfinished, err)
	}

	if err := s.FinishRun(nil); err != nil {
		t.Fatal(err)
	}
	wantRunTime(t, s, "run_started_at", started)
	wantRunTime(t, s, "run_ended_at", c.t)
	wantRunSettings(t, s, settings)
}

// The next run, whether a plain re-run of a finished run or the continuation of an unfinished one
// (as under --resume), rewrites the start time and settings and clears the previous end time.
func TestStartRunWith_ANewRunReplacesTheLastOnesInfo(t *testing.T) {
	t.Parallel()
	c := runClock()
	s, p := open(t, c, nil)
	mustStart(t, s, []string{"dns"}, store.RunSettings{Ports: []int{80}, Skip: []string{"ports"}})
	c.advance(time.Minute)
	mustEnd(t, s)
	if err := s.FinishRun(nil); err != nil {
		t.Fatal(err)
	}

	// A plain re-run.
	c.advance(time.Hour)
	rerun := store.RunSettings{Ports: []int{443, 8443}, Skip: []string{}}
	mustStart(t, s, []string{"dns"}, rerun)
	wantRunTime(t, s, "run_started_at", c.t)
	wantUnset(t, s, "run_ended_at")
	wantRunSettings(t, s, rerun)
	c.advance(time.Minute)
	mustEnd(t, s) // cut short: the run stays unfinished

	// Continuing it in a later process, with nothing due a refresh.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, c, p)
	c.advance(time.Hour)
	resumed := store.RunSettings{Ports: []int{443}, Skip: []string{"dns"}}
	mustStart(t, s, nil, resumed)
	wantRunTime(t, s, "run_started_at", c.t)
	wantUnset(t, s, "run_ended_at")
	wantRunSettings(t, s, resumed)
}

// Starting a run is one transaction: if any part of it fails, the last run's start, end and
// settings stand together, and the run is not marked unfinished. So a reader never sees the new
// start beside the old end, nor the old start with no end.
func TestStartRunWith_IsOneTransaction(t *testing.T) {
	t.Parallel()
	for name, triggers := range map[string][]string{
		"clearing the end fails": {
			`CREATE TRIGGER refuse_end BEFORE DELETE ON meta WHEN OLD.key='run_ended_at' BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		},
		"writing the start fails": {
			`CREATE TRIGGER refuse_start_insert BEFORE INSERT ON meta WHEN NEW.key='run_started_at' BEGIN SELECT RAISE(ABORT, 'refused'); END`,
			`CREATE TRIGGER refuse_start_update BEFORE UPDATE ON meta WHEN NEW.key='run_started_at' BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		},
		"writing the settings fails": {
			`CREATE TRIGGER refuse_settings_insert BEFORE INSERT ON meta WHEN NEW.key='run_settings' BEGIN SELECT RAISE(ABORT, 'refused'); END`,
			`CREATE TRIGGER refuse_settings_update BEFORE UPDATE ON meta WHEN NEW.key='run_settings' BEGIN SELECT RAISE(ABORT, 'refused'); END`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := runClock()
			s, p := open(t, c, nil)
			last := store.RunSettings{Ports: []int{80}, Skip: []string{"ports"}}
			started := c.t
			mustStart(t, s, []string{"dns"}, last)
			c.advance(time.Minute)
			ended := c.t
			mustEnd(t, s)
			if err := s.FinishRun(nil); err != nil {
				t.Fatal(err)
			}

			db, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, q := range triggers {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}

			c.advance(time.Hour)
			if err := s.StartRunWith([]string{"dns"}, store.RunSettings{Ports: []int{443}, Skip: []string{}}); err == nil {
				t.Error("StartRunWith succeeded although part of its transaction failed")
			}
			wantRunTime(t, s, "run_started_at", started)
			wantRunTime(t, s, "run_ended_at", ended)
			wantRunSettings(t, s, last)
			if unfinished, err := s.RunUnfinished(); err != nil || unfinished {
				t.Errorf("RunUnfinished = %v, %v; want false, as before the failed start", unfinished, err)
			}
			if due, err := s.RefreshDue("dns"); err != nil || due {
				t.Errorf("RefreshDue(dns) = %v, %v; want false, as before the failed start", due, err)
			}
		})
	}
}
