package store_test

import (
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// readRunInfo reads RunInfo through a read-only view of the database at path.
func readRunInfo(t *testing.T, path string) store.RunRecord {
	t.Helper()
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var rec store.RunRecord
	if err := ro.View(func(r store.Reader) (err error) { rec, err = r.RunInfo(); return err }); err != nil {
		t.Fatal(err)
	}
	return rec
}

// A reader sees what a run records: its start, end and settings, and whether it is unfinished; an
// engagement that recorded none reads as none.
func TestReaderRunInfo(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	var clock atomic.Int64 // the store's writer goroutine reads it
	clock.Store(time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC).Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0).UTC() }
	s, err := store.Open(path, store.Options{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := readRunInfo(t, path); rec.Started != "" || rec.Ended != "" || rec.Settings != nil || rec.Unfinished {
		t.Errorf("a new engagement reads %+v, want nothing recorded", rec)
	}

	s, err = store.Open(path, store.Options{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.StartRunWith(nil, store.RunSettings{Ports: []int{22, 443}, Skip: []string{"ports"}}); err != nil {
		t.Fatal(err)
	}
	rec := readRunInfo(t, path)
	if rec.Started != "2026-11-01T09:00:00Z" || rec.Ended != "" || !rec.Unfinished {
		t.Errorf("a started run reads %+v, want a start, no end and unfinished", rec)
	}
	if rec.Settings == nil || !slices.Equal(rec.Settings.Ports, []int{22, 443}) || !slices.Equal(rec.Settings.Skip, []string{"ports"}) {
		t.Errorf("settings = %+v, want ports 22 and 443 and skip ports", rec.Settings)
	}

	clock.Add(int64(time.Hour / time.Second))
	if err := s.EndRun(); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishRun(nil); err != nil {
		t.Fatal(err)
	}
	if rec := readRunInfo(t, path); rec.Ended != "2026-11-01T10:00:00Z" || rec.Unfinished {
		t.Errorf("a finished run reads %+v, want an end and not unfinished", rec)
	}

	if err := s.SetMeta("run_settings", "not json"); err != nil {
		t.Fatal(err)
	}
	if rec := readRunInfo(t, path); rec.Settings != nil {
		t.Errorf("undecodable settings read %+v, want none", rec.Settings)
	}
}

// A reader sees the last logged run's id and the run that last wrote the output files, which
// stays the earlier run's until a later run stamps it; an engagement that logged and stamped
// nothing reads as id 0 and no stamp.
func TestReaderRunInfo_LastRunAndOutputStamp(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, path := open(t, c, nil)
	if rec := readRunInfo(t, path); rec.ID != 0 || rec.Output != nil {
		t.Errorf("a new engagement reads id %d and output %+v, want 0 and none", rec.ID, rec.Output)
	}
	first, err := s.LogRun(false)
	if err != nil {
		t.Fatal(err)
	}
	stamp := store.OutputStamp{Run: first.ID, Started: first.Started, Written: "2026-11-01T11:00:00Z"}
	if err := s.StampOutput(stamp); err != nil {
		t.Fatal(err)
	}
	c.advance(24 * time.Hour)
	second, err := s.LogRun(true)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID+1 || second.Started != "2026-11-02T10:00:00Z" || !second.Baseline {
		t.Errorf("the second run = %+v, want the next id, its start and a baseline", second)
	}
	rec := readRunInfo(t, path)
	if rec.ID != second.ID || rec.Output == nil || *rec.Output != stamp {
		t.Errorf("read id %d and output %+v, want %d and the first run's stamp %+v", rec.ID, rec.Output, second.ID, stamp)
	}
}
