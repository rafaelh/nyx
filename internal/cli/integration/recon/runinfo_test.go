package recon_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A recon run records when it started and ended and the settings that change what it contacts,
// as the meta keys run_started_at, run_ended_at (RFC 3339, UTC) and run_settings (JSON with
// ports and skip). These tests read them from the state database, as the queries do.

// runInfoZone is a clock zone other than UTC, so the tests see that run times are stored in UTC.
var runInfoZone = time.FixedZone("AEDT", 11*60*60)

// runInfoKeys are the meta keys a run's info is kept in, with the existing unfinished mark.
var runInfoKeys = []string{"run_started_at", "run_ended_at", "run_settings", "run_unfinished"}

// runInfoRead reads the run info keys present in the state database db.
func runInfoRead(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query("SELECT key, value FROM meta WHERE key IN (?, ?, ?, ?)",
		runInfoKeys[0], runInfoKeys[1], runInfoKeys[2], runInfoKeys[3])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	info := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		info[k] = v
	}
	return info, rows.Err()
}

// runInfoStatePath is the engagement's state database.
func runInfoStatePath(h *clitest.Harness, name string) string {
	return filepath.Join(h.Engagement(name), ".nyx", "state.db")
}

// runInfoWith opens the engagement's state database, calls fn and closes it again, so no
// connection outlives the call.
func runInfoWith(t *testing.T, h *clitest.Harness, name string, fn func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", runInfoStatePath(h, name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	fn(db)
}

// runInfoOf is the engagement's run info once a run has ended.
func runInfoOf(t *testing.T, h *clitest.Harness, name string) map[string]string {
	t.Helper()
	var info map[string]string
	runInfoWith(t, h, name, func(db *sql.DB) {
		var err error
		if info, err = runInfoRead(db); err != nil {
			t.Fatal(err)
		}
	})
	return info
}

// wantRunAt checks that info's key holds want as an RFC 3339 time in UTC.
func wantRunAt(t *testing.T, info map[string]string, key string, want time.Time) {
	t.Helper()
	v, ok := info[key]
	if !ok {
		t.Errorf("%s is not recorded, want %s (run info %v)", key, want.UTC().Format(time.RFC3339), info)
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

func wantRunUnset(t *testing.T, info map[string]string, key string) {
	t.Helper()
	if v, ok := info[key]; ok {
		t.Errorf("%s = %q, want it unset", key, v)
	}
}

// wantRunSettings checks that run_settings is a JSON object with exactly the keys ports and skip,
// holding ports and skip.
func wantRunSettings(t *testing.T, info map[string]string, ports []int, skip []string) {
	t.Helper()
	v, ok := info["run_settings"]
	if !ok {
		t.Errorf("run_settings is not recorded, want ports %v and skip %v", ports, skip)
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
	var got struct {
		Ports []int    `json:"ports"`
		Skip  []string `json:"skip"`
	}
	if err := json.Unmarshal([]byte(v), &got); err != nil {
		t.Errorf("run_settings = %q: %v", v, err)
		return
	}
	if !slices.Equal(got.Ports, ports) || !slices.Equal(got.Skip, skip) {
		t.Errorf("run_settings = %s, want ports %v and skip %v", v, ports, skip)
	}
}

// runInfoProbe is a procedure with one job per run, keyed by the run's ports so that --resume and
// the continuation of an unfinished run perform it too. While the job runs it reads the run info
// the run has recorded so far, from a connection of its own, as a query would.
type runInfoProbe struct {
	*testkit.Procedure
	mu   sync.Mutex
	db   *sql.DB
	seen []map[string]string
	errs []error
}

func newRunInfoProbe() *runInfoProbe {
	p := &runInfoProbe{}
	p.Procedure = &testkit.Procedure{ProcedureName: "probe", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			return []run.Job{{Key: fmt.Sprint("ports-", v.Settings().Ports)}}
		},
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.db == nil {
				return nil, nil
			}
			info, err := runInfoRead(p.db)
			if err != nil {
				p.errs = append(p.errs, err)
			}
			p.seen = append(p.seen, info)
			return nil, nil
		}}
	return p
}

// watch makes the probe read the engagement's run info from now on.
func (p *runInfoProbe) watch(t *testing.T, h *clitest.Harness, name string) {
	t.Helper()
	db, err := sql.Open("sqlite", runInfoStatePath(h, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p.mu.Lock()
	defer p.mu.Unlock()
	p.db = db
}

// during is the run info the probe read during the last run.
func (p *runInfoProbe) during(t *testing.T) map[string]string {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.errs) != 0 {
		t.Fatalf("reading the run info during the run: %v", p.errs)
	}
	if len(p.seen) == 0 {
		t.Fatal("the probe did not run")
	}
	return p.seen[len(p.seen)-1]
}

// A completed run records its start, its end and the ports and skip settings it ran with, in
// UTC, and is no longer marked unfinished.
func TestRunInfo_CompletedRunRecordsStartEndAndSettings(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop(), &testkit.Procedure{ProcedureName: "other", Kind: run.ThirdParty})
	h.Now = time.Date(2026, 11, 1, 20, 0, 0, 0, runInfoZone)
	if code := h.Recon("a.com", "--json", "--ports", "80,443", "--skip", "other"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	info := runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", h.Now)
	wantRunAt(t, info, "run_ended_at", h.Now)
	wantRunSettings(t, info, []int{80, 443}, []string{"other"})
	wantRunUnset(t, info, "run_unfinished")
}

// An interrupted run records its end and stays unfinished. The run that continues it records a
// new start, with no end while it runs, then its own end.
func TestRunInfo_InterruptedRunRecordsItsEnd(t *testing.T) {
	t.Parallel()
	var h *clitest.Harness
	var interrupt atomic.Bool
	interrupt.Store(true)
	blocker := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			if !interrupt.Load() {
				return nil, nil
			}
			h.Signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	probe := newRunInfoProbe()
	h = clitest.New(t, blocker, probe)
	h.Signals = make(chan os.Signal, 1)
	first := time.Date(2026, 11, 1, 20, 0, 0, 0, runInfoZone)
	h.Now = first
	if code := h.Recon("a.com", "--ports", "80"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.Stderr.String())
	}
	info := runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", first)
	wantRunAt(t, info, "run_ended_at", first)
	wantRunSettings(t, info, []int{80}, []string{})
	if _, ok := info["run_unfinished"]; !ok {
		t.Error("the interrupted run is not marked unfinished")
	}

	interrupt.Store(false)
	probe.watch(t, h, "a.com")
	h.Now = first.Add(time.Hour)
	if code := h.Recon("-e", "a.com", "--ports", "443"); code != 0 {
		t.Fatalf("continuing run: exit %d\n%s", code, h.Stderr.String())
	}
	during := probe.during(t)
	wantRunAt(t, during, "run_started_at", h.Now)
	wantRunUnset(t, during, "run_ended_at")
	wantRunSettings(t, during, []int{443}, []string{})
	info = runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", h.Now)
	wantRunAt(t, info, "run_ended_at", h.Now)
	wantRunUnset(t, info, "run_unfinished")
}

// A run its --timeout stops records its end and stays unfinished.
func TestRunInfo_DeadlineRunRecordsItsEnd(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Blocking("slow", 1, 1))
	h.Now = time.Date(2026, 11, 1, 20, 0, 0, 0, runInfoZone)
	if code := h.Recon("a.com", "--json", "--timeout", "300ms"); code != 7 {
		t.Fatalf("exit %d, want 7\n%s", code, h.Stderr.String())
	}
	if env := h.Envelope(); !env.Meta.DeadlineExceeded {
		t.Fatalf("the deadline did not end the run: %+v", env.Meta)
	}
	info := runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", h.Now)
	wantRunAt(t, info, "run_ended_at", h.Now)
	if _, ok := info["run_unfinished"]; !ok {
		t.Error("the run the deadline stopped is not marked unfinished")
	}
}

// A plain re-run and a --resume run each rewrite the start time and settings and clear the last
// run's end as they start, so a reader during the run never sees the new start beside the old end,
// then record their own end.
func TestRunInfo_RerunAndResumeRewriteStartAndClearEnd(t *testing.T) {
	t.Parallel()
	probe := newRunInfoProbe()
	h := clitest.New(t, probe)
	first := time.Date(2026, 11, 1, 20, 0, 0, 0, runInfoZone)
	h.Now = first
	if code := h.Recon("a.com", "--ports", "80"); code != 0 {
		t.Fatalf("first run: exit %d\n%s", code, h.Stderr.String())
	}
	info := runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", first)
	wantRunAt(t, info, "run_ended_at", first)
	probe.watch(t, h, "a.com")

	for i, c := range []struct {
		name  string
		args  []string
		ports []int
	}{
		{"plain re-run", []string{"-e", "a.com", "--ports", "443"}, []int{443}},
		{"--resume", []string{"--resume", "-e", "a.com", "--ports", "8443"}, []int{8443}},
	} {
		h.Now = first.Add(time.Duration(i+1) * time.Hour)
		if code := h.Recon(c.args...); code != 0 {
			t.Fatalf("%s: exit %d\n%s", c.name, code, h.Stderr.String())
		}
		t.Run(c.name, func(t *testing.T) {
			during := probe.during(t)
			wantRunAt(t, during, "run_started_at", h.Now)
			wantRunUnset(t, during, "run_ended_at")
			wantRunSettings(t, during, c.ports, []string{})
			info := runInfoOf(t, h, "a.com")
			wantRunAt(t, info, "run_started_at", h.Now)
			wantRunAt(t, info, "run_ended_at", h.Now)
			wantRunSettings(t, info, c.ports, []string{})
		})
	}
}

// An engagement from before run info was recorded (an unfinished run, with none of the new keys)
// exports exactly as the same engagement with them does, and a later run continues it and records
// its run info.
func TestRunInfo_EngagementFromBeforeRunInfoResumesAndExports(t *testing.T) {
	t.Parallel()
	var h *clitest.Harness
	var interrupt atomic.Bool
	interrupt.Store(true)
	blocker := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 2) },
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "b000" {
				return []run.Observation{testkit.Obs("hostname", "www.a.com")}, nil
			}
			if !interrupt.Load() {
				return nil, nil
			}
			h.Signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h = clitest.New(t, blocker)
	h.Signals = make(chan os.Signal, 1)
	h.Now = time.Date(2026, 11, 1, 20, 0, 0, 0, runInfoZone)
	if code := h.Recon("a.com", "--concurrency", "1"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.Stderr.String())
	}
	if code := h.ExportExec("-e", "a.com"); code != 0 {
		t.Fatalf("export: exit %d\n%s", code, h.Stderr.String())
	}
	withInfo := h.Stdout.String()
	if !strings.Contains(withInfo, "www.a.com") {
		t.Fatalf("the export does not hold the recorded hostname:\n%s", withInfo)
	}

	runInfoWith(t, h, "a.com", func(db *sql.DB) {
		if _, err := db.Exec("DELETE FROM meta WHERE key IN ('run_started_at', 'run_ended_at', 'run_settings')"); err != nil {
			t.Fatal(err)
		}
	})
	if code := h.ExportExec("-e", "a.com"); code != 0 {
		t.Fatalf("export of the old engagement: exit %d\n%s", code, h.Stderr.String())
	}
	if got := h.Stdout.String(); got != withInfo {
		t.Errorf("the export changed with the run info removed\nwith:\n%s\nwithout:\n%s", withInfo, got)
	}

	interrupt.Store(false)
	h.Now = h.Now.Add(time.Hour)
	if code := h.Recon("-e", "a.com", "--ports", "443"); code != 0 {
		t.Fatalf("continuing the old engagement: exit %d\n%s", code, h.Stderr.String())
	}
	info := runInfoOf(t, h, "a.com")
	wantRunAt(t, info, "run_started_at", h.Now)
	wantRunAt(t, info, "run_ended_at", h.Now)
	wantRunSettings(t, info, []int{443}, []string{})
	wantRunUnset(t, info, "run_unfinished")
}
