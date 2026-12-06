package run_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// counting is a fake procedure whose Description names unit.
type counting struct {
	*testkit.Procedure
	unit string
}

func (c counting) Describe() run.Description { return run.Description{Unit: c.unit} }

// progressGate closes seen at the first progress event that match accepts.
type progressGate struct {
	match func(map[string]any) bool
	once  sync.Once
	seen  chan struct{}
}

func (g *progressGate) Emit(ev report.Event) {
	if ev.Type == "progress" && g.match(ev.Fields) {
		g.once.Do(func() { close(g.seen) })
	}
}

// progressRun runs one job of the given cost that reports some units done, then waits for a
// progress event that match accepts. It returns the console log.
func progressRun(t *testing.T, unit string, cost, reported int, match func(map[string]any) bool) string {
	t.Helper()
	gate := &progressGate{match: match, seen: make(chan struct{})}
	p := counting{&testkit.Procedure{ProcedureName: "work", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "j", Cost: cost}} },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			run.Progress(ctx, reported)
			select {
			case <-gate.seen:
			case <-time.After(10 * time.Second):
				t.Error("no matching progress event while the job ran")
			}
			return nil, nil
		}}, unit}
	_, log := runOnce(t, run.Config{Procedures: []run.Procedure{p}, Emitter: gate, ProgressEvery: time.Millisecond})
	return log
}

// A procedure that counts in units shows, while it runs, the units its jobs have reported out of
// their total cost, with a percentage once every job is listed.
func TestProgress_CountsReportedUnits(t *testing.T) {
	t.Parallel()
	log := progressRun(t, "names", 10, 4, func(f map[string]any) bool {
		return f["name"] == "work" && f["unit"] == "names" && f["done"] == int64(4) && f["total"] == int64(10) && f["listed"] == true
	})
	if !strings.Contains(log, "work           running (4 of 10 names, 40%)") {
		t.Errorf("no progress line in the log:\n%s", log)
	}
}

// A procedure without a unit counts whole jobs, so a job's own reports do not move its line.
func TestProgress_CountsJobsWithoutUnit(t *testing.T) {
	t.Parallel()
	log := progressRun(t, "", 10, 4, func(f map[string]any) bool {
		return f["unit"] == "jobs" && f["done"] == int64(0) && f["total"] == int64(1) && f["listed"] == true
	})
	if !strings.Contains(log, "work           running (0 of 1 jobs, 0%)") {
		t.Errorf("no progress line in the log:\n%s", log)
	}
}

// serial is a counting procedure run by one worker.
type serial struct{ counting }

func (serial) Workers(config.Settings) int { return 1 }

// Every job is listed while the first still runs, so a procedure with more jobs than workers
// shows its final total, not just the jobs handed out so far.
func TestProgress_ListsAheadOfWorkers(t *testing.T) {
	t.Parallel()
	gate := &progressGate{match: func(f map[string]any) bool {
		return f["total"] == int64(3) && f["listed"] == true
	}, seen: make(chan struct{})}
	p := serial{counting{&testkit.Procedure{ProcedureName: "work", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "a"}, {Key: "b"}, {Key: "c"}} },
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "a" {
				select {
				case <-gate.seen:
				case <-time.After(10 * time.Second):
					t.Error("the total was not final while the first job ran")
				}
			}
			return nil, nil
		}}, ""}}
	_, log := runOnce(t, run.Config{Procedures: []run.Procedure{p}, Emitter: gate, ProgressEvery: time.Millisecond})
	if !strings.Contains(log, "work           running (0 of 3 jobs, 0%)") {
		t.Errorf("no progress line with the final total in the log:\n%s", log)
	}
}
