package run_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A job answered with a bot challenge before the run is interrupted is still warned about: its
// outcome stands, as the kept results show.
func TestRunProcedure_InterruptStillWarnsOfChallenge(t *testing.T) {
	t.Parallel()
	eng, err := engagement.Open(t.TempDir(), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	if err := eng.MergeInputs(input.Parsed{Roots: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &testkit.Procedure{ProcedureName: "work", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("j", 2) },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "j000" {
				return nil, &run.Challenged{Provider: "Cloudflare"}
			}
			cancel() // the user interrupts while the second job runs
			return nil, nil
		}}
	settings := config.Defaults()
	settings.Concurrency = 1 // the challenged job finishes before the second starts
	rec := &recorded{}
	clock := func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
	_, err = run.New(run.Config{Procedures: []run.Procedure{p}, Engagement: eng, Emitter: rec,
		NoFsync: true, Clock: clock, Settings: settings, Egress: egress.New(egress.Options{})}).Run(ctx)
	if err == nil {
		t.Fatal("the interrupted run returned no error")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, ev := range rec.got {
		if ev.Type == "warning" && strings.Contains(ev.Fields["message"].(string), "Cloudflare bot challenge") {
			return
		}
	}
	t.Errorf("no bot challenge warning after the interruption: %v", rec.got)
}
