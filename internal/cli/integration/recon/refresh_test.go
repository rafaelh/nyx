package recon_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A plain re-run performs every completed job again and drops what they no longer find;
// --resume performs none of them.
func TestRefresh_PlainRerunRefreshesAndResumeDoesNot(t *testing.T) {
	t.Parallel()
	src := clitest.NewSrc("src", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"))))
	h := clitest.New(t, src)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	src.Reset()
	if code := h.Recon("--resume", "-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := src.Executed(); len(got) != 0 {
		t.Errorf("--resume performed completed jobs again: %v", got)
	}

	src.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h3.a.com")))
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := src.Executed(); !slices.Equal(got, []string{"k1"}) {
		t.Errorf("a plain re-run performed %v, want the completed job k1 again", got)
	}
	wantChanges(t, h, "new hostname h3.a.com", "gone hostname h2.a.com")
	if _, ok := meta(h, "a.com", "redo:src"); ok {
		t.Error("the refresh's redo is still pending after the run finished")
	}
}

// --redo limits a run to refreshing the one procedure it names.
func TestRefresh_RedoRefreshesOnlyItsProcedure(t *testing.T) {
	t.Parallel()
	a := clitest.NewSrc("a", clitest.Finds("ka", clitest.List(host("x.a.com"))))
	b := clitest.NewSrc("b", clitest.Finds("kb", clitest.List(host("y.a.com"))))
	h := clitest.New(t, a, b)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	a.Reset()
	b.Reset()
	if code := h.Recon("-e", "a.com", "--redo", "b"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := a.Executed(); len(got) != 0 {
		t.Errorf("--redo b refreshed a: %v", got)
	}
	if got := b.Executed(); !slices.Equal(got, []string{"kb"}) {
		t.Errorf("--redo b performed %v, want kb", got)
	}
}

// A procedure in no_refresh keeps its completed jobs through a plain re-run and does only its new
// work, saying so; --redo still performs it again, and none in --no-refresh refreshes it.
func TestRefresh_NoRefreshKeepsCompletedJobs(t *testing.T) {
	t.Parallel()
	a := clitest.NewSrc("a", clitest.Finds("ka", clitest.List(host("x.a.com"))))
	b := clitest.NewSrc("b", clitest.Finds("kb", clitest.List(host("y.a.com"))))
	h := clitest.New(t, a, b)
	h.Set("no_refresh", []string{"b"})
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if strings.Contains(h.Stderr.String(), "earlier results kept") {
		t.Errorf("a first run said it kept earlier results:\n%s", h.Stderr.String())
	}
	a.Reset()
	b.Reset()
	b.Finds = clitest.Finds("kb", clitest.List(host("y.a.com")), "kb2", clitest.List(host("z.a.com")))
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := a.Executed(); !slices.Equal(got, []string{"ka"}) {
		t.Errorf("the re-run performed %v for a, want ka refreshed", got)
	}
	if got := b.Executed(); !slices.Equal(got, []string{"kb2"}) {
		t.Errorf("the re-run performed %v for b, want only the new job kb2", got)
	}
	if want := "b: earlier results kept rather than refreshed (the no_refresh setting); --redo b performs it again"; !strings.Contains(h.Stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.Stderr.String())
	}

	b.Reset()
	if code := h.Recon("-e", "a.com", "--no-refresh", "none"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := slices.Sorted(slices.Values(b.Executed())); !slices.Equal(got, []string{"kb", "kb2"}) {
		t.Errorf("--no-refresh none performed %v for b, want kb and kb2", got)
	}
	b.Reset()
	if code := h.Recon("-e", "a.com", "--redo", "b"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := slices.Sorted(slices.Values(b.Executed())); !slices.Equal(got, []string{"kb", "kb2"}) {
		t.Errorf("--redo b performed %v, want kb and kb2", got)
	}
}

// An unknown procedure in no_refresh is a usage error.
func TestRefresh_NoRefreshUnknownProcedure(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("a", nil))
	if code := h.Recon("a.com", "--no-refresh", "nope"); code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, h.Stderr.String())
	}
	if want := `unknown procedure "nope" for --no-refresh or the no_refresh setting`; !strings.Contains(h.Stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.Stderr.String())
	}
}

// A procedure that does not run keeps its records current through a refresh, and is refreshed
// by a later run that runs it.
func TestRefresh_SkippedProcedureKeepsItsRecords(t *testing.T) {
	t.Parallel()
	a := clitest.NewSrc("a", clitest.Finds("ka", clitest.List(host("x.a.com"))))
	b := clitest.NewSrc("b", clitest.Finds("kb", clitest.List(host("y.a.com"))))
	h := clitest.New(t, a, b)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	b.Reset()
	if code := h.Recon("-e", "a.com", "--skip", "b"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := b.Executed(); len(got) != 0 {
		t.Errorf("a skipped procedure ran: %v", got)
	}
	if got := h.Completed("a.com", "b"); !slices.Equal(got, []string{"kb"}) {
		t.Errorf("the skipped procedure's completed jobs = %v, want kb kept", got)
	}
	wantChanges(t, h)
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := b.Executed(); !slices.Equal(got, []string{"kb"}) {
		t.Errorf("the next full run performed %v for b, want kb refreshed", got)
	}
}

// A run cut short leaves its refresh in progress: the next plain run performs only what the
// refresh has not yet redone, and the run after that starts a new refresh.
func TestRefresh_InterruptedRefreshContinues(t *testing.T) {
	t.Parallel()
	var interrupt atomic.Bool
	var cancel context.CancelFunc
	a := &testkit.Procedure{ProcedureName: "a", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "a1"}, {Key: "a2"}} },
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "a2" && interrupt.Load() {
				cancel()
				return nil, errors.New("interrupted")
			}
			return []run.Observation{host(c.Key + ".a.com")}, nil
		}}
	b := clitest.NewSrc("b", clitest.Finds("b1", clitest.List(host("b1.a.com"))))
	h := clitest.New(t, a, b)
	if code := h.Recon("a.com", "--concurrency", "1"); code != 0 {
		t.Fatal(h.Stderr.String())
	}

	a.Reset()
	b.Reset()
	interrupt.Store(true)
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	if code := h.ReconContext(ctx, "-e", "a.com", "--concurrency", "1"); code == 0 {
		t.Fatal("the interrupted run exited 0")
	}
	if got := a.Executed(); !slices.Equal(got, []string{"a1", "a2"}) {
		t.Fatalf("the interrupted run performed %v, want a1 then the interrupted a2", got)
	}
	if got := b.Executed(); len(got) != 0 {
		t.Fatalf("the interrupted run reached b: %v", got)
	}

	a.Reset()
	interrupt.Store(false)
	if code := h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := a.Executed(); !slices.Equal(got, []string{"a2"}) {
		t.Errorf("the continuing run performed %v for a, want only a2: a1 was already refreshed", got)
	}
	if got := b.Executed(); !slices.Equal(got, []string{"b1"}) {
		t.Errorf("the continuing run performed %v for b, want its refresh", got)
	}
	if _, ok := meta(h, "a.com", "run_unfinished"); ok {
		t.Error("a finished run left the run unfinished")
	}

	a.Reset()
	b.Reset()
	if code := h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := clitest.Sorted(append(a.Executed(), b.Executed()...)); !slices.Equal(got, []string{"a1", "a2", "b1"}) {
		t.Errorf("the run after a finished refresh performed %v, want a new refresh of everything", got)
	}
}

// keyed is a procedure whose source takes a key, as quota-limited sources do.
type keyed struct{ *testkit.Procedure }

func (keyed) Describe() run.Description { return run.Description{Key: "shodan", KeyOptional: true} }

// A refresh keeps the jobs of a procedure that takes a key when they completed today, and
// performs them again on a later day.
func TestRefresh_KeyedProcedureKeepsTodaysJobs(t *testing.T) {
	t.Parallel()
	p := keyed{&testkit.Procedure{ProcedureName: "paid", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "q1"}} }}}
	free := clitest.NewSrc("free", clitest.Finds("f1", clitest.List(host("f.a.com"))))
	h := clitest.New(t, p, free)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	p.Reset()
	free.Reset()
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := p.Executed(); len(got) != 0 {
		t.Errorf("a same-day refresh performed the keyed procedure's jobs: %v", got)
	}
	if got := free.Executed(); !slices.Equal(got, []string{"f1"}) {
		t.Errorf("a same-day refresh performed %v for the unkeyed procedure, want f1", got)
	}

	h.Now = h.Now.Add(24 * time.Hour)
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := p.Executed(); !slices.Equal(got, []string{"q1"}) {
		t.Errorf("the next day's refresh performed %v for the keyed procedure, want q1", got)
	}
}
