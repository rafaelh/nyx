package recon_test

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Adding sources settings to a completed engagement gives a resumed run no work: no completed job
// runs again and the broker hears nothing.
func TestReconBroker_ResumeAfterAddingSourcesRedoesNothing(t *testing.T) {
	t.Parallel()
	alpha := reconBrokerProc("alpha", reconBrokerAlphaHost, "", 3)
	h := clitest.New(t, alpha)
	direct := newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: direct.URL}
	if code := h.Recon(reconBrokerArgs("--json")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if got := h.Completed("a.com", "alpha"); len(got) != 3 {
		t.Fatalf("the first run completed %v, want 3 jobs", got)
	}

	alpha.Reset()
	b := newReconBroker(t)
	reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))
	if code := h.Recon("-e", "a.com", "--resume", "--rate-per-source", "1000", "--json"); code != 0 {
		t.Fatalf("the resumed run: exit %d\n%s", code, h.Stderr.String())
	}
	if got := alpha.Executed(); len(got) != 0 {
		t.Errorf("the resumed run ran the completed jobs %v again", got)
	}
	if got := b.Requests(); len(got) != 0 {
		t.Errorf("the broker received %d requests, want none", len(got))
	}
	if got := direct.requests(); len(got) != 3 {
		t.Errorf("the source received %d requests over both runs, want the first run's 3", len(got))
	}
}

// A run interrupted part-way with brokers set, resumed with them cleared, runs only the jobs it
// left unfinished, and asks the source directly.
func TestReconBroker_ResumeAfterClearingSourcesRunsOnlyUnfinishedJobs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var interrupt atomic.Bool
	interrupt.Store(true)
	// Jobs a000… ask the source; the first z job of the interrupted run stops it instead.
	alpha := &testkit.Procedure{ProcedureName: "alpha", Kind: run.ThirdParty, Src: []string{reconBrokerAlphaHost},
		JobsFn: func(run.View) []run.Job { return append(testkit.Keys("a", 3), testkit.Keys("z", 3)...) },
		RunFn: func(rctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			if strings.HasPrefix(c.Key, "z") && interrupt.Load() {
				cancel()
				<-rctx.Done()
				return nil, rctx.Err()
			}
			return reconBrokerFetch(rctx, e, "alpha", reconBrokerAlphaHost, "", c.Key)
		}}
	h := clitest.New(t, alpha)
	direct := newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: direct.URL}
	b := newReconBroker(t)
	reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))

	if code := h.ReconContext(ctx, reconBrokerArgs("--concurrency", "1")...); code != 130 {
		t.Fatalf("the interrupted run: exit %d, want 130\n%s", code, h.Stderr.String())
	}
	done := h.Completed("a.com", "alpha")
	if len(done) == 0 || len(done) == 6 {
		t.Fatalf("the interrupted run completed %v, want some of its 6 jobs", done)
	}
	var viaBroker []string
	for _, k := range done {
		viaBroker = append(viaBroker, "/v1/alpha?job="+k)
	}
	if got := clitest.Sorted(reconBrokerPaths(b)); !slices.Equal(got, viaBroker) {
		t.Errorf("the broker received %q, want the completed jobs' requests %q", got, viaBroker)
	}
	if got := direct.requests(); len(got) != 0 {
		t.Errorf("the interrupted run contacted the source directly: %q", got)
	}

	interrupt.Store(false)
	alpha.Reset()
	h.Set("sources", nil)
	if code := h.Recon("-e", "a.com", "--resume", "--rate-per-source", "1000", "--concurrency", "1"); code != 0 {
		t.Fatalf("the resumed run: exit %d\n%s", code, h.Stderr.String())
	}
	var unfinished, direct2 []string
	for _, j := range append(testkit.Keys("a", 3), testkit.Keys("z", 3)...) {
		if !slices.Contains(done, j.Key) {
			unfinished = append(unfinished, j.Key)
			direct2 = append(direct2, "/v1/alpha?job="+j.Key)
		}
	}
	if got := clitest.Sorted(alpha.Executed()); !slices.Equal(got, unfinished) {
		t.Errorf("the resumed run ran %v, want only the unfinished jobs %v", got, unfinished)
	}
	if got := clitest.Sorted(direct.requests()); !slices.Equal(got, direct2) {
		t.Errorf("the source received %q directly, want the unfinished jobs' requests %q", got, direct2)
	}
	if got := len(b.Requests()); got != len(viaBroker) {
		t.Errorf("the broker received %d requests after its settings were cleared", got-len(viaBroker))
	}
}
