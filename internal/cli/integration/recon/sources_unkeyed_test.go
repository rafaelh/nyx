package recon_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A runner-level check of the abort warning, independent of any source.
func TestRunner_QuotaAbortWarnsOnce(t *testing.T) {
	t.Parallel()
	if !errors.Is(run.ErrQuota, run.ErrAbortProcedure) {
		t.Error("ErrQuota must be an abort of the procedure")
	}
	run.Warnf(context.Background(), "with no warner this does nothing %d", 1)

	st := &testkit.Procedure{ProcedureName: "quota", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 4) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			run.Warnf(ctx, "inside %s", c.Key)
			return nil, fmt.Errorf("HTTP 429: %w", run.ErrQuota)
		}}
	h := clitest.New(t, st)
	if f := h.Partial(h.Recon("a.com", "--json", "--concurrency", "1"), true); !f.Transient || f.Message != "4 jobs failed: quota 4" {
		t.Errorf("%+v", f)
	}
	var inside, abort []string
	for _, e := range clitest.OfType(h.Events(), "warning") {
		m := e.StringValue("message")
		switch {
		case strings.Contains(m, "inside"):
			inside = append(inside, m)
		case strings.Contains(m, "quota"):
			abort = append(abort, m)
		}
	}
	if len(inside) != 1 {
		t.Errorf("a Warnf inside Run is shown without any flag: %v", inside)
	}
	if want := "quota: quota spent or key rejected; 4 jobs will be retried next run"; len(abort) != 1 || abort[0] != want {
		t.Errorf("abort warnings = %q, want one %q", abort, want)
	}
	if s := clitest.LastState(h.Events(), "quota"); s.StringValue("state") != "failed" || s.Num("failed") != 4 {
		t.Errorf("state = %v", s)
	}

	// No flag is needed: the same run warns again in a fresh run.
	h2 := clitest.New(t, st)
	h2.Recon("a.com", "--json", "--concurrency", "1")
	if w := clitest.OfType(h2.Events(), "warning"); len(w) != 2 {
		t.Errorf("want the Warnf and the abort warning, got %v", w)
	}
}
