package recon_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// --- registration ---

// The procedure is the last that makes contact, after crawl (and after the Target procedures that
// follow it), so a long sweep does not delay probing of hostnames. banner-names, which contacts
// nothing, follows it, so the banners a pass keeps are read in the same pass. threatfox, which
// asks a third party about each address and hostname at the source's pace, comes after both.
func TestPorts_RegisteredAfterCrawl(t *testing.T) {
	t.Parallel()
	var names []string
	for _, s := range clitest.DefaultProcedureList() {
		names = append(names, s.Name())
	}
	n := len(names)
	if n < 5 || names[n-4] != "ports" || names[n-3] != "banner-names" || names[n-2] != "eol-cves" || names[n-1] != "threatfox" ||
		slices.Index(names, "crawl") < 0 {
		t.Errorf("procedure order ends %v, want ports, banner-names, eol-cves then threatfox last, after crawl", names[max(0, n-5):])
	}
	for _, s := range clitest.DefaultProcedureList() {
		if s.Name() == "ports" && s.Contact() != run.Target {
			t.Error("ports must be a Target procedure, so passive mode and the ack gate it")
		}
		if s.Name() == "banner-names" && s.Contact() != run.None {
			t.Error("banner-names must contact nothing, so it gets no clients")
		}
	}
}

// Both flags are documented, and ports is a procedure --redo accepts.
func TestPorts_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := h.Stdout.String()
	for _, want := range []string{"--port-concurrency", "Workers per procedure (ports: --port-concurrency)", "--ports", "ports"} {
		if !strings.Contains(out, want) {
			t.Errorf("help missing %q", want)
		}
	}
	if row := clitest.ProcedureRow(h.ProceduresHelp(), "ports"); !strings.Contains(row, "target") {
		t.Errorf("help procedures does not list ports as a target procedure: %q", row)
	}
}

// A procedure that implements run.WorkerCounter gets that many workers; others get --concurrency.
type withWorkers struct {
	*testkit.Procedure
	n int
}

func (w withWorkers) Workers(config.Settings) int { return w.n }

func TestPorts_WorkerCounter(t *testing.T) {
	t.Parallel()
	slow := func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
		time.Sleep(60 * time.Millisecond)
		return nil, nil
	}
	counted := &testkit.Procedure{ProcedureName: "counted", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 12) }, RunFn: slow}
	plain := &testkit.Procedure{ProcedureName: "plain", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("p", 12) }, RunFn: slow}
	h := clitest.New(t, withWorkers{counted, 5}, plain)
	if code := h.Recon("a.com", "--json", "--concurrency", "2"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := counted.MaxActive(); got != 5 {
		t.Errorf("a WorkerCounter procedure ran %d at once, want 5", got)
	}
	if got := plain.MaxActive(); got != 2 {
		t.Errorf("a procedure without Workers ran %d at once, want --concurrency (2)", got)
	}
}
