package recon_test

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// verifyJob and verifyFinding are verify's JSON data, as a consumer reads it.
type verifyJob struct {
	Procedure string  `json:"procedure"`
	Key       string  `json:"key"`
	Outcome   string  `json:"outcome"`
	Reason    *string `json:"reason"`
}

type verifyFinding struct {
	Status   string      `json:"status"`
	Severity string      `json:"severity"`
	Category string      `json:"category"`
	Type     string      `json:"type"`
	File     string      `json:"file"`
	Reason   *string     `json:"reason"`
	Jobs     []verifyJob `json:"jobs"`
}

type verifyEnvelope struct {
	Data struct {
		Value    string          `json:"value"`
		Findings []verifyFinding `json:"findings"`
	} `json:"data"`
	Meta struct {
		Engagement string   `json:"engagement"`
		Count      int      `json:"count"`
		Warnings   []string `json:"warnings"`
		Run        struct {
			ID     *int64 `json:"id"`
			Status string `json:"status"`
		} `json:"run"`
	} `json:"meta"`
}

// verifyWorld is the refresh world with check performing a.com's port checks of A and B, and
// other checking C, so a run finds the risky port open on each.
type verifyWorld struct {
	*refreshWorld
	check, other *testkit.Procedure
}

func newVerifyWorld(t *testing.T) *verifyWorld {
	t.Helper()
	v := &verifyWorld{}
	v.refreshWorld = refreshWorldWith(t, func(w *refreshWorld) []run.Procedure {
		v.check = w.checker("check", refreshA, refreshB)
		v.other = w.checker("other", refreshC)
		return []run.Procedure{v.check, v.other}
	})
	v.check.Reset()
	v.other.Reset()
	v.h.ResetOutput()
	return v
}

// verifyValue is the finding value of the risky-port finding on addr.
func verifyValue(addr string) string {
	return "ports " + net.JoinHostPort(addr, strconv.Itoa(refreshPort))
}

// verifyKey is the key of check's job for addr.
func verifyKey(addr string) string { return net.JoinHostPort(addr, strconv.Itoa(refreshPort)) }

// verify runs nyx recon verify -e a.com with args and --json, and decodes its envelope when
// stdout holds one.
func (v *verifyWorld) verify(t *testing.T, args ...string) (int, verifyEnvelope) {
	t.Helper()
	v.h.ResetOutput()
	code := v.h.Run(append([]string{"recon", "verify", "--output-dir", v.h.OutputDir, "-e", "a.com", "--json"}, args...)...)
	var env verifyEnvelope
	if v.h.Stdout.Len() > 0 {
		if err := json.Unmarshal(v.h.Stdout.Bytes(), &env); err != nil {
			t.Fatalf("decode %s: %v", v.h.Stdout.String(), err)
		}
	}
	return code, env
}

// theFinding is the one finding verify reports, failing the test when there is not exactly one.
func theFinding(t *testing.T, env verifyEnvelope) verifyFinding {
	t.Helper()
	if len(env.Data.Findings) != 1 || env.Meta.Count != 1 {
		t.Fatalf("findings %+v (count %d), want one", env.Data.Findings, env.Meta.Count)
	}
	return env.Data.Findings[0]
}

// wantJobs checks that the finding's jobs are check's job for addr with the outcome.
func wantJobs(t *testing.T, f verifyFinding, addr, outcome string) {
	t.Helper()
	if len(f.Jobs) != 1 || f.Jobs[0].Procedure != "check" || f.Jobs[0].Key != verifyKey(addr) || f.Jobs[0].Outcome != outcome {
		t.Errorf("jobs %+v, want check %s %s", f.Jobs, verifyKey(addr), outcome)
	}
}

// Once a fix lands, verify performs again only the check behind the finding, reports the finding
// gone, and the output, the store and the change log agree.
func TestVerify_FixedFindingIsGone(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	v.quiet.Store(refreshA, true)
	code, env := v.verify(t, verifyValue(refreshA))
	if code != 0 {
		t.Fatalf("exit %d\nstderr %s", code, v.h.Stderr.String())
	}
	if env.Data.Value != verifyValue(refreshA) || env.Meta.Engagement != "a.com" {
		t.Errorf("value %q, engagement %q", env.Data.Value, env.Meta.Engagement)
	}
	f := theFinding(t, env)
	if f.Status != "gone" || f.Category != "ports" || f.Reason != nil {
		t.Errorf("finding %+v, want gone ports with no reason", f)
	}
	wantJobs(t, f, refreshA, "rechecked")
	if got := v.check.Executed(); !slices.Equal(got, []string{verifyKey(refreshA)}) {
		t.Errorf("check performed %q, want only A's job", got)
	}
	if got := v.other.Executed(); len(got) != 0 {
		t.Errorf("other performed %q, want nothing", got)
	}

	lines := refreshFindings(t, v.h)
	refreshLine(t, lines, refreshFinding(refreshA), false)
	refreshLine(t, lines, refreshFinding(refreshB), true)
	refreshLine(t, lines, refreshFinding(refreshC), true)
	if changes := changesQ(t, v.h).Changes; !slices.ContainsFunc(changes, func(c query.NetChange) bool {
		return c.Change == "gone" && c.Key == refreshFinding(refreshA)
	}) {
		t.Errorf("the change log does not list A's finding as gone: %+v", changes)
	}
}

// A finding whose check finds the same again still holds, and the run changes nothing else.
func TestVerify_StillHolds(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	code, env := v.verify(t, "finding", verifyValue(refreshB))
	if code != 0 {
		t.Fatalf("exit %d\nstderr %s", code, v.h.Stderr.String())
	}
	f := theFinding(t, env)
	if f.Status != "holds" || f.Type != "risky-port" {
		t.Errorf("finding %+v, want a risky-port that holds", f)
	}
	wantJobs(t, f, refreshB, "rechecked")
	if got := v.check.Executed(); !slices.Equal(got, []string{verifyKey(refreshB)}) {
		t.Errorf("check performed %q, want only B's job", got)
	}
	if env.Meta.Run.ID == nil || *env.Meta.Run.ID != 2 || env.Meta.Run.Status != "completed" {
		t.Errorf("meta.run %+v, want run 2, completed", env.Meta.Run)
	}
}

// A check that fails leaves the earlier evidence, so the finding is not rechecked and the
// answer is partial.
func TestVerify_FailedCheckIsNotRechecked(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	v.stops[refreshA]() // refused: check fails its job
	code, env := v.verify(t, verifyValue(refreshA))
	if code != 7 {
		t.Fatalf("exit %d, want 7\nstderr %s", code, v.h.Stderr.String())
	}
	if e := v.h.TheError(true); e.Code != "PARTIAL" || !strings.Contains(e.Message, "1 of 1 finding could not be rechecked") {
		t.Errorf("error %+v, want PARTIAL saying the finding could not be rechecked", e)
	}
	f := theFinding(t, env)
	if f.Status != "not-rechecked" || f.Reason == nil || !strings.Contains(*f.Reason, "earlier evidence stands") {
		t.Errorf("finding %+v, want not-rechecked with why", f)
	}
	wantJobs(t, f, refreshA, "failed")
	refreshLine(t, refreshFindings(t, v.h), refreshFinding(refreshA), true)
}

// Under --passive the target's checks are not performed, so nothing is rechecked or contacted.
func TestVerify_PassiveLeavesOutTargetJobs(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	code, env := v.verify(t, verifyValue(refreshA), "--passive")
	if code != 7 {
		t.Fatalf("exit %d, want 7\nstderr %s", code, v.h.Stderr.String())
	}
	f := theFinding(t, env)
	wantJobs(t, f, refreshA, "not-run")
	if f.Status != "not-rechecked" || f.Jobs[0].Reason == nil || !strings.Contains(*f.Jobs[0].Reason, "passive") {
		t.Errorf("finding %+v, want not-rechecked because check is passive-only", f)
	}
	if got := v.check.Executed(); len(got) != 0 {
		t.Errorf("check performed %q under --passive", got)
	}
}

// A value no current finding has is not found, and nothing runs.
func TestVerify_UnknownFindingIsNotFound(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	v.h.ResetOutput()
	code := v.h.Run("recon", "verify", "--output-dir", v.h.OutputDir, "-e", "a.com", verifyValue(refreshD))
	if f := v.h.Failed(code, 3, false); f.Code != "NOT_FOUND" || !strings.Contains(f.Message, "no current finding") {
		t.Errorf("error %+v, want NOT_FOUND", f)
	}
	if got := v.check.Executed(); len(got) != 0 {
		t.Errorf("check performed %q", got)
	}
}

// A value that isn't a finding is a usage error, reported before anything is read.
func TestVerify_InvalidValueIsAUsageError(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	for _, args := range [][]string{{}, {"nonsense 1.2.3.4"}, {"ports 1.2.3.4:80", "extra"}} {
		h.ResetOutput()
		code := h.Run(append([]string{"recon", "verify", "--output-dir", h.OutputDir, "-e", "a.com"}, args...)...)
		if f := h.Failed(code, 2, false); f.Code != "INVALID_INPUT" {
			t.Errorf("%q: error %+v, want INVALID_INPUT", args, f)
		}
	}
}

// verify keeps the next plain run's refresh: that run performs every job again, as it would
// have without verify.
func TestVerify_KeepsTheNextRunsRefresh(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	if code, _ := v.verify(t, verifyValue(refreshA)); code != 0 {
		t.Fatalf("verify: exit %d\nstderr %s", code, v.h.Stderr.String())
	}
	v.check.Reset()
	if code := v.h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatalf("plain run: exit %d\n%s", code, v.h.Stderr.String())
	}
	if got, want := clitest.Sorted(v.check.Executed()), []string{verifyKey(refreshA), verifyKey(refreshB)}; !slices.Equal(got, want) {
		t.Errorf("the plain run after verify performed %q of check, want %q", got, want)
	}
	if got := v.other.Executed(); !slices.Equal(got, []string{verifyKey(refreshC)}) {
		t.Errorf("the plain run after verify performed %q of other, want C's job", got)
	}
}

// verify during a redo that a cut-short run left pending performs only its own job and leaves
// the redo pending: A's finding stays current, and the next run finishes the redo.
func TestVerify_LeavesAPendingRedoAlone(t *testing.T) {
	t.Parallel()
	v := newVerifyWorld(t)
	hold := refreshHoldOf("check", refreshA)
	v.hold.Store(hold)
	t.Cleanup(hold.letGo)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() { done <- v.h.ReconContext(ctx, "-e", "a.com", "--redo", "check", "--concurrency", "1") }()
	select {
	case <-hold.started:
	case code := <-done:
		t.Fatalf("precondition: the redo ended (exit %d) without reaching A's check\n%s", code, v.h.Stderr.String())
	}
	cancel()
	if code := <-done; code != 130 {
		t.Fatalf("precondition: the cut-short redo exited %d, want 130\n%s", code, v.h.Stderr.String())
	}
	v.hold.Store(nil)
	v.check.Reset()

	code, env := v.verify(t, verifyValue(refreshB))
	if code != 0 {
		t.Fatalf("verify: exit %d\nstderr %s", code, v.h.Stderr.String())
	}
	if f := theFinding(t, env); f.Status != "holds" {
		t.Errorf("B's finding %+v, want it to hold", f)
	}
	if got := v.check.Executed(); !slices.Equal(got, []string{verifyKey(refreshB)}) {
		t.Errorf("check performed %q, want only B's job", got)
	}
	refreshLine(t, refreshFindings(t, v.h), refreshFinding(refreshA), true)
	db := clitest.OpenDatabase(t, schema.StatePath(v.h.Engagement("a.com")))
	defer db.Close()
	if got := clitest.QueryStrings(t, db, "SELECT key FROM meta WHERE key='redo:check'"); len(got) != 1 {
		t.Errorf("after verify the redo of check is no longer pending: %q", got)
	}
}
