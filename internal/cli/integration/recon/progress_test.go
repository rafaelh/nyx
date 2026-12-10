package recon_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// progressLines parses every stderr line as one JSON object with an event and a time.
func progressLines(t *testing.T, stderr string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSuffix(stderr, "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stderr line is not JSON: %q: %v\n%s", line, err, stderr)
		}
		if _, ok := m["event"].(string); !ok {
			t.Fatalf("line has no event: %q", line)
		}
		if _, ok := m["time"].(string); !ok {
			t.Fatalf("line has no time: %q", line)
		}
		out = append(out, m)
	}
	return out
}

// ofEvent is the lines of one event type.
func ofEvent(lines []map[string]any, event string) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		if l["event"] == event {
			out = append(out, l)
		}
	}
	return out
}

// wantRunEnd checks the last line is run_end with the exit code, and that no other line is.
func wantRunEnd(t *testing.T, lines []map[string]any, code int) {
	t.Helper()
	if len(lines) == 0 {
		t.Fatal("no lines")
	}
	last := lines[len(lines)-1]
	if last["event"] != "run_end" || last["exit_code"] != float64(code) {
		t.Errorf("last line = %v, want run_end with exit_code %d", last, code)
	}
	if n := len(ofEvent(lines, "run_end")); n != 1 {
		t.Errorf("%d run_end lines, want 1", n)
	}
}

// A run with --progress=jsonl reports on stderr only as JSON Lines: run_start first, each
// procedure's start and end, and run_end with the exit code last. The summary stays on stdout.
func TestProgress_JSONLinesFromStartToEnd(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Finder("fine", testkit.Obs("hostname", "www.a.com")))
	if code := h.Recon("a.com", "--progress=jsonl"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	lines := progressLines(t, h.Stderr.String())
	if first := lines[0]; first["event"] != "run_start" || first["engagement"] != "a.com" || first["passive"] != false {
		t.Errorf("first line = %v", first)
	}
	var states []string
	for _, p := range ofEvent(lines, "procedure") {
		if p["name"] == "fine" {
			states = append(states, p["state"].(string))
			if p["state"] == "done" && (p["jobs"] != float64(1) || p["failed"] != float64(0)) {
				t.Errorf("done line = %v", p)
			}
		}
	}
	if len(states) < 2 || states[0] != "running" || states[len(states)-1] != "done" {
		t.Errorf("fine states = %v, want running first and done last", states)
	}
	wantRunEnd(t, lines, 0)
	if !strings.Contains(h.Stdout.String(), "Summary") {
		t.Errorf("summary missing from stdout:\n%s", h.Stdout.String())
	}
}

// With --json the envelope stays on stdout, its warnings are events too, and stderr keeps every
// event rather than only debug lines.
func TestProgress_WithJSONEnvelope(t *testing.T) {
	t.Parallel()
	const text = "names were left behind"
	h := clitest.New(t, endNoting("k", text, 2))
	if code := h.Recon("a.com", "--json", "--progress", "jsonl"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if env := h.Envelope(); len(env.Meta.Warnings) == 0 {
		t.Errorf("envelope has no warnings: %+v", env.Meta)
	}
	lines := progressLines(t, h.Stderr.String())
	var warned bool
	for _, w := range ofEvent(lines, "warning") {
		warned = warned || strings.Contains(w["message"].(string), text)
	}
	if !warned {
		t.Errorf("no warning event for %q:\n%s", text, h.Stderr.String())
	}
	if len(ofEvent(lines, "run_start")) != 1 || len(ofEvent(lines, "procedure")) == 0 {
		t.Errorf("events missing:\n%s", h.Stderr.String())
	}
	wantRunEnd(t, lines, 0)
}

// A run that ends PARTIAL writes its error as an error event, then run_end with exit code 7.
func TestProgress_PartialErrorThenRunEnd(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Erring("flaky", 1, errors.New("source unavailable")))
	code := h.Recon("a.com", "--progress=jsonl")
	if code != clierr.ExitCode(clierr.Partial) {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	lines := progressLines(t, h.Stderr.String())
	errs := ofEvent(lines, "error")
	if len(errs) != 1 || errs[0]["code"] != string(clierr.Partial) || errs[0]["transient"] != true {
		t.Fatalf("error events = %v", errs)
	}
	if lines[len(lines)-2]["event"] != "error" {
		t.Errorf("the error is not just before run_end:\n%s", h.Stderr.String())
	}
	wantRunEnd(t, lines, code)
}

// An interrupted run ends with the INTERRUPTED error event and run_end with the signal's code.
func TestProgress_InterruptedRun(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := &testkit.Procedure{ProcedureName: "slow", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 20) },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "c003" {
				cancel()
			}
			return nil, nil
		}}
	h := clitest.New(t, st)
	if code := h.ReconContext(ctx, "a.com", "--progress=jsonl", "--concurrency", "1"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.Stderr.String())
	}
	lines := progressLines(t, h.Stderr.String())
	if errs := ofEvent(lines, "error"); len(errs) != 1 || errs[0]["code"] != string(clierr.Interrupted) {
		t.Errorf("error events = %v", errs)
	}
	wantRunEnd(t, lines, 130)
}

// A usage error found after --progress is read is an event too, so a consumer never sees a
// stray text line.
func TestProgress_UsageErrorIsAnEvent(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	code := h.Recon("--progress=jsonl")
	if code != clierr.ExitCode(clierr.InvalidInput) {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	lines := progressLines(t, h.Stderr.String())
	if len(lines) != 2 || lines[0]["event"] != "error" || lines[0]["code"] != string(clierr.InvalidInput) {
		t.Fatalf("lines = %v", lines)
	}
	wantRunEnd(t, lines, code)
}

// An unknown format is a usage error that names the valid ones, written as usual.
func TestProgress_UnknownFormat(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	code := h.Recon("a.com", "--progress=xml")
	if code != clierr.ExitCode(clierr.InvalidInput) {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if s := h.Stderr.String(); !strings.Contains(s, `unknown --progress format "xml"`) || !strings.Contains(s, "text, jsonl") {
		t.Errorf("stderr = %s", s)
	}
}

// Debug events carry failed jobs' errors; a configured key in one is masked, as in log lines.
func TestProgress_DebugEventsAreRedacted(t *testing.T) {
	t.Parallel()
	const key = "k3y-abcdefghijklmnop0123456789"
	h := clitest.New(t, testkit.Erring("leaky", 1, errors.New("bad request with "+key)))
	h.SetKey("shodan", key)
	h.Recon("a.com", "--progress=jsonl", "--debug")
	s := h.Stderr.String()
	if strings.Contains(s, key) {
		t.Fatalf("key in stderr:\n%s", s)
	}
	var failed bool
	for _, d := range ofEvent(progressLines(t, s), "debug") {
		failed = failed || strings.Contains(d["message"].(string), "leaky job")
	}
	if !failed {
		t.Errorf("no debug event for the failed job:\n%s", s)
	}
}
