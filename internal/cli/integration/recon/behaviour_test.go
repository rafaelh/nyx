package recon_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

func hasRow(rows [][]string, cells ...string) bool {
outer:
	for _, r := range rows {
		if len(r) < len(cells) {
			continue
		}
		for i, c := range cells {
			if r[i] != c {
				continue outer
			}
		}
		return true
	}
	return false
}

// Every input form is stored; files ignore comments and blanks.
func TestInputsStored(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	df := clitest.WriteFile(t, t.TempDir(), "d.txt", "# comment\n\nfile.example.org\n")
	xf := clitest.WriteFile(t, t.TempDir(), "x.txt", "# c\n*.dev.example.com\n\n")
	code := h.Recon("Example.com", "-d", df, "--org", "Acme Corp", "--asn", "13335", "--cidr", "10.1.2.3/24",
		"-x", "admin.example.com", "--exclude-file", xf)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	cmp := func(kind string, want ...string) {
		t.Helper()
		if got := inputs(h, "example.com", kind); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s = %v, want %v", kind, got, want)
		}
	}
	cmp("root", "example.com", "file.example.org")
	cmp("org", "Acme Corp")
	cmp("asn", "AS13335")
	cmp("cidr", "10.1.2.0/24")
	cmp("exclude", "*.dev.example.com", "admin.example.com")
	rows := clitest.CSVRows(t, h.ReadOut("example.com", "scope.csv"))
	for _, want := range [][]string{{"root", "example.com"}, {"org", "Acme Corp"}, {"asn", "AS13335"}, {"cidr", "10.1.2.0/24"}} {
		if !hasRow(rows, want...) {
			t.Errorf("scope.csv missing %v:\n%v", want, rows)
		}
	}
}

// Engagement naming.
func TestEngagementDirNaming(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	for _, c := range []struct {
		args []string
		dir  string
	}{
		{[]string{"Example.COM", "other.org"}, "example.com"},
		{[]string{"--org", "Acme Corp, Inc."}, "acme-corp-inc"},
		{[]string{"--asn", "64500"}, "as64500"},
		{[]string{"--cidr", "10.0.0.0/24"}, "10.0.0.0_24"},
		{[]string{"-e", "custom-name", "example.net"}, "custom-name"},
		{[]string{"-e", "Custom Name", "example.net"}, "custom-name"},
		{[]string{"-e", "../escape", "example.net"}, "escape"},
	} {
		if code := h.Recon(c.args...); code != 0 {
			t.Fatalf("%v: exit %d %s", c.args, code, h.Stderr.String())
		}
		if st, err := os.Stat(h.Engagement(c.dir)); err != nil || !st.IsDir() {
			t.Errorf("%v: expected dir %s", c.args, c.dir)
		}
	}
	for _, bad := range []string{"---", "..", "/"} {
		if code := h.Recon("-e", bad, "example.com"); code != 2 || !strings.Contains(h.Stderr.String(), bad) {
			t.Errorf("-e %s: exit %d, stderr %q", bad, code, h.Stderr.String())
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(h.OutputDir), "escape")); err == nil {
		t.Error("-e escaped the output directory")
	}
}

func TestNoInputsAndNoEngagement(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon(); code != 2 {
		t.Errorf("no inputs: exit %d", code)
	}
}

// Help.
func TestHelp(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "alpha", Kind: run.ThirdParty}
	h := clitest.New(t, st, &testkit.Procedure{ProcedureName: "beta", Kind: run.ThirdParty})
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	help := h.Stdout.String()
	for _, w := range []string{
		"--ports", "37,53,79-81,443", "--risky-ports", "21,23,445,1433", "--concurrency", "10", "--rate-per-host", "--rate-per-source", "--rate-dns", "50",
		"--crawl-depth", "--crawl-pages", "100", "--output-dir", "--netblock-limit", "4096", "--wordlist", "--sensitive-paths", config.BuiltinSensitivePathsLabel(), "--storage-max-names", "--cert-expiry-days",
		"config.yaml", ".config/nyx", "keys.<source>", "--redo", "--passive", "--authorised", "--json",
	} {
		if !strings.Contains(help, w) {
			t.Errorf("help missing %q", w)
		}
	}
	if strings.Contains(help, "NYX_") {
		t.Error("help must not name a NYX_* variable: no setting is read from the environment")
	}
	if strings.Contains(help, "49152-49157") {
		t.Error("help must not list the default ports")
	}
	if strings.Contains(help, "--key") || strings.Contains(help, "--api-key") {
		t.Error("help must not offer key flags")
	}
	topic := h.ProceduresHelp()
	for _, s := range []string{"alpha", "beta"} {
		if clitest.ProcedureRow(topic, s) == "" {
			t.Errorf("help procedures does not list %s:\n%s", s, topic)
		}
	}
}

// Re-runs add inputs; the engagement name alone resumes; promoted candidates move into scope.
func TestRerunAddsAndResumes(t *testing.T) {
	t.Parallel()
	var gotRoots, gotExcl []string
	st := &testkit.Procedure{ProcedureName: "spy", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job {
		in := v.Inputs()
		gotRoots, gotExcl = in.Roots, in.Exclusions
		return nil
	}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "-x", "x.a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if code := h.Recon("-e", "a.com", "b.com", "-x", "y.a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if strings.Join(gotRoots, ",") != "a.com,b.com" || strings.Join(gotExcl, ",") != "x.a.com,y.a.com" {
		t.Errorf("after add: %v %v", gotRoots, gotExcl)
	}
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if strings.Join(gotRoots, ",") != "a.com,b.com" || strings.Join(gotExcl, ",") != "x.a.com,y.a.com" {
		t.Errorf("resume must keep stored scope: %v %v", gotRoots, gotExcl)
	}
}

func TestPromotedCandidate(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "disc", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 1) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("root", "partner.net"), testkit.Obs("hostname", "www.partner.net")}, nil
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	cand := clitest.CSVRows(t, h.ReadOut("a.com", "candidates.csv"))
	if !hasRow(cand, "root", "partner.net") || !hasRow(cand, "hostname", "www.partner.net") {
		t.Fatalf("candidates.csv: %v", cand)
	}
	if code := h.Recon("-e", "a.com", "partner.net"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	cand = clitest.CSVRows(t, h.ReadOut("a.com", "candidates.csv"))
	if hasRow(cand, "root", "partner.net") || hasRow(cand, "hostname", "www.partner.net") {
		t.Errorf("promoted root and its hosts must leave candidates.csv: %v", cand)
	}
	if !hasRow(clitest.CSVRows(t, h.ReadOut("a.com", "scope.csv")), "root", "partner.net") {
		t.Error("promoted root missing from scope.csv")
	}
}

// Empty or interrupted-creation directories are adoptable; foreign populated directories are
// covered separately.
func TestEngagementDirAdopted(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if err := os.MkdirAll(h.Engagement("empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := h.Recon("-e", "empty", "a.com"); code != 0 {
		t.Errorf("empty dir should be adopted: %d %s", code, h.Stderr.String())
	}
	if err := os.MkdirAll(filepath.Join(h.Engagement("half"), ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.Engagement("half"), ".nyx", "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.Recon("-e", "half", "a.com"); code != 0 {
		t.Errorf("interrupted creation should be adopted: %d %s", code, h.Stderr.String())
	}
}

// Re-runs perform only jobs without a recorded result.
func TestResumeOnlyNewJobs(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "ports", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job {
		var cs []run.Job
		for _, p := range v.Settings().Ports {
			cs = append(cs, run.Job{Key: fmt.Sprintf("h:%d", p)})
		}
		return cs
	}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--ports", "80,443"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if len(st.Executed()) != 2 {
		t.Fatalf("first run: %v", st.Executed())
	}
	st.Reset()
	h.Recon("-e", "a.com", "--ports", "80,443")
	if len(st.Executed()) != 0 {
		t.Errorf("second run repeated jobs: %v", st.Executed())
	}
	st.Reset()
	h.Recon("-e", "a.com", "--ports", "80,443,8080")
	if got := st.Executed(); len(got) != 1 || got[0] != "h:8080" {
		t.Errorf("added port: %v", got)
	}
}

func TestKeyEncodedSettingCreatesNewJobs(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "crawl", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job {
		return []run.Job{{Key: fmt.Sprintf("https://a.com|depth=%d|pages=%d", v.Settings().Crawl.MaxDepth, v.Settings().Crawl.MaxPages)}}
	}}
	h := clitest.New(t, st)
	h.Recon("a.com")
	st.Reset()
	h.Recon("-e", "a.com")
	if len(st.Executed()) != 0 {
		t.Fatal("unchanged settings repeated work")
	}
	h.Recon("-e", "a.com", "--crawl-depth", "3")
	if got := st.Executed(); len(got) != 1 || !strings.Contains(got[0], "depth=3") {
		t.Errorf("%v", got)
	}
}

// inScopeHostnames are the in-scope hostname records a fake procedure reads, in key order.
func inScopeHostnames(v run.View) []string {
	var out []string
	for _, rec := range v.Records(kinds.Hostname) {
		if v.Scope().HostInScope(rec.Key) {
			out = append(out, rec.Key)
		}
	}
	return out
}

// Transient failures.
func TestTransientFailure(t *testing.T) {
	t.Parallel()
	flaky := &testkit.Procedure{ProcedureName: "flaky", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			cs := []run.Job{{Key: "X"}, {Key: "Y"}}
			for _, hn := range inScopeHostnames(v) {
				cs = append(cs, run.Job{Key: "host:" + hn})
			}
			return cs
		},
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			if c.Key == "X" {
				return nil, fmt.Errorf("timeout talking to source")
			}
			return nil, nil
		}}
	// A later procedure creates new in-scope hostnames so a second pass happens.
	later := &testkit.Procedure{ProcedureName: "later", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("l", 1) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("hostname", "new.a.com")}, nil
		}}
	h := clitest.New(t, flaky, later)
	if code := h.Recon("a.com", "--json"); code != 7 {
		t.Fatalf("exit %d (a failed job makes the run partial): %s", code, h.Stderr.String())
	}
	count := 0
	for _, k := range flaky.Executed() {
		if k == "X" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("X attempted %d times in one run (passes: %v)", count, flaky.Executed())
	}
	if !slices.Contains(flaky.Executed(), "host:new.a.com") {
		t.Errorf("second pass did not happen: %v", flaky.Executed())
	}
	if slices.Contains(h.Completed("a.com", "flaky"), "X") || !slices.Contains(h.Completed("a.com", "flaky"), "Y") {
		t.Errorf("completed = %v", h.Completed("a.com", "flaky"))
	}
	if f := h.FailedJobs("flaky"); len(f) != 1 || f[0].Key != "X" || f[0].Err != "timeout talking to source" {
		t.Errorf("failures = %v", f)
	}
	evs := h.Events()
	if st := clitest.LastState(evs, "flaky"); st.StringValue("state") != "done" || st.Num("failed") != 1 {
		t.Errorf("procedure state: %v", st)
	}
	sum := clitest.OfType(evs, "summary")[0]
	if f, _ := sum["failed"].(map[string]any); f["flaky"] != float64(1) {
		t.Errorf("summary failed = %v", sum["failed"])
	}
	// Retried on every subsequent run.
	flaky.Reset()
	h.Recon("-e", "a.com")
	if !slices.Contains(flaky.Executed(), "X") {
		t.Error("X must be retried on the next run")
	}
}

func TestErrAbortProcedure(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "abort", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 4) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return nil, fmt.Errorf("source says no: %w", run.ErrAbortProcedure)
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--json", "--concurrency", "1"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	if len(st.Executed()) != 1 {
		t.Errorf("abort must stop sending: %v", st.Executed())
	}
	s := clitest.LastState(h.Events(), "abort")
	if s.StringValue("state") != "failed" || s.Num("failed") != 4 {
		t.Errorf("state = %v", s)
	}
	if len(h.Completed("a.com", "abort")) != 0 {
		t.Error("aborted jobs must not be recorded")
	}
}

// Count enumeration failure once and terminate rather than looping across passes.
func TestEnumerationErrorTerminates(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "enum", Kind: run.ThirdParty,
		JobsFn:  func(v run.View) []run.Job { return testkit.Keys("c", 1) },
		JobsErr: errors.New("cannot list jobs"),
	}
	h := clitest.New(t, st)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if code := h.ReconContext(ctx, "a.com", "--json"); code != 7 {
		t.Fatalf("exit %d (the run must end on its own, partial for the failed enumeration): %s", code, h.Stderr.String())
	}
	s := clitest.LastState(h.Events(), "enum")
	if s.StringValue("state") != "done" || s.Num("failed") != 1 {
		t.Errorf("state = %v", s)
	}
}

// Redo.
func redoProcedures(behaviour *int) (*testkit.Procedure, *testkit.Procedure) {
	s := &testkit.Procedure{ProcedureName: "src", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			if *behaviour == 2 {
				return testkit.Keys("k", 2)[1:] // k1 only: k0 becomes an orphan
			}
			return testkit.Keys("k", 2)
		},
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			switch {
			case c.Key == "k000" && *behaviour == 0:
				return []run.Observation{testkit.Obs("web_service", "u0", "host", "a.com")}, nil
			case c.Key == "k001":
				return []run.Observation{testkit.Obs("web_service", "u1", "host", "a.com")}, nil
			}
			return nil, nil
		}}
	o := &testkit.Procedure{ProcedureName: "other", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("t", 1) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("web_service", "u1", "host", "a.com")}, nil
		}}
	return s, o
}

func currentOf(t *testing.T, h *clitest.Harness, kind string) map[string]string {
	t.Helper()
	rows, err := h.OpenDB("a.com").Query("SELECT key, current FROM records WHERE kind=?", kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			t.Fatal(err)
		}
		m[k] = fmt.Sprint(c)
	}
	return m
}

func TestRedo(t *testing.T) {
	t.Parallel()
	b := 0
	src, other := redoProcedures(&b)
	h := clitest.New(t, src, other)
	h.Recon("a.com", "--json")
	if got := h.Total("web services"); got != 2 {
		t.Fatalf("first summary web services = %v", got)
	}
	src.Reset()
	other.Reset()
	b = 1 // k0 no longer observes u0
	if code := h.Recon("-e", "a.com", "--redo", "src", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if len(src.Executed()) != 2 || len(other.Executed()) != 0 {
		t.Errorf("redo executed src=%v other=%v", src.Executed(), other.Executed())
	}
	cur := currentOf(t, h, "web_service")
	if cur["u0"] != "0" || cur["u1"] != "1" {
		t.Errorf("currency = %v (u1 is still observed by another procedure)", cur)
	}
	if got := h.Total("web services"); got != 1 {
		t.Errorf("summary must count current records only: %v", got)
	}
	if _, ok := meta(h, "a.com", "redo:src"); ok {
		t.Error("redo marker should be cleared")
	}
}

func TestRedoSweepsOrphanedJobs(t *testing.T) {
	t.Parallel()
	b := 0
	src, other := redoProcedures(&b)
	h := clitest.New(t, src, other)
	h.Recon("a.com")
	b = 2
	if code := h.Recon("-e", "a.com", "--redo", "src"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if cur := currentOf(t, h, "web_service"); cur["u0"] != "0" {
		t.Errorf("orphaned job's observation must be swept: %v", cur)
	}
}

// A redo whose enumeration fails part-way must not sweep the jobs it never
// listed, and stays pending.
func TestRedoKeepsUnlistedJobsOnEnumerationError(t *testing.T) {
	t.Parallel()
	b := 0
	src, other := redoProcedures(&b)
	h := clitest.New(t, src, other)
	h.Recon("a.com")
	b = 2                                                           // k0 is not listed...
	src.JobsErr = errors.New("listing failed")                      // ...because enumeration fails
	if code := h.Recon("-e", "a.com", "--redo", "src"); code != 7 { // the failed enumeration is a failed job
		t.Fatal(h.Stderr.String())
	}
	if cur := currentOf(t, h, "web_service"); cur["u0"] != "1" {
		t.Errorf("unlisted job's observation must survive: %v", cur)
	}
	if _, ok := meta(h, "a.com", "redo:src"); !ok {
		t.Error("redo must stay pending after an enumeration error")
	}
}

// Redacted secret-bearing job keys still support completion lookup within and across runs.
func TestRedactedJobKeyCompletes(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "asnish", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return []run.Job{{Key: "AS4123"}} }}
	h := clitest.New(t, st)
	h.SetKey("fake", "123")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if code := h.ReconContext(ctx, "a.com"); code != 0 {
		t.Fatalf("exit %d (the run must end on its own): %s", code, h.Stderr.String())
	}
	if code := h.ReconContext(ctx, "-e", "a.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := st.Executed(); len(got) != 1 {
		t.Errorf("executed %v; want the job once across both runs", got)
	}
}

func TestRedoUnknownProcedure(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("a.com", "--redo", "nope"); code != 2 || !strings.Contains(h.Stderr.String(), "nope") {
		t.Errorf("exit %d stderr %q", code, h.Stderr.String())
	}
	if _, err := os.Stat(h.Engagement("a.com")); err == nil {
		t.Error("nothing should be created before validation passes")
	}
}

// Discovery loop across procedures and passes.
func TestDiscoveryLoop(t *testing.T) {
	t.Parallel()
	perHost := func(prefix string) func(v run.View) []run.Job {
		return func(v run.View) []run.Job {
			var cs []run.Job
			for _, hn := range inScopeHostnames(v) {
				cs = append(cs, run.Job{Key: prefix + hn, Input: hn})
			}
			return cs
		}
	}
	a := &testkit.Procedure{ProcedureName: "A", Kind: run.ThirdParty, JobsFn: perHost("A:")}
	b := &testkit.Procedure{ProcedureName: "B", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			return append([]run.Job{{Key: "B:seed"}}, perHost("B:")(v)...)
		},
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			switch c.Key {
			case "B:seed":
				return []run.Observation{testkit.Obs("hostname", "new1.a.com"), testkit.Obs("hostname", "other.net")}, nil
			case "B:new1.a.com":
				return []run.Observation{testkit.Obs("hostname", "later.a.com")}, nil
			}
			return nil, nil
		}}
	c := &testkit.Procedure{ProcedureName: "C", Kind: run.ThirdParty, JobsFn: perHost("C:")}
	h := clitest.New(t, a, b, c)
	done := make(chan int, 1)
	go func() { done <- h.Recon("a.com") }()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal(h.Stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("run did not terminate")
	}
	for _, want := range []string{"C:new1.a.com", "C:later.a.com"} {
		if !slices.Contains(c.Executed(), want) {
			t.Errorf("C executed %v, missing %s", c.Executed(), want)
		}
	}
	for _, want := range []string{"A:new1.a.com", "A:later.a.com"} {
		if !slices.Contains(a.Executed(), want) {
			t.Errorf("A needs a second pass for %s: %v", want, a.Executed())
		}
	}
	for _, st := range []*testkit.Procedure{a, b, c} {
		for _, k := range st.Executed() {
			if strings.Contains(k, "other.net") {
				t.Errorf("out-of-scope name given to procedure %s: %s", st.ProcedureName, k)
			}
		}
	}
	if !hasRow(clitest.CSVRows(t, h.ReadOut("a.com", "candidates.csv")), "hostname", "other.net") {
		t.Error("other.net must be recorded as a candidate")
	}
}

// Passive mode.
func TestPassive(t *testing.T) {
	t.Parallel()
	target := &testkit.Procedure{ProcedureName: "probe", Kind: run.Target, JobsFn: func(v run.View) []run.Job { return testkit.Keys("p", 3) }}
	third := &testkit.Procedure{ProcedureName: "third", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { return testkit.Keys("t", 2) }}
	h := clitest.New(t, third, target)
	if code := h.Recon("a.com", "--passive", "--authorised", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if len(target.Executed()) != 0 || len(third.Executed()) != 2 {
		t.Errorf("target=%v third=%v", target.Executed(), third.Executed())
	}
	s := clitest.LastState(h.Events(), "probe")
	if s.StringValue("state") != "not-configured" || s.StringValue("reason") != "passive-only" {
		t.Errorf("state = %v", s)
	}
	if h.Network() != 0 {
		t.Error("traffic during passive run")
	}
}

func TestAckFlag(t *testing.T) {
	t.Parallel()
	for _, flag := range []string{"--authorised", "--authorized"} {
		st := testkit.AckProcedure()
		h := clitest.New(t, st)
		if code := h.Recon("a.com", flag); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		if len(st.Executed()) != 3 {
			t.Errorf("%s: executed %v", flag, st.Executed())
		}
	}
	st := testkit.AckProcedure()
	h := clitest.New(t, st)
	h.Recon("a.com", "--authorised", "--passive")
	if _, ok := meta(h, "a.com", "ack_at"); !ok {
		t.Error("--authorised --passive must store the ack")
	}
	h.Recon("-e", "a.com")
	if len(st.Executed()) != 3 {
		t.Errorf("stored ack should let the next non-passive run proceed: %v", st.Executed())
	}
}

// Netblock guard.

// asnServer answers RIPEstat announced-prefixes with the current *prefix.
func asnServer(t *testing.T, h *clitest.Harness, prefix *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"status":"ok","data":{"prefixes":[{"prefix":%q}]}}`, *prefix)
	}))
	t.Cleanup(srv.Close)
	h.Egress.SourceBaseURLs = map[string]string{"stat.ripe.net": srv.URL}
}

func TestNetblockGuard(t *testing.T) {
	t.Parallel()
	var prefix = "10.0.0.0/22" // 1024 addresses
	after := &testkit.Procedure{ProcedureName: "after", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { return testkit.Keys("a", 2) }}
	h := clitest.New(t, newASN(), after)
	asnServer(t, h, &prefix)

	code := h.Recon("--asn", "64500", "--netblock-limit", "1000")
	if code != 2 {
		t.Fatalf("exit %d, want 2: %s %s", code, h.Stdout.String(), h.Stderr.String())
	}
	if !strings.Contains(h.Stdout.String()+h.Stderr.String(), "1024") {
		t.Errorf("total not shown: %q %q", h.Stdout.String(), h.Stderr.String())
	}
	if len(after.Executed()) != 0 || h.Network() != 0 {
		t.Errorf("later procedures ran on unapproved netblocks: %v net=%d", after.Executed(), h.Network())
	}

	if code = h.Recon("-e", "as64500", "--netblock-limit", "1000", "--allow-large-netblocks"); code != 0 {
		t.Fatalf("override: exit %d: %s", code, h.Stderr.String())
	}
	if len(after.Executed()) != 2 {
		t.Errorf("override should proceed: %v", after.Executed())
	}
	if v, ok := meta(h, "as64500", "netblock_approved"); !ok || v != "1024" {
		t.Errorf("approval = %q %v", v, ok)
	}
	after.Reset()
	if code = h.Recon("-e", "as64500", "--netblock-limit", "1000"); code != 0 {
		t.Fatalf("remembered approval: exit %d", code)
	}
	prefix = "10.0.0.0/21" // 2048: growth beyond the approved count
	if code = h.Recon("-e", "as64500", "--netblock-limit", "1000", "--redo", "asn"); code != 2 {
		t.Errorf("growth beyond approval must stop again: exit %d", code)
	}
}

// ASN expansion depends on the marker interface and input job key, not the procedure's name.
func TestASNNetblocksComeFromTheExpandingProcedure(t *testing.T) {
	t.Parallel()
	announce := func(name, prefix string) *testkit.Procedure {
		return &testkit.Procedure{ProcedureName: name, Kind: run.ThirdParty,
			JobsFn: func(v run.View) []run.Job {
				var cs []run.Job
				for _, a := range v.Inputs().ASNs {
					cs = append(cs, run.Job{Key: a})
				}
				return cs
			},
			RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
				return []run.Observation{kinds.Netblock.Obs(prefix, kinds.NetblockAttrs{ASN: c.Key})}, nil
			}}
	}
	h := clitest.New(t, expander{announce("announcer", "198.51.100.0/24")}, announce("asn", "203.0.113.0/24"))
	if code := h.Recon("--asn", "64500"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	var got []string
	for _, r := range h.Table("as64500", "scope.csv") {
		if r["type"] == "netblock" {
			got = append(got, r["value"]+" "+r["source"])
		}
	}
	if want := []string{"198.51.100.0/24 AS64500"}; !slices.Equal(got, want) {
		t.Errorf("scope.csv netblocks = %v, want %v", got, want)
	}
}

func TestNetblockInputGuard(t *testing.T) {
	t.Parallel()
	first := &testkit.Procedure{ProcedureName: "first", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { return testkit.Keys("a", 2) }}
	h := clitest.New(t, first)
	if code := h.Recon("--cidr", "10.0.0.0/16", "--netblock-limit", "100"); code != 2 || len(first.Executed()) != 0 {
		t.Errorf("exit %d executed %v", code, first.Executed())
	}
}

// excluded.csv, end to end through the CLI.
func TestExcludedCSV(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "disc", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 1) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return []run.Observation{
				testkit.Obs("hostname", "admin.a.com"), testkit.Obs("hostname", "db.a.com"), testkit.Obs("hostname", "www.a.com"),
				testkit.Obs("resolution", "db.a.com|A|198.51.100.7", "name", "db.a.com", "type", "A", "value", "198.51.100.7"),
				testkit.Obs("resolution", "www.a.com|A|203.0.113.5", "name", "www.a.com", "type", "A", "value", "203.0.113.5"),
			}, nil
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "-x", "admin.a.com", "-x", "198.51.100.0/24"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	rows := clitest.CSVRows(t, h.ReadOut("a.com", "excluded.csv"))
	if !hasRow(rows, "admin.a.com") || !hasRow(rows, "db.a.com") || hasRow(rows, "www.a.com") {
		t.Fatalf("excluded.csv = %v", rows)
	}
	for _, r := range rows[1:] {
		if r[1] == "" {
			t.Errorf("no reason for %v", r)
		}
	}
	if strings.Contains(h.ReadOut("a.com", "candidates.csv"), "admin.a.com") {
		t.Error("excluded name must not be a candidate")
	}
}

// States, found lines, counts, summary.
func TestProcedureStatesAndFound(t *testing.T) {
	t.Parallel()
	prev := &testkit.Procedure{ProcedureName: "prev", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { return testkit.Keys("p", 2) }}
	failing := &testkit.Procedure{ProcedureName: "failing", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("f", 2) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return nil, fmt.Errorf("source unavailable")
		}}
	partial := &testkit.Procedure{ProcedureName: "partial", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("q", 2) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			if c.Key == "q000" {
				return nil, fmt.Errorf("rate limited")
			}
			return []run.Observation{
				testkit.Obs("web_service", "https://a.com"), testkit.Obs("url", "https://a.com/x"), testkit.Obs("url", "https://a.com/y"),
				testkit.Obs("open_port", "1.2.3.4:80"), testkit.Obs("hostname", "www.a.com"),
				testkit.Obs("finding", "f1", "category", "exposed", "severity", "high", "target", "https://a.com/.git", "detail", "git"),
				testkit.Obs("finding", "f2", "category", "banner", "severity", "medium", "target", "1.2.3.4:21", "detail", "ftp"),
				testkit.Obs("finding", "f3", "category", "misc", "severity", "low", "target", "x", "detail", "minor"),
			}, nil
		}}
	nokey := &testkit.Procedure{ProcedureName: "nokey", Kind: run.ThirdParty, ConfiguredFn: func(run.Env) (bool, string) { return false, "no key" }}
	empty := &testkit.Procedure{ProcedureName: "empty", Kind: run.ThirdParty}
	target := &testkit.Procedure{ProcedureName: "probe", Kind: run.Target, JobsFn: func(v run.View) []run.Job { return testkit.Keys("x", 1) }}
	h := clitest.New(t, prev, failing, partial, nokey, empty, target)
	if code := h.Recon("a.com", "--json"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	evs := h.Events()
	checkProcedureStates(t, evs)
	checkFoundLines(t, evs)
	checkStatesSummary(t, evs)
	// Re-run: nothing new is printed, previously-done procedures say so.
	h.Recon("-e", "a.com", "--json")
	evs = h.Events()
	if len(clitest.OfType(evs, "found")) != 0 {
		t.Errorf("records already known must not be printed again: %v", clitest.OfType(evs, "found"))
	}
	if s := clitest.LastState(evs, "prev"); s.StringValue("state") != "done-previously" {
		t.Errorf("prev = %v", s)
	}
}

// paidFake is a fake procedure whose source has no free plan.
type paidFake struct{ *testkit.Procedure }

func (paidFake) Paid() {}

// A paid procedure without its key is left out of the console, the events and the envelope's
// not_configured. Any other reason it cannot run is still shown, as is a keyless free source.
func TestPaidProcedure_UnlistedWithoutKey(t *testing.T) {
	t.Parallel()
	keyless := func(run.Env) (bool, string) { return false, run.ReasonNoKey }
	paid := paidFake{&testkit.Procedure{ProcedureName: "paid", Kind: run.ThirdParty, ConfiguredFn: keyless}}
	skipped := paidFake{&testkit.Procedure{ProcedureName: "paid-skipped", Kind: run.ThirdParty, ConfiguredFn: keyless}}
	off := paidFake{&testkit.Procedure{ProcedureName: "paid-off", Kind: run.ThirdParty,
		ConfiguredFn: func(run.Env) (bool, string) { return false, "disabled" }}}
	free := &testkit.Procedure{ProcedureName: "free", Kind: run.ThirdParty, ConfiguredFn: keyless}
	h := clitest.New(t, paid, skipped, off, free)
	if code := h.Recon("a.com", "--json", "--skip", "paid-skipped"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if se := clitest.ProcedureEvents(h.Events(), "paid"); len(se) != 0 {
		t.Errorf("paid has procedure states %v, want none", se)
	}
	want := map[string]string{"paid-skipped": "skipped", "paid-off": "disabled", "free": run.ReasonNoKey}
	for name, reason := range want {
		if s := clitest.LastState(h.Events(), name); s.StringValue("state") != "not-configured" || s.StringValue("reason") != reason {
			t.Errorf("%s: %v, want not-configured (%s)", name, s, reason)
		}
	}
	got := map[string]string{}
	for _, nc := range h.Envelope().Data.NotConfigured {
		got[nc.Procedure] = nc.Reason
	}
	if !maps.Equal(got, want) {
		t.Errorf("not_configured = %v, want %v", got, want)
	}
	// The human console leaves it out too.
	h.Recon("-e", "a.com")
	if out := h.Stderr.String() + h.Stdout.String(); strings.Contains(out, "paid ") || !strings.Contains(out, "free") {
		t.Errorf("console lists the keyless paid procedure, or not the free one:\n%s", out)
	}
}

// checkProcedureStates verifies final states and rejects repeated identical state events.
func checkProcedureStates(t *testing.T, evs []clitest.Event) {
	t.Helper()
	want := map[string][2]string{ // state, reason
		"failing": {"failed", ""}, "partial": {"done", ""}, "nokey": {"not-configured", "no key"},
		"empty": {"done", ""}, "probe": {"not-configured", "no authorisation"}, "prev": {"done", ""},
	}
	for name, w := range want {
		s := clitest.LastState(evs, name)
		if s == nil || s.StringValue("state") != w[0] || s.StringValue("reason") != w[1] {
			t.Errorf("%s: %v, want %v", name, s, w)
		}
	}
	if s := clitest.LastState(evs, "partial"); s.Num("jobs") != 2 || s.Num("failed") != 1 {
		t.Errorf("partial counts: %v", s)
	}
	if s := clitest.LastState(evs, "empty"); s.Num("jobs") != 0 {
		t.Errorf("empty: %v", s)
	}
	for _, name := range []string{"prev", "failing", "partial", "nokey", "empty", "probe"} {
		se := clitest.ProcedureEvents(evs, name)
		for i := 1; i < len(se); i++ {
			if se[i].StringValue("state") == se[i-1].StringValue("state") && se[i].Num("jobs") == se[i-1].Num("jobs") {
				t.Errorf("%s: repeated procedure line %v", name, se)
			}
		}
	}
}

// checkFoundLines checks that found lines come only for printed kinds, and
// that URLs are counted, not printed.
func checkFoundLines(t *testing.T, evs []clitest.Event) {
	t.Helper()
	found := map[string]bool{}
	for _, e := range clitest.OfType(evs, "found") {
		found[e.StringValue("category")+"|"+e.StringValue("value")] = true
	}
	for _, w := range []string{"web service|https://a.com", "host|www.a.com"} {
		if !found[w] {
			t.Errorf("missing found %q in %v", w, found)
		}
	}
	// 1.2.3.4 is not port-eligible, so its open port is neither printed nor
	// counted.
	if found["open port|1.2.3.4:80"] {
		t.Error("an open port on an address that is not port-eligible must not be printed")
	}
	for k := range found {
		if strings.Contains(k, "/x") || strings.Contains(k, "/y") {
			t.Errorf("URLs must not be printed: %s", k)
		}
	}
	urlCount := 0
	for _, e := range clitest.OfType(evs, "count") {
		if e.StringValue("category") == "urls" {
			urlCount = e.Num("n")
		}
	}
	if urlCount != 2 {
		t.Errorf("urls count = %d", urlCount)
	}
}

// checkStatesSummary checks the summary: totals, failed counts, and the high
// and medium findings listed individually.
func checkStatesSummary(t *testing.T, evs []clitest.Event) {
	t.Helper()
	sum := clitest.OfType(evs, "summary")
	if len(sum) != 1 {
		t.Fatalf("summaries: %d", len(sum))
	}
	totals := sum[0]["totals"].(map[string]any)
	// This address has no scope relationship, so its open port must not contribute a target
	// finding.
	if totals["urls"] != float64(2) || totals["hosts"] != float64(1) || totals["open ports (confirmed)"] != float64(0) {
		t.Errorf("totals = %v", totals)
	}
	failed := sum[0]["failed"].(map[string]any)
	if failed["failing"] != float64(2) || failed["partial"] != float64(1) {
		t.Errorf("failed = %v", failed)
	}
	fs := sum[0]["findings"].([]any)
	if len(fs) != 2 {
		t.Errorf("findings = %v (want high and medium only)", fs)
	}
}

// With --json stdout is one unstyled JSON object when the run ends, and an error is the JSON error on
// stderr.
func TestJSONMode(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	h.Envelope() // fails unless stdout is exactly one envelope line
	if strings.Contains(h.Stdout.String(), "\x1b") {
		t.Error("ANSI in JSON mode")
	}
	for _, typ := range []string{"run_start", "summary"} {
		if len(clitest.OfType(h.Events(), typ)) != 1 {
			t.Errorf("want exactly one %s event", typ)
		}
	}
	if len(clitest.OfType(h.Events(), "run_end")) != 0 {
		t.Error("a run_end event: the envelope is the only result")
	}
	h.StdoutTTY = true
	h.Recon("b.com", "--json")
	if strings.Contains(h.Stdout.String(), "\x1b") {
		t.Error("ANSI in JSON mode on a TTY")
	}
	// An error is the JSON error on stderr, not an event.
	if f := h.Failed(h.Recon("co.uk", "--json"), 2, true); !strings.Contains(f.Message, "co.uk") {
		t.Errorf("error = %+v", f)
	}
	if code := h.Recon("--json", "--help"); code != 0 {
		t.Errorf("exit %d", code)
	}
}

func TestNonTTYNoANSI(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 1) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("web_service", "https://a.com")}, nil
		}}
	h := clitest.New(t, st)
	h.Recon("a.com")
	if strings.Contains(h.Stdout.String(), "\x1b") || h.Stdout.Len() == 0 {
		t.Errorf("non-TTY stdout: %q", h.Stdout.String())
	}
	if strings.Contains(h.Stderr.String(), "\x1b") || h.Stderr.Len() == 0 {
		t.Errorf("non-TTY stderr: %q", h.Stderr.String())
	}
	// On a terminal stdout carries only the summary, whose headings are bold.
	h.StdoutTTY = true
	h.Recon("b.com")
	if !strings.Contains(h.Stdout.String(), "\x1b[") {
		t.Errorf("TTY stdout should be styled: %q", h.Stdout.String())
	}
	if strings.Contains(h.Stderr.String(), "\x1b") {
		t.Errorf("stderr is not a terminal, so it must stay plain: %q", h.Stderr.String())
	}
}

// Concurrency bound.
func TestConcurrencyBound(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 24) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			time.Sleep(15 * time.Millisecond)
			return nil, nil
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--concurrency", "3"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if m := st.MaxActive(); m > 3 || m < 2 {
		t.Errorf("max concurrent = %d, want 2..3", m)
	}
}

// Invalid input is rejected before any activity.
func TestInvalidInputsTouchNothing(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.Target, JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 3) }}
	badCfg := clitest.WriteFile(t, t.TempDir(), "bad.yaml", "concurency: 3\n")
	badList := clitest.WriteFile(t, t.TempDir(), "d.txt", "ok.example.com\nco.uk\n")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"malformed domain", []string{"bad domain.com"}, "bad domain.com"},
		{"public suffix", []string{"co.uk"}, "co.uk"},
		{"bad cidr", []string{"a.com", "--cidr", "10.0.0.0/33"}, "10.0.0.0/33"},
		{"bad asn", []string{"a.com", "--asn", "ASxyz"}, "ASxyz"},
		{"bad exclusion", []string{"a.com", "-x", "a b"}, "a b"},
		{"bad config value", []string{"a.com", "--concurrency", "0"}, "concurrency"},
		{"bad port", []string{"a.com", "--ports", "70000"}, "70000"},
		{"unknown config key", []string{"a.com", "--config", badCfg}, "concurency"},
		{"unknown redo", []string{"a.com", "--redo", "bogus"}, "bogus"},
		{"bad value in file", []string{"-d", badList}, "co.uk"},
		{"missing config", []string{"a.com", "--config", "/no/such/config.yaml"}, "/no/such/config.yaml"},
	}
	for _, c := range cases {
		// Not parallel: the cases share st.
		t.Run(c.name, func(t *testing.T) {
			h := clitest.New(t, st)
			st.Reset()
			code := h.Recon(append(c.args, "--authorised")...)
			if code != 2 {
				t.Errorf("exit %d, stderr %q", code, h.Stderr.String())
			}
			if !strings.Contains(h.Stderr.String(), c.want) {
				t.Errorf("stderr %q should name %q", h.Stderr.String(), c.want)
			}
			if len(st.Executed()) != 0 {
				t.Errorf("jobs ran before validation: %v", st.Executed())
			}
			h.Untouched()
		})
	}
}

// Exit codes and lock.
func TestExitCodes(t *testing.T) {
	t.Parallel()
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 2) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return nil, fmt.Errorf("transient")
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com"); code != 7 {
		t.Errorf("a failed job makes the run partial: exit %d", code)
	}

	e, err := engagement.Open(h.Engagement("a.com"), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	code := h.Recon("-e", "a.com")
	e.Close()
	if code != 1 || !strings.Contains(strings.ToLower(h.Stderr.String()), "lock") && !strings.Contains(strings.ToLower(h.Stderr.String()), "running") {
		t.Errorf("held lock: exit %d, stderr %q", code, h.Stderr.String())
	}
	if code = h.Recon("-e", "a.com"); code != 7 {
		t.Errorf("lock released: exit %d, want 7 (the failed jobs are retried and fail again)", code)
	}

	// A corrupt store is a fatal runtime error.
	if err := os.MkdirAll(filepath.Join(h.Engagement("bad"), ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.Engagement("bad"), ".nyx", "state.db"), []byte("this is not a sqlite database, just some text padding padding padding padding"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code = h.Recon("-e", "bad", "a.com"); code != 1 {
		t.Errorf("corrupt store: exit %d", code)
	}
}

func TestInterruptedByContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 50) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			if c.Key == "c005" {
				cancel()
			}
			time.Sleep(5 * time.Millisecond)
			return nil, nil
		}}
	h := clitest.New(t, st)
	if code := h.ReconContext(ctx, "a.com", "--concurrency", "1"); code != 130 {
		t.Errorf("exit %d, want 130", code)
	}
	if len(h.Completed("a.com", "s")) >= 50 {
		t.Error("run should have stopped early")
	}
	if _, err := os.Stat(h.Engagement("a.com") + "/scope.csv"); err != nil {
		t.Error("outputs should still be rendered on interrupt")
	}
}

// Keys never leak.
func TestSecretsNeverLeak(t *testing.T) {
	t.Parallel()
	const fakeKey, otherKey = "FAKESENTINEL-7f3a91", "OTHERSENTINEL-c20b44"
	var gotFake, gotOther string
	mk := func(name, source string, got *string) *testkit.Procedure {
		return &testkit.Procedure{ProcedureName: name, Kind: run.ThirdParty, Src: []string{"api.example.net"},
			ConfiguredFn: func(e run.Env) (bool, string) {
				k, ok := e.Key(source)
				*got = k.Reveal()
				return ok, "no key"
			},
			JobsFn: func(v run.View) []run.Job { return testkit.Keys("c", 3) },
			RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
				key := *got
				switch c.Key {
				case "c000":
					return []run.Observation{testkit.Obs("web_service", "https://a.com/?k="+key, "token", key)}, nil
				case "c001":
					_, err := e.ThirdParty.Do(ctx, egress.ThirdPartyRequest{Method: "GET", URL: "https://api.example.net/x?key=" + key})
					return nil, fmt.Errorf("request failed: %w (key %s)", err, key)
				}
				return nil, fmt.Errorf("auth %s rejected", key)
			}}
	}
	cfgDir := t.TempDir()
	cfg := clitest.WriteFile(t, cfgDir, "config.yaml", "keys:\n  fake: "+fakeKey+"\n  other: "+otherKey+"\n")
	for _, jsonMode := range []bool{true, false} {
		a, b := mk("viafake", "fake", &gotFake), mk("viaother", "other", &gotOther)
		h := clitest.New(t, a, b)
		h.Egress.SourceBaseURLs = map[string]string{"api.example.net": "http://127.0.0.1:1"} // refuses connections; error text includes the URL
		args := []string{"a.com", "--debug", "--config", cfg, "--rate-per-source", "1000"}
		if jsonMode {
			args = append(args, "--json")
		}
		if code := h.Recon(args...); code != 7 { // each procedure's rejected job is a failed job
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		if gotFake != fakeKey || gotOther != otherKey {
			t.Fatalf("keys not delivered to procedures: %q %q", gotFake, gotOther)
		}
		scan := func(where string, data []byte) {
			for _, k := range []string{fakeKey, otherKey} {
				if strings.Contains(string(data), k) {
					t.Errorf("json=%v: %s contains %s", jsonMode, where, k)
				}
			}
		}
		scan("stdout", h.Stdout.Bytes())
		scan("stderr", h.Stderr.Bytes())
		_ = filepath.WalkDir(h.Engagement("a.com"), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if b, rerr := os.ReadFile(p); rerr == nil {
					scan(p, b)
				}
			}
			return nil
		})
	}
}
