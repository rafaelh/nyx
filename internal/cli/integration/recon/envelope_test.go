package recon_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Empty runs still emit all keys, empty lists and null first-run changes.
func TestEnvelope_EveryKeyOnEveryRun(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	line := strings.TrimSuffix(h.Stdout.String(), "\n")
	h.Envelope() // checks the keys and their order
	for _, want := range []string{
		`"failed_jobs":[]`, `"deferred":[]`, `"not_configured":[]`, `"findings":[]`, `"candidates":[]`,
		`"candidates_total":0`, `"unconfirmed_risky_ports":0`, `"notes":[]`, `"changes":null`,
		`"meta":{"count":1,"deadline_exceeded":false,"jobs_completed":0,"jobs_cancelled":0,"warnings":[],"relay":null}}`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("envelope lacks %s:\n%s", want, line)
		}
	}
	if !strings.HasPrefix(line, `{"data":{"engagement":"a.com","directory":`+fmt.Sprintf("%q", h.Engagement("a.com"))+`,"counts":[`) {
		t.Errorf("envelope starts %.120s", line)
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("stderr on exit 0: %q", h.Stderr.String())
	}
}

// The exact bytes of the envelope of a fixed run: compact, one line, the keys in order.
func TestEnvelope_ExactBytes(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Finder("fake", testkit.Obs("hostname", "www.a.com")), testkit.Erring("flaky", 1, errors.New("boom")))
	if code := h.Recon("a.com", "--json"); code != 7 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	want := `{"data":{"engagement":"a.com","directory":` + fmt.Sprintf("%q", h.Engagement("a.com")) +
		`,"counts":[{"category":"code mentions","n":0},{"category":"findings","n":0},{"category":"hosts","n":1},{"category":"ips","n":0},` +
		`{"category":"open ports (confirmed)","n":0},{"category":"open ports (third-party reported)","n":0},{"category":"third parties","n":0},` +
		`{"category":"unresolved names","n":0},{"category":"urls","n":0},{"category":"web services","n":0}],"failed_jobs":[{"procedure":"flaky","n":1}],"deferred":[],"not_configured":[],` +
		`"findings":[],"candidates":[],"candidates_total":0,"unconfirmed_risky_ports":0,"hosts_in_scope_by_address":0,"notes":[],"changes":null},` +
		`"meta":{"count":1,"deadline_exceeded":false,"jobs_completed":2,"jobs_cancelled":0,"warnings":[],"relay":null}}` + "\n"
	if got := h.Stdout.String(); got != want {
		t.Errorf("envelope:\n got %s\nwant %s", got, want)
	}
}

// JSON output stays event-free; --debug adds only stderr debug lines.
func TestEnvelope_NoEventLinesAndDebugOnlyAddsDebugLines(t *testing.T) {
	t.Parallel()
	run1 := func(extra ...string) (stdout, stderr string) {
		h := clitest.New(t, testkit.Finder("fake", testkit.Obs("hostname", "www.a.com")))
		args := append([]string{"a.com", "--json"}, extra...)
		if code := h.Recon(args...); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		h.Envelope()
		return strings.ReplaceAll(h.Stdout.String(), h.OutputDir, "OUT"), h.Stderr.String()
	}
	out, errOut := run1()
	if errOut != "" {
		t.Errorf("stderr on exit 0: %q", errOut)
	}
	if strings.Contains(out, `"type":`) {
		t.Errorf("event lines on stdout: %s", out)
	}
	dbgOut, dbgErr := run1("--debug")
	if dbgOut != out {
		t.Errorf("--debug changed stdout:\n%s\n%s", out, dbgOut)
	}
	for l := range strings.SplitSeq(strings.TrimSpace(dbgErr), "\n") {
		if l != "" && !strings.Contains(l, "| DEBUG |") {
			t.Errorf("a line that is not DEBUG on stderr under --json --debug: %q", l)
		}
	}
}

// A warning is in meta.warnings and not on stderr, stripped of terminal escapes and with key values
// masked.
func TestEnvelope_WarningsAreInMetaMaskedAndStripped(t *testing.T) {
	t.Parallel()
	warner := &testkit.Procedure{ProcedureName: "warner", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("w", 1) },
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			run.Warnf(ctx, "result truncated \x1b[31mred\x1b[0m for key sekret-key-123")
			return nil, nil
		}}
	h := clitest.New(t, warner)
	h.SetKey("shodan", "sekret-key-123")
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	env := h.Envelope()
	if len(env.Meta.Warnings) != 1 {
		t.Fatalf("warnings = %q", env.Meta.Warnings)
	}
	w := env.Meta.Warnings[0]
	if strings.Contains(w, "\x1b") || strings.Contains(w, "sekret-key-123") || !strings.Contains(w, "****") || !strings.Contains(w, "truncated") {
		t.Errorf("warning = %q, want it stripped and masked", w)
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("a warning went to stderr under --json: %q", h.Stderr.String())
	}
}

// not_configured names each procedure that did not run, and why, in registry order; it is empty
// when all ran.
func TestEnvelope_NotConfigured(t *testing.T) {
	t.Parallel()
	procedure := func(name string, kind run.Contact) *testkit.Procedure {
		return &testkit.Procedure{ProcedureName: name, Kind: kind}
	}
	nokey := procedure("keyed", run.ThirdParty)
	nokey.ConfiguredFn = func(run.Env) (bool, string) { return false, "no key" }
	h := clitest.New(t, procedure("skipme", run.ThirdParty), procedure("probe", run.Target), nokey, procedure("ok", run.ThirdParty))
	if code := h.Recon("a.com", "--json", "--skip", "skipme"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	want := []report.ProcedureReason{{Procedure: "skipme", Reason: "skipped"}, {Procedure: "probe", Reason: "no authorisation"}, {Procedure: "keyed", Reason: "no key"}}
	if got := h.Envelope().Data.NotConfigured; !slices.Equal(got, want) {
		t.Errorf("not_configured = %v, want %v", got, want)
	}

	h = clitest.New(t, procedure("skipme", run.ThirdParty), procedure("probe", run.Target), nokey)
	if code := h.Recon("a.com", "--json", "--passive", "--skip", "skipme"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	want = []report.ProcedureReason{{Procedure: "skipme", Reason: "skipped"}, {Procedure: "probe", Reason: "passive-only"}, {Procedure: "keyed", Reason: "no key"}}
	if got := h.Envelope().Data.NotConfigured; !slices.Equal(got, want) {
		t.Errorf("not_configured = %v, want %v", got, want)
	}

	h = clitest.New(t, procedure("ok", run.ThirdParty))
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := h.Envelope().Data.NotConfigured; len(got) != 0 {
		t.Errorf("not_configured = %v, want none", got)
	}
}

// directory is absolute even when --output-dir is relative.
func TestEnvelope_DirectoryIsAbsolute(t *testing.T) {
	// Not parallel: it changes the working directory.
	dir := t.TempDir()
	t.Chdir(dir)
	h := clitest.New(t, testkit.Noop())
	if code := h.Run("recon", "--output-dir", "out", "a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	got := h.Envelope().Data.Directory
	if !filepath.IsAbs(got) || !strings.HasSuffix(got, "/out/a.com") {
		t.Errorf("directory = %q, want an absolute path ending /out/a.com", got)
	}
}

// The summary lists the first 20 high-confidence candidates and their total, and a candidate's
// sources are a list.
func TestEnvelope_CandidatesAreCappedAndSourcesAreAList(t *testing.T) {
	t.Parallel()
	// Each root is found through three families, so it is a high-confidence candidate.
	m := map[string][]run.Observation{}
	for i := range 23 {
		for _, fam := range []string{"crtsh", "wayback", "otx"} {
			m[fmt.Sprintf("%s:r%02d", fam, i)] = clitest.List(root(fmt.Sprintf("r%02d.org", i)))
		}
	}
	h := clitest.New(t, pivot{clitest.NewSrc("pivot", m)})
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	d := h.Envelope().Data
	if d.CandidatesTotal != 23 || len(d.Candidates) != 20 {
		t.Fatalf("candidates = %d of %d, want 20 of 23", len(d.Candidates), d.CandidatesTotal)
	}
	for _, c := range d.Candidates {
		if !slices.Equal(c.Sources, []string{"crtsh", "otx", "wayback"}) {
			t.Errorf("sources of %s = %v, want a list of the three families", c.Value, c.Sources)
		}
	}
	// The human summary says how many more there are.
	h = clitest.New(t, pivot{clitest.NewSrc("pivot", m)})
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if !strings.Contains(h.Stdout.String(), "and 3 more in candidates.csv") {
		t.Errorf("summary: %s", h.Stdout.String())
	}
}

// Subsequent runs report changes; first runs have no comparison baseline.
func TestEnvelope_ChangesSinceTheLastRun(t *testing.T) {
	t.Parallel()
	hosts := []string{"www.a.com"}
	st := &testkit.Procedure{ProcedureName: "fake", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("c", len(hosts)) },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("hostname", hosts[int(c.Key[len(c.Key)-1]-'0')])}, nil
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if ch := h.Envelope().Data.Changes; ch != nil {
		t.Errorf("a first run has changes: %+v", ch)
	}
	hosts = append(hosts, "api.a.com")
	if code := h.Recon("-e", "a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	ch := h.Envelope().Data.Changes
	if ch == nil || !slices.Contains(ch.Counts, report.ChangeCount{Kind: kinds.LabelHostname, Change: "new", N: 1}) {
		t.Errorf("changes = %+v, want one new hostname", ch)
	}
	if ch != nil && ch.Findings == nil {
		t.Error("changes.findings is null, want a list")
	}
}

// stdout is empty under --json on every exit other than 0 and 7.
func TestEnvelope_StdoutIsEmptyOnOtherExits(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("--bogus", "--json"), 2, true)
	h = clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("-e", "nope", "--json"), 3, true)

	h = clitest.New(t, testkit.Noop())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.Failed(h.ReconContext(ctx, "a.com", "--json"), 130, true)

	h = clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("--json", "--cidr", "10.0.0.0/16", "--netblock-limit", "1000"), 2, true)

	hold := &testkit.Procedure{ProcedureName: "hold", Kind: run.ThirdParty}
	h = clitest.New(t, hold)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	eng, err := engagement.Open(h.Engagement("a.com"), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	h.Failed(h.Recon("-e", "a.com", "--json"), 1, true)
}

// Sanitise and redact target/source text in findings and envelope warnings.
func TestEnvelope_FindingTextIsStrippedAndMasked(t *testing.T) {
	t.Parallel()
	const key = "sekret-key-4242"
	st := testkit.Finder("finder", testkit.Obs("finding", "e", "category", "exposed", "severity", "high",
		"target", "https://a.com/\x1b[2Jx", "detail", "echoed \x1b]0;pwn\x07"+key))
	h := clitest.New(t, st)
	h.SetKey("fake", key)
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	fs := h.Envelope().Data.Findings
	if len(fs) != 1 || fs[0].Detail == nil {
		t.Fatalf("findings = %+v", fs)
	}
	for _, text := range []string{fs[0].Target, *fs[0].Detail} {
		if strings.ContainsAny(text, "\x1b\x07") || strings.Contains(text, key) {
			t.Errorf("%q still has an escape or the key", text)
		}
	}
	if !strings.Contains(*fs[0].Detail, "****") {
		t.Errorf("detail = %q, want the key masked", *fs[0].Detail)
	}
}

// noteProcedure is a procedure that adds a line to the summary.
type noteProcedure struct {
	*testkit.Procedure
	text string
}

func (s noteProcedure) Notes(run.View) []string { return []string{s.text} }

// Procedure notes bypass store/log cleaning, so the envelope must clean and redact them itself.
func TestEnvelope_NotesAreStrippedAndMasked(t *testing.T) {
	t.Parallel()
	const key = "sekret-key-4242"
	h := clitest.New(t, noteProcedure{&testkit.Procedure{ProcedureName: "noter", Kind: run.ThirdParty}, "seen \x1b[31mred\x1b[0m " + key})
	h.SetKey("fake", key)
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	notes := h.Envelope().Data.Notes
	if len(notes) != 1 || strings.Contains(notes[0], "\x1b") || strings.Contains(notes[0], key) || !strings.Contains(notes[0], "****") {
		t.Errorf("notes = %q, want the escape stripped and the key masked", notes)
	}
	if strings.Contains(h.Stdout.String(), key) {
		t.Error("the key is in stdout")
	}
}

// The rows and counts named after the unit of work use the words procedure and job, and the old
// keys are not written at all.
func TestEnvelope_ProcedureAndJobKeys(t *testing.T) {
	t.Parallel()
	nokey := &testkit.Procedure{ProcedureName: "keyed", Kind: run.ThirdParty,
		ConfiguredFn: func(run.Env) (bool, string) { return false, "no key" }}
	h := clitest.New(t, testkit.Erring("flaky", 1, errors.New("boom")), budgeted(1, func(run.View) []run.Job { return costed(1, 1, 1) }), nokey)
	h.Partial(h.Recon("a.com", "--json"), true)
	line := h.Stdout.String()
	env, ok := clitest.TryEnvelope(line)
	if !ok || len(env.Data.FailedJobs) != 1 || len(env.Data.Deferred) != 1 || len(env.Data.NotConfigured) != 1 {
		t.Fatalf("precondition: failed %v, deferred %v, not configured %v", env.Data.FailedJobs, env.Data.Deferred, env.Data.NotConfigured)
	}
	for _, want := range []string{
		`"failed_jobs":[{"procedure":"flaky","n":1}]`,
		`"deferred":[{"procedure":"budgeted","n":`,
		`"not_configured":[{"procedure":"keyed","reason":"no key"}]`,
		`"jobs_completed":`, `"jobs_cancelled":0`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("envelope lacks %s:\n%s", want, line)
		}
	}
	for _, old := range []string{"failed_checks", "checks_completed", "checks_cancelled", `"stage"`} {
		if strings.Contains(line, old) {
			t.Errorf("envelope has the old key %s:\n%s", old, line)
		}
	}
	h.Envelope() // the data and meta keys, in order
}
