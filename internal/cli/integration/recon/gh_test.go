package recon_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/recon/procedures/github"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// ghFailedNote is the note for a gh that was found but failed with problem.
func ghFailedNote(problem string) string {
	return "github: gh did not hand over a token: " + problem + "; run gh auth status to see why"
}

// ghSignInProc is a testkit procedure named name whose key source the gh sign-in fills. Its one
// job makes the runner take a second pass. passes counts the passes that asked it for jobs.
func ghSignInProc(name string) (testkit.GHSignIn, *countingJobs) {
	c := &countingJobs{}
	p := &testkit.Procedure{ProcedureName: name, Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job {
		c.mu.Lock()
		c.n++
		c.mu.Unlock()
		return testkit.Keys(name, 1)
	}}
	return testkit.GHSignIn{Procedure: p, Source: "github"}, c
}

type countingJobs struct {
	mu sync.Mutex
	n  int
}

func (c *countingJobs) passes() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

// infoCount is how many INFO lines on stderr are exactly msg.
func infoCount(h *clitest.Harness, msg string) int {
	n := 0
	for _, m := range h.LogMsgs("INFO") {
		if m == msg {
			n++
		}
	}
	return n
}

// infoIndex is the position of the first log line that is exactly msg at INFO, -1 if none.
func infoIndex(h *clitest.Harness, msg string) int {
	return slices.IndexFunc(h.LogLines(), func(l clitest.LogLine) bool { return l.Level == "INFO" && l.Message == msg })
}

// --- B3: gh missing, signed out or failing leaves github not configured ---

// ghStates are the outcomes of gh that leave github with no key. A nil result is a harness with
// no fake gh, which cli.Deps answers as Missing.
var ghStates = []struct {
	name   string
	result *ghauth.Result
	failed string // the Failed note's problem, "" when there is no such note
}{
	{"no fake (default Missing)", nil, ""},
	{"missing", &ghauth.Result{State: ghauth.Missing}, ""},
	{"signed out", &ghauth.Result{State: ghauth.SignedOut}, ""},
	{"timed out", &ghauth.Result{State: ghauth.Failed, Problem: "timed out after 15s"}, "timed out after 15s"},
	{"exited", &ghauth.Result{State: ghauth.Failed, Problem: "exited with status 1"}, "exited with status 1"},
	{"bad output", &ghauth.Result{State: ghauth.Failed, Problem: "printed something other than a single token"},
		"printed something other than a single token"},
}

func TestGHSignIn_NotSignedInIsNotConfigured(t *testing.T) {
	t.Parallel()
	for _, tc := range ghStates {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, github.New())
			if tc.result != nil {
				h.UseGH(*tc.result)
			}
			if code := h.Recon("--passive", "example.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if n := slices.IndexFunc(h.LogMsgs("INFO"), clitest.GHNotConfigured.MatchString); n < 0 {
				t.Errorf("no `github not-configured (no key)` line:\n%s", h.Stderr.String())
			}
			if n := infoCount(h, clitest.GhHintNote); n != 1 {
				t.Errorf("the hint %q is printed %d times, want once:\n%s", clitest.GhHintNote, n, h.Stderr.String())
			}
			start, hint := clitest.StartIndex(h), infoIndex(h, clitest.GhHintNote)
			if start < 0 || hint <= start {
				t.Errorf("the hint is line %d, the run start line %d: want the hint after the start", hint, start)
			}
			checkFailedNote(t, h, tc.failed, start, hint)
			if strings.Contains(h.Stderr.String(), clitest.GhUsingNote) {
				t.Error("a run with no token from gh says it uses the gh sign-in")
			}
		})
	}
}

// checkFailedNote checks that the console has the `did not hand over` line for problem, once and
// between the start line and the hint, or no such line when problem is "".
func checkFailedNote(t *testing.T, h *clitest.Harness, problem string, start, hint int) {
	t.Helper()
	lines := 0
	for _, m := range h.LogMsgs("INFO") {
		if strings.Contains(m, "gh did not hand over a token") {
			lines++
		}
	}
	if problem == "" {
		if lines != 0 {
			t.Errorf("a gh that did not fail printed a `did not hand over` line:\n%s", h.Stderr.String())
		}
		return
	}
	if n := infoCount(h, ghFailedNote(problem)); n != 1 || lines != 1 {
		t.Errorf("the line %q is printed %d times, want once:\n%s", ghFailedNote(problem), n, h.Stderr.String())
	}
	if i := infoIndex(h, ghFailedNote(problem)); i < start || i > hint {
		t.Errorf("the failure line is line %d, want it between the start (%d) and the hint (%d)", i, start, hint)
	}
}

// With --json, every outcome of gh gives the same envelope: github is not configured (no key), and
// neither the hint nor the failure line reaches it.
func TestGHSignIn_NotSignedInEnvelopeIsUnchanged(t *testing.T) {
	t.Parallel()
	var want string
	for i, tc := range ghStates {
		h := clitest.New(t, github.New())
		if tc.result != nil {
			h.UseGH(*tc.result)
		}
		if code := h.Recon("--json", "--passive", "example.com"); code != 0 {
			t.Fatalf("%s: exit %d\n%s", tc.name, code, h.Stderr.String())
		}
		env := h.Envelope()
		if !slices.ContainsFunc(env.Data.NotConfigured, func(nc report.ProcedureReason) bool {
			return nc.Procedure == "github" && nc.Reason == "no key"
		}) {
			t.Errorf("%s: not_configured = %+v, want github (no key)", tc.name, env.Data.NotConfigured)
		}
		for _, s := range []string{"gh auth", "gh's sign-in", "hand over", "keys.github"} {
			if strings.Contains(h.Stdout.String(), s) {
				t.Errorf("%s: the envelope holds %q: %s", tc.name, s, h.Stdout.String())
			}
		}
		got := strings.ReplaceAll(h.Stdout.String(), h.OutputDir, "<out>")
		if i == 0 {
			want = got
		} else if got != want {
			t.Errorf("%s: envelope\n%s\nwant the same as with no gh\n%s", tc.name, got, want)
		}
	}
}

// The hint is printed at the start, so a run interrupted before the github procedure's turn still
// shows it.
func TestGHSignIn_HintPrintedWhenInterruptedBeforeGitHub(t *testing.T) {
	t.Parallel()
	var h *clitest.Harness
	blocker := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			h.Signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h = clitest.New(t, blocker, github.New())
	h.Signals = make(chan os.Signal, 1)
	h.UseGH(ghauth.Result{State: ghauth.SignedOut})
	if code := h.Recon("--passive", "example.com"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.Stderr.String())
	}
	if n := infoCount(h, clitest.GhHintNote); n != 1 {
		t.Errorf("the hint is printed %d times in the interrupted run, want once:\n%s", n, h.Stderr.String())
	}
}

// --- B4: gh runs at most once, and only when needed ---

func TestGHSignIn_AskedOncePerRun(t *testing.T) {
	t.Parallel()
	p, jobs := ghSignInProc("github")
	q, _ := ghSignInProc("other") // a second procedure with the same key source
	h := clitest.New(t, p, q)
	gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
	if code := h.Recon("--json", "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if jobs.passes() < 2 {
		t.Fatalf("the run made %d passes, want at least 2", jobs.passes())
	}
	if n := gh.Count(); n != 1 {
		t.Errorf("gh was asked %d times in one run, want 1", n)
	}
	if code := h.Recon("--json", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("second run: exit %d\n%s", code, h.Stderr.String())
	}
	if n := gh.Count(); n != 2 {
		t.Errorf("gh was asked %d times over two runs, want 2", n)
	}
}

func TestGHSignIn_NotAskedWhenNotNeeded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(h *clitest.Harness)
		args  []string
		code  int
	}{
		{"keys.github set", func(h *clitest.Harness) { h.SetKey("github", clitest.GitHubKey) }, []string{"example.com"}, 0},
		{"--skip github", nil, []string{"--skip", "github", "example.com"}, 0},
		{"skip setting", func(h *clitest.Harness) { h.Set("skip", []string{"github"}) }, []string{"example.com"}, 0},
		{"invalid flag value", nil, []string{"--concurrency", "abc", "example.com"}, 2},
		{"unknown --redo", nil, []string{"--redo", "nosuch", "example.com"}, 2},
		{"missing engagement", nil, []string{"-e", "nosuch.example"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := ghSignInProc("github")
			h := clitest.New(t, p, testkit.Noop())
			gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
			if tc.setup != nil {
				tc.setup(h)
			}
			if code := h.Recon(append([]string{"--json"}, tc.args...)...); code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, h.Stderr.String())
			}
			if n := gh.Count(); n != 0 {
				t.Errorf("gh was asked %d times, want 0", n)
			}
		})
	}
}

// nyx recon export, nyx cve, nyx ip and nyx setup --update-threat-data never ask gh.
func TestGHSignIn_OtherCommandsNeverAskGH(t *testing.T) {
	t.Parallel()
	t.Run("export", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		if code := h.Recon("--json", "example.com"); code != 0 {
			t.Fatalf("recon: exit %d\n%s", code, h.Stderr.String())
		}
		before := gh.Count()
		if code := h.Run("recon", "export", "--output-dir", h.OutputDir, "-e", clitest.Engagement); code != 0 {
			t.Fatalf("export: exit %d\n%s", code, h.Stderr.String())
		}
		if n := gh.Count() - before; n != 0 {
			t.Errorf("export asked gh %d times", n)
		}
	})
}

// interruptedRecon is the error and hint a recon interrupted while a job runs ends with today.
func interruptedRecon(t *testing.T) clitest.Failure {
	t.Helper()
	var h *clitest.Harness
	p := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			h.Signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h = clitest.New(t, p)
	h.Signals = make(chan os.Signal, 1)
	return h.Failed(h.Recon("--json", "example.com"), 130, true)
}

// An interrupt while gh runs ends the run as an interrupted recon does, before the engagement
// is opened: no job runs, a new engagement is not created, and an existing one stores neither
// the new inputs nor --authorised.
func TestGHSignIn_InterruptWhileGHRuns(t *testing.T) {
	t.Parallel()
	want := interruptedRecon(t)
	if want.Code != "INTERRUPTED" || want.Hint == "" {
		t.Fatalf("today's interrupted recon = %+v", want)
	}
	blockOn := func(h *clitest.Harness, gh *clitest.FakeGH) {
		h.Signals = make(chan os.Signal, 1)
		gh.Mu.Lock()
		gh.Block = true
		gh.OnCall = func() { h.Signals <- os.Interrupt }
		gh.Mu.Unlock()
	}

	t.Run("new engagement", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		blockOn(h, gh)
		f := h.Failed(h.Recon("--json", "example.com"), 130, true)
		if f.Message != want.Message || f.Code != want.Code || f.Hint != want.Hint {
			t.Errorf("error = %+v, want today's interrupted recon %+v", f, want)
		}
		if gh.Count() != 1 {
			t.Errorf("gh was asked %d times, want 1", gh.Count())
		}
		if ran := p.Executed(); len(ran) != 0 {
			t.Errorf("jobs ran: %v", ran)
		}
		if entries, _ := os.ReadDir(h.OutputDir); len(entries) != 0 {
			t.Errorf("the interrupted run created %d entries in the output directory", len(entries))
		}
	})

	t.Run("existing engagement", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		gh := h.UseGH(ghauth.Result{State: ghauth.SignedOut})
		if code := h.Recon("--json", "example.com"); code != 0 {
			t.Fatalf("first run: exit %d\n%s", code, h.Stderr.String())
		}
		p.Reset()
		blockOn(h, gh)
		f := h.Failed(h.Recon("--json", "-e", clitest.Engagement, "example.org", "--authorised"), 130, true)
		if f.Message != want.Message || f.Code != want.Code || f.Hint != want.Hint {
			t.Errorf("error = %+v, want today's interrupted recon %+v", f, want)
		}
		if ran := p.Executed(); len(ran) != 0 {
			t.Errorf("jobs ran: %v", ran)
		}
		if roots := inputs(h, clitest.Engagement, "root"); !slices.Equal(roots, []string{"example.com"}) {
			t.Errorf("roots = %v, want only the first run's", roots)
		}
		if _, ok := meta(h, clitest.Engagement, "ack_at"); ok {
			t.Error("--authorised was stored by the interrupted run")
		}
	})
}

// --- B6: the console says when gh's sign-in is used, and when gh is asked ---

func TestGHSignIn_UsingLineOnceAcrossPasses(t *testing.T) {
	t.Parallel()
	p, jobs := ghSignInProc("github")
	h := clitest.New(t, p)
	h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
	if code := h.Recon("example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if jobs.passes() < 2 {
		t.Fatalf("the run made %d passes, want at least 2", jobs.passes())
	}
	if n := infoCount(h, clitest.GhUsingNote); n != 1 {
		t.Errorf("%q printed %d times, want once:\n%s", clitest.GhUsingNote, n, h.Stderr.String())
	}
	if start, i := clitest.StartIndex(h), infoIndex(h, clitest.GhUsingNote); i <= start {
		t.Errorf("the using line is line %d, the start line %d: want it after the start", i, start)
	}
	if strings.Contains(h.Stderr.String(), clitest.GhHintNote) {
		t.Error("the hint is printed when gh's sign-in is used")
	}
	if strings.Contains(h.Stderr.String(), clitest.FakeGHToken) {
		t.Error("the console shows gh's token")
	}
}

func TestGHSignIn_UsingLineAbsentWithAPATAndFromJSON(t *testing.T) {
	t.Parallel()
	t.Run("PAT", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		h.SetKey("github", clitest.GitHubKey)
		h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		if code := h.Recon("example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		if strings.Contains(h.Stderr.String(), "gh sign-in") || strings.Contains(h.Stderr.String(), clitest.GhHintNote) {
			t.Errorf("a run with a PAT mentions gh:\n%s", h.Stderr.String())
		}
	})
	t.Run("json", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		if code := h.Recon("--json", "example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		if gh.Count() != 1 {
			t.Fatalf("gh was asked %d times, want 1", gh.Count())
		}
		env := h.Envelope()
		if strings.Contains(h.Stdout.String(), "gh sign-in") || slices.ContainsFunc(env.Meta.Warnings, func(w string) bool { return strings.Contains(w, "gh") }) {
			t.Errorf("the envelope carries the gh line: %s", h.Stdout.String())
		}
		if strings.Contains(h.Stdout.String(), clitest.FakeGHToken) {
			t.Error("the envelope holds gh's token")
		}
	})
}

// The wait line is written once, before gh is asked, unless --json or --quiet is given or gh is
// not asked at all.
func TestGHSignIn_WaitLine(t *testing.T) {
	t.Parallel()
	t.Run("printed before gh is asked", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := clitest.New(t, p)
		gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		var atCall string
		gh.OnCall = func() { atCall = h.Stderr.String() }
		if code := h.Recon("example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		if gh.Count() != 1 {
			t.Fatalf("gh was asked %d times, want 1", gh.Count())
		}
		if n := strings.Count(atCall, clitest.GhWaitLine); n != 1 {
			t.Errorf("when gh was asked, stderr held the wait line %d times, want once: %q", n, atCall)
		}
		if n := strings.Count(h.Stderr.String(), clitest.GhWaitLine); n != 1 {
			t.Errorf("stderr holds the wait line %d times, want once:\n%s", n, h.Stderr.String())
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(h *clitest.Harness)
		args  []string
	}{
		{"--json", nil, []string{"--json", "example.com"}},
		{"--json --debug", nil, []string{"--json", "--debug", "example.com"}},
		{"--quiet", nil, []string{"--quiet", "example.com"}},
		{"keys.github set", func(h *clitest.Harness) { h.SetKey("github", clitest.GitHubKey) }, []string{"example.com"}},
		{"--skip github", nil, []string{"--skip", "github", "example.com"}},
	} {
		t.Run("absent with "+tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := ghSignInProc("github")
			h := clitest.New(t, p, testkit.Noop())
			h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
			if tc.setup != nil {
				tc.setup(h)
			}
			if code := h.Recon(tc.args...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if strings.Contains(h.Stderr.String(), "asking gh") {
				t.Errorf("stderr holds the wait line:\n%s", h.Stderr.String())
			}
		})
	}
}

// checkNoLeak fails for every place the last call's output holds the token.
func checkNoLeak(t *testing.T, h *clitest.Harness, run string) {
	t.Helper()
	for what, text := range map[string]string{"stdout": h.Stdout.String(), "stderr": h.Stderr.String(), "events": h.EventText()} {
		if strings.Contains(text, clitest.LeakToken) {
			t.Errorf("%s: gh's token is in %s", run, what)
		}
	}
	if hits := clitest.FilesHolding(h.OutputDir, clitest.LeakToken); len(hits) > 0 {
		t.Errorf("%s: gh's token is in %v", run, hits)
	}
}

func TestGHSignIn_TokenIsRedactedEverywhere(t *testing.T) {
	t.Parallel()
	lk := &testkit.KeyLeaker{Source: "github"}
	h := clitest.New(t, lk)
	h.UseGH(clitest.GHSignedIn(clitest.LeakToken))

	// A human run with --debug: the console, the events, the files and the database.
	h.Partial(h.Recon("--debug", "example.com"), false)
	if seen := lk.Seen(); !slices.Contains(seen, clitest.LeakToken) {
		t.Fatalf("the procedure read keys %q, want gh's token: it must reach the settings", seen)
	}
	if !strings.Contains(h.Stderr.String(), "leak: view warning") || !strings.Contains(h.Stderr.String(), "leak: job error") {
		t.Fatalf("the leaks did not reach the console:\n%s", h.Stderr.String())
	}
	checkNoLeak(t, h, "human run")
	if done := h.Completed(clitest.Engagement, "leak"); len(done) != 1 {
		t.Errorf("completed leak jobs = %v, want the ok job", done)
	}

	// A --json run: the envelope, with its warnings and notes.
	h.Partial(h.Recon("--json", "--debug", "-e", clitest.Engagement), true)
	env := h.Envelope()
	if !slices.ContainsFunc(env.Data.Notes, func(n string) bool { return strings.HasPrefix(n, "leak: note ") }) ||
		!slices.ContainsFunc(env.Meta.Warnings, func(w string) bool { return strings.HasPrefix(w, "leak: view warning ") }) {
		t.Fatalf("the leaks did not reach the envelope: %s", h.Stdout.String())
	}
	checkNoLeak(t, h, "json run")

	// A run that ends with an unexpected error whose message holds the token: the failure
	// writer, in both modes.
	lk.PanicInNotes = true
	for _, args := range [][]string{{"--json", "-e", clitest.Engagement}, {"-e", clitest.Engagement}} {
		code := h.Recon(args...)
		if code == 0 || code == 7 || !strings.Contains(h.Stderr.String(), "leak: panic") {
			t.Fatalf("%v: exit %d, want the unexpected error of the panic\n%s", args, code, h.Stderr.String())
		}
		checkNoLeak(t, h, strings.Join(args, " "))
	}
	if hits := clitest.FilesHolding(filepath.Join(h.OutputDir, clitest.Engagement, ".nyx"), clitest.LeakToken); len(hits) > 0 {
		t.Errorf("gh's token is in the engagement database: %v", hits)
	}
}
