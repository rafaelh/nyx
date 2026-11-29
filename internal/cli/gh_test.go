package cli_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/recon/procedures/github"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The gh sign-in tests drive recon with a fake gh (cli.Deps.GHToken, see fakegh_test.go): the
// real github procedure against a fake GitHub, and testkit procedures that implement
// run.GHSignIn.

// fakeGHToken is the token the fake gh hands over. It is not githubKey, the PAT.
const fakeGHToken = "gho_SIGNIN_fakeToken_4471"

// The console lines of D8 and D20.
const (
	ghUsingNote = "github: using the gh sign-in for github.com"
	ghHintNote  = "github: set keys.github, or run gh auth login to use gh's sign-in"
	ghWaitLine  = "asking gh for its github.com token…"
)

// ghFailedNote is the note for a gh that was found but failed with problem.
func ghFailedNote(problem string) string {
	return "github: gh did not hand over a token: " + problem + "; run gh auth status to see why"
}

func ghSignedIn(token string) ghauth.Result {
	return ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(token)}
}

// ghNotConfigured matches the github procedure's console line when it has no key.
var ghNotConfigured = regexp.MustCompile(`^github\s+not-configured \(no key\)$`)

// ghPublicPage is a code search page of one match in a public repository, which mentions
// app.<root>.
func ghPublicPage(root string) []byte {
	type repo struct {
		FullName string `json:"full_name"`
		Private  bool   `json:"private"`
	}
	type item struct {
		Name        string           `json:"name"`
		Path        string           `json:"path"`
		HTMLURL     string           `json:"html_url"`
		Repository  repo             `json:"repository"`
		TextMatches []map[string]any `json:"text_matches"`
	}
	b, _ := json.Marshal(map[string]any{"total_count": 1, "incomplete_results": false, "items": []item{{
		Name: "app.yml", Path: "conf/app.yml", HTMLURL: ghURL("acme/infra", "conf/"+root+".yml"),
		Repository:  repo{FullName: "acme/infra"},
		TextMatches: []map[string]any{{"fragment": "host: app." + root, "matches": []any{}}},
	}}})
	return b
}

// ghAccepting answers code search with ghPublicPage for a request that carries token, and with
// a 401 for any other.
func ghAccepting(token string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search/code" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(rw, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_, _ = rw.Write(ghPublicPage(strings.Trim(r.URL.Query().Get("q"), `"`)))
	}
}

// ghAuthorizations are the Authorization headers api.github.com received, in order.
func ghAuthorizations(w *world) []string {
	var out []string
	for _, r := range w.requests("api.github.com") {
		out = append(out, r.Header.Get("Authorization"))
	}
	return out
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
func infoCount(h *harness, msg string) int {
	n := 0
	for _, m := range h.logMsgs("INFO") {
		if m == msg {
			n++
		}
	}
	return n
}

// infoIndex is the position of the first log line that is exactly msg at INFO, -1 if none.
func infoIndex(h *harness, msg string) int {
	return slices.IndexFunc(h.logLines(), func(l logLine) bool { return l.level == "INFO" && l.msg == msg })
}

// startIndex is the position of the run_start line ("nyx <engagement> ..."), -1 if none.
func startIndex(h *harness) int {
	return slices.IndexFunc(h.logLines(), func(l logLine) bool { return l.level == "INFO" && strings.HasPrefix(l.msg, "nyx ") })
}

// eventText is every event the last call recorded, as the JSON lines cli.Deps.Events received.
func (h *harness) eventText() string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	return strings.Join(h.rec.lines, "\n")
}

// --- B1: the gh token is used when keys.github is blank ---

func TestGHSignIn_UsedWhenTheKeyIsBlank(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{"no key": "", "whitespace only": "   "} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.h.setKey("github", key)
			gh := w.h.useGH(ghSignedIn(fakeGHToken))
			w.handle("api.github.com", ghAccepting(fakeGHToken))
			if code := w.run("--passive", "example.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, w.h.stderr.String())
			}
			if n := gh.count(); n != 1 {
				t.Errorf("gh was asked %d times, want 1", n)
			}
			auths := ghAuthorizations(w)
			if len(auths) == 0 {
				t.Fatal("no search was sent with gh's token")
			}
			for _, a := range auths {
				if a != "Bearer "+fakeGHToken {
					t.Errorf("Authorization = %q, want gh's token", a)
				}
			}
			if st, _ := stateOf(w, "github"); st != "done" {
				t.Errorf("github state = %s, want done", st)
			}
			if rows := w.table(eng, "code-mentions.csv"); len(rows) != 1 {
				t.Errorf("code-mentions.csv = %q, want the one public match", w.file(eng, "code-mentions.csv"))
			}
			if hits := w.anywhere(eng, fakeGHToken); len(hits) > 0 {
				t.Errorf("gh's token leaked into %v", hits)
			}
		})
	}
}

// --- B2: a set keys.github is used and gh is not consulted ---

func TestGHSignIn_KeySetIsUsedAndGHIsNotAsked(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.setKey("github", githubKey)
	gh := w.h.useGH(ghSignedIn(fakeGHToken))
	w.handle("api.github.com", ghAccepting(githubKey))
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.stderr.String())
	}
	if n := gh.count(); n != 0 {
		t.Errorf("gh was asked %d times with keys.github set, want 0", n)
	}
	auths := ghAuthorizations(w)
	if len(auths) == 0 || slices.ContainsFunc(auths, func(a string) bool { return a != "Bearer "+githubKey }) {
		t.Errorf("Authorization headers = %v, want the PAT on every search", auths)
	}
	if rows := w.table(eng, "code-mentions.csv"); len(rows) != 1 {
		t.Errorf("code-mentions.csv = %q, want one row", w.file(eng, "code-mentions.csv"))
	}
}

// A rejected keys.github stops the procedure for the run and never falls back to gh.
func TestGHSignIn_RejectedKeyDoesNotFallBackToGH(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.setKey("github", githubKey)
	gh := w.h.useGH(ghSignedIn(fakeGHToken))
	w.handle("api.github.com", ghAccepting("some-other-token")) // the PAT gets a 401
	w.h.partial(w.run("--passive", "--concurrency", "1", "example.com", "example.org"), true)
	if n := gh.count(); n != 0 {
		t.Errorf("gh was asked %d times after the PAT was rejected, want 0", n)
	}
	auths := ghAuthorizations(w)
	if len(auths) != 1 || auths[0] != "Bearer "+githubKey {
		t.Errorf("Authorization headers = %v, want one search with the PAT, then the stop", auths)
	}
	for _, a := range auths {
		if strings.Contains(a, fakeGHToken) {
			t.Errorf("a search carried gh's token: %q", a)
		}
	}
	if n := ghFailed(w); n != 2 {
		t.Errorf("%d github jobs failed, want both roots: the procedure stops for the run", n)
	}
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
			h := newHarness(t, github.New())
			if tc.result != nil {
				h.useGH(*tc.result)
			}
			if code := h.exec("--passive", "example.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			if n := slices.IndexFunc(h.logMsgs("INFO"), ghNotConfigured.MatchString); n < 0 {
				t.Errorf("no `github not-configured (no key)` line:\n%s", h.stderr.String())
			}
			if n := infoCount(h, ghHintNote); n != 1 {
				t.Errorf("the hint %q is printed %d times, want once:\n%s", ghHintNote, n, h.stderr.String())
			}
			start, hint := startIndex(h), infoIndex(h, ghHintNote)
			if start < 0 || hint <= start {
				t.Errorf("the hint is line %d, the run start line %d: want the hint after the start", hint, start)
			}
			checkFailedNote(t, h, tc.failed, start, hint)
			if strings.Contains(h.stderr.String(), ghUsingNote) {
				t.Error("a run with no token from gh says it uses the gh sign-in")
			}
		})
	}
}

// checkFailedNote checks that the console has the `did not hand over` line for problem, once and
// between the start line and the hint, or no such line when problem is "".
func checkFailedNote(t *testing.T, h *harness, problem string, start, hint int) {
	t.Helper()
	lines := 0
	for _, m := range h.logMsgs("INFO") {
		if strings.Contains(m, "gh did not hand over a token") {
			lines++
		}
	}
	if problem == "" {
		if lines != 0 {
			t.Errorf("a gh that did not fail printed a `did not hand over` line:\n%s", h.stderr.String())
		}
		return
	}
	if n := infoCount(h, ghFailedNote(problem)); n != 1 || lines != 1 {
		t.Errorf("the line %q is printed %d times, want once:\n%s", ghFailedNote(problem), n, h.stderr.String())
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
		h := newHarness(t, github.New())
		if tc.result != nil {
			h.useGH(*tc.result)
		}
		if code := h.exec("--json", "--passive", "example.com"); code != 0 {
			t.Fatalf("%s: exit %d\n%s", tc.name, code, h.stderr.String())
		}
		env := h.envelope()
		if !slices.ContainsFunc(env.Data.NotConfigured, func(nc report.ProcedureReason) bool {
			return nc.Procedure == "github" && nc.Reason == "no key"
		}) {
			t.Errorf("%s: not_configured = %+v, want github (no key)", tc.name, env.Data.NotConfigured)
		}
		for _, s := range []string{"gh auth", "gh's sign-in", "hand over", "keys.github"} {
			if strings.Contains(h.stdout.String(), s) {
				t.Errorf("%s: the envelope holds %q: %s", tc.name, s, h.stdout.String())
			}
		}
		got := strings.ReplaceAll(h.stdout.String(), h.out, "<out>")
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
	var h *harness
	blocker := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			h.signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h = newHarness(t, blocker, github.New())
	h.signals = make(chan os.Signal, 1)
	h.useGH(ghauth.Result{State: ghauth.SignedOut})
	if code := h.exec("--passive", "example.com"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.stderr.String())
	}
	if n := infoCount(h, ghHintNote); n != 1 {
		t.Errorf("the hint is printed %d times in the interrupted run, want once:\n%s", n, h.stderr.String())
	}
}

// --- B4: gh runs at most once, and only when needed ---

func TestGHSignIn_AskedOncePerRun(t *testing.T) {
	t.Parallel()
	p, jobs := ghSignInProc("github")
	q, _ := ghSignInProc("other") // a second procedure with the same key source
	h := newHarness(t, p, q)
	gh := h.useGH(ghSignedIn(fakeGHToken))
	if code := h.exec("--json", "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if jobs.passes() < 2 {
		t.Fatalf("the run made %d passes, want at least 2", jobs.passes())
	}
	if n := gh.count(); n != 1 {
		t.Errorf("gh was asked %d times in one run, want 1", n)
	}
	if code := h.exec("--json", "-e", eng); code != 0 {
		t.Fatalf("second run: exit %d\n%s", code, h.stderr.String())
	}
	if n := gh.count(); n != 2 {
		t.Errorf("gh was asked %d times over two runs, want 2", n)
	}
}

func TestGHSignIn_NotAskedWhenNotNeeded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(h *harness)
		args  []string
		code  int
	}{
		{"keys.github set", func(h *harness) { h.setKey("github", githubKey) }, []string{"example.com"}, 0},
		{"--skip github", nil, []string{"--skip", "github", "example.com"}, 0},
		{"skip setting", func(h *harness) { h.set("skip", []string{"github"}) }, []string{"example.com"}, 0},
		{"invalid flag value", nil, []string{"--concurrency", "abc", "example.com"}, 2},
		{"unknown --redo", nil, []string{"--redo", "nosuch", "example.com"}, 2},
		{"missing engagement", nil, []string{"-e", "nosuch.example"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := ghSignInProc("github")
			h := newHarness(t, p, noop())
			gh := h.useGH(ghSignedIn(fakeGHToken))
			if tc.setup != nil {
				tc.setup(h)
			}
			if code := h.exec(append([]string{"--json"}, tc.args...)...); code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, h.stderr.String())
			}
			if n := gh.count(); n != 0 {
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
		h := newHarness(t, p)
		gh := h.useGH(ghSignedIn(fakeGHToken))
		if code := h.exec("--json", "example.com"); code != 0 {
			t.Fatalf("recon: exit %d\n%s", code, h.stderr.String())
		}
		before := gh.count()
		if code := h.execRoot("recon", "export", "--output-dir", h.out, "-e", eng); code != 0 {
			t.Fatalf("export: exit %d\n%s", code, h.stderr.String())
		}
		if n := gh.count() - before; n != 0 {
			t.Errorf("export asked gh %d times", n)
		}
	})
	t.Run("cve", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		gh := h.useGH(ghSignedIn(fakeGHToken))
		newNVD(t, h)
		h.cveRun(true, "CVE-2024-0001")
		if n := gh.count(); n != 0 {
			t.Errorf("nyx cve asked gh %d times", n)
		}
	})
	t.Run("ip", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		gh := w.h.useGH(ghSignedIn(fakeGHToken))
		w.seed("8.8.4.4")
		w.runJSON("8.8.4.4")
		if n := gh.count(); n != 0 {
			t.Errorf("nyx ip asked gh %d times", n)
		}
	})
	t.Run("threat-data update", func(t *testing.T) {
		t.Parallel()
		w := newThreatWorld(t)
		gh := w.h.useGH(ghSignedIn(fakeGHToken))
		w.update("--json")
		if n := gh.count(); n != 0 {
			t.Errorf("nyx setup --update-threat-data asked gh %d times", n)
		}
	})
}

// interruptedRecon is the error and hint a recon interrupted while a job runs ends with today.
func interruptedRecon(t *testing.T) failure {
	t.Helper()
	var h *harness
	p := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			h.signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h = newHarness(t, p)
	h.signals = make(chan os.Signal, 1)
	return h.failed(h.exec("--json", "example.com"), 130, true)
}

// An interrupt while gh runs ends the run as an interrupted recon does, before the engagement
// is opened: no job runs, a new engagement is not created, and an existing one stores neither
// the new inputs nor --authorised.
func TestGHSignIn_InterruptWhileGHRuns(t *testing.T) {
	t.Parallel()
	want := interruptedRecon(t)
	if want.code != "INTERRUPTED" || want.hint == "" {
		t.Fatalf("today's interrupted recon = %+v", want)
	}
	blockOn := func(h *harness, gh *fakeGH) {
		h.signals = make(chan os.Signal, 1)
		gh.mu.Lock()
		gh.block = true
		gh.onCall = func() { h.signals <- os.Interrupt }
		gh.mu.Unlock()
	}

	t.Run("new engagement", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := newHarness(t, p)
		gh := h.useGH(ghSignedIn(fakeGHToken))
		blockOn(h, gh)
		f := h.failed(h.exec("--json", "example.com"), 130, true)
		if f.msg != want.msg || f.code != want.code || f.hint != want.hint {
			t.Errorf("error = %+v, want today's interrupted recon %+v", f, want)
		}
		if gh.count() != 1 {
			t.Errorf("gh was asked %d times, want 1", gh.count())
		}
		if ran := p.Executed(); len(ran) != 0 {
			t.Errorf("jobs ran: %v", ran)
		}
		if entries, _ := os.ReadDir(h.out); len(entries) != 0 {
			t.Errorf("the interrupted run created %d entries in the output directory", len(entries))
		}
	})

	t.Run("existing engagement", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := newHarness(t, p)
		gh := h.useGH(ghauth.Result{State: ghauth.SignedOut})
		if code := h.exec("--json", "example.com"); code != 0 {
			t.Fatalf("first run: exit %d\n%s", code, h.stderr.String())
		}
		p.Reset()
		blockOn(h, gh)
		f := h.failed(h.exec("--json", "-e", eng, "example.org", "--authorised"), 130, true)
		if f.msg != want.msg || f.code != want.code || f.hint != want.hint {
			t.Errorf("error = %+v, want today's interrupted recon %+v", f, want)
		}
		if ran := p.Executed(); len(ran) != 0 {
			t.Errorf("jobs ran: %v", ran)
		}
		if roots := h.inputs(eng, "root"); !slices.Equal(roots, []string{"example.com"}) {
			t.Errorf("roots = %v, want only the first run's", roots)
		}
		if _, ok := h.meta(eng, "ack_at"); ok {
			t.Error("--authorised was stored by the interrupted run")
		}
	})
}

// --- B6: the console says when gh's sign-in is used, and when gh is asked ---

func TestGHSignIn_UsingLineOnceAcrossPasses(t *testing.T) {
	t.Parallel()
	p, jobs := ghSignInProc("github")
	h := newHarness(t, p)
	h.useGH(ghSignedIn(fakeGHToken))
	if code := h.exec("example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if jobs.passes() < 2 {
		t.Fatalf("the run made %d passes, want at least 2", jobs.passes())
	}
	if n := infoCount(h, ghUsingNote); n != 1 {
		t.Errorf("%q printed %d times, want once:\n%s", ghUsingNote, n, h.stderr.String())
	}
	if start, i := startIndex(h), infoIndex(h, ghUsingNote); i <= start {
		t.Errorf("the using line is line %d, the start line %d: want it after the start", i, start)
	}
	if strings.Contains(h.stderr.String(), ghHintNote) {
		t.Error("the hint is printed when gh's sign-in is used")
	}
	if strings.Contains(h.stderr.String(), fakeGHToken) {
		t.Error("the console shows gh's token")
	}
}

func TestGHSignIn_UsingLineAbsentWithAPATAndFromJSON(t *testing.T) {
	t.Parallel()
	t.Run("PAT", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := newHarness(t, p)
		h.setKey("github", githubKey)
		h.useGH(ghSignedIn(fakeGHToken))
		if code := h.exec("example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
		if strings.Contains(h.stderr.String(), "gh sign-in") || strings.Contains(h.stderr.String(), ghHintNote) {
			t.Errorf("a run with a PAT mentions gh:\n%s", h.stderr.String())
		}
	})
	t.Run("json", func(t *testing.T) {
		t.Parallel()
		p, _ := ghSignInProc("github")
		h := newHarness(t, p)
		gh := h.useGH(ghSignedIn(fakeGHToken))
		if code := h.exec("--json", "example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
		if gh.count() != 1 {
			t.Fatalf("gh was asked %d times, want 1", gh.count())
		}
		env := h.envelope()
		if strings.Contains(h.stdout.String(), "gh sign-in") || slices.ContainsFunc(env.Meta.Warnings, func(w string) bool { return strings.Contains(w, "gh") }) {
			t.Errorf("the envelope carries the gh line: %s", h.stdout.String())
		}
		if strings.Contains(h.stdout.String(), fakeGHToken) {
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
		h := newHarness(t, p)
		gh := h.useGH(ghSignedIn(fakeGHToken))
		var atCall string
		gh.onCall = func() { atCall = h.stderr.String() }
		if code := h.exec("example.com"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
		if gh.count() != 1 {
			t.Fatalf("gh was asked %d times, want 1", gh.count())
		}
		if n := strings.Count(atCall, ghWaitLine); n != 1 {
			t.Errorf("when gh was asked, stderr held the wait line %d times, want once: %q", n, atCall)
		}
		if n := strings.Count(h.stderr.String(), ghWaitLine); n != 1 {
			t.Errorf("stderr holds the wait line %d times, want once:\n%s", n, h.stderr.String())
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(h *harness)
		args  []string
	}{
		{"--json", nil, []string{"--json", "example.com"}},
		{"--json --debug", nil, []string{"--json", "--debug", "example.com"}},
		{"--quiet", nil, []string{"--quiet", "example.com"}},
		{"keys.github set", func(h *harness) { h.setKey("github", githubKey) }, []string{"example.com"}},
		{"--skip github", nil, []string{"--skip", "github", "example.com"}},
	} {
		t.Run("absent with "+tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := ghSignInProc("github")
			h := newHarness(t, p, noop())
			h.useGH(ghSignedIn(fakeGHToken))
			if tc.setup != nil {
				tc.setup(h)
			}
			if code := h.exec(tc.args...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			if strings.Contains(h.stderr.String(), "asking gh") {
				t.Errorf("stderr holds the wait line:\n%s", h.stderr.String())
			}
		})
	}
}

// --- B7: gh's token is redacted like a key ---

// leakToken is distinctive and lower case, so that it is the same in a hostname.
const leakToken = "gholeakcanary7319zq"

// filesHolding lists every file under dir whose bytes contain s.
func filesHolding(dir, s string) []string {
	var hits []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), s) {
				hits = append(hits, p)
			}
		}
		return nil
	})
	return hits
}

// checkNoLeak fails for every place the last call's output holds the token.
func checkNoLeak(t *testing.T, h *harness, run string) {
	t.Helper()
	for what, text := range map[string]string{"stdout": h.stdout.String(), "stderr": h.stderr.String(), "events": h.eventText()} {
		if strings.Contains(text, leakToken) {
			t.Errorf("%s: gh's token is in %s", run, what)
		}
	}
	if hits := filesHolding(h.out, leakToken); len(hits) > 0 {
		t.Errorf("%s: gh's token is in %v", run, hits)
	}
}

func TestGHSignIn_TokenIsRedactedEverywhere(t *testing.T) {
	t.Parallel()
	lk := &testkit.KeyLeaker{Source: "github"}
	h := newHarness(t, lk)
	h.useGH(ghSignedIn(leakToken))

	// A human run with --debug: the console, the events, the files and the database.
	h.partial(h.exec("--debug", "example.com"), false)
	if seen := lk.Seen(); !slices.Contains(seen, leakToken) {
		t.Fatalf("the procedure read keys %q, want gh's token: it must reach the settings", seen)
	}
	if !strings.Contains(h.stderr.String(), "leak: view warning") || !strings.Contains(h.stderr.String(), "leak: job error") {
		t.Fatalf("the leaks did not reach the console:\n%s", h.stderr.String())
	}
	checkNoLeak(t, h, "human run")
	if done := h.completed(eng, "leak"); len(done) != 1 {
		t.Errorf("completed leak jobs = %v, want the ok job", done)
	}

	// A --json run: the envelope, with its warnings and notes.
	h.partial(h.exec("--json", "--debug", "-e", eng), true)
	env := h.envelope()
	if !slices.ContainsFunc(env.Data.Notes, func(n string) bool { return strings.HasPrefix(n, "leak: note ") }) ||
		!slices.ContainsFunc(env.Meta.Warnings, func(w string) bool { return strings.HasPrefix(w, "leak: view warning ") }) {
		t.Fatalf("the leaks did not reach the envelope: %s", h.stdout.String())
	}
	checkNoLeak(t, h, "json run")

	// A run that ends with an unexpected error whose message holds the token: the failure
	// writer, in both modes.
	lk.PanicInNotes = true
	for _, args := range [][]string{{"--json", "-e", eng}, {"-e", eng}} {
		code := h.exec(args...)
		if code == 0 || code == 7 || !strings.Contains(h.stderr.String(), "leak: panic") {
			t.Fatalf("%v: exit %d, want the unexpected error of the panic\n%s", args, code, h.stderr.String())
		}
		checkNoLeak(t, h, strings.Join(args, " "))
	}
	if hits := filesHolding(filepath.Join(h.out, eng, ".nyx"), leakToken); len(hits) > 0 {
		t.Errorf("gh's token is in the engagement database: %v", hits)
	}
}
