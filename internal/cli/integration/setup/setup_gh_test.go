package setup_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
)

// The tests of nyx setup and the gh sign-in (B11, D12, D21, and setup's half of B7), through the
// harness with scripted keys, the fake gh and a fake api.github.com.

// ghSetupToken is gh's token in these tests: distinctive, so any piece of it on screen is found.
const ghSetupToken = "gho_Yh4KsN8vQc2LxB6tRm9W"

// rateLimitFake is api.github.com's /rate_limit, the github key test's one request. It records the
// path and Authorization header of each request and answers status with body.
type rateLimitFake struct {
	mu       sync.Mutex
	requests []string
	status   int
	body     string
}

func (f *rateLimitFake) serve(rw http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.URL.Path+" "+r.Header.Get("Authorization"))
	status, body := f.status, f.body
	f.mu.Unlock()
	rw.WriteHeader(status)
	_, _ = rw.Write([]byte(body))
}

func (f *rateLimitFake) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// ghSetupHarness is setupHarness with the full registry, so the github source is the one the gh
// sign-in fills, a fake gh that answers res, and api.github.com served by the returned fake.
func ghSetupHarness(t *testing.T, res ghauth.Result) (*clitest.Harness, *clitest.FakeGH, *rateLimitFake) {
	t.Helper()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	h.StdinTTY, h.StdoutTTY, h.Width, h.Height = true, true, 100, 40
	h.CWD = t.TempDir()
	gh := h.UseGH(res)
	f := &rateLimitFake{status: http.StatusOK, body: `{"resources":{}}`}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h.Egress.SourceBaseURLs = map[string]string{"api.github.com": srv.URL}
	return h, gh, f
}

func signedIn() ghauth.Result {
	return ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(ghSetupToken)}
}

// toGithub is the keys that select the github row on the Keys tab.
func toGithub() []string {
	return slices.Repeat([]string{clitest.KeyDown}, slices.Index(keycheck.Sources(), "github"))
}

// settle waits up to 3 s for ok, then a little longer so the screen can draw what followed. It
// runs on the reader of the scripted keys, so it cannot fail the test itself.
func settle(ok func() bool) func() {
	return func() {
		deadline := time.Now().Add(3 * time.Second)
		for !ok() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// runSetupKeys runs nyx setup --config path with keys, running before[i] before key i is read.
func runSetupKeys(t *testing.T, h *clitest.Harness, path string, keys []string, before map[int]func()) {
	t.Helper()
	h.Stdin = &clitest.Sequence{Chunks: keys, Before: before}
	if code := h.ExecRootTimeout("setup", "--config", path); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
}

// noGHToken fails when the screen or stderr holds any part of gh's token: unlike a key, it is
// never shown, not even its last four characters.
func noGHToken(t *testing.T, h *clitest.Harness) {
	t.Helper()
	for name, text := range map[string]string{"stdout": h.Stdout.String(), "stderr": h.Stderr.String()} {
		if strings.Contains(text, ghSetupToken[:len(ghSetupToken)-4]) || strings.Contains(text, ghSetupToken[len(ghSetupToken)-8:]) {
			t.Errorf("%s holds part of gh's token", name)
		}
	}
}

// With keys.github empty, setup asks gh once as it opens, and sends nothing to api.github.com.
func TestSetupGH_ABlankKeyAsksGhOnceAtStart(t *testing.T) {
	t.Parallel()
	h, gh, f := ghSetupHarness(t, signedIn())
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
	runSetupKeys(t, h, path, []string{"q"}, map[int]func(){0: settle(func() bool { return gh.Count() >= 1 })})
	if n := gh.Count(); n != 1 {
		t.Errorf("gh was asked %d times, want once as setup opened", n)
	}
	if reqs := f.log(); len(reqs) != 0 {
		t.Errorf("opening setup sent %q to api.github.com", reqs)
	}
	if !strings.Contains(h.Stdout.String(), "to github.com") {
		t.Errorf("the screen does not say gh is signed in to github.com:\n%q", h.Stdout.String())
	}
	noGHToken(t, h)
}

// t on the blank github row asks gh again and sends one request, to api.github.com/rate_limit,
// carrying gh's token; the row then shows the result. The file is not changed.
func TestSetupGH_TTestsGhsTokenWithOneRateLimitRequest(t *testing.T) {
	t.Parallel()
	h, gh, f := ghSetupHarness(t, signedIn())
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
	keys := append(toGithub(), "t", "q")
	runSetupKeys(t, h, path, keys, map[int]func(){
		0:             settle(func() bool { return gh.Count() >= 1 }),
		len(keys) - 1: settle(func() bool { return len(f.log()) >= 1 }),
	})
	if n := gh.Count(); n != 2 {
		t.Errorf("gh was asked %d times, want twice: as setup opened and on t", n)
	}
	if want := []string{"/rate_limit Bearer " + ghSetupToken}; !slices.Equal(f.log(), want) {
		t.Errorf("api.github.com saw %q, want %q", f.log(), want)
	}
	if !strings.Contains(h.Stdout.String(), "token accepted") {
		t.Errorf("the screen does not show the test's result:\n%q", h.Stdout.String())
	}
	if got := clitest.ReadFileOrEmpty(t, path); got != "concurrency: 7\n" {
		t.Errorf("testing gh's token changed the file: %q", got)
	}
	noGHToken(t, h)
}

// Saving another edit after a test of gh's token writes neither the token nor any key test of
// github to the config file.
func TestSetupGH_SavingAnotherEditSavesNothingAboutGithub(t *testing.T) {
	t.Parallel()
	h, gh, f := ghSetupHarness(t, signedIn())
	path := filepath.Join(t.TempDir(), "nyx.yaml")
	keys := append(toGithub(), "t", clitest.KeyTab, clitest.KeyDown, clitest.KeyEnter, "9", clitest.KeyEnter, clitest.KeyCtrlS, "q")
	runSetupKeys(t, h, path, keys, map[int]func(){
		0:                   settle(func() bool { return gh.Count() >= 1 }),
		len(toGithub()) + 1: settle(func() bool { return len(f.log()) >= 1 }),
	})
	if n := len(f.log()); n != 1 {
		t.Errorf("api.github.com saw %d requests, want the one test", n)
	}
	got := clitest.ReadFileOrEmpty(t, path)
	if !strings.Contains(got, "concurrency:") || !strings.Contains(got, "9") {
		t.Fatalf("the other edit was not saved:\n%s", got)
	}
	if strings.Contains(got, "github") || strings.Contains(got, ghSetupToken[:8]) || strings.Contains(got, ghSetupToken[8:]) {
		t.Errorf("the file holds github or gh's token:\n%s", got)
	}
	if s := loaded(t, path); s.Keys["github"] != "" {
		t.Error("keys.github loads back set")
	}
	noGHToken(t, h)
}

// A test result that echoes gh's token is not shown: the screen and stderr never hold it.
func TestSetupGH_GhsTokenIsNeverOnScreen(t *testing.T) {
	t.Parallel()
	for _, debug := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "debug"}[debug], func(t *testing.T) {
			t.Parallel()
			h, gh, f := ghSetupHarness(t, signedIn())
			f.status, f.body = http.StatusUnauthorized, `{"message":"Bad credentials for `+ghSetupToken+`"}`
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
			keys := append(toGithub(), "t", "q")
			h.Stdin = &clitest.Sequence{Chunks: keys, Before: map[int]func(){
				0:             settle(func() bool { return gh.Count() >= 1 }),
				len(keys) - 1: settle(func() bool { return len(f.log()) >= 1 }),
			}}
			args := []string{"setup", "--config", path}
			if debug {
				args = append(args, "--debug")
			}
			if code := h.ExecRootTimeout(args...); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
			}
			if n := len(f.log()); n != 1 {
				t.Errorf("api.github.com saw %d requests, want the one test", n)
			}
			if !strings.Contains(h.Stdout.String(), "token rejected") {
				t.Errorf("the screen does not show the rejection:\n%q", h.Stdout.String())
			}
			noGHToken(t, h)
		})
	}
}

// With keys.github set, setup never asks gh; clearing the key on screen, or entering only spaces,
// asks it once.
func TestSetupGH_ASetKeyNeverAsksGhUntilItIsCleared(t *testing.T) {
	t.Parallel()
	const pat = "ghp_a-personal-access-token-0123"
	for _, c := range []struct {
		name  string
		edit  []string // on the github row
		wantN int
	}{
		{"left as it is", nil, 0},
		{"cleared with x", []string{"x"}, 1},
		{"spaces entered", []string{clitest.KeyEnter, "   ", clitest.KeyEnter}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, gh, f := ghSetupHarness(t, signedIn())
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  github: "+pat+"\n")
			keys := append(append(toGithub(), c.edit...), "q", "d")
			runSetupKeys(t, h, path, keys, map[int]func(){
				len(keys) - 2: settle(func() bool { return gh.Count() >= 1 }),
			})
			if n := gh.Count(); n != c.wantN {
				t.Errorf("gh was asked %d times, want %d", n, c.wantN)
			}
			if reqs := f.log(); len(reqs) != 0 {
				t.Errorf("api.github.com saw %q", reqs)
			}
			if got := clitest.ReadFileOrEmpty(t, path); got != "keys:\n  github: "+pat+"\n" {
				t.Errorf("the file changed: %q", got)
			}
		})
	}
}

// For a gh that is missing, signed out or failing, t sends no request, and each state is shown.
func TestSetupGH_TWithNoTokenSendsNoRequest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		res  ghauth.Result
		want string
	}{
		{ghauth.Result{State: ghauth.Missing}, "not found"},
		{ghauth.Result{State: ghauth.SignedOut}, "not signed in"},
		{ghauth.Result{State: ghauth.Failed, Problem: "exited with status 1"}, "exited with status 1"},
	} {
		t.Run(c.want, func(t *testing.T) {
			t.Parallel()
			h, gh, f := ghSetupHarness(t, c.res)
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
			keys := append(toGithub(), "t", "q")
			runSetupKeys(t, h, path, keys, map[int]func(){
				0:             settle(func() bool { return gh.Count() >= 1 }),
				len(keys) - 1: settle(func() bool { return gh.Count() >= 2 }),
			})
			if n := gh.Count(); n != 2 {
				t.Errorf("gh was asked %d times, want twice: as setup opened and on t", n)
			}
			if reqs := f.log(); len(reqs) != 0 {
				t.Errorf("t with no token sent %q", reqs)
			}
			if !strings.Contains(h.Stdout.String(), c.want) {
				t.Errorf("the screen does not show %q:\n%q", c.want, h.Stdout.String())
			}
		})
	}
}

// With github in the saved skip list, the row says it is skipped, setup never asks gh, and t sends
// nothing.
func TestSetupGH_ASkippedGithubNeverAsksGh(t *testing.T) {
	t.Parallel()
	h, gh, f := ghSetupHarness(t, signedIn())
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "skip: [github]\n")
	keys := append(toGithub(), "t", "q")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 1: func() { time.Sleep(300 * time.Millisecond) }})
	if n := gh.Count(); n != 0 {
		t.Errorf("gh was asked %d times, want never", n)
	}
	if reqs := f.log(); len(reqs) != 0 {
		t.Errorf("api.github.com saw %q", reqs)
	}
	if !strings.Contains(h.Stdout.String(), "so gh is not used") {
		t.Errorf("the screen does not say github is skipped:\n%q", h.Stdout.String())
	}
}

// Setup asks gh only for a source whose procedure implements run.GHSignIn: with no such procedure
// registered, it never does.
func TestSetupGH_NoGHSignInProcedureNeverAsksGh(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t) // no procedures
	gh := h.UseGH(signedIn())
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
	keys := append(toGithub(), "t", "q")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 1: settle(func() bool { return gh.Count() >= 1 })})
	if n := gh.Count(); n != 0 {
		t.Errorf("gh was asked %d times, want never", n)
	}
}
