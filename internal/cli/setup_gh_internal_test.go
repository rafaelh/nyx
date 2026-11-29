package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/setup"
)

// Only the source whose procedure implements run.GHSignIn is marked for the gh sign-in (D12).
func TestSetupSources_MarksTheGHSignInSource(t *testing.T) {
	t.Parallel()
	marked := []string{}
	for _, s := range setupSources(defaultProcedures()) {
		if s.GHSignIn {
			marked = append(marked, s.Name)
		}
	}
	if !slices.Equal(marked, []string{"github"}) {
		t.Errorf("sources marked for the gh sign-in: %v, want [github]", marked)
	}
}

// ghSetupBackend is the cli's setup backend with a gh that answers res, an invocation whose
// failure writer writes to stderr, and the secrets tracker the backend registers gh's token with.
func ghSetupBackend(t *testing.T, res ghauth.Result, opts egress.Options) (setupBackend, *invocation, *secrets, *bytes.Buffer) {
	t.Helper()
	stderr := &bytes.Buffer{}
	inv := newInvocation(withDefaults(Deps{Stderr: stderr}), nil)
	seen := &secrets{inv: inv}
	b := setupBackend{
		egress:  opts,
		ghToken: func(context.Context, config.Env) ghauth.Result { return res },
		env:     config.Env{"HOME=" + t.TempDir()},
		seen:    seen,
	}
	return b, inv, seen, stderr
}

func (s *secrets) holds(v string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.values, v)
}

// ghRateLimit is a fake api.github.com that records each request, and whether seen held token when
// it arrived.
type ghRateLimit struct {
	mu            sync.Mutex
	srv           *httptest.Server
	seen          *secrets
	token         string
	requests      []string
	heldAtRequest []bool
}

func newGHRateLimit(t *testing.T, token string) *ghRateLimit {
	t.Helper()
	g := &ghRateLimit{token: token}
	g.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.heldAtRequest = append(g.heldAtRequest, g.seen != nil && g.seen.holds(token))
		g.requests = append(g.requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		g.mu.Unlock()
		_, _ = rw.Write([]byte(`{}`))
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *ghRateLimit) opts() egress.Options {
	return egress.Options{SourceBaseURLs: map[string]string{"api.github.com": g.srv.URL}, ResolverAddrs: []string{"127.0.0.1:1"}}
}

func (g *ghRateLimit) log() (requests []string, held []bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.requests), slices.Clone(g.heldAtRequest)
}

// signedInBackend is the backend of a signed-in gh, with g's tracker set to the backend's.
func signedInBackend(t *testing.T, g *ghRateLimit) (setupBackend, *invocation, *secrets, *bytes.Buffer) {
	t.Helper()
	b, inv, seen, stderr := ghSetupBackend(t, ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(g.token)}, g.opts())
	g.mu.Lock()
	g.seen = seen
	g.mu.Unlock()
	return b, inv, seen, stderr
}

// wantMasked fails unless inv's failure writer masks token.
func wantMasked(t *testing.T, inv *invocation, stderr *bytes.Buffer, token string) {
	t.Helper()
	inv.fw.write(&clierr.Error{Code: clierr.Unexpected, Message: "leaked " + token})
	if got := stderr.String(); strings.Contains(got, token) || !strings.Contains(got, "leaked ****") {
		t.Errorf("the failure writer does not mask gh's token: %q", got)
	}
}

// B7: GHSignIn registers gh's token with the secrets tracker before it returns, so the failure
// writer masks it. A check with no test sends nothing.
func TestSetupBackend_GHSignInRegistersTheTokenBeforeItReturns(t *testing.T) {
	t.Parallel()
	const token = "gho_Kd3VqP8sLm1ZxT6bNw9R"
	g := newGHRateLimit(t, token)
	b, inv, seen, stderr := signedInBackend(t, g)
	st, res := b.GHSignIn(context.Background(), false)
	if st.State != setup.GHSignedIn || res != nil {
		t.Errorf("GHSignIn(check) = %+v, %+v; want GHSignedIn and no test result", st, res)
	}
	if !seen.holds(token) {
		t.Error("gh's token is not registered with the secrets tracker when GHSignIn returns")
	}
	if reqs, _ := g.log(); len(reqs) != 0 {
		t.Errorf("a check with no test sent %q", reqs)
	}
	wantMasked(t, inv, stderr, token)
}

// B11, B7: with test, GHSignIn sends the one key-test request with gh's token, after registering
// the token.
func TestSetupBackend_GHSignInTestSendsOneRateLimitRequest(t *testing.T) {
	t.Parallel()
	const token = "gho_Wb6NcR2qLx9VmK4tHz7S"
	g := newGHRateLimit(t, token)
	b, inv, seen, stderr := signedInBackend(t, g)
	st, res := b.GHSignIn(context.Background(), true)
	if st.State != setup.GHSignedIn || res == nil || res.Status != setup.TestAccepted {
		t.Errorf("GHSignIn(test) = %+v, %+v; want GHSignedIn and accepted", st, res)
	}
	reqs, held := g.log()
	if want := []string{"GET /rate_limit Bearer " + token}; !slices.Equal(reqs, want) {
		t.Errorf("requests %q, want %q", reqs, want)
	}
	if !slices.Equal(held, []bool{true}) && len(held) == 1 {
		t.Error("the key test was sent before gh's token was registered with the secrets tracker")
	}
	if !seen.holds(token) {
		t.Error("gh's token is not registered with the secrets tracker when GHSignIn returns")
	}
	wantMasked(t, inv, stderr, token)
}

// GHSignIn gives each state gh can be in, with the Problem of a failure, and with no token sends no
// key test even when asked to test.
func TestSetupBackend_GHSignInStates(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		res  ghauth.Result
		want setup.GHState
	}{
		{ghauth.Result{State: ghauth.Missing}, setup.GHState{State: setup.GHMissing}},
		{ghauth.Result{State: ghauth.SignedOut}, setup.GHState{State: setup.GHSignedOut}},
		{ghauth.Result{State: ghauth.Failed, Problem: "exited with status 1"}, setup.GHState{State: setup.GHFailed, Problem: "exited with status 1"}},
		{ghauth.Result{State: ghauth.SignedIn, Token: "gho_Tn5WcB2yHq7JvX4mLs8P"}, setup.GHState{State: setup.GHSignedIn}},
	} {
		t.Run(c.want.Problem+"/"+map[setup.GHStatus]string{setup.GHMissing: "missing", setup.GHSignedOut: "signed out",
			setup.GHFailed: "failed", setup.GHSignedIn: "signed in"}[c.want.State], func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				hits++
				mu.Unlock()
				_, _ = rw.Write([]byte(`{}`))
			}))
			t.Cleanup(srv.Close)
			opts := egress.Options{SourceBaseURLs: map[string]string{"api.github.com": srv.URL}, ResolverAddrs: []string{"127.0.0.1:1"}}
			b, _, _, _ := ghSetupBackend(t, c.res, opts)
			st, res := b.GHSignIn(context.Background(), true)
			if st != c.want {
				t.Errorf("state = %+v, want %+v", st, c.want)
			}
			mu.Lock()
			defer mu.Unlock()
			wantHits := 0
			if c.res.State == ghauth.SignedIn {
				wantHits = 1
			}
			if hits != wantHits {
				t.Errorf("%d requests to api.github.com, want %d", hits, wantHits)
			}
			if (res != nil) != (wantHits == 1) {
				t.Errorf("test result %+v, want one only for a signed-in gh", res)
			}
		})
	}
}
