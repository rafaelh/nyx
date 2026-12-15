package setup_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
)

// The abuse.ch key is entered, tested and saved on the Keys tab like the other keys, with its key
// test answered by a fake ThreatFox.

// abusechKey is the abuse.ch key typed in.
const abusechKey = "abusech-KEY-abcdefghijklmnop-WXYZ"

// threatFoxKeyTest is a fake ThreatFox that records each request and answers with one reply.
type threatFoxKeyTest struct {
	mu     sync.Mutex
	reqs   []*http.Request
	status int
	body   string
}

func (f *threatFoxKeyTest) serve(rw http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, r.Clone(r.Context()))
	f.mu.Unlock()
	rw.WriteHeader(f.status)
	_, _ = io.WriteString(rw, f.body)
}

func (f *threatFoxKeyTest) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func TestAbuseChSetup_TheKeyIsEnteredTestedAndSaved(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		status int
		body   string
		screen string // the result the Keys tab shows
		record string // the result the file records, "" when the test could not tell
	}{
		{"accepted", 200, `{"query_status":"no_result","data":"Your search did not yield any results"}`, "accepted", "accepted"},
		{"a bad key is rejected", 403, `{"query_status":"unknown_auth_key"}`, "rejected", "rejected"},
		{"a missing key is rejected", 401, `{"error":"Unauthorized"}`, "rejected", "rejected"}, //nolint:misspell // ThreatFox's own spelling
		{"rate limited", 429, ``, "could not check: rate limited", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if !slices.Contains(keycheck.Sources(), "abusech") {
				t.Fatalf("the Keys tab has no abusech row: the key tests are %v", keycheck.Sources())
			}
			h := clitest.SetupHarness(t)
			h.Width = 300
			fake := &threatFoxKeyTest{status: c.status, body: c.body}
			srv := httptest.NewServer(http.HandlerFunc(fake.serve))
			t.Cleanup(srv.Close)
			h.Egress.SourceBaseURLs = map[string]string{"threatfox-api.abuse.ch": srv.URL}
			path := filepath.Join(t.TempDir(), "nyx.yaml")

			keys := append(clitest.TypedKey("abusech", abusechKey), "t", clitest.KeyCtrlS, "q")
			runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return len(fake.requests()) >= 1 })})

			reqs := fake.requests()
			if len(reqs) != 1 {
				t.Fatalf("ThreatFox saw %d requests, want the one test", len(reqs))
			}
			if r := reqs[0]; r.Method != http.MethodPost || r.URL.Path != "/api/v1/" || r.Header.Get("Auth-Key") != abusechKey {
				t.Errorf("the test sent %s %s with Auth-Key %q, want POST /api/v1/ with the key", r.Method, r.URL.Path, r.Header.Get("Auth-Key"))
			}
			if !strings.Contains(h.Stdout.String(), c.screen) {
				t.Errorf("the screen does not show %q:\n%q", c.screen, h.Stdout.String())
			}
			if got := loaded(t, path).Keys["abusech"].Reveal(); got != abusechKey {
				t.Errorf("saved key %q, want %q", got, abusechKey)
			}
			if c.record != "" {
				if got := clitest.ReadFileOrEmpty(t, path); !strings.Contains(got, "key_tests:\n  abusech:\n    result: "+c.record+"\n") {
					t.Errorf("the file does not record the test as %s:\n%s", c.record, got)
				}
			}
		})
	}
}
