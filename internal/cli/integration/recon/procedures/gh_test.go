package procedures_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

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

// ghAccepting answers code search with ghPublicPage, and GraphQL with no repository archived, for
// a request that carries token, and with a 401 for any other.
func ghAccepting(token string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			ghGraphQL(token, nil)(rw, r)
			return
		}
		if r.URL.Path != "/search/code" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(rw, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_, _ = rw.Write(ghPublicPage(strings.Trim(r.URL.Query().Get("q"), `"`)))
	}
}

// ghAuthorizations are the Authorization headers api.github.com's code search received, in
// order.
func ghAuthorizations(w *world) []string {
	var out []string
	for _, r := range ghSearches(w) {
		out = append(out, r.Header.Get("Authorization"))
	}
	return out
}

// --- B1: the gh token is used when keys.github is blank ---

func TestGHSignIn_UsedWhenTheKeyIsBlank(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{"no key": "", "whitespace only": "   "} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.h.SetKey("github", key)
			gh := w.h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
			w.handle("api.github.com", ghAccepting(clitest.FakeGHToken))
			if code := w.run("--passive", "example.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
			}
			if n := gh.Count(); n != 1 {
				t.Errorf("gh was asked %d times, want 1", n)
			}
			auths := ghAuthorizations(w)
			if len(auths) == 0 {
				t.Fatal("no search was sent with gh's token")
			}
			for _, a := range auths {
				if a != "Bearer "+clitest.FakeGHToken {
					t.Errorf("Authorization = %q, want gh's token", a)
				}
			}
			if st, _ := stateOf(w, "github"); st != "done" {
				t.Errorf("github state = %s, want done", st)
			}
			if rows := w.table(clitest.Engagement, "code-mentions.csv"); len(rows) != 1 {
				t.Errorf("code-mentions.csv = %q, want the one public match", w.file(clitest.Engagement, "code-mentions.csv"))
			}
			if hits := w.anywhere(clitest.Engagement, clitest.FakeGHToken); len(hits) > 0 {
				t.Errorf("gh's token leaked into %v", hits)
			}
		})
	}
}

// --- B2: a set keys.github is used and gh is not consulted ---

func TestGHSignIn_KeySetIsUsedAndGHIsNotAsked(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.SetKey("github", clitest.GitHubKey)
	gh := w.h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
	w.handle("api.github.com", ghAccepting(clitest.GitHubKey))
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
	}
	if n := gh.Count(); n != 0 {
		t.Errorf("gh was asked %d times with keys.github set, want 0", n)
	}
	auths := ghAuthorizations(w)
	if len(auths) == 0 || slices.ContainsFunc(auths, func(a string) bool { return a != "Bearer "+clitest.GitHubKey }) {
		t.Errorf("Authorization headers = %v, want the PAT on every search", auths)
	}
	if rows := w.table(clitest.Engagement, "code-mentions.csv"); len(rows) != 1 {
		t.Errorf("code-mentions.csv = %q, want one row", w.file(clitest.Engagement, "code-mentions.csv"))
	}
}

// A rejected keys.github stops the procedure for the run and never falls back to gh.
func TestGHSignIn_RejectedKeyDoesNotFallBackToGH(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.SetKey("github", clitest.GitHubKey)
	gh := w.h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
	w.handle("api.github.com", ghAccepting("some-other-token")) // the PAT gets a 401
	w.h.Partial(w.run("--passive", "--concurrency", "1", "example.com", "example.org"), true)
	if n := gh.Count(); n != 0 {
		t.Errorf("gh was asked %d times after the PAT was rejected, want 0", n)
	}
	auths := ghAuthorizations(w)
	if len(auths) != 1 || auths[0] != "Bearer "+clitest.GitHubKey {
		t.Errorf("Authorization headers = %v, want one search with the PAT, then the stop", auths)
	}
	for _, a := range auths {
		if strings.Contains(a, clitest.FakeGHToken) {
			t.Errorf("a search carried gh's token: %q", a)
		}
	}
	if n := ghFailed(w); n != 2 {
		t.Errorf("%d github jobs failed, want both roots: the procedure stops for the run", n)
	}
}
