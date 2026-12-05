package procedures_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/ghauth"
)

// ghFile is one search result: a file in a repository that mentions the root.
// An empty url is ghURL(repo, path). The repository is public unless private is set; repository,
// when set, is the raw JSON of the result's repository object instead, and ghNoRepository leaves
// the key out.
type ghFile struct {
	repo, path, url string
	fragments       []string
	private         bool
	repository      string
}

// ghNoRepository is a ghFile.repository that leaves the repository key out of the result.
const ghNoRepository = "-"

func ghURL(repo, path string) string { return "https://github.com/" + repo + "/blob/main/" + path }

// ghPage is the JSON GitHub answers a code search page with.
func ghPage(total int, files []ghFile) []byte {
	items := []map[string]any{}
	for _, f := range files {
		u := f.url
		if u == "" {
			u = ghURL(f.repo, f.path)
		}
		matches := []map[string]any{}
		for _, fr := range f.fragments {
			matches = append(matches, map[string]any{"fragment": fr, "matches": []any{}})
		}
		it := map[string]any{"name": f.path[strings.LastIndex(f.path, "/")+1:], "path": f.path, "html_url": u, "text_matches": matches}
		switch f.repository {
		case "":
			it["repository"] = map[string]any{"full_name": f.repo, "private": f.private}
		case ghNoRepository:
		default:
			it["repository"] = json.RawMessage(f.repository)
		}
		items = append(items, it)
	}
	b, _ := json.Marshal(map[string]any{"total_count": total, "incomplete_results": false, "items": items})
	return b
}

// ghFake is api.github.com's code search.
type ghFake struct {
	mu    sync.Mutex
	files map[string][]ghFile // by root
	// total, when set for a root, is the total_count reported instead of the number of files.
	total map[string]int
	// before can handle a request; n counts attempts for that root/page, including the
	// current request.
	before func(rw http.ResponseWriter, root string, page, n int) bool
	seen   map[string]int
	// token is the one bearer token the fake accepts.
	token string
	// archived are the repositories GitHub's GraphQL API reports as archived.
	archived map[string]bool
}

func newGH(files map[string][]ghFile) *ghFake {
	return &ghFake{files: files, total: map[string]int{}, seen: map[string]int{}, token: clitest.GitHubKey}
}

func (g *ghFake) set(root string, files []ghFile) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.files[root] = files
}

func (g *ghFake) serve(rw http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	token, archived := g.token, maps.Clone(g.archived)
	g.mu.Unlock()
	if r.URL.Path == "/graphql" {
		ghGraphQL(token, archived)(rw, r)
		return
	}
	if r.URL.Path != "/search/code" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
		http.Error(rw, "bad credentials", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	root := strings.Trim(q.Get("q"), `"`)
	page, _ := strconv.Atoi(q.Get("page"))
	// Pages hold 100 results, as GitHub's do for the per_page=100 nyx always asks for.
	const per = 100
	g.mu.Lock()
	g.seen[root+"|"+strconv.Itoa(page)]++
	n := g.seen[root+"|"+strconv.Itoa(page)]
	before := g.before
	all := g.files[root]
	total, ok := g.total[root]
	g.mu.Unlock()
	if before != nil && before(rw, root, page, n) {
		return
	}
	if !ok {
		total = len(all)
	}
	lo := min((page-1)*per, len(all))
	hi := min(lo+per, len(all))
	_, _ = rw.Write(ghPage(total, all[lo:hi]))
}

// ghGraphQL is GitHub's GraphQL API, answering a query for repositories' isArchived that carries
// token: a repository in archived is archived, and any other is not.
func ghGraphQL(token string, archived map[string]bool) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(rw, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		var q struct {
			Query     string            `json:"query"`
			Variables map[string]string `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || !strings.Contains(q.Query, "isArchived") {
			http.Error(rw, "bad query", http.StatusBadRequest)
			return
		}
		data := map[string]any{}
		for k, owner := range q.Variables {
			if i, ok := strings.CutPrefix(k, "o"); ok {
				data["r"+i] = map[string]bool{"isArchived": archived[owner+"/"+q.Variables["n"+i]]}
			}
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"data": data})
	}
}

// ghSearches are the code searches api.github.com received, in order, leaving out the GraphQL
// queries that ask whether repositories are archived.
func ghSearches(w *world) []loggedReq {
	var out []loggedReq
	for _, r := range w.requests("api.github.com") {
		if r.path() == "/search/code" {
			out = append(out, r)
		}
	}
	return out
}

// ghWorld is a world with api.github.com served by g and the key set.
func ghWorld(t *testing.T, g *ghFake) *world {
	t.Helper()
	w := newWorld(t)
	w.h.SetKey("github", clitest.GitHubKey)
	w.handle("api.github.com", g.serve)
	return w
}

// ghQueries are the queries the fake received, in order.
func ghQueries(w *world) []url.Values {
	var out []url.Values
	for _, r := range ghSearches(w) {
		q, _ := url.ParseQuery(r.query())
		out = append(out, q)
	}
	return out
}

// ghAsked lists "<root>#<page>" for each request, in order.
func ghAsked(w *world) []string {
	var out []string
	for _, q := range ghQueries(w) {
		out = append(out, strings.Trim(q.Get("q"), `"`)+"#"+q.Get("page"))
	}
	return out
}

// ghMany generates uniquely located files per root so matches cannot overlap accidentally.
func ghMany(root string, n int) []ghFile {
	var out []ghFile
	for i := range n {
		p := fmt.Sprintf("conf/%s-f%03d.yml", root, i)
		out = append(out, ghFile{repo: "acme/infra", path: p})
	}
	return out
}

// ghFailed reads job failure counts; a partly successful procedure can still display done.
func ghFailed(w *world) int { return clitest.LastState(w.h.Events(), "github").Num("failed") }

func ghJobKey(root string, max int) string { return fmt.Sprintf("%s|max=%d", root, max) }

func TestGitHub_NotConfiguredWithoutKey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if st, reason := stateOf(w, "github"); st != "not-configured" || reason != "no key" {
		t.Errorf("github = %s (%s), want not-configured (no key)", st, reason)
	}
	if n := len(ghSearches(w)); n != 0 {
		t.Errorf("sent %d requests without a key", n)
	}
}

// Code-search output stores location, matching hostnames, whether the repository is archived and
// the line the root was matched on with up to three lines either side, without retaining the rest
// of the fragments or inferring secrets.
func TestGitHub_RowsHostnamesAndTheLinesAroundTheMatch(t *testing.T) {
	t.Parallel()
	const (
		secretA = "password=hunter2-SECRETWORD"
		secretB = "A_FRAGMENT_PHRASE_NEVER_STORED"
	)
	u1, u2 := ghURL("octocat/infra", "deploy/hosts.yml"), ghURL("someone/dotfiles", "notes.txt")
	g := newGH(map[string][]ghFile{"example.com": {
		{repo: "octocat/infra", path: "deploy/hosts.yml", fragments: []string{
			"ci: internal-jenkins.example.com:8080\nretries: 3\ntimeout: 30\nuser: ci\n" + secretA,
			"also vpn.example.com and cdn.example.org and example.com " + secretB,
			// Escapes that run into a name do not make a longer one.
			`next=https%3A%2F%2Fsso.example.com%2Fin "a\nwiki.example.com" \\files.example.com\share`,
		}},
		{repo: "someone/dotfiles", path: "notes.txt", fragments: []string{
			"see staging.example.com.attacker.net and mail admin@example.com or config.json",
		}},
	}})
	g.archived = map[string]bool{"someone/dotfiles": true}
	w := ghWorld(t, g)
	w.dns.A("internal-jenkins.example.com", "203.0.113.5")
	w.dns.A("vpn.example.com", "203.0.113.6")
	w.dns.A("cdn.example.org", "203.0.113.7")
	if code := w.run("--passive", "--no-permutations", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if st, _ := stateOf(w, "github"); st != "done" {
		t.Errorf("github state = %s, want done: --passive runs the procedure", st)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 2 {
		t.Fatalf("code-mentions.csv = %s, want 2 rows", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if r := clitest.Find(rows, "url", u1); r == nil || r["repository"] != "octocat/infra" || r["path"] != "deploy/hosts.yml" ||
		r["hostnames"] != "files.example.com;internal-jenkins.example.com;sso.example.com;vpn.example.com;wiki.example.com" || r["root"] != "example.com" || r["current"] != "true" ||
		r["archived"] != "false" || r["snippet"] != "ci: internal-jenkins.example.com:8080\nretries: 3\ntimeout: 30\nuser: ci" {
		t.Errorf("row for %s = %v", u1, r)
	}
	// Personal repositories are valid; root names and external names do not become row
	// hostnames.
	if r := clitest.Find(rows, "url", u2); r == nil || r["repository"] != "someone/dotfiles" || r["hostnames"] != "" || r["root"] != "example.com" ||
		r["archived"] != "true" || r["snippet"] != "see staging.example.com.attacker.net and mail admin@example.com or config.json" {
		t.Errorf("row for %s = %v", u2, r)
	}
	if got := strings.Split(strings.SplitN(w.file(clitest.Engagement, "code-mentions.csv"), "\n", 2)[0], ","); !slices.Equal(got[:7], []string{"repository", "path", "url", "hostnames", "root", "archived", "snippet"}) {
		t.Errorf("columns = %v", got)
	}
	subs := w.lines(clitest.Engagement, "subdomains.txt")
	for _, na := range [][2]string{{"internal-jenkins.example.com", "203.0.113.5"}, {"vpn.example.com", "203.0.113.6"}} {
		n := na[0]
		if !slices.Contains(subs, n) {
			t.Errorf("subdomains.txt missing %s: %v", n, subs)
		}
		if resolutionSource(w, n, "A", na[1]) == "<no row>" {
			t.Errorf("%s was recorded but not resolved", n)
		}
	}
	recorded := w.obsAttrs(clitest.Engagement, "hostname")
	for _, n := range []string{"cdn.example.org", "staging.example.com.attacker.net", "config.json", "attacker.net", "2fsso.example.com", "nwiki.example.com", "iles.example.com"} {
		if _, ok := recorded[n]; ok {
			t.Errorf("%s must not be recorded as a hostname", n)
		}
	}
	if cands := w.table(clitest.Engagement, "candidates.csv"); clitest.Find(cands, "value", "cdn.example.org") != nil || clitest.Find(cands, "value", "attacker.net") != nil {
		t.Errorf("a name outside scope is not even a candidate: %s", w.file(clitest.Engagement, "candidates.csv"))
	}
	// Only the lines around the match: nothing further from it, nor any other fragment, is kept
	// anywhere, and nothing is a finding.
	for _, text := range []string{secretA, "hunter2", secretB} {
		if hits := w.anywhere(clitest.Engagement, text); len(hits) > 0 {
			t.Errorf("fragment text %q written to %v", text, hits)
		}
	}
	if fs, _ := w.h.SummaryEvent()["findings"].([]any); len(fs) != 0 {
		t.Errorf("findings = %v, want none", fs)
	}
	if n := w.h.Total("code mentions"); n != 2 {
		t.Errorf("summary counts %d code mentions, want 2", n)
	}
	if hits := leaks(w); len(hits) > 0 {
		t.Errorf("key leaked into %v", hits)
	}
}

// Repository, path and URL are target-influenced text and are written sanitised.
func TestGitHub_TextIsSanitised(t *testing.T) {
	t.Parallel()
	u := ghURL("evil/repo", "a/b.txt")
	g := newGH(map[string][]ghFile{"example.com": {
		{repo: "evil/\x1b[31mrepo\x1b[0m", path: "a/\x1b]0;owned\x07b.txt\u202e", url: u, fragments: []string{"x"}},
	}})
	w := ghWorld(t, g)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 1 || rows[0]["repository"] != "evil/repo" || rows[0]["path"] != "a/b.txt" {
		t.Fatalf("rows = %v", rows)
	}
	// Check escape payload text rather than raw control bytes, which can occur legitimately
	// in SQLite structure.
	for _, s := range []string{"[31m", ";owned", "\u202e"} {
		if hits := w.anywhere(clitest.Engagement, s); len(hits) > 0 {
			t.Errorf("unsanitised %q written to %v", s, hits)
		}
	}
}

// Check quoted-root queries, bearer authentication and text-match media type, without searching
// excluded roots.
func TestGitHub_RequestShape(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.net": ghMany("example.net", 1), "example.org": ghMany("example.org", 1)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--concurrency", "1", "-e", clitest.Engagement, "--exclude", "example.net", "example.org", "example.net", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	// In order of the roots, whatever order the inputs were given in.
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.org#1"}) {
		t.Fatalf("asked = %v, want the in-scope roots only, sorted", got)
	}
	r := ghSearches(w)[0]
	q := ghQueries(w)[0]
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URI, "/search/code?") || q.Get("q") != `"example.com"` || q.Get("per_page") != "100" {
		t.Errorf("request = %s %s", r.Method, r.URI)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+clitest.GitHubKey {
		t.Errorf("Authorization = %q", got)
	}
	if got := r.Header.Get("Accept"); got != "application/vnd.github.text-match+json" {
		t.Errorf("Accept = %q", got)
	}
	if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 500), ghJobKey("example.org", 500)}) {
		t.Errorf("completed = %v", done)
	}
}

// Paging ends at github.max_results, the total or an empty page. The cap is part
// of the job, so changing it searches again.
func TestGitHub_CapStopsPaging(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 250)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--github-max-results", "150", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.com#2"}) {
		t.Errorf("asked = %v, want two pages for a cap of 150", got)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 150 {
		t.Errorf("%d rows, want 150: a page is read only as far as the cap", n)
	}
	if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 150)}) {
		t.Errorf("completed = %v", done)
	}

	// The default cap is 500, and it is a new job.
	if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w)[2:]; !slices.Equal(got, []string{"example.com#1", "example.com#2", "example.com#3"}) {
		t.Errorf("after raising the cap, asked = %v, want pages 1 to 3 (the total is 250)", got)
	}
	if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 150), ghJobKey("example.com", 500)}) {
		t.Errorf("completed = %v", done)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 250 {
		t.Errorf("%d rows, want 250", n)
	}
}

func TestGitHub_StopsAtTheTotalOrAnEmptyPage(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 130), "example.org": ghMany("example.org", 100)})
	g.total["example.org"] = 400 // GitHub reports more than it will serve
	w := ghWorld(t, g)
	if code := w.run("--passive", "--concurrency", "1", "example.com", "example.org"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	want := []string{"example.com#1", "example.com#2", "example.org#1", "example.org#2"}
	if got := ghAsked(w); !slices.Equal(got, want) {
		t.Errorf("asked = %v, want %v (the total ends one root, an empty page the other)", got, want)
	}
}

// Stop at GitHub's tenth page even when short pages never reach the numeric result cap.
func TestGitHub_StopsAtGitHubsLastPage(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{})
	all := ghMany("example.com", 500)
	g.before = func(rw http.ResponseWriter, root string, page, n int) bool {
		if page > 10 {
			http.Error(rw, `{"message":"Cannot access beyond the first 1000 results"}`, http.StatusUnprocessableEntity)
			return true
		}
		_, _ = rw.Write(ghPage(5000, all[(page-1)*50:page*50])) // short pages
		return true
	}
	w := ghWorld(t, g)
	if code := w.run("--passive", "--github-max-results", "1000", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); len(got) != 10 || got[9] != "example.com#10" {
		t.Errorf("asked = %v, want pages 1 to 10 only", got)
	}
	if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 1000)}) {
		t.Errorf("completed = %v", done)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 500 {
		t.Errorf("%d rows, want 500", n)
	}
}

func TestGitHub_MaxResultsIsBounded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		val  string
		code int
	}{{"0", 2}, {"-5", 2}, {"1001", 2}, {"1", 0}, {"1000", 0}} {
		t.Run(tc.val, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if code := w.run("--passive", "--github-max-results", tc.val, "example.com"); code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
		})
	}
	w := newWorld(t)
	w.h.Set("github.max_results", 2000)
	if code := w.run("--passive", "example.com"); code != 2 {
		t.Errorf("a config file value above 1000: exit %d, want 2", code)
	}
}

// A root's search completes once: a later run does not ask again, a root added
// later is searched, and --redo github asks again.
func TestGitHub_RootsAreSearchedOnce(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.org": ghMany("example.org", 2)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1"}) {
		t.Fatalf("asked = %v: a completed root is not searched again", got)
	}
	if code := w.run("--passive", "-e", clitest.Engagement, "example.org"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.org#1"}) {
		t.Errorf("asked = %v: only the root added later is searched", got)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 3 {
		t.Errorf("%d rows, want 3", n)
	}
	if code := w.run("--passive", "-e", clitest.Engagement, "--redo", "github"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w)[2:]; !slices.Equal(slices.Sorted(slices.Values(got)), []string{"example.com#1", "example.org#1"}) {
		t.Errorf("--redo github asked %v, want both roots again", got)
	}
}

// Removed GitHub matches keep only their identifying URL as non-current history.
func TestGitHub_RedoMarksVanishedMatchesNotCurrent(t *testing.T) {
	t.Parallel()
	keep, gone := ghURL("acme/infra", "keep.yml"), ghURL("acme/old", "gone.yml")
	g := newGH(map[string][]ghFile{"example.com": {
		{repo: "acme/infra", path: "keep.yml", fragments: []string{"a.example.com"}},
		{repo: "acme/old", path: "gone.yml", fragments: []string{"b.example.com"}},
	}})
	w := ghWorld(t, g)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := w.h.Total("code mentions"); n != 2 {
		t.Fatalf("code mentions = %d, want 2", n)
	}
	g.set("example.com", g.files["example.com"][:1])
	if code := w.run("--passive", "-e", clitest.Engagement, "--redo", "github"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 2 {
		t.Fatalf("code-mentions.csv = %s, want both rows", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if r := clitest.Find(rows, "url", keep); r == nil || r["current"] != "true" || r["repository"] != "acme/infra" {
		t.Errorf("kept row = %v", r)
	}
	r := clitest.Find(rows, "url", gone)
	if r == nil || r["current"] != "false" {
		t.Fatalf("vanished row = %v, want one marked not current", r)
	}
	for _, col := range []string{"repository", "path", "hostnames", "root"} {
		if r[col] != "" {
			t.Errorf("a not-current row keeps only its URL, but %s = %q", col, r[col])
		}
	}
	if n := w.h.Total("code mentions"); n != 1 {
		t.Errorf("code mentions = %d, want 1: a match that is gone is not counted", n)
	}
}

// A mention is shown while its root is in scope.
func TestGitHub_MentionsAreShownWhileTheRootIsInScope(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.org": ghMany("example.org", 2)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "example.com", "example.org"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 3 {
		t.Fatalf("%d rows, want 3", n)
	}
	if code := w.run("--passive", "-e", clitest.Engagement, "--exclude", "example.org"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 1 || rows[0]["root"] != "example.com" {
		t.Errorf("code-mentions.csv = %v, want only the mention of the root still in scope", rows)
	}
	if n := w.h.Total("code mentions"); n != 1 {
		t.Errorf("code mentions = %d, want 1", n)
	}
}

// --- rate limits and failures ---

// ghRefuse injects one root/page refusal before normal serving and can trigger a callback
// afterwards.
func ghRefuse(g *ghFake, root string, page, status int, hdr map[string]string, then func()) {
	ghRefuseWith(g, root, page, status, hdr, `{"message":"rate limit"}`, then)
}

// ghRefuseWith is ghRefuse with the refusal's body.
func ghRefuseWith(g *ghFake, root string, page, status int, hdr map[string]string, body string, then func()) {
	g.before = func(rw http.ResponseWriter, r string, p, n int) bool {
		if (root != "" && r != root) || p != page || n > 1 {
			return false
		}
		for k, v := range hdr {
			rw.Header().Set(k, v)
		}
		http.Error(rw, body, status)
		if then != nil {
			then()
		}
		return true
	}
}

// A reset within 60 seconds is waited for and the same page is asked again.
func TestGitHub_WaitsForAShortReset(t *testing.T) {
	t.Parallel()
	soon := func() string { return strconv.FormatInt(time.Now().Add(time.Second).Unix(), 10) }
	for name, tc := range map[string]struct {
		status int
		hdr    func() map[string]string
	}{
		"retry-after on a 403": {403, func() map[string]string { return map[string]string{"Retry-After": "1"} }},
		"retry-after on a 429": {429, func() map[string]string { return map[string]string{"Retry-After": "1"} }},
		"reset on a 403": {403, func() map[string]string {
			return map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": soon()}
		}},
		"reset on a 429": {429, func() map[string]string {
			return map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": soon()}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 150)})
			ghRefuse(g, "", 2, tc.status, tc.hdr(), nil)
			w := ghWorld(t, g)
			start := time.Now()
			if code := w.run("--passive", "example.com"); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if took := time.Since(start); took < 900*time.Millisecond {
				t.Errorf("run took %v: the procedure did not wait for the reset", took)
			}
			// Page 2 is asked again; page 1 is not read again.
			if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.com#2", "example.com#2"}) {
				t.Errorf("asked = %v", got)
			}
			if st, _ := stateOf(w, "github"); st != "done" {
				t.Errorf("github state = %s, want done", st)
			}
			if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 150 {
				t.Errorf("%d rows, want 150", n)
			}
			if hits := leaks(w); len(hits) > 0 {
				t.Errorf("key leaked into %v", hits)
			}
		})
	}
}

// An interrupt during the wait exits 130 at once; the roots completed before it are kept.
func TestGitHub_InterruptDuringTheWait(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 2), "example.org": ghMany("example.org", 3)})
	ghRefuse(g, "example.org", 1, 403, map[string]string{"Retry-After": "30"}, func() {
		go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	})
	w := ghWorld(t, g)
	start := time.Now()
	code := w.h.ReconContext(ctx, "--json", "--rate-per-source", "1000", "--rate-dns", "100000", "--passive", "--concurrency", "1", "example.com", "example.org")
	if code != 130 {
		t.Fatalf("exit %d, want 130", code)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("exit took %v: the wait must end at the interrupt", took)
	}
	if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 500)}) {
		t.Errorf("completed = %v, want only the root searched before the interrupt", done)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 2 {
		t.Errorf("%d rows, want the 2 of the completed root", n)
	}

	// The next run searches only the root that was waiting.
	if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.org#1", "example.org#1"}) {
		t.Errorf("asked = %v", got)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 5 {
		t.Errorf("%d rows, want 5", n)
	}
}

// Unwaitable limits and key refusals preserve completed roots and abort unsent work.
func TestGitHub_StopsTheProcedure(t *testing.T) {
	t.Parallel()
	far := func() string { return strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) }
	for name, tc := range map[string]struct {
		status int
		hdr    func() map[string]string
	}{
		"retry-after over 60s": {403, func() map[string]string { return map[string]string{"Retry-After": "61"} }},
		"reset in an hour": {403, func() map[string]string {
			return map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": far()}
		}},
		"429 reset in an hour": {429, func() map[string]string {
			return map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": far()}
		}},
		"unauthorised":        {401, func() map[string]string { return nil }},
		"plain 403":           {403, func() map[string]string { return nil }},
		"403 with quota left": {403, func() map[string]string { return map[string]string{"X-RateLimit-Remaining": "4"} }},
		"plain 429":           {429, func() map[string]string { return nil }},
		"reset without remaining": {403, func() map[string]string {
			return map[string]string{"X-RateLimit-Reset": strconv.FormatInt(time.Now().Add(time.Second).Unix(), 10)}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.net": ghMany("example.net", 1), "example.org": ghMany("example.org", 1)})
			ghRefuse(g, "example.net", 1, tc.status, tc.hdr(), nil)
			w := ghWorld(t, g)
			start := time.Now()
			f := w.h.Partial(w.run("--passive", "--concurrency", "1", "example.com", "example.net", "example.org"), true)
			// Rejected keys are non-transient; exhausted waitable rate limits are
			// transient.
			if want := tc.status != 401; f.Transient != want || f.Message != "2 jobs failed: github 2" {
				t.Errorf("transient = %v, want %v: %+v", f.Transient, want, f)
			}
			if took := time.Since(start); took > 8*time.Second {
				t.Errorf("run took %v: the procedure must stop and not wait", took)
			}
			if n := ghFailed(w); n != 2 {
				t.Errorf("%d jobs failed, want 2: the refused root and the one never asked", n)
			}
			if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.net#1"}) {
				t.Errorf("asked = %v: the procedure stops after the refusal", got)
			}
			if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 500)}) {
				t.Errorf("completed = %v, want the root completed before the stop", done)
			}
			if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 1 {
				t.Errorf("%d rows, want 1", n)
			}
			if hits := leaks(w); len(hits) > 0 {
				t.Errorf("key leaked into %v", hits)
			}
		})
	}
}

// Other source failures affect only their root and retry on later runs.
func TestGitHub_OtherFailuresAreTransient(t *testing.T) {
	t.Parallel()
	for name, serve := range map[string]func(rw http.ResponseWriter){
		"server error": func(rw http.ResponseWriter) { http.Error(rw, "oops", http.StatusInternalServerError) },
		"not json":     func(rw http.ResponseWriter) { _, _ = rw.Write([]byte("<html>")) },
		"wrong shape":  func(rw http.ResponseWriter) { _, _ = rw.Write([]byte(`{"message":"nope"}`)) },
		"truncated body": func(rw http.ResponseWriter) {
			_, _ = rw.Write([]byte(strings.Repeat(" ", 10<<20+10))) // over egress's 10 MiB cap
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.net": ghMany("example.net", 1)})
			var bad = true
			g.before = func(rw http.ResponseWriter, root string, page, n int) bool {
				if root != "example.com" || !bad {
					return false
				}
				serve(rw)
				return true
			}
			w := ghWorld(t, g)
			if f := w.h.Partial(w.run("--passive", "--concurrency", "1", "example.com", "example.net"), true); !f.Transient || f.Message != "1 jobs failed: github 1" {
				t.Errorf("%+v", f)
			}
			if n := ghFailed(w); n != 1 {
				t.Errorf("%d jobs failed, want 1", n)
			}
			if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.net", 500)}) {
				t.Errorf("completed = %v: only the root that answered", done)
			}
			bad = false
			if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if done := w.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 500), ghJobKey("example.net", 500)}) {
				t.Errorf("completed = %v: the failed root is retried", done)
			}
		})
	}
}

// --- registry, help and docs ---

func TestGitHub_RegistryHelpAndSkip(t *testing.T) {
	t.Parallel()
	var names []string
	for _, s := range clitest.DefaultProcedureList() {
		names = append(names, s.Name())
	}
	idx := func(n string) int { return slices.Index(names, n) }
	inOrder := idx("chaos") >= 0 && idx("chaos") < idx("github") && idx("github") < idx("shodan")
	if !inOrder {
		t.Errorf("procedure order = %v, want github after the subdomain sources and before shodan", names)
	}
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.Stdout.String(), "--github-max-results") {
		t.Error("help missing --github-max-results")
	}
	if row := clitest.ProcedureRow(h.ProceduresHelp(), "github"); !strings.Contains(row, " github ") {
		t.Errorf("help procedures does not list github with its key: %q", row)
	}

	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--skip", "github", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := len(ghSearches(w)); n != 0 {
		t.Errorf("--skip github sent %d requests", n)
	}
}

// --- the gh sign-in's token (B5) ---

// ghBorrowedToken is the token the fake gh hands over.
const ghBorrowedToken = "gho_FROM-GH-SIGNIN-0042"

// ghSignedInWorld is a world with keys.github blank and gh signed in to github.com, and
// api.github.com served by g, which accepts only gh's token.
func ghSignedInWorld(t *testing.T, g *ghFake) *world {
	t.Helper()
	w := newWorld(t)
	w.h.UseGH(ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(ghBorrowedToken)})
	g.token = ghBorrowedToken
	w.handle("api.github.com", g.serve)
	return w
}

// ghThreeRoots is a fake GitHub with one match under each of three roots.
func ghThreeRoots() *ghFake {
	return newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1), "example.net": ghMany("example.net", 1), "example.org": ghMany("example.org", 1)})
}

var ghThreeRootArgs = []string{"--passive", "--concurrency", "1", "example.com", "example.net", "example.org"}

// ghFromGHWarning is the warning a refusal of gh's token gives.
func ghFromGHWarning(status int) string {
	return fmt.Sprintf("github: GitHub refused the token from gh (HTTP %d); run gh auth login", status)
}

// ghGenericAbort is the start of the runner's warning for a procedure that stopped.
const ghGenericAbort = "github: quota spent or key rejected"

func indexContaining(list []string, s string) int {
	return slices.IndexFunc(list, func(m string) bool { return strings.Contains(m, s) })
}

// A refusal of gh's token stops the procedure for the run, and a warning that the token came from
// gh, followed by the generic one, is in the console and in meta.warnings.
func TestGitHub_GHTokenRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status int
		hdr    map[string]string
		body   string
	}{
		"401":                        {401, nil, `{"message":"Bad credentials"}`},
		"403 without a rate limit":   {403, nil, `{"message":"Resource not accessible by integration"}`},
		"429 without a rate limit":   {429, nil, `{"message":"Too many requests"}`},
		"403 with quota left, plain": {403, map[string]string{"X-RateLimit-Remaining": "4"}, `{"message":"Forbidden"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := ghThreeRoots()
			ghRefuseWith(g, "example.net", 1, tc.status, tc.hdr, tc.body, nil)
			w := ghSignedInWorld(t, g)
			w.h.Partial(w.run(ghThreeRootArgs...), true)
			if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.net#1"}) {
				t.Errorf("asked = %v: the procedure stops after the refusal", got)
			}
			warns := w.h.Envelope().Meta.Warnings
			gh, generic := indexContaining(warns, ghFromGHWarning(tc.status)), indexContaining(warns, ghGenericAbort)
			if gh < 0 || generic < 0 || gh > generic {
				t.Errorf("meta.warnings = %q, want %q followed by the generic warning", warns, ghFromGHWarning(tc.status))
			}
			if hits := w.anywhere(clitest.Engagement, ghBorrowedToken); len(hits) > 0 {
				t.Errorf("gh's token written to %v", hits)
			}

			// The console says the same.
			g2 := ghThreeRoots()
			ghRefuseWith(g2, "example.net", 1, tc.status, tc.hdr, tc.body, nil)
			c := ghSignedInWorld(t, g2)
			c.h.Recon(append([]string{"--rate-per-source", "1000", "--rate-dns", "100000"}, ghThreeRootArgs...)...)
			if msgs := c.h.LogMsgs("WARN"); indexContaining(msgs, ghFromGHWarning(tc.status)) < 0 {
				t.Errorf("console warnings = %q, want %q", msgs, ghFromGHWarning(tc.status))
			}
		})
	}
}

// Rate limits that stop the procedure, and a PAT's refusal, say nothing about gh.
func TestGitHub_NoGHTextForRateLimitsOrAPAT(t *testing.T) {
	t.Parallel()
	far := func() string { return strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) }
	for name, tc := range map[string]struct {
		pat    bool
		status int
		hdr    func() map[string]string
		body   string
	}{
		"secondary rate limit without headers": {false, 403, func() map[string]string { return nil }, `{"message":"You have exceeded a secondary rate limit. Please wait a few minutes."}`},
		"reset more than 60s away": {false, 403, func() map[string]string {
			return map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": far()}
		}, `{"message":"Forbidden"}`},
		"a PAT's 401": {true, 401, func() map[string]string { return nil }, `{"message":"Bad credentials"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := ghThreeRoots()
			ghRefuseWith(g, "example.net", 1, tc.status, tc.hdr(), tc.body, nil)
			var w *world
			if tc.pat {
				w = ghWorld(t, g)
			} else {
				w = ghSignedInWorld(t, g)
			}
			w.h.Partial(w.run(ghThreeRootArgs...), true)
			if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.net#1"}) {
				t.Errorf("asked = %v: the procedure stops", got)
			}
			warns := w.h.Envelope().Meta.Warnings
			if i := indexContaining(warns, "from gh"); i >= 0 {
				t.Errorf("warning %q names gh", warns[i])
			}
			if indexContaining(warns, ghGenericAbort) < 0 {
				t.Errorf("meta.warnings = %q, want the generic warning", warns)
			}
		})
	}
}

// A rate limit that lifts soon is waited out with gh's token, as with a PAT.
func TestGitHub_GHTokenWaitsForAShortReset(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 150)})
	ghRefuse(g, "", 2, 403, map[string]string{"Retry-After": "1"}, nil)
	w := ghSignedInWorld(t, g)
	start := time.Now()
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Errorf("run took %v: the procedure did not wait for the reset", took)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.com#2", "example.com#2"}) {
		t.Errorf("asked = %v", got)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 150 {
		t.Errorf("%d rows, want 150", n)
	}
	if i := indexContaining(w.h.Envelope().Meta.Warnings, "from gh"); i >= 0 {
		t.Errorf("a waited-out rate limit warns about gh: %q", w.h.Envelope().Meta.Warnings)
	}
}

// --- public repositories only (B8, B9) ---

// Only a match whose repository GitHub reports as public is recorded: the others add no row, no
// hostname and nothing to the count, and nothing of them is written.
func TestGitHub_OnlyPublicRepositoriesAreRecorded(t *testing.T) {
	t.Parallel()
	pub := ghURL("acme/open", "hosts.yml")
	hidden := []ghFile{
		{repo: "acme/secret-private", path: "deploy/private.yml", private: true, fragments: []string{"db: priv-host.example.com"}},
		{repo: "acme/secret-missing", path: "deploy/missing.yml", repository: `{"full_name":"acme/secret-missing"}`, fragments: []string{"db: missing-host.example.com"}},
		{repo: "acme/secret-null", path: "deploy/null.yml", repository: `{"full_name":"acme/secret-null","private":null}`, fragments: []string{"db: null-host.example.com"}},
		{repo: "acme/secret-norepo", path: "deploy/norepo.yml", repository: ghNoRepository, fragments: []string{"db: norepo-host.example.com"}},
	}
	g := newGH(map[string][]ghFile{"example.com": append([]ghFile{
		{repo: "acme/open", path: "hosts.yml", fragments: []string{"web: pub-host.example.com"}},
	}, hidden...)})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--no-permutations", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 1 || rows[0]["url"] != pub || rows[0]["repository"] != "acme/open" {
		t.Errorf("code-mentions.csv = %s, want only the public repository's row", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	names := w.obsAttrs(clitest.Engagement, "hostname")
	if _, ok := names["pub-host.example.com"]; !ok {
		t.Error("the public match's hostname is not recorded")
	}
	for _, n := range []string{"priv-host.example.com", "missing-host.example.com", "null-host.example.com", "norepo-host.example.com"} {
		if _, ok := names[n]; ok {
			t.Errorf("%s, named only by a match that is not public, is recorded", n)
		}
	}
	if n := w.h.Total("code mentions"); n != 1 {
		t.Errorf("summary counts %d code mentions, want 1", n)
	}
	for _, f := range hidden {
		for _, s := range []string{f.repo, f.path, ghURL(f.repo, f.path)} {
			if hits := w.anywhere(clitest.Engagement, s); len(hits) > 0 {
				t.Errorf("%q, of a match that is not public, written to %v", s, hits)
			}
		}
	}
}

// A public repository owned by the signed-in account is recorded like any other.
func TestGitHub_SignedInAccountsPublicRepositoryIsRecorded(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{"example.com": {
		{repo: "octocat/dotfiles", path: "hosts", repository: `{"full_name":"octocat/dotfiles","private":false,"owner":{"login":"octocat"}}`, fragments: []string{"x"}},
	}})
	w := ghSignedInWorld(t, g)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if rows := w.table(clitest.Engagement, "code-mentions.csv"); len(rows) != 1 || rows[0]["repository"] != "octocat/dotfiles" {
		t.Errorf("code-mentions.csv = %s, want the account's public repository", w.file(clitest.Engagement, "code-mentions.csv"))
	}
}

// ghPages serves each root the same pages, by number, with the total; a page past the list is
// empty.
func ghPages(g *ghFake, total int, pages ...[]ghFile) {
	g.before = func(rw http.ResponseWriter, _ string, page, _ int) bool {
		var files []ghFile
		if page >= 1 && page <= len(pages) {
			files = pages[page-1]
		}
		_, _ = rw.Write(ghPage(total, files))
		return true
	}
}

func ghPrivate(n int, prefix string) []ghFile {
	out := ghMany(prefix, n)
	for i := range out {
		out[i].repo, out[i].private = "acme/private", true
	}
	return out
}

// github.max_results counts recorded public matches: later pages fill it, the last is trimmed,
// and every request asks for 100 results.
func TestGitHub_PublicMatchesFillTheCap(t *testing.T) {
	t.Parallel()
	a, b, c := ghFile{repo: "acme/a", path: "a.yml"}, ghFile{repo: "acme/b", path: "b.yml"}, ghFile{repo: "acme/c", path: "c.yml"}
	g := newGH(map[string][]ghFile{})
	ghPages(g, 6, append(ghPrivate(3, "p"), a), []ghFile{b, c})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--github-max-results", "2", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1", "example.com#2"}) {
		t.Errorf("asked = %v, want both pages", got)
	}
	for _, q := range ghQueries(w) {
		if q.Get("per_page") != "100" {
			t.Errorf("page %s asked for per_page=%q, want 100", q.Get("page"), q.Get("per_page"))
		}
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 2 || clitest.Find(rows, "url", ghURL("acme/a", "a.yml")) == nil || clitest.Find(rows, "url", ghURL("acme/b", "b.yml")) == nil {
		t.Errorf("code-mentions.csv = %s, want a and b: the second page is trimmed", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if n := w.h.Total("code mentions"); n != 2 {
		t.Errorf("summary counts %d code mentions, want 2", n)
	}
}

// Paging stops at total_count counted over every item, and pages of private matches are read on
// up to GitHub's tenth page.
func TestGitHub_PagingCountsEveryItem(t *testing.T) {
	t.Parallel()
	g := newGH(map[string][]ghFile{})
	ghPages(g, 100, append(ghPrivate(99, "p"), ghFile{repo: "acme/a", path: "a.yml"}), []ghFile{{repo: "acme/late", path: "late.yml"}})
	w := ghWorld(t, g)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w); !slices.Equal(got, []string{"example.com#1"}) {
		t.Errorf("asked = %v, want page 1 only: it holds every item of the total", got)
	}
	if n := len(w.table(clitest.Engagement, "code-mentions.csv")); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}

	g2 := newGH(map[string][]ghFile{})
	var pages [][]ghFile
	for i := range 12 {
		pages = append(pages, ghPrivate(100, fmt.Sprintf("p%02d", i)))
	}
	ghPages(g2, 5000, pages...)
	w2 := ghWorld(t, g2)
	if code := w2.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := ghAsked(w2); len(got) != 10 || got[9] != "example.com#10" {
		t.Errorf("asked = %v, want pages 1 to 10: private matches never fill the cap", got)
	}
	if done := w2.h.Completed(clitest.Engagement, "github"); !slices.Equal(done, []string{ghJobKey("example.com", 500)}) {
		t.Errorf("completed = %v", done)
	}
	if n := len(w2.table(clitest.Engagement, "code-mentions.csv")); n != 0 {
		t.Errorf("%d rows, want none", n)
	}
}
