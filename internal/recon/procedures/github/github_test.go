package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// fakeSearch is api.github.com's code search: page answers a page number with a response. Its
// GraphQL API answers with graphql when set, and otherwise reports the repositories in archived
// as archived and every other as not.
type fakeSearch struct {
	mu       sync.Mutex
	page     func(page, n int) egress.ThirdPartyResponse // n counts the requests for that page
	seen     []url.Values
	graphql  func(r egress.ThirdPartyRequest) egress.ThirdPartyResponse
	archived map[string]bool
	queries  []egress.ThirdPartyRequest // the GraphQL requests
}

func (f *fakeSearch) Do(_ context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return egress.ThirdPartyResponse{}, err
	}
	if u.Path == "/graphql" {
		f.mu.Lock()
		f.queries = append(f.queries, r)
		f.mu.Unlock()
		if f.graphql != nil {
			return f.graphql(r), nil
		}
		return f.answer(r), nil
	}
	q := u.Query()
	f.mu.Lock()
	f.seen = append(f.seen, q)
	p, _ := strconv.Atoi(q.Get("page"))
	n := 0
	for _, s := range f.seen {
		if s.Get("page") == q.Get("page") {
			n++
		}
	}
	f.mu.Unlock()
	return f.page(p, n), nil
}

// answer answers a GraphQL query for repositories' isArchived from f.archived.
func (f *fakeSearch) answer(r egress.ThirdPartyRequest) egress.ThirdPartyResponse {
	var q struct {
		Variables map[string]string `json:"variables"`
	}
	if err := json.Unmarshal(r.Body, &q); err != nil {
		return egress.ThirdPartyResponse{Status: 400}
	}
	data := map[string]any{}
	for k, owner := range q.Variables {
		if i, ok := strings.CutPrefix(k, "o"); ok {
			data["r"+i] = map[string]bool{"isArchived": f.archived[owner+"/"+q.Variables["n"+i]]}
		}
	}
	b, _ := json.Marshal(map[string]any{"data": data})
	return egress.ThirdPartyResponse{Status: 200, Body: b}
}

func (f *fakeSearch) requests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.seen...)
}

// item is one search result. repo is the raw JSON of its repository object, or "" for none.
type item struct{ name, repo, fragment string }

func public(name, fragment string) item {
	return item{name, fmt.Sprintf(`{"full_name":"acme/%s","private":false}`, name), fragment}
}

func private(name, fragment string) item {
	return item{name, fmt.Sprintf(`{"full_name":"acme/%s","private":true}`, name), fragment}
}

func itemURL(name string) string { return "https://github.com/acme/" + name + "/blob/main/f.yml" }

func page(total int, items ...item) egress.ThirdPartyResponse {
	var out []map[string]any
	for _, it := range items {
		m := map[string]any{"path": "f.yml", "html_url": itemURL(it.name),
			"text_matches": []map[string]any{{"fragment": it.fragment, "matches": []any{}}}}
		if it.repo != "" {
			m["repository"] = json.RawMessage(it.repo)
		}
		out = append(out, m)
	}
	if out == nil {
		out = []map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"total_count": total, "incomplete_results": false, "items": out})
	return egress.ThirdPartyResponse{Status: 200, Body: b}
}

func job(max int) run.Job {
	roots := []string{"example.com"}
	return run.Job{Key: fmt.Sprintf("example.com|max=%d", max),
		Input: input{root: "example.com", max: max, roots: roots, sc: scope.New(scope.Config{Roots: roots})}}
}

func runJob(t *testing.T, f *fakeSearch, max int) ([]run.Observation, error) {
	t.Helper()
	return New().Run(context.Background(), job(max), egress.Clients{ThirdParty: f})
}

// mentions are the URLs of the code mentions observed, failing on one of the legacy kind.
func mentions(t *testing.T, obs []run.Observation) []string {
	t.Helper()
	var out []string
	for _, o := range obs {
		switch o.Kind {
		case kinds.CodeMention.Name():
			out = append(out, o.Key)
		case kinds.LegacyCodeMention.Name():
			t.Errorf("observed a legacy code mention %s", o.Key)
		}
	}
	return out
}

func hostnames(obs []run.Observation) map[string]bool {
	out := map[string]bool{}
	for _, o := range obs {
		if o.Kind == kinds.Hostname.Name() {
			out[o.Key] = true
		}
	}
	return out
}

// Only a match whose repository GitHub reports as public is recorded; any other gives no row and
// no hostnames.
func TestRun_RecordsOnlyPublicRepositories(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse {
		return page(5,
			public("pub", "see pub.example.com"),
			private("priv", "see priv.example.com"),
			item{"missing", `{"full_name":"acme/missing"}`, "see missing.example.com"},
			item{"null", `{"full_name":"acme/null","private":null}`, "see null.example.com"},
			item{"norepo", "", "see norepo.example.com"},
		)
	}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	if got := mentions(t, obs); len(got) != 1 || got[0] != itemURL("pub") {
		t.Errorf("mentions = %v, want only the public repository's", got)
	}
	names := hostnames(obs)
	if !names["pub.example.com"] || len(names) != 1 {
		t.Errorf("hostnames = %v, want only pub.example.com", names)
	}
}

// github.max_results counts public matches only: later pages fill it, every page asks for 100,
// and the last page is trimmed.
func TestRun_PublicMatchesFillTheCap(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		switch p {
		case 1:
			return page(6, private("p1", "x"), private("p2", "x"), private("p3", "x"), public("a", "x"))
		case 2:
			return page(6, public("b", "x"), public("c", "x"))
		}
		return page(6)
	}}
	obs, err := runJob(t, f, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := mentions(t, obs); len(got) != 2 || got[0] != itemURL("a") || got[1] != itemURL("b") {
		t.Errorf("mentions = %v, want a and b: the second page is trimmed", got)
	}
	reqs := f.requests()
	if len(reqs) != 2 {
		t.Errorf("%d requests, want 2", len(reqs))
	}
	for _, q := range reqs {
		if q.Get("per_page") != "100" {
			t.Errorf("page %s asked for per_page=%s, want 100", q.Get("page"), q.Get("per_page"))
		}
	}
}

// A public match served again, on the same page or a later one, is recorded once and counts once
// towards github.max_results, so the next public match still fills the cap.
func TestRun_ARepeatedMatchCountsOnce(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		switch p {
		case 1:
			return page(9, public("a", "x"), public("a", "x"))
		case 2:
			return page(9, public("a", "x"), public("b", "x"))
		}
		return page(9)
	}}
	obs, err := runJob(t, f, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := mentions(t, obs); len(got) != 2 || got[0] != itemURL("a") || got[1] != itemURL("b") {
		t.Errorf("mentions = %v, want a and b: a repeat of a must not use up the cap", got)
	}
}

// Paging stops at total_count, counted over every item, public or not.
func TestRun_TotalCountsEveryItem(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		if p == 1 {
			return page(4, private("p1", "x"), private("p2", "x"), private("p3", "x"), public("a", "x"))
		}
		return page(4, public("late", "x"))
	}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.requests()); n != 1 {
		t.Errorf("%d requests, want 1: the first page holds every item of the total", n)
	}
	if got := mentions(t, obs); len(got) != 1 {
		t.Errorf("mentions = %v", got)
	}
}

// Paging stops at an empty page.
func TestRun_StopsAtAnEmptyPage(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		if p == 1 {
			return page(400, private("p1", "x"), public("a", "x"))
		}
		return page(400)
	}}
	if _, err := runJob(t, f, 500); err != nil {
		t.Fatal(err)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}

// Pages that hold only private matches never fill the cap, so paging goes on to GitHub's tenth
// page and no further.
func TestRun_StopsAfterPageTen(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		var items []item
		for i := range 100 {
			items = append(items, private(fmt.Sprintf("p%d-%d", p, i), "x"))
		}
		return page(5000, items...)
	}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	reqs := f.requests()
	if len(reqs) != 10 || reqs[9].Get("page") != "10" {
		t.Errorf("%d requests, want pages 1 to 10", len(reqs))
	}
	if got := mentions(t, obs); len(got) != 0 {
		t.Errorf("%d mentions, want none", len(got))
	}
}

// A refusal, and a rate limit that does not lift soon enough, abort the procedure; a 401 is a
// rejected key; a short reset is waited for and the page asked again. Pins today's errors, which
// the split of 403/429 into refusals and rate limits keeps.
func TestRun_RefusalsAndRateLimits(t *testing.T) {
	t.Parallel()
	far := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	for _, c := range []struct {
		name     string
		status   int
		hdr      map[string][]string
		body     string
		rejected bool
	}{
		{"401", 401, nil, `{"message":"Bad credentials"}`, true},
		{"403 refusal", 403, nil, `{"message":"Resource not accessible"}`, false},
		{"429 refusal", 429, nil, `{"message":"Too many requests"}`, false},
		{"403 secondary rate limit", 403, nil, `{"message":"You have exceeded a secondary rate limit"}`, false},
		{"403 reset in an hour", 403, map[string][]string{"X-RateLimit-Remaining": {"0"}, "X-RateLimit-Reset": {far}}, `{}`, false},
		{"403 retry-after over 60s", 403, map[string][]string{"Retry-After": {"61"}}, `{}`, false},
	} {
		f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse {
			return egress.ThirdPartyResponse{Status: c.status, Header: c.hdr, Body: []byte(c.body)}
		}}
		start := time.Now()
		_, err := runJob(t, f, 500)
		if !errors.Is(err, run.ErrAbortProcedure) || errors.Is(err, run.ErrKeyRejected) != c.rejected {
			t.Errorf("%s: err = %v, want an abort (key rejected %v)", c.name, err, c.rejected)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: took %v, want no wait", c.name, took)
		}
	}
	f := &fakeSearch{page: func(_, n int) egress.ThirdPartyResponse {
		if n == 1 {
			return egress.ThirdPartyResponse{Status: 403, Header: map[string][]string{"Retry-After": {"1"}}, Body: []byte(`{}`)}
		}
		return page(1, public("a", "x"))
	}}
	obs, err := runJob(t, f, 500)
	if err != nil || len(mentions(t, obs)) != 1 || len(f.requests()) != 2 {
		t.Errorf("a short reset: err %v, %d mentions, %d requests, want the page asked again", err, len(mentions(t, obs)), len(f.requests()))
	}
}

// A name is read whole and through its escapes: a longer name with a non-ASCII label is not the
// in-scope name it begins with, and a doubly escaped slash or a JSON \b or \f does not join the
// name after it.
func TestRun_HostnamesAreReadWholeAndThroughEscapes(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse {
		return page(1, public("a", `https://shop.example.com.über.de/ q=https%253A%252F%252Fapi.example.com "\bmail.example.com\fvpn.example.com"`))
	}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := codeMentionAttrs(t, obs)[itemURL("a")].Hostnames, "api.example.com;mail.example.com;vpn.example.com"; got != want {
		t.Errorf("hostnames = %q, want %q", got, want)
	}
}
