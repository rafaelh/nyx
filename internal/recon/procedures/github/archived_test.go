package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// codeMentionAttrs are the attributes of each code mention observed, by URL.
func codeMentionAttrs(t *testing.T, obs []run.Observation) map[string]kinds.CodeMentionAttrs {
	t.Helper()
	out := map[string]kinds.CodeMentionAttrs{}
	for _, o := range obs {
		if o.Kind != kinds.CodeMention.Name() {
			continue
		}
		var a kinds.CodeMentionAttrs
		b, _ := json.Marshal(o.Attrs)
		if err := json.Unmarshal(b, &a); err != nil {
			t.Fatalf("attrs of %s: %v", o.Key, err)
		}
		out[o.Key] = a
	}
	return out
}

// Each mention records the lines around the one it was found on and whether its repository is archived, which
// one GraphQL query asks about each repository once, by variables.
func TestRun_RecordsSnippetAndArchived(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse {
		a := public("old", "x\n  url: https://old.example.com/\ny")
		a2 := a
		a2.name = "old2" // another file, as its URL differs, in another repository
		a2.repo = `{"full_name":"acme/old","private":false}`
		return page(3, a, a2, public("new", "see example.com"))
	}, archived: map[string]bool{"acme/old": true}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	got := codeMentionAttrs(t, obs)
	for name, want := range map[string]struct {
		snippet  string
		archived bool
	}{"old": {"x\n  url: https://old.example.com/\ny", true}, "old2": {"x\n  url: https://old.example.com/\ny", true}, "new": {"see example.com", false}} {
		a := got[itemURL(name)]
		if a.Snippet != want.snippet || a.Archived == nil || *a.Archived != want.archived {
			t.Errorf("%s: snippet %q archived %v, want %q %v", name, a.Snippet, a.Archived, want.snippet, want.archived)
		}
	}
	if len(f.queries) != 1 {
		t.Fatalf("%d GraphQL queries, want 1", len(f.queries))
	}
	q := f.queries[0]
	if q.Method != http.MethodPost || q.KeySource != "github" || q.ContentType != "application/json" {
		t.Errorf("query = %s key %q type %q", q.Method, q.KeySource, q.ContentType)
	}
	var body struct {
		Query     string            `json:"query"`
		Variables map[string]string `json:"variables"`
	}
	_ = json.Unmarshal(q.Body, &body)
	if strings.Contains(body.Query, "acme") || len(body.Variables) != 4 {
		t.Errorf("query %q variables %v, want the two repositories once each, as variables", body.Query, body.Variables)
	}
}

// Repositories are asked about at most perQuery at a time.
func TestRun_ArchivedIsAskedInBatches(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(p, _ int) egress.ThirdPartyResponse {
		if p > 2 {
			return page(150)
		}
		var items []item
		for i := range 75 {
			n := fmt.Sprintf("r%d-%d", p, i)
			items = append(items, public(n, "example.com"))
		}
		return page(150, items...)
	}, archived: map[string]bool{"acme/r2-74": true}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.queries) != 2 {
		t.Errorf("%d GraphQL queries for 150 repositories, want 2", len(f.queries))
	}
	got := codeMentionAttrs(t, obs)
	if a := got[itemURL("r2-74")]; a.Archived == nil || !*a.Archived {
		t.Errorf("r2-74 archived = %v, want true", a.Archived)
	}
	if a := got[itemURL("r1-0")]; a.Archived == nil || *a.Archived {
		t.Errorf("r1-0 archived = %v, want false", a.Archived)
	}
}

// A repository GitHub does not answer for, or whose name is not a repository's, has no archived
// state; no search means no query.
func TestRun_ArchivedUnknown(t *testing.T) {
	t.Parallel()
	f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse {
		return page(2, public("gone", "example.com"), item{"odd", `{"full_name":"acme/odd){x}","private":false}`, "example.com"})
	}, graphql: func(egress.ThirdPartyRequest) egress.ThirdPartyResponse {
		return egress.ThirdPartyResponse{Status: 200, Body: []byte(`{"data":{"r0":null},"errors":[{"type":"NOT_FOUND","path":["r0"]}]}`)}
	}}
	obs, err := runJob(t, f, 500)
	if err != nil {
		t.Fatal(err)
	}
	for u, a := range codeMentionAttrs(t, obs) {
		if a.Archived != nil {
			t.Errorf("%s archived = %v, want unknown", u, *a.Archived)
		}
	}
	var body struct {
		Variables map[string]string `json:"variables"`
	}
	_ = json.Unmarshal(f.queries[0].Body, &body)
	if len(body.Variables) != 2 {
		t.Errorf("variables %v, want only acme/gone", body.Variables)
	}

	empty := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse { return page(0) }}
	if _, err := runJob(t, empty, 500); err != nil || len(empty.queries) != 0 {
		t.Errorf("no matches: err %v, %d queries, want none", err, len(empty.queries))
	}
}

// An unreadable answer fails the job, to be retried; a 401 is a rejected key, as for search.
func TestRun_ArchivedFailures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		resp     egress.ThirdPartyResponse
		rejected bool
	}{
		{"no data", egress.ThirdPartyResponse{Status: 200, Body: []byte(`{"errors":[{"type":"RATE_LIMITED"}]}`)}, false},
		{"500", egress.ThirdPartyResponse{Status: 500, Body: []byte(`{}`)}, false},
		{"401", egress.ThirdPartyResponse{Status: 401, Body: []byte(`{}`)}, true},
	} {
		f := &fakeSearch{page: func(int, int) egress.ThirdPartyResponse { return page(1, public("a", "example.com")) },
			graphql: func(egress.ThirdPartyRequest) egress.ThirdPartyResponse { return c.resp }}
		obs, err := runJob(t, f, 500)
		if err == nil || obs != nil || errors.Is(err, run.ErrKeyRejected) != c.rejected {
			t.Errorf("%s: err %v, %d observations, want a failure (key rejected %v)", c.name, err, len(obs), c.rejected)
		}
	}
}
