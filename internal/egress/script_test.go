package egress_test

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

func scriptURL(host string, port int, path string) string {
	return "http://" + host + ":" + strconv.Itoa(port) + path
}

// URL and Script send a plain GET of the URL's own request URI; a URL that is not absolute,
// cannot be parsed or carries userinfo is refused before anything is sent.
func TestURL_RequestsTheURLItNames(t *testing.T) {
	t.Parallel()
	var methods, uris []string
	f := newHTTPFixture(t, egress.Options{}, func(w http.ResponseWriter, r *http.Request) {
		methods, uris = append(methods, r.Method), append(uris, r.URL.RequestURI())
		_, _ = w.Write([]byte("var a=1"))
	})
	u := scriptURL("www.example.com", f.port, "/static/app.js?v=3")
	for name, req := range map[string]egress.Request{"URL": egress.URL(u), "Script": egress.Script(u)} {
		methods, uris = nil, nil
		res, err := f.client().Get(context.Background(), req)
		if r, ok := res.(egress.Response); err != nil || !ok || r.Status != 200 || string(r.Body) != "var a=1" || r.URL() != u {
			t.Fatalf("%s: %#v %v", name, res, err)
		}
		if len(uris) != 1 || uris[0] != "/static/app.js?v=3" || methods[0] != "GET" {
			t.Errorf("%s: request = %v %v, want one GET of /static/app.js?v=3", name, methods, uris)
		}
	}

	// The refusal names why: a URL with userinfo or that cannot be parsed is not a scheme problem.
	for name, tc := range map[string]struct{ url, reason string }{
		"an unparsable URL": {"http://www.example.com:" + strconv.Itoa(f.port) + "/%zz", "invalid URL"},
		"a relative URL":    {"app.js", `scheme ""`},
		"userinfo":          {"http://user@www.example.com:" + strconv.Itoa(f.port) + "/app.js", "userinfo"},
		"another scheme":    {"ftp://www.example.com:" + strconv.Itoa(f.port) + "/app.js", `scheme "ftp"`},
	} {
		u := tc.url
		for kind, req := range map[string]egress.Request{"URL": egress.URL(u), "Script": egress.Script(u)} {
			before := f.hits.Load()
			res, err := f.client().Get(context.Background(), req)
			if r, ok := res.(egress.Refused); err != nil || !ok || !strings.Contains(r.Reason, tc.reason) {
				t.Errorf("%s %s: %#v %v, want Refused naming %q", kind, name, res, err, tc.reason)
			}
			if f.hits.Load() != before {
				t.Errorf("%s %s: a refused request reached the server", kind, name)
			}
		}
	}
}

// Host scope, exclusion and passive mode apply to a script as to any target request.
func TestScript_StillSubjectToHostPolicy(t *testing.T) {
	t.Parallel()
	f := newHTTPFixture(t, egress.Options{}, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) })
	res := map[string][]netip.Addr{
		"www.example.com":  {addr("127.0.0.1")},
		"cand.example.org": {addr("127.0.0.1")},
		"bad.example.com":  {addr("127.0.0.2")}, // its own address: an excluded name excludes the addresses it resolves to
	}
	build := func(passive bool) *egress.Policy {
		return &egress.Policy{
			Scope: fixture.Scope(t, "example.com").Exclude("bad.example.com").Resolutions(res).Build(),

			Passive: passive,
			Ports:   []int{f.port},
		}
	}
	for name, tc := range map[string]struct {
		host    string
		passive bool
		refused bool
	}{
		"in scope":       {"www.example.com", false, false},
		"candidate host": {"cand.example.org", false, true},
		"excluded host":  {"bad.example.com", false, true},
		"passive run":    {"www.example.com", true, true},
	} {
		f.eg.SetPolicy(build(tc.passive))
		before := f.hits.Load()
		r, err := f.client().Get(context.Background(), egress.Script(scriptURL(tc.host, f.port, "/a.js")))
		if err != nil || isRefused(r) != tc.refused {
			t.Errorf("%s: %#v %v, want refused=%v", name, r, err, tc.refused)
		}
		if tc.refused && f.hits.Load() != before {
			t.Errorf("%s: reached the server", name)
		}
	}
}

// Scripts have a separate 4 MiB cap without changing ordinary target-body limits.
func TestScript_BodyCapAndTruncated(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	size := 0
	f := newHTTPFixture(t, egress.Options{}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", size)))
	})
	u := scriptURL("www.example.com", f.port, "/bundle.js")
	get := func(req egress.Request) egress.Response {
		t.Helper()
		res, err := f.client().Get(context.Background(), req)
		r, ok := res.(egress.Response)
		if err != nil || !ok {
			t.Fatalf("%#v %v", res, err)
		}
		return r
	}

	if egress.MaxScriptBody != 4*mib {
		t.Errorf("MaxScriptBody = %d, want 4 MiB", egress.MaxScriptBody)
	}
	for name, tc := range map[string]struct {
		size      int
		wantLen   int
		truncated bool
	}{
		"just under the cap": {4*mib - 1, 4*mib - 1, false},
		"exactly the cap":    {4 * mib, 4 * mib, false},
		"one byte over":      {4*mib + 1, 4 * mib, true},
		"far over":           {6 * mib, 4 * mib, true},
	} {
		size = tc.size
		r := get(egress.Script(u))
		if len(r.Body) != tc.wantLen || r.Truncated != tc.truncated {
			t.Errorf("%s: len=%d truncated=%v, want len=%d truncated=%v", name, len(r.Body), r.Truncated, tc.wantLen, tc.truncated)
		}
	}

	size = 2 * mib
	if r := get(egress.Root("www.example.com", "http", f.port)); len(r.Body) != mib || !r.Truncated {
		t.Errorf("an ordinary request: len=%d truncated=%v, want the 1 MiB cap and Truncated", len(r.Body), r.Truncated)
	}
	size = mib
	if r := get(egress.Root("www.example.com", "http", f.port)); len(r.Body) != mib || r.Truncated {
		t.Errorf("an ordinary body of exactly 1 MiB: len=%d truncated=%v", len(r.Body), r.Truncated)
	}
}

// A redirect from a script is requested with egress.Redirect, keeps the script cap,
// and is still checked against the host policy.
func TestScript_RedirectKeepsTheCap(t *testing.T) {
	t.Parallel()
	f := newHTTPFixture(t, egress.Options{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old.js" {
			http.Redirect(w, r, "/new.js", http.StatusMovedPermanently)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("a", 2<<20)))
	})
	u := scriptURL("www.example.com", f.port, "/old.js")
	res, _ := f.client().Get(context.Background(), egress.Script(u))
	r, ok := res.(egress.Response)
	if !ok {
		t.Fatalf("script: %#v", res)
	}
	req, err := egress.Redirect(r)
	if err != nil {
		t.Fatal(err)
	}
	res, _ = f.client().Get(context.Background(), req)
	if r2, ok := res.(egress.Response); !ok || len(r2.Body) != 2<<20 || r2.Truncated {
		t.Errorf("redirect target of a script: %d bytes, truncated=%v; want the whole 2 MiB", len(r2.Body), r2.Truncated)
	}
}
