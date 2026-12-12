package recon_test

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// refsHeader is the request-ID header the tests name, in the case the flag variant uses.
const refsHeader = "X-Nyx-Request"

// With a request-ID header named, every HTTP request to the target, each redirect hop and each
// address tried, carries a value of its own, and its reference records that value; requests to
// the source, the resolver and the port checks never carry it.
func TestReferences_RequestIDHeader(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name  string
		set   func(*refsWorld) []string // configures the world and returns extra arguments
		named string
	}{
		{"setting", func(w *refsWorld) []string { w.h.Set("http.request_id_header", refsHeader); return nil }, refsHeader},
		{"flag", func(*refsWorld) []string { return []string{"--request-id-header", strings.ToLower(refsHeader)} }, strings.ToLower(refsHeader)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newRefsWorld(t)
			w.mustRun(c.set(w)...)
			refs := refsAll(t, refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current")))
			ids := refsRequestIDs(t, refs)
			refsCheckHeard(t, w, c.named, ids)
			for _, req := range w.source.requests() {
				if v := req.Header.Values(c.named); len(v) != 0 {
					t.Errorf("the source heard the header: %q", v)
				}
			}
			if got := strings.ToLower(w.open.received()); strings.Contains(got, strings.ToLower(refsHeader)) {
				t.Errorf("the port check sent the header: %q", got)
			}
		})
	}
}

// refsRequestIDs checks that each of the four target requests (two hops, two addresses that
// refused) is referenced with a request ID of its own, and that no other reference has one. It
// returns the references by request ID.
func refsRequestIDs(t *testing.T, refs []refsRef) map[string]refsRef {
	t.Helper()
	ids := map[string]refsRef{}
	web := refsOfType(refs, "http")
	if len(web) != 4 {
		t.Errorf("%d http references, want the redirect's two hops and down.a.com's two addresses: %v", len(web), web)
	}
	for _, r := range web {
		id := r.str("request_id")
		switch {
		case id == "":
			t.Errorf("http reference %s records no request ID", r)
		case ids[id] != nil:
			t.Errorf("http references %s and %s record the same request ID", ids[id], r)
		}
		ids[id] = r
	}
	for _, r := range refs {
		if r.str("type") != "http" && r.has("request_id") {
			t.Errorf("a %s reference records a request ID: %s", r.str("type"), r)
		}
	}
	return ids
}

// refsCheckHeard checks that each request the target heard carried the header named, with the
// value of one reference, and that each reference to a request that was sent has a value the
// target heard.
func refsCheckHeard(t *testing.T, w *refsWorld, named string, ids map[string]refsRef) {
	t.Helper()
	heard := map[string]bool{}
	for _, req := range append(w.web.requests(), w.secure.requests()...) {
		v := req.Header.Get(named)
		switch {
		case v == "":
			t.Errorf("the target heard %s without the header", req.URI)
		case heard[v]:
			t.Errorf("the target heard the value %q twice", v)
		case ids[v] == nil:
			t.Errorf("the target heard %s with %q, which no reference records", req.URI, v)
		}
		heard[v] = true
	}
	for id, r := range ids {
		if !r.has("outcome") && !heard[id] {
			t.Errorf("reference %s records a value the target never heard", r)
		}
	}
	if len(heard) != 2 {
		t.Errorf("the target heard %d request IDs, want one for each hop", len(heard))
	}
}

// Without the setting, target requests carry no extra header and references record no ID.
func TestReferences_RequestIDHeaderUnset(t *testing.T) { // mutation target
	t.Parallel()
	names := func(w *refsWorld) map[string]bool {
		out := map[string]bool{}
		for _, req := range append(w.web.requests(), w.secure.requests()...) {
			for k := range req.Header {
				out[http.CanonicalHeaderKey(k)] = true
			}
		}
		if len(out) == 0 {
			t.Fatal("precondition: the target heard no request")
		}
		return out
	}
	unset := newRefsWorld(t)
	unset.mustRun()
	for _, r := range refsAll(t, refsFindings(t, refsExport(t, unset.h, "--kind", "finding", "--current"))) {
		if r.has("request_id") {
			t.Errorf("reference %s records a request ID with no header set", r)
		}
	}
	without := names(unset)
	if without[refsHeader] {
		t.Errorf("the target heard %s with no header set", refsHeader)
	}

	set := newRefsWorld(t)
	set.h.Set("http.request_id_header", refsHeader)
	set.mustRun()
	with := names(set)
	want := maps.Clone(without)
	want[refsHeader] = true
	if !maps.Equal(with, want) {
		t.Errorf("target headers with the setting are %v, want those without it %v and %s", slices.Sorted(maps.Keys(with)),
			slices.Sorted(maps.Keys(without)), refsHeader)
	}
}

// A name that is not a field name, a header nyx sets itself, a header with a meaning of its own,
// or a Proxy- header is refused, in any case, before anything is sent; another name is accepted.
func TestReferences_RequestIDHeaderRefused(t *testing.T) { // mutation target
	t.Parallel()
	refused := []string{
		"User-AGENT", "ACCEPT", "accept-Language",
		"hOST", "CONNECTION", "content-length", "Transfer-encoding", "Te", "upgrade", "COOKIE", "authorization",
		"proxy-foo", "Proxy-Authorization",
		"X Request", "X-Req:", "X-Réq", "(x)",
	}
	for _, name := range refused {
		t.Run("setting "+name, func(t *testing.T) {
			t.Parallel()
			w := newRefsWorld(t)
			w.h.Set("http.request_id_header", name)
			refsCheckRefused(t, w, "http.request_id_header")
		})
	}
	for _, name := range []string{"user-agent", "Proxy-Foo", "X Request"} {
		t.Run("flag "+name, func(t *testing.T) {
			t.Parallel()
			w := newRefsWorld(t)
			refsCheckRefused(t, w, "request", "--request-id-header", name)
		})
	}
	for _, name := range []string{"X-Request-ID", "x-nyx_req.1~"} {
		t.Run("accepted "+name, func(t *testing.T) {
			t.Parallel()
			w := newRefsWorld(t)
			w.h.Set("http.request_id_header", name)
			w.mustRun()
			if v := w.web.requests(); len(v) == 0 || v[0].Header.Get(name) == "" {
				t.Errorf("the target did not hear %s", name)
			}
		})
	}
}

// refsCheckRefused checks that a run with extra arguments is refused as invalid input naming
// setting, and that no fake heard anything.
func refsCheckRefused(t *testing.T, w *refsWorld, setting string, extra ...string) {
	t.Helper()
	f := w.h.Failed(w.h.Recon(w.args(extra...)...), 2, true)
	if f.Code != "INVALID_INPUT" {
		t.Errorf("error code %s, want INVALID_INPUT: %s", f.Code, f.Message)
	}
	msg := strings.ReplaceAll(f.Message, "-", "_")
	if !strings.Contains(msg, strings.ReplaceAll(setting, "-", "_")) || !strings.Contains(msg, "request_id_header") {
		t.Errorf("the error %q does not name the request-ID header setting", f.Message)
	}
	heard := len(w.web.requests()) + len(w.secure.requests()) + len(w.source.requests()) + w.open.conns() + w.dns.Total() + int(w.h.Network())
	if heard != 0 {
		t.Errorf("the refused run made %d requests", heard)
	}
}
