package egress_test

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// RootWithOrigin is the one request that carries an Origin header, and it sends only the made-up
// site or null: a caller that names another origin gets no request with it. Apart from that
// header, the request is the one Root sends.
func TestRootWithOrigin_SendsOnlyTheTwoOrigins(t *testing.T) {
	t.Parallel()
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, &refClock{}, egress.Options{}, srv.port)
	svc := egress.Service{Host: "www.example.com", Scheme: "http", Port: srv.port}
	ctx := context.Background()

	get(t, ctx, eg, egress.Root(svc.Host, svc.Scheme, svc.Port))
	plain := srv.only(t, "Root")
	if vs := plain.header.Values("Origin"); len(vs) != 0 {
		t.Errorf("Root sent Origin %q, want none", vs)
	}

	for _, origin := range []string{"https://origin-check.example", "null"} {
		before := len(srv.requests())
		get(t, ctx, eg, egress.RootWithOrigin(svc, origin))
		reqs := srv.requests()[before:]
		if len(reqs) != 1 || reqs[0].uri != "/" {
			t.Errorf("origin %q: the server received %v, want one request for /", origin, reqs)
			continue
		}
		h := reqs[0].header
		if vs := h.Values("Origin"); !slices.Equal(vs, []string{origin}) {
			t.Errorf("origin %q: the server received Origin %q", origin, vs)
		}
		h.Del("Origin")
		if !maps.EqualFunc(h, plain.header, slices.Equal[[]string]) {
			t.Errorf("origin %q: other headers = %v, want Root's, %v", origin, h, plain.header)
		}
	}

	for _, origin := range []string{"https://www.example.com", "https://origin-check.example.net", "NULL", "*", "", "null\r\nCookie: a=b"} {
		before := len(srv.requests())
		_, _ = eg.Clients(true, nil).HTTP.Get(ctx, egress.RootWithOrigin(svc, origin))
		for _, r := range srv.requests()[before:] {
			if vs := r.header.Values("Origin"); len(vs) != 0 {
				t.Errorf("origin %q is not one of the two, but the server received Origin %q", origin, vs)
			}
		}
	}
}
