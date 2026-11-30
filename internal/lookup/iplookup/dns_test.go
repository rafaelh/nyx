package iplookup

import "testing"

// With Config.ConfiguredResolvers set (dns.resolvers), a non-public address only the resolvers
// gave is not contacted, and the reason names the configured resolvers; without it the reason is
// unchanged. An address the local resolver gave is contacted either way.
func TestActive_NotContactedNamesTheConfiguredResolvers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		configured bool
		found      Found
		want       string // "" when the address is contacted
	}{
		{"configured resolvers", true, FoundPublicDNS, "non-public address from the configured resolvers"},
		{"public resolvers", false, FoundPublicDNS, "non-public address from public DNS"},
		{"the local resolver, with configured resolvers", true, FoundLocalDNS, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, true, "all")
			w.cfg.ConfiguredResolvers = c.configured
			srv := listenTCP(t, "x")
			w.probeOptions(t, "10.0.0.1", map[int]string{22: srv.addr})
			res := Lookup(w.ctx(), w.cfg, Resolved{Addresses: []Address{{Addr: addr("10.0.0.1"), Hostnames: []string{}, Found: c.found}}})
			r := only(t, res).Record
			if c.want == "" && r.NotContacted != nil || c.want != "" && deref(r.NotContacted) != c.want {
				t.Errorf("not contacted = %q, want %q", deref(r.NotContacted), c.want)
			}
			wantConns := int32(1)
			if c.want != "" {
				wantConns = 0
			}
			if n := srv.conns.Load(); n != wantConns {
				t.Errorf("conns %d, want %d", n, wantConns)
			}
			if len(w.dns.queries()) != 0 || w.http.total() != 0 {
				t.Error("a non-public address reached a third party or a resolver")
			}
		})
	}
}
