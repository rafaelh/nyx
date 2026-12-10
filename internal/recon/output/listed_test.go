package output_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// Listed accepts exactly the hostnames and netblocks the files list as that kind: a wildcard-only
// name goes to wildcard-excluded.txt rather than subdomains.txt, and only a netblock an ASN input
// brought in has a netblock row in scope.csv.
func TestListed_MatchesTheFiles(t *testing.T) {
	t.Parallel()
	asnBlock, inputBlock := "198.51.100.0/24", "203.0.113.0/24"
	sc := scope.New(scope.Config{Roots: []string{"example.com"}, WildcardOnly: map[string]bool{"w.example.com": true},
		Netblocks: []netip.Prefix{netip.MustParsePrefix(asnBlock), netip.MustParsePrefix(inputBlock)}})
	inv := inventory.New(inventory.Data{
		Hosts:       []inventory.Host{{Name: "w.example.com"}},
		Resolutions: []inventory.Resolution{{Name: "w.example.com", Type: "A", Value: "192.0.2.1"}},
		Wildcards:   []inventory.Wildcard{{Zone: "example.com", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}},
	}, provider.Default())
	recs := map[string][]store.Record{
		"hostname": {srec("hostname", "w.example.com", true), srec("hostname", "www.example.com", true)},
		"netblock": {srec("netblock", asnBlock, true), srec("netblock", inputBlock, true)},
	}
	s := output.Snapshot{Today: "2026-11-01", Records: recs, Scope: sc, Inv: inv, Vis: kinds.NewVisibility(sc, inv),
		ASNNetblocks: map[string]string{asnBlock: "AS64500"}}

	listed := func(kind kinds.Named) []string {
		var keys []string
		accept := s.Listed(kind)
		for _, r := range recs[kind.Name()] {
			if accept(r) {
				keys = append(keys, r.Key)
			}
		}
		return keys
	}
	cells := func(name string, col int, first string) []string {
		var out []string
		for _, r := range file(t, name).Rows(s) {
			if first == "" || r.Cells[0] == first {
				out = append(out, r.Cells[col])
			}
		}
		return out
	}

	if got, want := listed(kinds.Hostname), cells("subdomains.txt", 0, ""); !slices.Equal(got, want) || !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("listed hostnames %v, subdomains.txt %v", got, want)
	}
	if got := cells("wildcard-excluded.txt", 0, ""); !slices.Equal(got, []string{"w.example.com"}) {
		t.Errorf("wildcard-excluded.txt = %v", got)
	}
	if got, want := listed(kinds.Netblock), cells("scope.csv", 1, "netblock"); !slices.Equal(got, want) || !slices.Equal(got, []string{asnBlock}) {
		t.Errorf("listed netblocks %v, scope.csv netblocks %v", got, want)
	}
}
