package scope_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/scope"
)

func prefixes(s ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// sortedPrefixes orders prefixes by address then length, so parts compare whatever order the
// helper gives them in.
func sortedPrefixes(ps []netip.Prefix) []netip.Prefix {
	out := append([]netip.Prefix{}, ps...)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// SplitNetblock names a netblock's in-scope, excluded and outside parts by prefix subtraction.
// Each exclusion here lies inside an in-scope netblock, so excluded parts are the same whether or
// not an exclusion outside the netblocks counts as excluded.
func TestSplitNetblock(t *testing.T) {
	t.Parallel()
	s := scope.New(scope.Config{
		Netblocks:  prefixes("198.51.100.0/24", "203.0.113.64/26", "2001:db8:1::/48"),
		Exclusions: excl(t, "198.51.100.0/26"),
	})
	cases := []struct {
		name                       string
		netblock                   string
		inScope, excluded, outside []netip.Prefix
	}{
		{
			name:     "wholly in scope",
			netblock: "198.51.100.128/25",
			inScope:  prefixes("198.51.100.128/25"),
		},
		{
			name:     "the in-scope netblock itself, less its exclusion",
			netblock: "198.51.100.0/24",
			inScope:  prefixes("198.51.100.64/26", "198.51.100.128/25"),
			excluded: prefixes("198.51.100.0/26"),
		},
		{
			name:     "wholly excluded",
			netblock: "198.51.100.16/28",
			excluded: prefixes("198.51.100.16/28"),
		},
		{
			name:     "partly in scope, holding an in-scope netblock",
			netblock: "203.0.113.0/24",
			inScope:  prefixes("203.0.113.64/26"),
			outside:  prefixes("203.0.113.0/26", "203.0.113.128/25"),
		},
		{
			name:     "in scope, excluded and outside parts",
			netblock: "198.51.100.0/23",
			inScope:  prefixes("198.51.100.64/26", "198.51.100.128/25"),
			excluded: prefixes("198.51.100.0/26"),
			outside:  prefixes("198.51.101.0/24"),
		},
		{
			name:     "outside scope",
			netblock: "192.0.2.0/24",
			outside:  prefixes("192.0.2.0/24"),
		},
		{
			name:     "a single address in scope",
			netblock: "203.0.113.70/32",
			inScope:  prefixes("203.0.113.70/32"),
		},
		{
			name:     "IPv6, partly in scope",
			netblock: "2001:db8::/47",
			inScope:  prefixes("2001:db8:1::/48"),
			outside:  prefixes("2001:db8::/48"),
		},
		{
			name:     "an unrelated netblock is outside",
			netblock: "10.0.0.0/8",
			outside:  prefixes("10.0.0.0/8"),
		},
	}
	for _, c := range cases {
		got := s.SplitNetblock(netip.MustParsePrefix(c.netblock))
		for _, part := range []struct {
			name      string
			got, want []netip.Prefix
		}{{"in scope", got.InScope, c.inScope}, {"excluded", got.Excluded, c.excluded}, {"outside", got.Outside, c.outside}} {
			if g, w := sortedPrefixes(part.got), sortedPrefixes(part.want); !slices.Equal(g, w) {
				t.Errorf("%s: SplitNetblock(%s) %s parts = %v, want %v", c.name, c.netblock, part.name, g, w)
			}
		}
	}
}

// The parts are not capped: an IPv6 /32 less one address is 96 prefixes, every one named.
func TestSplitNetblock_Uncapped(t *testing.T) {
	t.Parallel()
	s := scope.New(scope.Config{
		Netblocks:  prefixes("2001:db8::/32"),
		Exclusions: excl(t, "2001:db8::1/128"),
	})
	got := s.SplitNetblock(netip.MustParsePrefix("2001:db8::/32"))
	if len(got.InScope) != 96 {
		t.Fatalf("SplitNetblock(2001:db8::/32 less one address) gives %d in-scope parts, want 96", len(got.InScope))
	}
	if !slices.Equal(got.Excluded, prefixes("2001:db8::1/128")) || len(got.Outside) != 0 {
		t.Errorf("excluded parts = %v, outside parts = %v; want only the excluded address", got.Excluded, got.Outside)
	}
	// The in-scope parts cover the rest exactly: none overlaps another or the exclusion, and
	// their sizes add up to the /32 less one address.
	parts := sortedPrefixes(got.InScope)
	for i, p := range parts {
		if p.Overlaps(netip.MustParsePrefix("2001:db8::1/128")) {
			t.Errorf("in-scope part %s holds the excluded address", p)
		}
		if i > 0 && parts[i-1].Overlaps(p) {
			t.Errorf("in-scope parts %s and %s overlap", parts[i-1], p)
		}
	}
	want := map[int]bool{}
	for bits := 33; bits <= 128; bits++ {
		want[bits] = true
	}
	for _, p := range parts {
		if !want[p.Bits()] {
			t.Errorf("in-scope part %s: want exactly one prefix of each length /33 to /128", p)
		}
		delete(want, p.Bits())
	}
}
