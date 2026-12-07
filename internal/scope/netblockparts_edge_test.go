package scope_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/scope"
)

// An IPv4-mapped netblock is split as the IPv4 range it names, as an address check unmaps first.
func TestSplitNetblock_IPv4Mapped(t *testing.T) {
	t.Parallel()
	s := scope.New(scope.Config{
		Netblocks:  prefixes("198.51.100.0/24"),
		Exclusions: excl(t, "198.51.100.0/26"),
	})
	got := s.SplitNetblock(netip.MustParsePrefix("::ffff:198.51.100.0/120"))
	if g, w := sortedPrefixes(got.InScope), prefixes("198.51.100.64/26", "198.51.100.128/25"); !slices.Equal(g, w) {
		t.Errorf("in-scope parts = %v, want %v", g, w)
	}
	if !slices.Equal(got.Excluded, prefixes("198.51.100.0/26")) || len(got.Outside) != 0 {
		t.Errorf("excluded parts = %v, outside parts = %v; want only 198.51.100.0/26 excluded", got.Excluded, got.Outside)
	}
}

// An invalid prefix has no parts rather than one invalid outside part.
func TestSplitNetblock_Invalid(t *testing.T) {
	t.Parallel()
	s := scope.New(scope.Config{Netblocks: prefixes("198.51.100.0/24")})
	got := s.SplitNetblock(netip.Prefix{})
	if len(got.InScope)+len(got.Excluded)+len(got.Outside) != 0 {
		t.Errorf("SplitNetblock(invalid) = %+v, want no parts", got)
	}
}
