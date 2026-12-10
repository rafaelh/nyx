package scope_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/scope"
)

// An invalid prefix has no parts rather than one invalid outside part.
func TestSplitNetblock_Invalid(t *testing.T) {
	t.Parallel()
	s := scope.New(scope.Config{Netblocks: prefixes("198.51.100.0/24")})
	got := s.SplitNetblock(netip.Prefix{})
	if len(got.InScope)+len(got.Excluded)+len(got.Outside) != 0 {
		t.Errorf("SplitNetblock(invalid) = %+v, want no parts", got)
	}
}
