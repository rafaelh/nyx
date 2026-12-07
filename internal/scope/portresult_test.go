package scope_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/scope"
)

// portWorld is TestPortEligible's scope: an in-scope netblock, an excluded host on an address in
// it and outside it, an excluded CIDR and a wildcard-only name.
func portWorld(t *testing.T) *scope.Scope {
	t.Helper()
	return scope.New(scope.Config{
		Roots:      []string{"example.com"},
		Netblocks:  []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Exclusions: excl(t, "admin.example.com", "192.0.2.0/24"),
		Resolutions: map[string][]netip.Addr{
			"www.example.com":   addrs("203.0.113.5"),
			"wild.example.com":  addrs("203.0.113.20"),
			"admin.example.com": addrs("203.0.113.6", "198.51.100.7"),
			"other.example.org": addrs("203.0.113.40"),
		},
		WildcardOnly: map[string]bool{"wild.example.com": true},
	})
}

var (
	dedicatedOwner = scope.Ownership{Known: true}
	unknownOwner   = scope.Ownership{}
	// hyperscalerOwner is counted as shared only to be safe, as a hyperscaler's address known by
	// its AS is (provider.ClassHyperscaler).
	hyperscalerOwner = scope.Ownership{Known: true, Shared: true}
	// infraOwner is a shared class other than a hyperscaler's, such as a CDN.
	infraOwner = scope.Ownership{Known: true, Shared: true, Infrastructure: true}
)

// PortCheck splits the shared-or-unknown refusal three ways: CNAME evidence of a shared provider
// or a shared class other than a hyperscaler's is shared infrastructure, a hyperscaler's address
// with no CNAME evidence is a cloud address not shown to be dedicated, and no ownership data is
// an unknown owner. Exclusions still come first, and an in-scope netblock still admits any
// address it holds.
func TestPortCheck_SplitsSharedRefusals(t *testing.T) {
	t.Parallel()
	s := portWorld(t)
	cases := []struct {
		name  string
		addr  string
		owner scope.Ownership
		cname bool
		want  scope.PortResult
	}{
		{"in-scope netblock address", "198.51.100.1", dedicatedOwner, false, scope.PortOK},
		{"in-scope netblock address of a hyperscaler", "198.51.100.1", hyperscalerOwner, false, scope.PortOK},
		{"in-scope netblock address with CNAME evidence", "198.51.100.1", infraOwner, true, scope.PortOK},
		{"dedicated address of an in-scope name", "203.0.113.5", dedicatedOwner, false, scope.PortOK},
		{"CNAME evidence of a shared provider", "203.0.113.5", infraOwner, true, scope.PortSharedInfrastructure},
		{"shared class other than a hyperscaler's", "203.0.113.5", infraOwner, false, scope.PortSharedInfrastructure},
		// An App Service frontend on an Azure address: the AS says hyperscaler, the CNAME says shared.
		{"hyperscaler with CNAME evidence", "203.0.113.5", hyperscalerOwner, true, scope.PortSharedInfrastructure},
		{"hyperscaler with no CNAME evidence", "203.0.113.5", hyperscalerOwner, false, scope.PortCloudNotDedicated},
		{"owner unknown", "203.0.113.5", unknownOwner, false, scope.PortUnknownOwner},
		{"unknown owner of an unrelated address", "8.8.4.4", unknownOwner, false, scope.PortUnknownOwner},
		{"hyperscaler address no name uses", "8.8.4.4", hyperscalerOwner, false, scope.PortCloudNotDedicated},
		{"address of an excluded host", "203.0.113.6", dedicatedOwner, false, scope.PortExcluded},
		{"address of an excluded host, hyperscaler with CNAME evidence", "203.0.113.6", hyperscalerOwner, true, scope.PortExcluded},
		{"in-scope address of an excluded host, not infrastructure", "198.51.100.7", dedicatedOwner, false, scope.PortExcluded},
		{"in-scope address of an excluded host that is infrastructure", "198.51.100.7", infraOwner, false, scope.PortOK},
		{"excluded CIDR", "192.0.2.9", infraOwner, true, scope.PortExcluded},
		{"wildcard-only name's address", "203.0.113.20", dedicatedOwner, false, scope.PortOutsideScope},
		{"candidate name's address", "203.0.113.40", dedicatedOwner, false, scope.PortOutsideScope},
		{"unrelated dedicated address", "8.8.8.8", dedicatedOwner, false, scope.PortOutsideScope},
		{"IPv4-mapped form of an in-scope name's address", "::ffff:203.0.113.5", dedicatedOwner, false, scope.PortOK},
	}
	for _, c := range cases {
		owner := func(netip.Addr) scope.Ownership { return c.owner }
		cname := func(netip.Addr) bool { return c.cname }
		if got := s.PortCheck(netip.MustParseAddr(c.addr), owner, cname); got != c.want {
			t.Errorf("%s: PortCheck(%s) = %d, want %d", c.name, c.addr, got, c.want)
		}
	}
}

// PortEligible keeps its strings and its verdict: it is PortCheck with no CNAME evidence, and all
// three shared-or-unknown results give the one string they gave before.
func TestPortCheck_PortEligibleUnchanged(t *testing.T) {
	t.Parallel()
	s := portWorld(t)
	const sharedWhy = " is shared provider infrastructure or its owner is unknown"
	cases := []struct {
		addr  string
		owner scope.Ownership
		want  scope.PortResult
		why   string // "" for an exclusion, whose reason names the exclusion
	}{
		{"198.51.100.1", dedicatedOwner, scope.PortOK, ""},
		{"203.0.113.5", infraOwner, scope.PortSharedInfrastructure, "address 203.0.113.5" + sharedWhy},
		{"203.0.113.5", hyperscalerOwner, scope.PortCloudNotDedicated, "address 203.0.113.5" + sharedWhy},
		{"203.0.113.5", unknownOwner, scope.PortUnknownOwner, "address 203.0.113.5" + sharedWhy},
		{"8.8.8.8", dedicatedOwner, scope.PortOutsideScope, "address 8.8.8.8 is not in scope"},
		{"203.0.113.6", dedicatedOwner, scope.PortExcluded, ""},
		{"192.0.2.9", dedicatedOwner, scope.PortExcluded, ""},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		owner := func(netip.Addr) scope.Ownership { return c.owner }
		got := s.PortCheck(a, owner, nil)
		if got != c.want {
			t.Errorf("PortCheck(%s, %+v, no CNAME evidence) = %d, want %d", c.addr, c.owner, got, c.want)
		}
		ok, why, excluded := s.PortEligible(a, owner)
		if ok != (got == scope.PortOK) || excluded != (got == scope.PortExcluded) {
			t.Errorf("%s: PortEligible = %v, excluded %v; PortCheck = %d", c.addr, ok, excluded, got)
		}
		if c.why != "" && why != c.why {
			t.Errorf("%s: PortEligible's reason = %q, want %q unchanged", c.addr, why, c.why)
		}
		if got == scope.PortExcluded && why == "" {
			t.Errorf("%s: an exclusion needs its reason", c.addr)
		}
	}
}
