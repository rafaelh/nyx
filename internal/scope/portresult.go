package scope

import (
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// PortResult is PortEligible's decision with its refusals told apart: the old "shared provider
// infrastructure or its owner is unknown" refusal is split into shared infrastructure, a cloud
// address not shown to be dedicated, and an unknown owner. PortEligible's strings are built from
// it.
type PortResult uint8

const (
	// PortOK means the address may be port-checked.
	PortOK PortResult = iota
	// PortExcluded means an exclusion applies.
	PortExcluded
	// PortSharedInfrastructure means CNAME evidence of a shared provider, or a shared class
	// other than a hyperscaler's.
	PortSharedInfrastructure
	// PortCloudNotDedicated means a hyperscaler's address with no CNAME evidence: shared only to
	// be safe, since nothing shows it is the organisation's own machine.
	PortCloudNotDedicated
	// PortUnknownOwner means no ownership data covers the address.
	PortUnknownOwner
	// PortOutsideScope means none of the above, and the address is not in scope.
	PortOutsideScope
	// PortDedicatedAlias means the address may be port-checked because an in-scope name is an
	// alias of a customer-specific endpoint that resolves to it (Ownership.DedicatedBy), though
	// its owner alone would count it shared or unknown.
	PortDedicatedAlias
)

// Allowed reports whether the result lets the address be port-checked.
func (r PortResult) Allowed() bool { return r == PortOK || r == PortDedicatedAlias }

// PortCheck is PortEligible's decision as a PortResult. cnameShared reports CNAME evidence that
// an address is a shared provider's; nil means there is none.
func (s *Scope) PortCheck(a netip.Addr, owner Owner, cnameShared func(netip.Addr) bool) PortResult {
	var o Ownership
	asked := false
	ownerOf := func() Ownership { // owner is asked at most once
		if !asked {
			o, asked = owner(a), true
		}
		return o
	}
	// An exclusion by name is lifted for shared infrastructure, but not for an address shown to
	// be dedicated: that one may be the excluded host's own.
	if cidr, ex := s.excluded(a); ex && (cidr || !ownerOf().Infrastructure || s.dedicatedTo(a, ownerOf())) {
		return PortExcluded
	}
	if s.InScopeIP(a) {
		return PortOK
	}
	if o := ownerOf(); o.Shared || o.Infrastructure || !o.Known {
		switch {
		case s.dedicatedTo(a, o):
			return PortDedicatedAlias
		case o.Infrastructure || (cnameShared != nil && cnameShared(a)):
			return PortSharedInfrastructure
		case !o.Known:
			return PortUnknownOwner
		default:
			return PortCloudNotDedicated
		}
	}
	if s.hostAddrs[a] {
		return PortOK
	}
	return PortOutsideScope
}

// dedicatedTo reports whether a name in o.DedicatedBy that is in scope by name resolves to a.
func (s *Scope) dedicatedTo(a netip.Addr, o Ownership) bool {
	return s.hostAddrs[a] && slices.ContainsFunc(o.DedicatedBy, func(n string) bool {
		return s.NameInScope(n) && slices.Contains(s.resolved[dnsname.Normalise(n)], a)
	})
}
