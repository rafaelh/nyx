package scope

import "net/netip"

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
)

// PortCheck is PortEligible's decision as a PortResult. cnameShared reports CNAME evidence that
// an address is a shared provider's; nil means there is none.
func (s *Scope) PortCheck(a netip.Addr, owner Owner, cnameShared func(netip.Addr) bool) PortResult {
	a = a.Unmap()
	var o Ownership
	asked := false
	ownerOf := func() Ownership { // owner is asked at most once
		if !asked {
			o, asked = owner(a), true
		}
		return o
	}
	if cidr, ex := s.excluded(a); ex && (cidr || !ownerOf().Infrastructure) {
		return PortExcluded
	}
	if s.InScopeIP(a) {
		return PortOK
	}
	if o := ownerOf(); o.Shared || o.Infrastructure || !o.Known {
		switch {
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
