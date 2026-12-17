package egress

import (
	"net/netip"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/scope"
)

// Owners is what a Policy asks about who uses an address. *inventory.Inventory has it.
type Owners interface {
	Shared(netip.Addr) bool
	SharedInfrastructure(netip.Addr) bool
	OwnerKnown(netip.Addr, *scope.Scope) bool
	CNAMEShared(netip.Addr) bool
	DedicatedBy(netip.Addr) []string
}

// NewPolicy is the Policy for a scope and its inventory under the settings: the one a run
// installs, and the one a query decides with (passive false, excluded nil). excluded receives
// dial-time exclusion matches for recording.
func NewPolicy(sc *scope.Scope, owners Owners, s config.Settings, passive bool, excluded func(value, reason string)) *Policy {
	var sensitivePaths []string // egress refers to exclusions by index
	for _, e := range s.SensitivePathList() {
		sensitivePaths = append(sensitivePaths, e.Path)
	}
	return &Policy{
		Scope: sc, Passive: passive,
		Ports: s.Ports, SensitivePaths: sensitivePaths,
		Shared:               owners.Shared,
		SharedInfrastructure: owners.SharedInfrastructure,
		OwnerUnknown:         func(a netip.Addr) bool { return !owners.OwnerKnown(a, sc) },
		CNAMEShared:          owners.CNAMEShared,
		DedicatedBy:          owners.DedicatedBy,
		Excluded:             excluded,
	}
}

// Decision is a Policy's answer for one kind of contact, made without dialling and without
// recording anything.
type Decision struct {
	Allowed bool
	// Addrs are the addresses a web request would dial, in order.
	Addrs []netip.Addr
	// Reason is the refusal as egress gives it (Refused.Reason); "" when allowed.
	Reason string
	// Port is a port decision's typed result.
	Port scope.PortResult
}

// WebDecision is the decision for a request to "/" of the scheme, host and port: the addresses
// it would dial, or the refusal. public says which addresses are public; nil means those addrkind
// classifies as public.
func (p *Policy) WebDecision(scheme, host string, port int, public func(netip.Addr) bool) Decision {
	if public == nil {
		public = func(a netip.Addr) bool { return Public(a, nil) }
	}
	if p == nil {
		return Decision{Reason: "no policy"}
	}
	quiet := *p
	quiet.Excluded = nil
	pl, refusal, refused := quiet.planHTTP(Root(host, scheme, port).target(), public)
	if refused {
		return Decision{Reason: refusal.Reason}
	}
	return Decision{Allowed: true, Addrs: pl.addrs}
}

// PortDecision is the decision for port checks of an address on the configured ports. Its Reason
// is what a connection to a configured port is refused with, and Port tells the shared-or-unknown
// refusals apart. A refusal made before the scope is asked (no policy, passive-only or no
// configured ports) leaves Port at its zero value. An allowed decision's Port says whether an
// in-scope alias of a customer-specific endpoint allowed it (scope.PortDedicatedAlias).
func (p *Policy) PortDecision(a netip.Addr) Decision {
	if r, refused := p.targetRefusal(); refused {
		return Decision{Reason: r.Reason}
	}
	if len(p.Ports) == 0 { // egress refuses every port not in the configured list
		return Decision{Reason: "no ports are configured"}
	}
	d := Decision{Port: p.Scope.PortCheck(a, p.owner, p.CNAMEShared)}
	d.Allowed, d.Reason = d.Port.Allowed(), p.Scope.PortRefusal(a, d.Port)
	return d
}
