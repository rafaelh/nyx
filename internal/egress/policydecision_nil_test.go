package egress_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/scope"
)

// A nil Policy refuses like an uninstalled one, in the decision methods as in egress.
func TestPolicyDecisions_NoPolicy(t *testing.T) {
	t.Parallel()
	var p *egress.Policy
	if d := p.WebDecision("http", "www.example.com", 80, nil); d.Allowed || d.Reason != "no policy" {
		t.Errorf("WebDecision with no policy = %+v, want refused as no policy", d)
	}
	if d := p.PortDecision(netip.MustParseAddr("203.0.113.10")); d.Allowed || d.Reason != "no policy" {
		t.Errorf("PortDecision with no policy = %+v, want refused as no policy", d)
	}
}

// A nil Policy holds no shared infrastructure, as its decision methods treat it as no policy.
func TestPolicyIsSharedInfra_NilPolicy(t *testing.T) {
	t.Parallel()
	var p *egress.Policy
	if p.IsSharedInfra(netip.MustParseAddr("203.0.113.10")) {
		t.Error("nil Policy reports shared infrastructure")
	}
}

// A refusal made before the scope is asked leaves Port at its zero value, so a consumer cannot
// read a scope rule into a passive-only refusal.
func TestPortDecision_PassiveLeavesPortUnset(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	p := egress.NewPolicy(m.sc, m.inv, m.settings, true, nil)
	excluded := netip.MustParseAddr("198.51.100.130")
	if d := p.PortDecision(excluded); d.Allowed || d.Reason != "passive-only" || d.Port != scope.PortOK {
		t.Errorf("passive PortDecision(%s) = %+v, want refused as passive-only with no port result", excluded, d)
	}
}

// With no configured ports egress refuses every port, so no address may be port-checked.
func TestPortDecision_NoConfiguredPorts(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	s := m.settings
	s.Ports = nil
	p := egress.NewPolicy(m.sc, m.inv, s, false, nil)
	addr := netip.MustParseAddr("203.0.113.10")
	if d := p.PortDecision(addr); d.Allowed || d.Reason == "" || d.Port != scope.PortOK {
		t.Errorf("PortDecision(%s) with no ports = %+v, want refused before the scope is asked", addr, d)
	}
}
