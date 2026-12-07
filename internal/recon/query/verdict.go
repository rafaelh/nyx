package query

import (
	"github.com/rafaelh/nyx/internal/recon/contact"
)

// Verdict is the contact verdict of one hostname, address or URL as the JSON output gives it.
type Verdict struct {
	// DNS is whether nyx resolves a hostname through the configured resolvers; null for an
	// address or URL.
	DNS *bool `json:"dns"`
	// HTTP is the decision for HTTP requests.
	HTTP Decision `json:"http"`
	// Ports holds a port-check decision for each address.
	Ports []PortDecision `json:"ports"`
	// ThirdParty names the service when nyx contacts the item only as a third party, apart from
	// contact with the target; null otherwise.
	ThirdParty *string `json:"third_party"`
}

// Decision is the verdict for one kind of contact.
type Decision struct {
	Allowed bool `json:"allowed"`
	// Rule is the stable code of the rule that refuses it; null when allowed.
	Rule *string `json:"rule"`
	// Reason is the refusal as the egress policy words it; null when allowed.
	Reason *string `json:"reason"`
	// Setting is true when a run setting refuses it, not a scope rule.
	Setting bool `json:"setting,omitempty"`
	// Addresses are those an allowed HTTP request would dial.
	Addresses []string `json:"addresses"`
	// Note qualifies an allowed decision.
	Note string `json:"note,omitempty"`
}

// PortDecision is the port-check decision for one address.
type PortDecision struct {
	Address string `json:"address"`
	Decision
}

// NewVerdict converts a contact verdict to its output form.
func NewVerdict(v contact.Verdict) Verdict {
	out := Verdict{DNS: v.DNS, HTTP: newDecision(v.HTTP), Ports: []PortDecision{}, ThirdParty: textOrNil(v.ThirdParty)}
	for _, p := range v.Ports {
		out.Ports = append(out.Ports, PortDecision{Address: p.Addr.String(), Decision: newDecision(p.Decision)})
	}
	return out
}

func newDecision(d contact.Decision) Decision {
	out := Decision{Allowed: d.Allowed, Setting: d.Setting, Addresses: []string{}, Note: d.Note}
	if !d.Allowed {
		rule := string(d.Rule)
		out.Rule = &rule
		out.Reason = textOrNil(d.Reason)
	}
	for _, a := range d.Addrs {
		out.Addresses = append(out.Addresses, a.String())
	}
	return out
}

// AllowsContact reports whether the verdict allows at least one HTTP request or port check.
func (v Verdict) AllowsContact() bool {
	if v.HTTP.Allowed {
		return true
	}
	for _, p := range v.Ports {
		if p.Allowed {
			return true
		}
	}
	return false
}
