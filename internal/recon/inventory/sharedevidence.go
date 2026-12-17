package inventory

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
)

// CNAMEShared reports whether a name resolving to the address leads, through its CNAME chain, to
// a listed provider: evidence that the address is a shared provider's (a CDN, load balancer or
// App Service frontend) even where its AS says only that it is a hyperscaler's. It changes no
// other answer.
func (i *Inventory) CNAMEShared(a netip.Addr) bool {
	_, ok := i.cnameShared[a]
	return ok
}

// DedicatedAlias is a name whose CNAME chain first reaches a listed provider at a
// customer-specific endpoint (provider.Entry.DedicatedTo), such as an RDS database, a load
// balancer or a Global Accelerator: evidence that the addresses it resolves to serve only
// whoever owns the name.
type DedicatedAlias struct {
	Name   string
	Target string // the endpoint, the chain target the entry matched
	Entry  provider.Entry
}

// indexDedicated finds the aliases of customer-specific endpoints by the addresses they resolve
// to. A wildcard-only name is not evidence. An address that any name leads to another listed
// provider, such as a CDN in front of it, has none.
func (i *Inventory) indexDedicated() {
	i.dedicated = map[netip.Addr][]DedicatedAlias{}
	shared := map[netip.Addr]bool{}
	for _, name := range slices.Sorted(maps.Keys(i.addr)) {
		target, e, ok := i.chainProvider(name)
		if !ok {
			continue
		}
		for _, a := range i.addr[name] {
			switch {
			case !e.DedicatedTo(target):
				shared[a] = true
			case !i.wo[name]:
				i.dedicated[a] = append(i.dedicated[a], DedicatedAlias{Name: name, Target: target, Entry: e})
			}
		}
	}
	for a := range shared {
		delete(i.dedicated, a)
	}
}

// DedicatedAliases returns, in name order, the aliases of customer-specific endpoints that
// resolve to the address, when nothing else says it is shared: its own range or AS must name
// the endpoint's provider alone and must not make it a CDN, WAF or SaaS platform's, so an address
// whose owner is unknown has none. The caller decides which names are in scope. Treat the slice
// as read-only.
func (i *Inventory) DedicatedAliases(a netip.Addr) []DedicatedAlias {
	as := i.dedicated[a]
	if len(as) == 0 {
		return nil
	}
	// The address's own evidence, without the CNAME evidence result adds.
	r := i.db.Classify(a, i.d.Owners[a], i.d.Ranges)
	if !r.Known || r.Fronts() || r.Class == provider.ClassSaaS || strings.Contains(r.Provider, ";") {
		return nil
	}
	for _, d := range as {
		if d.Entry.Provider != r.Provider {
			return nil
		}
	}
	return as
}

// DedicatedBy is the names of DedicatedAliases (scope.Ownership.DedicatedBy).
func (i *Inventory) DedicatedBy(a netip.Addr) []string {
	var names []string
	for _, d := range i.DedicatedAliases(a) {
		names = append(names, d.Name)
	}
	return names
}
