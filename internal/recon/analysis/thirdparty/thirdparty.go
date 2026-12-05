// Package thirdparty derives dependency records from scope and inventory without I/O.
package thirdparty

import (
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// CNAME derives SaaS dependencies for in-scope, non-wildcard-only names. Each matched provider
// suffix contributes one record under the most specific input root. Excluded/candidate names
// and CDN/cloud-only chains do not contribute SaaS dependencies, and nor does the root's own
// registrable domain, as with the other mechanisms.
func CNAME(sc *scope.Scope, inv *inventory.Inventory) []store.Obs {
	seen := map[string]bool{}
	var obs []store.Obs
	for _, h := range inv.ProviderHosts(sc) {
		if h.Evidence != "cname" || h.Entry.Class != provider.ClassSaaS {
			continue
		}
		root := sc.RootOf(h.Hostname)
		if root == "" || dnsname.Registrable(h.Entry.Suffix) == dnsname.Registrable(root) {
			continue
		}
		o := kinds.ThirdPartyObs(root, kinds.MechanismCNAME, h.Entry.Suffix, 0)
		if seen[o.Key] {
			continue
		}
		seen[o.Key] = true
		obs = append(obs, o)
	}
	return obs
}
