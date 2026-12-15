package findings

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// publicDatabases: an in-scope name whose CNAME chain passes through a managed database endpoint
// (provider.ClassDatabase) and that resolves to a public address. The provider gives such an
// endpoint a public address only when the database accepts connections from the internet, so the
// DNS answers are the evidence. It needs no query of its own, so it is derived under --passive
// too. One finding per name, from the first database endpoint along its chain.
func (d *calc) publicDatabases() []Finding {
	public := d.in.Public
	if public == nil {
		public = func(a netip.Addr) bool { return addrkind.Of(a) == addrkind.Public }
	}
	addrs := d.in.Inv.Addrs()
	done := map[string]bool{}
	var out []Finding
	for _, ph := range d.in.Inv.ProviderHosts(d.in.Scope) {
		if ph.Evidence != "cname" || ph.Entry.Class != provider.ClassDatabase || done[ph.Hostname] {
			continue
		}
		var pub []netip.Addr
		for _, a := range addrs[ph.Hostname] {
			if public(a) {
				pub = append(pub, a)
			}
		}
		if len(pub) == 0 {
			continue
		}
		done[ph.Hostname] = true
		slices.SortFunc(pub, netip.Addr.Compare)
		pub = slices.Compact(pub)
		var refs []kinds.Ref
		for _, r := range d.in.Inv.ChainTo(ph.Hostname, ph.CNAME) {
			refs = append(refs, resolutionRef(r))
		}
		list := make([]string, len(pub))
		for i, a := range pub {
			list[i] = a.String()
			for _, r := range d.in.Inv.AnswersFor(a) {
				if r.Name == ph.Hostname {
					refs = append(refs, resolutionRef(r))
				}
			}
		}
		noun := "the public address"
		if len(list) > 1 {
			noun = "the public addresses"
		}
		detail := fmt.Sprintf("%s is an alias of %s (%s %s), which resolves to %s %s. The provider gives a database a public address only when it accepts connections from the internet",
			ph.Hostname, ph.CNAME, ph.Provider, ph.Service, noun, strings.Join(list, ", "))
		attrs := map[string]any{"hostname": ph.Hostname, "provider": ph.Provider, "service": ph.Service, "cname": ph.CNAME, "addresses": list}
		out = append(out, newFinding(Exposure, "public-database", Severity(Exposure, "public-database"), ph.Hostname, detail, attrs, refs...))
	}
	return out
}
