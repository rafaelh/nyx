package findings

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// unknownDate stands in a finding's IOC date list for a date ThreatFox doesn't give, so the lists
// stay aligned for readers that skip empty entries.
const unknownDate = "unknown"

// ThreatFoxAddrs are the addresses the ThreatFox check asks about, in address order: those the
// abusive-network check applies to (AbusiveAddrs), less those that are not public and those that
// are shared infrastructure, which a CDN, WAF or multi-tenant host shares with other customers.
// public says which addresses are public; nil means those addrkind classifies as public.
func ThreatFoxAddrs(sc *scope.Scope, inv *inventory.Inventory, ips []store.Record, historyOnly, public func(netip.Addr) bool) []netip.Addr {
	return unsharedPublic(AbusiveAddrs(sc, inv, ips, historyOnly), inv, public)
}

// unsharedPublic removes from addrs, in place, those that are not public by public (addrkind's
// rule when nil) and those on shared infrastructure.
func unsharedPublic(addrs []netip.Addr, inv *inventory.Inventory, public func(netip.Addr) bool) []netip.Addr {
	if public == nil {
		public = func(a netip.Addr) bool { return addrkind.Of(a) == addrkind.Public }
	}
	return slices.DeleteFunc(addrs, func(a netip.Addr) bool { return !public(a) || inv.SharedInfrastructure(a) })
}

// ThreatFoxHosts are the hostnames the ThreatFox check asks about, sorted: the in-scope names of
// the current hostname records and the in-scope roots, normalised and without repeats. A wildcard
// pattern is not a name and is left out; a name only a wildcard answers for is kept.
func ThreatFoxHosts(sc *scope.Scope, hostnames []store.Record, roots []string) []string {
	set := map[string]bool{}
	add := func(name string) {
		if n := dnsname.Normalise(name); n != "" && !strings.Contains(n, "*") && sc.HostInScope(n) {
			set[n] = true
		}
	}
	for _, r := range hostnames {
		if r.Current {
			add(r.Key)
		}
	}
	for _, r := range roots {
		add(r)
	}
	return slices.Sorted(maps.Keys(set))
}

// threatFoxIOCs derives one finding per asset that ThreatFox lists IOCs for, from the current
// threatfox_ioc records. It keeps only the assets the check asks about now, so a change of scope,
// or of an address's shared status, ends the finding.
func (d *calc) threatFoxIOCs() []Finding {
	recs := d.current(kinds.ThreatFoxIOC)
	if len(recs) == 0 {
		return nil
	}
	asked := map[string]bool{} // "<asset type>|<asset>"
	for _, a := range unsharedPublic(slices.Clone(d.abusiveAddrs()), d.in.Inv, d.in.Public) {
		asked[kinds.ThreatFoxAssetIP+"|"+ipsource.ThreatFoxAddrTerm(a)] = true
	}
	for _, h := range ThreatFoxHosts(d.in.Scope, d.current(kinds.Hostname), d.in.Roots) {
		asked[kinds.ThreatFoxAssetHostname+"|"+h] = true
	}
	type iocRec struct {
		ref   kinds.Ref
		attrs kinds.ThreatFoxIOCAttrs
	}
	byAsset := map[string][]iocRec{}
	for _, r := range recs {
		a := kinds.ThreatFoxIOC.Attrs(r)
		if typ, _ := threatFoxAsset(a.Asset); asked[typ+"|"+a.Asset] {
			byAsset[a.Asset] = append(byAsset[a.Asset], iocRec{kinds.RefTo(kinds.ThreatFoxIOC, r.Key), a})
		}
	}
	var out []Finding
	for asset, list := range byAsset {
		slices.SortFunc(list, func(a, b iocRec) int {
			return cmp.Or(strings.Compare(a.attrs.FirstSeen, b.attrs.FirstSeen), compareIDs(a.attrs.ID, b.attrs.ID))
		})
		typ, noun := threatFoxAsset(asset)
		attrs := map[string]any{"asset": asset, "asset_type": typ}
		lists := map[string][]string{}
		put := func(col, v string) { lists[col] = append(lists[col], v) }
		refs := make([]kinds.Ref, 0, len(list))
		for _, x := range list {
			a := x.attrs
			// listSafe keeps a value holding ";", as a URL may, one value in its list. The IOC
			// dates are not named first_seen and last_seen, which every risk file's own columns take,
			// and an unknown one is unknownDate, since a list reader drops empty entries.
			put("ioc", listSafe(a.IOC))
			put("ioc_type", a.IOCType)
			put("threat_type", a.ThreatType)
			put("malware", listSafe(a.Malware))
			put("confidence_level", strconv.Itoa(a.Confidence))
			put("is_compromised", yesNo(a.IsCompromised))
			put("ioc_first_seen", cmp.Or(a.FirstSeen, unknownDate))
			put("ioc_last_seen", cmp.Or(a.LastSeen, unknownDate))
			put("link", ipsource.IOC{ID: a.ID}.Link())
			refs = append(refs, x.ref)
		}
		for col, l := range lists {
			attrs[col] = l
		}
		out = append(out, newFinding(ThreatFox, "ioc", Severity(ThreatFox, "ioc"), asset,
			fmt.Sprintf("%s %s is listed by ThreatFox with %s", noun, asset, layout.Count(len(list), "IOC", "IOCs")), attrs, refs...))
	}
	return out
}

// threatFoxAsset is the asset_type of a ThreatFox asset, an address or a hostname, and the noun
// its console text gives it.
func threatFoxAsset(asset string) (typ, noun string) {
	if _, ok := ipaddr.Parse(asset); ok {
		return kinds.ThreatFoxAssetIP, "address"
	}
	return kinds.ThreatFoxAssetHostname, "hostname"
}

// compareIDs orders IOC ids by number when both are, as ThreatFox numbers them, and else as text.
func compareIDs(a, b string) int {
	x, errA := strconv.ParseUint(a, 10, 64)
	y, errB := strconv.ParseUint(b, 10, 64)
	if errA == nil && errB == nil {
		return cmp.Compare(x, y)
	}
	return strings.Compare(a, b)
}

// listSafe encodes the ";" that joins a list's values.
func listSafe(s string) string { return strings.ReplaceAll(s, ";", "%3B") }

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
