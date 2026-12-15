package findings

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
)

// abusiveNetworks matches eligible addresses against local DROP and abuse lists without
// requests, including in passive runs. Updating lists changes findings on the next run.
//
// Eligible addresses belong to in-scope hostnames, including shared/wildcard hosts, or are
// current non-history-only IPs inside in-scope netblocks. Exclusions apply. Candidate-only
// addresses outside those netblocks do not qualify.
func (d *calc) abusiveNetworks() []Finding {
	snap, drop := d.in.Abusive, d.in.Drop
	if snap == nil && drop == nil {
		return nil
	}
	units := d.netblockOwners()
	var names map[netip.Addr][]string // built at the first match: most addresses match nothing
	var out []Finding
	for _, a := range d.abusiveAddrs() {
		var m abusiveMatches
		n := d.originAS(units, a)
		if snap != nil {
			m.nets = snap.Networks(a)
			if n > 0 {
				m.asn = snap.ASN(n)
			}
		}
		if drop != nil {
			m.dropNets = drop.Networks(a)
			if n > 0 {
				m.dropASN = drop.ASN(n)
			}
		}
		if m.none() {
			continue
		}
		if names == nil {
			names = d.abusiveHostnames()
		}
		out = append(out, abusiveFinding(a, names[a], m, d.addressRefs(a, m.asnMatched())))
	}
	return out
}

// addressRefs are the records the match on an address reads: its ip record, or the resolutions
// of the in-scope names that gave it when it has none; and, when an AS matched, the record that
// gave the AS.
func (d *calc) addressRefs(a netip.Addr, asn bool) []kinds.Ref {
	var refs []kinds.Ref
	if key, ok := d.addrKeys(kinds.IP)[a]; ok {
		refs = append(refs, kinds.RefTo(kinds.IP, key))
	} else {
		for _, x := range d.in.Inv.AnswersFor(a) {
			if d.in.Scope.HostInScope(x.Name) {
				refs = append(refs, resolutionRef(x))
			}
		}
	}
	if !asn {
		return refs
	}
	if unit, ok := d.in.Scope.OwnerUnit(a); ok {
		return append(refs, kinds.RefTo(kinds.NetblockOwner, unit.String()))
	}
	if key, ok := d.addrKeys(kinds.IPOwner)[a]; ok {
		refs = append(refs, kinds.RefTo(kinds.IPOwner, key))
	}
	return refs
}

// addrKeys maps each address to the key of the current record of kind k that names it, built
// once per kind.
func (d *calc) addrKeys(k kinds.Named) map[netip.Addr]string {
	if m, ok := d.keysOf[k.Name()]; ok {
		return m
	}
	m := map[netip.Addr]string{}
	for _, r := range d.current(k) {
		if a, ok := ipaddr.Parse(r.Key); ok {
			m[a] = r.Key
		}
	}
	if d.keysOf == nil {
		d.keysOf = map[string]map[netip.Addr]string{}
	}
	d.keysOf[k.Name()] = m
	return m
}

// abusiveAddrs are the addresses the check applies to, in address order, computed once. Callers
// must not change the slice.
func (d *calc) abusiveAddrs() []netip.Addr {
	if d.abusive == nil {
		d.abusive = AbusiveAddrs(d.in.Scope, d.in.Inv, d.current(kinds.IP), d.in.HistoryOnly)
		if d.abusive == nil {
			d.abusive = []netip.Addr{}
		}
	}
	return d.abusive
}

// AbusiveAddrs are the addresses the abusive-network check applies to, in address order: those of
// in-scope hostnames, wildcard-only names included, and the current ip records inside the scope
// that DNS history alone does not name (historyOnly, nil when none is), less the addresses an
// exclusion removes. ips are the current ip records.
func AbusiveAddrs(sc *scope.Scope, inv *inventory.Inventory, ips []store.Record, historyOnly func(netip.Addr) bool) []netip.Addr {
	set := map[netip.Addr]bool{}
	for name, addrs := range inv.Addrs() {
		if sc.HostInScope(name) {
			for _, a := range addrs {
				set[a] = true
			}
		}
	}
	for _, r := range ips {
		a, ok := ipaddr.Parse(r.Key)
		if !ok {
			continue
		}
		if sc.InScopeIP(a) && (historyOnly == nil || !historyOnly(a)) {
			set[a] = true
		}
	}
	for a := range set {
		if excluded, _ := sc.ExcludedFor(a, inv.SharedInfrastructure(a)); excluded {
			delete(set, a)
		}
	}
	return slices.SortedFunc(maps.Keys(set), netip.Addr.Compare)
}

// abusiveHostnames are the in-scope names behind each address: those that resolve to it (a
// wildcard-only name too) and those reverse DNS gave it.
func (d *calc) abusiveHostnames() map[netip.Addr][]string {
	sc := d.in.Scope
	set := map[netip.Addr]map[string]bool{}
	add := func(a netip.Addr, name string) {
		if set[a] == nil {
			set[a] = map[string]bool{}
		}
		set[a][name] = true
	}
	for a, names := range d.hostnamesByIP() {
		for _, n := range names {
			if sc.HostInScope(n) {
				add(a, n)
			}
		}
	}
	for name, addrs := range d.in.Inv.Addrs() {
		if sc.HostInScope(name) {
			for _, a := range addrs {
				add(a, name)
			}
		}
	}
	out := make(map[netip.Addr][]string, len(set))
	for a, names := range set {
		out[a] = slices.Sorted(maps.Keys(names))
	}
	return out
}

// netblockOwners are the origin ASes netblock_owner gives, by the unit's prefix.
func (d *calc) netblockOwners() map[string]int {
	units := map[string]int{}
	for _, r := range d.current(kinds.NetblockOwner) {
		units[r.Key] = kinds.NetblockOwner.Attrs(r).ASN
	}
	return units
}

// originAS uses netblock_owner for addresses inside scope netblocks and ip_owner otherwise.
// Zero means no known announcing AS.
func (d *calc) originAS(units map[string]int, a netip.Addr) int {
	if unit, ok := d.in.Scope.OwnerUnit(a); ok {
		return units[unit.String()]
	}
	return d.in.Inv.Owner(a).ASN
}

// abusiveMatches groups network and ASN matches from Spamhaus and ipapi.is for one address.
type abusiveMatches struct {
	dropNets []spamhaus.NetworkMatch
	dropASN  []spamhaus.ASNMatch
	nets     []abusive.NetworkMatch
	asn      []abusive.ASNMatch
}

// asnMatched reports whether an AS, rather than only a network, matched.
func (m abusiveMatches) asnMatched() bool { return len(m.dropASN) > 0 || len(m.asn) > 0 }

func (m abusiveMatches) none() bool {
	return len(m.dropNets) == 0 && len(m.dropASN) == 0 && len(m.nets) == 0 && len(m.asn) == 0
}

// abusiveFinding uses the strongest match to name one finding per address. Its stable key lets
// severity changes update the same finding. Match text is already sanitised; list rank is
// omitted because it does not describe this address.
func abusiveFinding(a netip.Addr, hostnames []string, m abusiveMatches, evidence []kinds.Ref) Finding {
	dropNetworks, dropASNs := make([]string, 0, len(m.dropNets)), make([]string, 0, len(m.dropASN))
	networks, asns := make([]string, 0, len(m.nets)), make([]string, 0, len(m.asn))
	var parts []string
	var dropNetDate, dropASNDate, netDate, asnDate string
	for _, x := range m.dropNets {
		dropNetworks = append(dropNetworks, spaced(x.CIDR, x.SBLID, rirText(x.RIR)))
		parts = append(parts, "Spamhaus DROP network "+x.CIDR+" ("+commas(x.SBLID, x.RIR, "list of "+x.Updated)+")")
		dropNetDate = x.Updated
	}
	for _, x := range m.dropASN {
		dropASNs = append(dropASNs, spaced("AS"+strconv.Itoa(x.ASN), x.ASName, x.Country, x.Domain, rirText(x.RIR)))
		parts = append(parts, "Spamhaus ASN-DROP AS"+strconv.Itoa(x.ASN)+" ("+commas(x.ASName, x.Country, x.Domain, x.RIR, "list of "+x.Updated)+")")
		dropASNDate = x.Updated
	}
	for _, x := range m.nets {
		networks = append(networks, entryText(x.Network, x.ScoreTag, x.AbuseScore, x.Org, x.OrgType))
		parts = append(parts, "abusive network "+entryDetail(x.Network, x.ScoreTag, x.AbuseScore, x.Org, x.OrgType, x.Updated))
		netDate = x.Updated
	}
	for _, x := range m.asn {
		id := "AS" + strconv.Itoa(x.ASN)
		asns = append(asns, entryText(id, x.ScoreTag, x.AbuseScore, x.Org, x.OrgType))
		parts = append(parts, "abusive "+entryDetail(id, x.ScoreTag, x.AbuseScore, x.Org, x.OrgType, x.Updated))
		asnDate = x.Updated
	}
	// The first match of the strongest kind names the finding: the most specific network, else the AS.
	var typ, entry, org string
	switch {
	case len(m.dropNets) > 0:
		typ, entry, org = "drop-network", m.dropNets[0].CIDR, m.dropNets[0].SBLID
	case len(m.dropASN) > 0:
		typ, entry, org = "drop-asn", "AS"+strconv.Itoa(m.dropASN[0].ASN), m.dropASN[0].ASName
	case len(m.nets) > 0:
		typ, entry, org = "network", m.nets[0].Network, m.nets[0].Org
	default:
		typ, entry, org = "asn", "AS"+strconv.Itoa(m.asn[0].ASN), m.asn[0].Org
	}
	addr := a.String()
	return newFinding(AbusiveNetwork, typ, Severity(AbusiveNetwork, typ), addr,
		fmt.Sprintf("address %s is in %s", addr, strings.Join(parts, " and in ")),
		map[string]any{"ip": addr, "hostnames": strings.Join(hostnames, ";"),
			"drop_networks": dropNetworks, "drop_asn": dropASNs, "networks": networks, "asn": asns,
			"drop_networks_updated": dropNetDate, "drop_asn_updated": dropASNDate,
			"networks_updated": netDate, "asns_updated": asnDate, "entry": entry, "org": org},
		evidence...)
}

// rirText formats an optional registry (or other field) in parentheses without empty punctuation.
func rirText(rir string) string {
	if rir == "" {
		return ""
	}
	return "(" + rir + ")"
}

// spaced joins the non-blank parts with a space, so a field a list leaves empty leaves no gap.
func spaced(parts ...string) string { return joinNonBlank(parts, " ") }

// commas joins the non-blank parts with a comma and a space.
func commas(parts ...string) string { return joinNonBlank(parts, ", ") }

func joinNonBlank(parts []string, sep string) string {
	return strings.Join(slices.DeleteFunc(slices.Clone(parts), func(s string) bool { return s == "" }), sep)
}

// entryText formats a match for a risk-file cell.
func entryText(entry, tag string, score float64, org, typ string) string {
	return spaced(entry, tag, abusive.ScoreText(score)+"%", org, rirText(typ))
}

// entryDetail formats match details with the source-list date.
func entryDetail(entry, tag string, score float64, org, typ, updated string) string {
	return entry + " (" + commas(tag, abusive.ScoreText(score)+"%", org, typ, "list of "+updated) + ")"
}
