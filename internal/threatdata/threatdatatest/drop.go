package threatdatatest

import (
	"net/netip"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
)

// Threat tests supply fixed built-ins older than their downloads. Embedded dates move after
// refreshes and would make fixture selection/staleness unstable.

// Entries every fixed Spamhaus list holds besides a test's own, so that no list is empty. No test
// address is inside them.
var (
	DropFillerV4  = spamhaus.NetworkEntry{CIDR: netip.MustParsePrefix("198.18.0.0/15"), SBLID: "SBL999901", RIR: "arin"}
	DropFillerV6  = spamhaus.NetworkEntry{CIDR: netip.MustParsePrefix("2001:db8:ffff::/48"), SBLID: "SBL999902", RIR: "ripencc"}
	DropFillerASN = spamhaus.ASNEntry{ASN: 4200000001, ASName: "FILLER-AS", Country: "ZZ", Domain: "filler.example", RIR: "arin"}
)

func DropNet(cidr, sbl, rir string) spamhaus.NetworkEntry {
	return spamhaus.NetworkEntry{CIDR: netip.MustParsePrefix(cidr), SBLID: sbl, RIR: rir}
}

func DropASN(asn int, name, cc, domain, rir string) spamhaus.ASNEntry {
	return spamhaus.ASNEntry{ASN: asn, ASName: name, Country: cc, Domain: domain, RIR: rir}
}

// DropListsAt builds parsed source-format lists with filler plus test entries at one fixed
// date.
func DropListsAt(tb testing.TB, at time.Time, nets []spamhaus.NetworkEntry, asns []spamhaus.ASNEntry) *spamhaus.Lists {
	tb.Helper()
	return DropListsOn(tb, at, at, at, nets, asns)
}

// DropListsOn is dropListsAt with a date for each list: DROP, DROPv6 and ASN-DROP.
func DropListsOn(tb testing.TB, v4At, v6At, asnAt time.Time, nets []spamhaus.NetworkEntry, asns []spamhaus.ASNEntry) *spamhaus.Lists {
	tb.Helper()
	l, err := spamhaus.ParseBundle([]byte(DropBundleOf(v4At, v6At, asnAt, nets, asns)))
	if err != nil {
		tb.Fatalf("the fixed Spamhaus lists do not parse: %v", err)
	}
	return &l
}

// DropBundleOf builds source-byte bundles with family-specific entries and requested dates.
func DropBundleOf(v4At, v6At, asnAt time.Time, nets []spamhaus.NetworkEntry, asns []spamhaus.ASNEntry) string {
	v4, v6 := []spamhaus.NetworkEntry{DropFillerV4}, []spamhaus.NetworkEntry{DropFillerV6}
	for _, n := range nets {
		if n.CIDR.Addr().Is4() {
			v4 = append(v4, n)
		} else {
			v6 = append(v6, n)
		}
	}
	all := append([]spamhaus.ASNEntry{DropFillerASN}, asns...)
	return string(spamhaus.Bundle(DropFile(v4At, DropRows(v4)...), DropFile(v6At, DropRows(v6)...), DropFile(asnAt, AsnDropRows(all)...)))
}

// DropRows are the rows of DROP or DROPv6 for the entries; an empty RIR is null.
func DropRows(nets []spamhaus.NetworkEntry) []string {
	var out []string
	for _, n := range nets {
		out = append(out, NetRow(n.CIDR.String(), n.SBLID, n.RIR))
	}
	return out
}

// AsnDropRows are the rows of ASN-DROP for the entries.
func AsnDropRows(asns []spamhaus.ASNEntry) []string {
	var out []string
	for _, a := range asns {
		out = append(out, ASNRow(a.ASN, a.ASName, a.Country, a.Domain, a.RIR))
	}
	return out
}
