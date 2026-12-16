package findings

import (
	"strings"

	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// dnsPosture flags a root that no CAA issue property protects, and one whose zone is not signed.
// A root whose zone was not found does not exist, so it has neither finding.
func (d *calc) dnsPosture() []Finding {
	var out []Finding
	for _, r := range d.current(kinds.DNSPosture) {
		if !d.vis.Shown(kinds.DNSPosture, r) {
			continue
		}
		root, a := r.Key, kinds.DNSPosture.Attrs(r)
		if a.Zone == "" {
			continue
		}
		add := func(typ, detail string) {
			out = append(out, newFinding(DNS, typ, Severity(DNS, typ), root, detail,
				map[string]any{"root": root, "zone": a.Zone}, kinds.RefTo(kinds.DNSPosture, r.Key)))
		}
		switch {
		case a.CAAAt == "":
			add("caa-missing", "no CAA record applies to "+root+", so any certificate authority may issue for it")
		case !caaIssue(a.CAA):
			add("caa-missing", "the CAA records at "+a.CAAAt+" set no issue property, so any certificate authority may issue for "+
				root+" other than a wildcard: "+strings.Join(a.CAA, "; "))
		}
		if !a.Signed {
			zone := "the zone " + a.Zone
			if a.Zone != root {
				zone += ", which holds " + root + ","
			}
			add("dnssec-unsigned", zone+" is not signed with DNSSEC: its parent zone has no DS record for it")
		}
	}
	return out
}

// caaIssue reports whether a CAA record set has an issue property, which limits the
// certificate authorities that may issue for names that are not wildcards (RFC 8659 section 4.2).
// issuewild alone limits only wildcards, and iodef limits nothing. A record is "<flags> <tag>
// <value>", and tags are case-insensitive.
func caaIssue(records []string) bool {
	for _, rec := range records {
		if f := strings.Fields(rec); len(f) >= 2 && strings.EqualFold(f[1], "issue") {
			return true
		}
	}
	return false
}
