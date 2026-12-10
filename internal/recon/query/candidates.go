package query

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

var candidateColumns = schema.MustLookup("candidates.csv").Names()

// Candidates indexes the current rows of candidates.csv by type, so that "is this a candidate" is
// answered from the file's own rows.
type Candidates struct {
	netblocks []netip.Prefix
	asns      map[string]bool
	orgs      map[string]bool
}

// newCandidates indexes the rows of candidates.csv. A row that is no longer current is not a
// candidate.
func newCandidates(rows []output.Row) Candidates {
	c := Candidates{asns: map[string]bool{}, orgs: map[string]bool{}}
	typ, val := slices.Index(candidateColumns, "type"), slices.Index(candidateColumns, "value")
	for _, r := range rows {
		if !r.Current || len(r.Cells) <= max(typ, val) {
			continue
		}
		v := r.Cells[val]
		switch r.Cells[typ] {
		case "netblock":
			if p, ok := ipaddr.ParsePrefix(v); ok {
				c.netblocks = append(c.netblocks, p.Masked())
			}
		case "asn":
			c.asns[v] = true
		case "organisation":
			// Registrant names are listed as stored: nyx counts a registrant's ranges by the
			// exact name, so a candidate is the same name.
			c.orgs[strings.TrimSpace(v)] = true
		}
	}
	return c
}

// Netblock is the narrowest candidate netblock that is p or contains it.
func (c Candidates) Netblock(p netip.Prefix) (netip.Prefix, bool) {
	p = p.Masked()
	var best netip.Prefix
	for _, b := range c.netblocks {
		if b.Bits() <= p.Bits() && b.Contains(p.Addr()) && (!best.IsValid() || b.Bits() > best.Bits()) {
			best = b
		}
	}
	return best, best.IsValid()
}

// ASN reports whether the canonical ASN ("AS64501") is a candidate.
func (c Candidates) ASN(asn string) bool { return c.asns[asn] }

// Organisation reports whether name is a candidate organisation, named as the registry named it.
func (c Candidates) Organisation(name string) bool { return c.orgs[strings.TrimSpace(name)] }
