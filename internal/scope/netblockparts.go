package scope

import "net/netip"

// NetblockParts splits a netblock by scope: the parts inside an in-scope netblock and in no
// excluded CIDR, the parts in an excluded CIDR, and the rest. Each part is a prefix, and there
// is no cap on how many there are.
type NetblockParts struct {
	InScope, Excluded, Outside []netip.Prefix
}

// SplitNetblock names p's in-scope, excluded and outside parts by subtracting prefixes. An
// excluded CIDR wins over everything else, as it does for a port check. A prefix is split in
// halves only while a netblock or exclusion lies strictly inside it, so each part is the
// largest prefix that is wholly one kind. An IPv4-mapped prefix (::ffff:a.b.c.d/n, n >= 96) is
// split as the IPv4 range it names, as scope compares unmapped addresses. An invalid prefix has
// no parts.
func (s *Scope) SplitNetblock(p netip.Prefix) NetblockParts {
	var parts NetblockParts
	if !p.IsValid() {
		return parts
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	// Only the prefixes overlapping p can affect a part, so each step scans those alone.
	var excluded, netblocks []netip.Prefix
	for _, e := range s.exclCIDRs {
		if x, ok := e.Prefix(); ok && x.Overlaps(p) {
			excluded = append(excluded, x)
		}
	}
	for _, b := range s.netblocks {
		if b.Overlaps(p) {
			netblocks = append(netblocks, b)
		}
	}
	var walk func(netip.Prefix)
	walk = func(q netip.Prefix) {
		switch {
		case within(q, excluded):
			parts.Excluded = append(parts.Excluded, q)
		case overlaps(q, excluded):
			walkHalves(q, walk)
		case within(q, netblocks):
			parts.InScope = append(parts.InScope, q)
		case overlaps(q, netblocks):
			walkHalves(q, walk)
		default:
			parts.Outside = append(parts.Outside, q)
		}
	}
	walk(p)
	return parts
}

// within reports whether q lies inside one of the prefixes.
func within(q netip.Prefix, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Bits() <= q.Bits() && p.Contains(q.Addr()) {
			return true
		}
	}
	return false
}

// overlaps reports whether q shares an address with any of the prefixes.
func overlaps(q netip.Prefix, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// walkHalves calls visit on each half of q, lower first. Callers split q only while a prefix
// lies strictly inside it, so q is never a single address: that lies inside a prefix or overlaps
// none.
func walkHalves(q netip.Prefix, visit func(netip.Prefix)) {
	lo := netip.PrefixFrom(q.Addr(), q.Bits()+1)
	b := q.Addr().AsSlice()
	b[q.Bits()/8] |= 0x80 >> (q.Bits() % 8)
	addr, _ := netip.AddrFromSlice(b)
	visit(lo)
	visit(netip.PrefixFrom(addr, q.Bits()+1))
}
