// Package ipaddr gives each IP address, prefix and address/port pair the one form nyx keys,
// compares and stores it by, without I/O. An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the
// IPv4 address it carries, a mapped prefix (::ffff:a.b.c.d/n, n >= 96) is the IPv4 prefix it
// names, and a zone is dropped.
//
// Addresses are normalised once, where they enter nyx: parsed from an input, a stored record, a
// source's answer or a DNS reply. The packages that index and look up addresses (scope,
// inventory, contact, query and the recon runner) take normalised addresses and do not
// normalise again. Egress normalises an address it is asked to dial before it checks scope.
package ipaddr

import "net/netip"

// Of returns a in its normal form: unmapped and without a zone. The zero Addr stays invalid.
func Of(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// Parse parses s as an address and normalises it with Of.
func Parse(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return Of(a), true
}

// OfPrefix returns p with an IPv4-mapped prefix of at least 96 bits written as the IPv4 prefix
// it names. Host bits are kept: callers that want a network mask it themselves. Any other prefix,
// including an invalid one, is returned unchanged.
func OfPrefix(p netip.Prefix) netip.Prefix {
	if p.IsValid() && p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// ParsePrefix parses s as a prefix and normalises it with OfPrefix.
func ParsePrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return OfPrefix(p), true
}

// OfPort returns ap with its address normalised by Of.
func OfPort(ap netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(Of(ap.Addr()), ap.Port()) }

// ParsePort parses s as an address/port pair, such as "192.0.2.1:443" or "[2001:db8::1]:443",
// and normalises it with OfPort.
func ParsePort(s string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return OfPort(ap), true
}
