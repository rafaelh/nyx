// Package fixture holds small test fixtures that tests across nyx share: the SGR escape pattern
// and its stripper, and a scope builder. It imports no recon package, so any package's tests may
// use it, internal tests included, where testkit would make an import cycle.
package fixture

import (
	"maps"
	"net/netip"
	"regexp"
	"testing"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/scope"
)

// SGR matches one SGR (colour and style) escape sequence.
var SGR = regexp.MustCompile("\x1b\\[[0-9;]*m")

// StripSGR removes every SGR escape sequence from s.
func StripSGR(s string) string { return SGR.ReplaceAllString(s, "") }

// Exclusions parses entries as --exclude does, failing the test on a bad one.
func Exclusions(t *testing.T, entries ...string) []input.Exclusion {
	t.Helper()
	out, err := input.ParseExclusions(entries)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ScopeBuilder builds a scope.Scope from the strings a test writes. Its methods add to the
// scope.Config and return the builder, and Build makes the scope.
type ScopeBuilder struct {
	t *testing.T
	c scope.Config
}

// Scope starts a scope with the roots given.
func Scope(t *testing.T, roots ...string) *ScopeBuilder {
	t.Helper()
	return &ScopeBuilder{t: t, c: scope.Config{Roots: roots}}
}

// Netblocks adds in-scope CIDRs, masked as input.ParseCIDR masks them.
func (b *ScopeBuilder) Netblocks(cidrs ...string) *ScopeBuilder {
	b.t.Helper()
	for _, c := range cidrs {
		p, err := input.ParseCIDR(c)
		if err != nil {
			b.t.Fatal(err)
		}
		b.c.Netblocks = append(b.c.Netblocks, p)
	}
	return b
}

// Exclude adds exclusions, as --exclude takes them.
func (b *ScopeBuilder) Exclude(entries ...string) *ScopeBuilder {
	b.t.Helper()
	b.c.Exclusions = append(b.c.Exclusions, Exclusions(b.t, entries...)...)
	return b
}

// Resolve records that host resolves to addrs.
func (b *ScopeBuilder) Resolve(host string, addrs ...string) *ScopeBuilder {
	b.t.Helper()
	if b.c.Resolutions == nil {
		b.c.Resolutions = map[string][]netip.Addr{}
	}
	b.c.Resolutions[host] = append(b.c.Resolutions[host], b.addrs(addrs)...)
	return b
}

// Resolutions records each host's addresses, as an inventory's Addrs gives them.
func (b *ScopeBuilder) Resolutions(m map[string][]netip.Addr) *ScopeBuilder {
	if b.c.Resolutions == nil {
		b.c.Resolutions = map[string][]netip.Addr{}
	}
	for h, as := range m {
		b.c.Resolutions[h] = append(b.c.Resolutions[h], as...)
	}
	return b
}

// Inventory is what a scope takes from an inventory; *inventory.Inventory has it.
type Inventory interface {
	Addrs() map[string][]netip.Addr
	WildcardOnly() map[string]bool
}

// Inventory records the inventory's resolutions and its wildcard-only names, adding to any
// recorded before.
func (b *ScopeBuilder) Inventory(inv Inventory) *ScopeBuilder {
	b.Resolutions(inv.Addrs())
	if b.c.WildcardOnly == nil {
		b.c.WildcardOnly = map[string]bool{}
	}
	maps.Copy(b.c.WildcardOnly, inv.WildcardOnly())
	return b
}

// Lookup records a candidate lookup of name at addrs, which turns promotion by address on.
func (b *ScopeBuilder) Lookup(name string, addrs ...string) *ScopeBuilder {
	b.t.Helper()
	if b.c.Lookups == nil {
		b.c.Lookups = map[string][]netip.Addr{}
	}
	b.c.Lookups[name] = append(b.c.Lookups[name], b.addrs(addrs)...)
	return b
}

// MaxNamesPerAddress sets the shared-hosting guard for promotion by address.
func (b *ScopeBuilder) MaxNamesPerAddress(n int) *ScopeBuilder {
	b.c.MaxNamesPerAddress = n
	return b
}

// ASNs adds --asn inputs, in the "AS123" form.
func (b *ScopeBuilder) ASNs(asns ...string) *ScopeBuilder {
	b.c.ASNs = append(b.c.ASNs, asns...)
	return b
}

// Orgs adds --org inputs.
func (b *ScopeBuilder) Orgs(orgs ...string) *ScopeBuilder {
	b.c.Orgs = append(b.c.Orgs, orgs...)
	return b
}

// Build makes the scope.
func (b *ScopeBuilder) Build() *scope.Scope { return scope.New(b.c) }

func (b *ScopeBuilder) addrs(ss []string) []netip.Addr {
	b.t.Helper()
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			b.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}
