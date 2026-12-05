package fixture

import (
	"maps"
	"net/netip"
	"testing"
)

func TestNetblocksMasksHostBits(t *testing.T) {
	t.Parallel()
	got := Scope(t, "example.com").Netblocks("10.0.0.1/24").Build().Netblocks()
	if want := netip.MustParsePrefix("10.0.0.0/24"); len(got) != 1 || got[0] != want {
		t.Errorf("Netblocks() = %v, want [%v]", got, want)
	}
}

type fakeInventory struct{ wildcard map[string]bool }

func (fakeInventory) Addrs() map[string][]netip.Addr  { return nil }
func (f fakeInventory) WildcardOnly() map[string]bool { return f.wildcard }

func TestInventoryKeepsEarlierWildcardOnlyNames(t *testing.T) {
	t.Parallel()
	a := fakeInventory{map[string]bool{"a.example.com": true}}
	b := fakeInventory{map[string]bool{"b.example.com": true}}
	sb := Scope(t, "example.com").Inventory(a).Inventory(b)
	want := map[string]bool{"a.example.com": true, "b.example.com": true}
	if !maps.Equal(sb.c.WildcardOnly, want) {
		t.Errorf("WildcardOnly = %v, want %v", sb.c.WildcardOnly, want)
	}
	if len(a.wildcard) != 1 {
		t.Errorf("first inventory's map changed to %v", a.wildcard)
	}
}
