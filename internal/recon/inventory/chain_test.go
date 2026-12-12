package inventory_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
)

func cnameOf(name, value string) inventory.Resolution {
	return inventory.Resolution{Name: name, Type: "CNAME", Value: value}
}

// ChainTo follows the first target of each hop and ends at the hop that names the target.
func TestChainTo(t *testing.T) {
	t.Parallel()
	d := inventory.Data{Roots: []string{"example.com"}, Resolutions: []inventory.Resolution{
		cnameOf("a.example.com", "b.example.com"),
		cnameOf("a.example.com", "other.example.net"),
		cnameOf("b.example.com", "c.example.net"),
		cnameOf("b.example.com", "d.example.net"),
		cnameOf("loop.example.com", "loop.example.com"),
	}}
	inv := inventory.New(d, provider.Default())
	for _, tc := range []struct {
		name, target string
		want         []inventory.Resolution
	}{
		{"a.example.com", "b.example.com", []inventory.Resolution{cnameOf("a.example.com", "b.example.com")}},
		{"a.example.com", "other.example.net", []inventory.Resolution{cnameOf("a.example.com", "other.example.net")}},
		{"a.example.com", "c.example.net", []inventory.Resolution{cnameOf("a.example.com", "b.example.com"), cnameOf("b.example.com", "c.example.net")}},
		{"a.example.com", "d.example.net", []inventory.Resolution{cnameOf("a.example.com", "b.example.com"), cnameOf("b.example.com", "d.example.net")}},
		{"a.example.com", "nowhere.example.net", nil},
		{"b.example.com", "a.example.com", nil},
		{"loop.example.com", "elsewhere.example.net", nil}, // gives up after eight hops
		{"none.example.com", "b.example.com", nil},
	} {
		if got := inv.ChainTo(tc.name, tc.target); !slices.Equal(got, tc.want) {
			t.Errorf("ChainTo(%s, %s) = %v, want %v", tc.name, tc.target, got, tc.want)
		}
	}
}

// AnswersFor returns the A and AAAA answers that gave an address, and no other type.
func TestAnswersFor(t *testing.T) {
	t.Parallel()
	d := inventory.Data{Roots: []string{"example.com"}, Resolutions: []inventory.Resolution{
		{Name: "a.example.com", Type: "A", Value: "203.0.113.5"},
		{Name: "b.example.com", Type: "A", Value: "203.0.113.5"},
		{Name: "b.example.com", Type: "A", Value: "203.0.113.6"},
		{Name: "v6.example.com", Type: "AAAA", Value: "2001:db8::1"},
		{Name: "c.example.com", Type: "TXT", Value: "203.0.113.5"},
	}}
	inv := inventory.New(d, provider.Default())
	want := []inventory.Resolution{d.Resolutions[0], d.Resolutions[1]}
	if got := inv.AnswersFor(ip("203.0.113.5")); !slices.Equal(got, want) {
		t.Errorf("answers for 203.0.113.5 = %v, want %v", got, want)
	}
	if got := inv.AnswersFor(ip("2001:db8::1")); !slices.Equal(got, []inventory.Resolution{d.Resolutions[3]}) {
		t.Errorf("answers for 2001:db8::1 = %v", got)
	}
	if got := inv.AnswersFor(ip("203.0.113.9")); len(got) != 0 {
		t.Errorf("answers for an unknown address = %v", got)
	}
}
