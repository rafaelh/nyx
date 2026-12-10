package ipaddr_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
)

// One address has one form: a mapped address is its IPv4 address and a zone is dropped.
func TestParse(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"192.0.2.1", "192.0.2.1", true},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"2001:db8::1", "2001:db8::1", true},
		{"fe80::1%eth0", "fe80::1", true},
		{"::ffff:192.0.2.1%eth0", "192.0.2.1", true},
		{"example.com", "", false},
		{"", "", false},
		{"[2001:db8::1]", "", false},
	}
	for _, c := range cases {
		got, ok := ipaddr.Parse(c.in)
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("Parse(%q) = %v, %v; want %s, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if got := ipaddr.Of(netip.Addr{}); got.IsValid() {
		t.Errorf("Of(zero) = %v, want the zero Addr", got)
	}
}

// A mapped prefix of at least 96 bits is the IPv4 prefix it names; host bits stay for the caller
// to mask.
func TestParsePrefix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"192.0.2.0/24", "192.0.2.0/24", true},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", true},
		{"::ffff:192.0.2.7/120", "192.0.2.7/24", true},
		{"::ffff:0:0/96", "0.0.0.0/0", true},
		{"::/64", "::/64", true},
		{"2001:db8::/32", "2001:db8::/32", true},
		{"192.0.2.0", "", false},
	}
	for _, c := range cases {
		got, ok := ipaddr.ParsePrefix(c.in)
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("ParsePrefix(%q) = %v, %v; want %s, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if got := ipaddr.OfPrefix(netip.Prefix{}); got.IsValid() {
		t.Errorf("OfPrefix(zero) = %v, want the zero Prefix", got)
	}
}

// An address/port pair keeps its port and normalises its address.
func TestParsePort(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"192.0.2.1:443", "192.0.2.1:443", true},
		{"[::ffff:192.0.2.1]:443", "192.0.2.1:443", true},
		{"[2001:db8::1]:8080", "[2001:db8::1]:8080", true},
		{"192.0.2.1", "", false},
	}
	for _, c := range cases {
		got, ok := ipaddr.ParsePort(c.in)
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("ParsePort(%q) = %v, %v; want %s, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
