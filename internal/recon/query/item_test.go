package query_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/query"
)

// ParseItem classifies an item as a URL, a netblock, an address, an ASN or a hostname, in that
// order, and gives each its canonical value.
func TestParseItem(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		raw, typ string
		check    func(query.Item) bool
	}{
		{"WWW.A.COM.", query.TypeHostname, func(i query.Item) bool { return i.Host == "www.a.com" }},
		{"localhost", query.TypeHostname, func(i query.Item) bool { return i.Host == "localhost" }},
		{"198.51.100.5", query.TypeAddress, func(i query.Item) bool { return i.Addr == netip.MustParseAddr("198.51.100.5") }},
		{"::ffff:198.51.100.5", query.TypeAddress, func(i query.Item) bool { return i.Addr == netip.MustParseAddr("198.51.100.5") }},
		{"2001:db8::1", query.TypeAddress, func(i query.Item) bool { return i.Addr.Is6() }},
		{"198.51.100.77/24", query.TypeNetblock, func(i query.Item) bool { return i.Prefix == netip.MustParsePrefix("198.51.100.0/24") }},
		{"as64500", query.TypeASN, func(i query.Item) bool { return i.ASN == "AS64500" }},
		{"AS0064500", query.TypeASN, func(i query.Item) bool { return i.ASN == "AS64500" }},
		{"HTTPS://WWW.A.COM:443/x", query.TypeURL, func(i query.Item) bool { return i.URL == "https://www.a.com/x" && i.Host == "www.a.com" }},
		{"http://[2001:db8::1]:8080/", query.TypeURL, func(i query.Item) bool { return i.Addr == netip.MustParseAddr("2001:db8::1") }},
		// Only an HTTP(S) URL has a canonical form: another scheme is kept, to be refused by its rule.
		{"ftp://www.a.com/x", query.TypeURL, func(i query.Item) bool { return i.URL == "ftp://www.a.com/x" && i.Host == "www.a.com" }},
		// The canonical form drops userinfo, which egress refuses, so a URL with it is kept.
		{"http://admin:pw@WWW.A.COM/", query.TypeURL, func(i query.Item) bool {
			return i.URL == "http://admin:pw@WWW.A.COM/" && i.Host == "www.a.com"
		}},
	} {
		it, err := query.ParseItem(c.raw)
		if err != nil {
			t.Errorf("%s: %v", c.raw, err)
			continue
		}
		if it.Raw != c.raw || it.Type != c.typ || !c.check(it) {
			t.Errorf("%s: parsed as %+v, want a %s", c.raw, it, c.typ)
		}
	}
}

// An item that is none of them, or malformed for its type, gives an error that names it.
func TestParseItemRefusals(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "  ", "bad_name.a.com", "AS99999999999", "AS0", "300.1.1.1/24", "198.51.100.0/33",
		"https://", "http://host:99999/", "1.2.3", "a b.com", "fe80::1%eth0"} {
		if it, err := query.ParseItem(raw); err == nil {
			t.Errorf("%q parsed as %+v, want an error", raw, it)
		} else if raw = strings.TrimSpace(raw); raw != "" && !strings.Contains(err.Error(), raw) {
			t.Errorf("%q: the error %q does not name the item", raw, err)
		}
	}
}

func TestParseOrg(t *testing.T) {
	t.Parallel()
	it, err := query.ParseOrg("  Acme Corp ")
	if err != nil || it.Type != query.TypeOrganisation || it.Org != "Acme Corp" || it.Raw != "  Acme Corp " {
		t.Errorf("ParseOrg = %+v, %v", it, err)
	}
	if _, err := query.ParseOrg("  "); err == nil {
		t.Error("an empty organisation parsed")
	}
}
