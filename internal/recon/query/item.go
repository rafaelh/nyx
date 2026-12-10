package query

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
)

// The types of item a scope check answers.
const (
	TypeHostname     = "hostname"
	TypeAddress      = "address"
	TypeURL          = "url"
	TypeNetblock     = "netblock"
	TypeASN          = "asn"
	TypeOrganisation = "organisation"
)

// Item is one parsed item of a scope check: its type, and the value of that type.
type Item struct {
	// Raw is the item as given.
	Raw  string
	Type string
	// Host is a hostname, or the host of a URL, lower-case and without a trailing dot.
	Host string
	// Addr is an address, or the address a URL's host is, normalised (package ipaddr).
	Addr netip.Addr
	// Prefix is a netblock, normalised and masked.
	Prefix netip.Prefix
	// ASN is an AS number in its canonical "AS<n>" form.
	ASN string
	// Org is an organisation name, trimmed.
	Org string
	// URL is the absolute URL, in canonical form where it is an HTTP(S) URL.
	URL string
}

var (
	schemePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	asnLike      = regexp.MustCompile(`^(?i)AS[0-9]+$`)
)

// ParseItem classifies a positional item in this order: a URL (it has a scheme), a netblock (it
// has a prefix length), an address, an ASN ("AS" and digits), then a hostname. An item that is
// none of them, or is malformed for its type, gives an error that names it.
func ParseItem(raw string) (Item, error) {
	s := strings.TrimSpace(raw)
	it := Item{Raw: raw}
	switch {
	case s == "":
		return it, fmt.Errorf("invalid item %q: empty", raw)
	case schemePrefix.MatchString(s):
		return parseURL(it, s)
	case strings.Contains(s, "/"):
		p, err := input.ParseCIDR(s)
		if err != nil {
			return it, err
		}
		it.Type, it.Prefix = TypeNetblock, p
		return it, nil
	}
	if a, ok := input.IPLiteral(s); ok {
		it.Type, it.Addr = TypeAddress, a
		return it, nil
	}
	if asnLike.MatchString(s) {
		asn, err := input.ParseASN(s)
		if err != nil {
			return it, err
		}
		it.Type, it.ASN = TypeASN, asn
		return it, nil
	}
	host, err := input.ParseHostname(s, true)
	if err != nil {
		return it, err
	}
	it.Type, it.Host = TypeHostname, host
	return it, nil
}

// ParseOrg is the item an --org value names. Organisations come only from there, because free
// text is ambiguous.
func ParseOrg(raw string) (Item, error) {
	org, err := input.ParseOrg(raw)
	return Item{Raw: raw, Type: TypeOrganisation, Org: org}, err
}

// parseURL reads an absolute URL, which needs a host. An HTTP(S) URL is put in canonical form;
// another scheme is kept as given, so the scheme is the rule that refuses it. A URL with userinfo
// is kept as given too, because the canonical form drops the userinfo that egress refuses.
func parseURL(it Item, s string) (Item, error) {
	it.Type = TypeURL
	scheme, _, _ := strings.Cut(s, "://")
	web := strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
	if u, err := url.Parse(s); web && (err != nil || u.User == nil) {
		norm, ok := weburl.NormaliseURL(s)
		if !ok {
			return it, fmt.Errorf("invalid URL %q: not a valid HTTP(S) URL with a host and a port from 1 to 65535", it.Raw)
		}
		s = norm
	}
	u, err := url.Parse(s)
	if err != nil {
		return it, fmt.Errorf("invalid URL %q: %w", it.Raw, err)
	}
	host := dnsname.Normalise(u.Hostname())
	if host == "" {
		return it, fmt.Errorf("invalid URL %q: it has no host", it.Raw)
	}
	it.URL, it.Host = s, host
	if a, ok := input.IPLiteral(host); ok {
		it.Addr = a
	}
	return it, nil
}
