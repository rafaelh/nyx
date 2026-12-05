package provider_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
)

// CDN ASN evidence overrides dedicated-hosting ranges so CDN edges cannot become candidate
// origins.
func TestClassify_CDNASNStaysSharedInsideADedicatedRange(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	idx := provider.NewRanges([]provider.Range{
		rng("104.64.0.0/10", "linode", "", "US-TX"),
		rng("143.198.0.0/16", "digitalocean", "", "US-NJ"),
		rng("45.79.0.0/16", "linode", "", "US-TX"),
	})
	cases := []struct {
		name, addr string
		owner      provider.Owner
		want       provider.Result
	}{
		{"akamai edge inside linode's list", "104.64.1.1", provider.Owner{ASN: 20940, Holder: "AKAMAI-ASN1", Known: true},
			provider.Result{Known: true, Shared: true, Provider: "akamai", Evidence: "asn", Class: provider.ClassCDN}},
		{"another cdn's asn inside a dedicated range", "143.198.1.1", provider.Owner{ASN: 13335, Known: true},
			provider.Result{Known: true, Shared: true, Provider: "cloudflare", Evidence: "asn", Class: provider.ClassCDN}},
		{"a customer's own asn inside linode's list stays dedicated", "45.79.1.1", provider.Owner{ASN: 64500, Known: true},
			provider.Result{Known: true, Provider: "linode", Region: "US-TX", Evidence: "range"}},
		{"an unknown owner inside linode's list stays dedicated", "45.79.1.2", provider.Owner{},
			provider.Result{Known: true, Provider: "linode", Region: "US-TX", Evidence: "range"}},
	}
	for _, c := range cases {
		if got := db.Classify(ip(c.addr), c.owner, idx); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Only fronting providers gain cdn/waf CNAME classes; other classifications remain intact.
func TestCNAMEClasses_CDNAndWAF(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	for target, want := range map[string]string{
		"d111111abcdef8.cloudfront.net": provider.ClassCDN,
		"acme.azurefd.net":              provider.ClassCDN,
		"acme.azureedge.net":            provider.ClassCDN,
		"acme.cdn.cloudflare.net":       provider.ClassCDN,
		"acme.global.prod.fastly.net":   provider.ClassCDN,
		"www.acme.com.edgekey.net":      provider.ClassCDN,
		"acme.edgesuite.net":            provider.ClassCDN,
		"e1234.a.akamaiedge.net":        provider.ClassCDN,
		"abc.x.incapdns.net":            provider.ClassWAF,
		"acme.sucuri.net":               provider.ClassWAF,
		// Unchanged.
		"acme.github.io":      provider.ClassSaaS,
		"acme.herokuapp.com":  "",
		"x.elb.amazonaws.com": "",
	} {
		e, ok := db.CNAMEEntry(target)
		if !ok || e.Class != want {
			t.Errorf("CNAMEEntry(%s) = class %q, ok=%v; want class %q", target, e.Class, ok, want)
		}
	}
}

// A CNAME or address fronts a site only when its class is cdn or waf, and an address only when
// its provider is named.
func TestFronts(t *testing.T) {
	t.Parallel()
	for class, want := range map[string]bool{
		provider.ClassCDN:         true,
		provider.ClassWAF:         true,
		provider.ClassSaaS:        false,
		provider.ClassHyperscaler: false,
		"":                        false,
	} {
		if got := (provider.Entry{Class: class}).Fronts(); got != want {
			t.Errorf("Entry{Class: %q}.Fronts() = %v, want %v", class, got, want)
		}
		if got := (provider.Result{Shared: true, Provider: "p", Class: class}).Fronts(); got != want {
			t.Errorf("Result{Class: %q}.Fronts() = %v, want %v", class, got, want)
		}
	}
	if (provider.Result{Shared: true, Class: provider.ClassCDN}).Fronts() {
		t.Error("a cdn result with no provider fronts a site")
	}
}

// A WAF's origin AS, like a CDN's, keeps an address shared inside a dedicated-hosting range.
func TestClassify_WAFASNStaysSharedInsideADedicatedRange(t *testing.T) {
	t.Parallel()
	db, err := provider.Parse([]byte("asn:\n  - {asn: 64501, provider: shieldco, class: waf}\n"))
	if err != nil {
		t.Fatal(err)
	}
	idx := provider.NewRanges([]provider.Range{rng("45.79.0.0/16", "linode", "", "US-TX")})
	want := provider.Result{Known: true, Shared: true, Provider: "shieldco", Evidence: "asn", Class: provider.ClassWAF}
	if got := db.Classify(ip("45.79.1.1"), provider.Owner{ASN: 64501, Known: true}, idx); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// A duplicate ASN entry keeps the first, as duplicate cname and domain suffixes do.
func TestParse_DuplicateASNKeepsTheFirst(t *testing.T) {
	t.Parallel()
	db, err := provider.Parse([]byte("asn:\n  - {asn: 64501, provider: shieldco, class: waf}\n  - {asn: 64501, provider: other, class: hyperscaler}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := provider.Result{Known: true, Shared: true, Provider: "shieldco", Evidence: "asn", Class: provider.ClassWAF}
	if got := db.Classify(ip("192.0.2.1"), provider.Owner{ASN: 64501, Known: true}, provider.NewRanges(nil)); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
