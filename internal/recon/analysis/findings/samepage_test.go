package findings_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// favicon records the favicon hash that the probe saw on service url of host.
func (f *fixture) favicon(url, host, hash string) {
	a := kinds.WebIdentifierAttrs{Service: url, Host: host, Type: kinds.IdentifierFavicon, Value: hash}
	f.add(rec("web_identifier", kinds.WebIdentifier.Key(a), "service", url, "host", host, "type", a.Type, "value", hash))
}

// page seeds a named host that serves a 2xx page over HTTPS with title and, unless it is empty,
// favicon hash.
func (f *fixture) page(host, title, favicon string) {
	f.host(host, "203.0.113.5")
	f.service("https://"+host, host, 200, "title", title)
	if favicon != "" {
		f.favicon("https://"+host, host, favicon)
	}
}

// Three hostnames with nothing in their names in common that serve one page, by title and
// favicon, are a low finding on the host the title names. Its detail gives the evidence and what
// it suggests.
func TestSamePage_UnrelatedNames(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.page("acme.app.example.com", "Acme Portal", "-12345")
	f.page("globex.app.example.com", "ACME  portal ", "-12345")
	f.page("initech.app.example.com", "Acme Portal", "-12345")
	f.page("www.example.com", "Example Home", "-999") // another page
	got := f.derive(t)
	wantSet(t, got, "same-page/unrelated-names=low")
	x := findingAt(t, got, findings.SamePage, "acme.app.example.com")
	hosts := []string{"acme.app.example.com", "globex.app.example.com", "initech.app.example.com"}
	if !slices.Equal(x.Attrs["hostnames"].([]string), hosts) {
		t.Errorf("hostnames = %v", x.Attrs["hostnames"])
	}
	urls := []string{"https://acme.app.example.com", "https://globex.app.example.com", "https://initech.app.example.com"}
	if !slices.Equal(x.Attrs["urls"].([]string), urls) {
		t.Errorf("urls = %v", x.Attrs["urls"])
	}
	if x.Attrs["title"] != "Acme Portal" || x.Attrs["favicon_hash"] != "-12345" || x.Attrs["hostname"] != "acme.app.example.com" {
		t.Errorf("attrs = %v", x.Attrs)
	}
	for _, want := range []string{"3 hostnames", `"Acme Portal"`, "-12345", "globex.app.example.com", "The title names acme.app.example.com", "wrong site"} {
		if !strings.Contains(x.Detail, want) {
			t.Errorf("detail %q lacks %q", x.Detail, want)
		}
	}
	var refs []kinds.Ref
	for i, u := range urls {
		refs = append(refs, refTo(kinds.WebService, u), refTo(kinds.WebIdentifier, kinds.WebIdentifier.Key(
			kinds.WebIdentifierAttrs{Service: u, Host: hosts[i], Type: kinds.IdentifierFavicon, Value: "-12345"})))
	}
	wantEvidence(t, x, refs...)
	if want := "3 unrelated hostnames serve the page of acme.app.example.com"; x.FoundText() != want {
		t.Errorf("found text = %q, want %q", x.FoundText(), want)
	}
}

// A title that names none of the hosts puts the finding on the first of them.
func TestSamePage_NoOwner(t *testing.T) {
	t.Parallel()
	f := newFixture()
	for _, h := range []string{"red.example.com", "blue.example.com", "green.example.com"} {
		f.page(h, "Sign in", "")
	}
	x := findingAt(t, f.derive(t), findings.SamePage, "blue.example.com")
	if x.Attrs["favicon_hash"] != "" || strings.Contains(x.Detail, "favicon") || strings.Contains(x.Detail, "The title names") {
		t.Errorf("finding = %v", x.Attrs)
	}
}

// Names that share a word, after the suffix they all share, are one system's: aliases, numbered
// nodes and environments of one tenant. Fewer than three names with words of their own are left
// out, and a parent name such as the apex has none.
func TestSamePage_RelatedOrFewNames(t *testing.T) {
	t.Parallel()
	for name, hosts := range map[string][]string{
		"one tenant":       {"acme.example.com", "acme-uat.example.com", "www.acme.example.com", "acme-dev.example.com"},
		"numbered nodes":   {"web01.example.com", "web02.example.com", "web3.example.com"},
		"two names":        {"shop.example.com", "store.example.com"},
		"apex and www":     {"example.com", "www.example.com", "shop.example.com", "store.example.com"},
		"shared below":     {"eu.portal.example.com", "us.portal.example.com", "portal.example.com", "au-portal.example.com"},
		"different roots":  {"acme.example.com", "acme.example.net", "acme.example.org"},
		"one brand, roots": {"example.com", "example.net", "www.example.org"},
	} {
		f := newFixture()
		f.roots = []string{"example.net", "example.org"}
		for _, h := range hosts {
			f.page(h, "Shared Page", "-1")
		}
		t.Run(name, func(t *testing.T) {
			// The tenant's uat and dev names are non-production exposures, which this is not about.
			got := slices.DeleteFunc(f.derive(t), func(x findings.Finding) bool { return x.Category != findings.SamePage })
			wantSet(t, got)
		})
	}
}

// Names under different roots share only what is left of their public suffixes.
func TestSamePage_DifferentRoots(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.roots = []string{"example.net", "example.co.uk"}
	for _, h := range []string{"acme.example.com", "globex.example.net", "initech.example.co.uk"} {
		f.page(h, "Shared Page", "")
	}
	// Every name has the word example, so they are related.
	wantSet(t, f.derive(t))

	f = newFixture()
	f.roots = []string{"acme.com", "globex.net", "initech.co.uk"}
	for _, h := range []string{"acme.com", "globex.net", "initech.co.uk"} {
		f.page(h, "Shared Page", "")
	}
	wantSet(t, f.derive(t), "same-page/unrelated-names=low")
}

// One page is one title and one favicon: a different favicon, or a different title, is a
// different page.
func TestSamePage_TitleAndFavicon(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.page("acme.example.com", "Portal", "-1")
	f.page("globex.example.com", "Portal", "-2")
	f.page("initech.example.com", "Portal", "-1")
	f.page("umbrella.example.com", "Portal", "")
	f.page("hooli.example.com", "Other", "-1")
	wantSet(t, f.derive(t))
}

// Only a named host's 2xx page that is not a bot challenge counts, and a generic server title or
// no title identifies no page.
func TestSamePage_WhatDoesNotCount(t *testing.T) {
	t.Parallel()
	for name, third := range map[string][]any{
		"redirect":       {302, "title", "Portal"},
		"not found":      {404, "title", "Portal"},
		"bot challenge":  {200, "title", "Portal", "challenge", "Cloudflare"},
		"generic title":  {200, "title", "Welcome to nginx!"},
		"no title":       {200},
		"wildcard only":  nil,
		"an ip literal":  nil,
		"counts (check)": {200, "title", "Portal"},
	} {
		f := newFixture()
		f.page("acme.example.com", "Portal", "")
		f.page("globex.example.com", "Portal", "")
		host := "initech.example.com"
		switch name {
		case "wildcard only":
			f.wildcard("w.example.com", "203.0.113.20")
			f.host("wild1.w.example.com", "203.0.113.20")
			f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Portal")
		case "an ip literal":
			f.service("https://203.0.113.5", "203.0.113.5", 200, "title", "Portal")
		default:
			f.host(host, "203.0.113.5")
			f.service("https://"+host, host, third[0].(int), third[1:]...)
		}
		var want []string
		switch name {
		case "counts (check)":
			want = []string{"same-page/unrelated-names=low"}
		case "wildcard only": // the zone's own finding, as the wildcard serves a named host's page
			want = []string{"wildcard/default-vhost=medium"}
		}
		t.Run(name, func(t *testing.T) { wantSet(t, f.derive(t), want...) })
	}
}

// Every service of the hosts that serves the page is listed, and each host once.
func TestSamePage_EveryService(t *testing.T) {
	t.Parallel()
	f := newFixture()
	for _, h := range []string{"acme.example.com", "globex.example.com", "initech.example.com"} {
		f.page(h, "Portal", "")
	}
	f.service("http://acme.example.com", "acme.example.com", 200, "title", "Portal")
	x := findingAt(t, f.derive(t), findings.SamePage, "acme.example.com")
	if got := x.Attrs["urls"].([]string); len(got) != 4 || !slices.Contains(got, "http://acme.example.com") {
		t.Errorf("urls = %v", got)
	}
	if got := x.Attrs["hostnames"].([]string); len(got) != 3 {
		t.Errorf("hostnames = %v", got)
	}
}
