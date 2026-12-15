package findings_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// wildcard makes zone answer every name with addr, as the wildcard procedure records it.
func (f *fixture) wildcard(zone, addr string) {
	f.wild = append(f.wild, inventory.Wildcard{Zone: zone, Addrs: []netip.Addr{netip.MustParseAddr(addr)}})
	f.add(rec("wildcard", zone, "addrs", []any{addr}))
}

// service seeds a probed web service on host; kv adds or overrides its attributes. The status is
// a float64, as the store gives numbers back.
func (f *fixture) service(url, host string, status int, kv ...any) {
	scheme, _, _ := strings.Cut(url, "://")
	f.add(rec("web_service", url, append([]any{"url", url, "host", host, "scheme", scheme, "status", float64(status)}, kv...)...))
}

// wildcardFixture has the wildcard zone w.example.com, answered at 203.0.113.20, whose
// representative wild1.w.example.com is the only name nyx found in it, and the named host
// www.example.com.
func wildcardFixture() *fixture {
	f := newFixture()
	f.wildcard("w.example.com", "203.0.113.20")
	f.host("wild1.w.example.com", "203.0.113.20")
	f.host("www.example.com", "203.0.113.5")
	return f
}

// A made-up name under a wildcard zone that answers 2xx is a low finding on the zone. Its detail
// names the evidence and says what it means.
func TestWildcard_LiveApp(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Acme Portal")
	f.service("https://www.example.com", "www.example.com", 200, "title", "Acme Home")
	got := f.derive(t)
	wantSet(t, got, "wildcard/live-app=low")
	x := findingAt(t, got, findings.Wildcard, "w.example.com")
	for _, want := range []string{"w.example.com", "203.0.113.20", "wild1.w.example.com", "HTTP 200", `"Acme Portal"`, "phishing"} {
		if !strings.Contains(x.Detail, want) {
			t.Errorf("detail %q lacks %q", x.Detail, want)
		}
	}
	if x.Attrs["zone"] != "w.example.com" || x.Attrs["url"] != "https://wild1.w.example.com" || x.Attrs["status"] != 200 ||
		x.Attrs["title"] != "Acme Portal" || len(x.Attrs["same_page_as"].([]string)) != 0 {
		t.Errorf("attrs = %v", x.Attrs)
	}
	if !slices.Equal(x.Attrs["addresses"].([]string), []string{"203.0.113.20"}) {
		t.Errorf("addresses = %v", x.Attrs["addresses"])
	}
	wantEvidence(t, x, refTo(kinds.Wildcard, "w.example.com"), refTo(kinds.WebService, "https://wild1.w.example.com"))
	if want := "wildcard DNS under w.example.com serves a live site"; x.FoundText() != want {
		t.Errorf("found text = %q, want %q", x.FoundText(), want)
	}
}

// When the made-up name's page has the title of a named host's page, ignoring case and spaces at
// its ends, the default virtual host is a real site: a medium finding naming that host.
func TestWildcard_DefaultVhostByTitle(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.host("tenant.w.example.com", "198.51.100.7") // a real name in the zone, with its own address
	f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Tenant Sign In")
	f.service("https://tenant.w.example.com", "tenant.w.example.com", 200, "title", " tenant sign in ")
	f.service("https://www.example.com", "www.example.com", 200, "title", "Acme Home")
	got := f.derive(t)
	wantSet(t, got, "wildcard/default-vhost=medium")
	x := findingAt(t, got, findings.Wildcard, "w.example.com")
	if !slices.Equal(x.Attrs["same_page_as"].([]string), []string{"tenant.w.example.com"}) {
		t.Errorf("same_page_as = %v", x.Attrs["same_page_as"])
	}
	for _, want := range []string{"tenant.w.example.com", "default virtual host", "phishing", "Host-header"} {
		if !strings.Contains(x.Detail, want) {
			t.Errorf("detail %q lacks %q", x.Detail, want)
		}
	}
	wantEvidence(t, x, refTo(kinds.Wildcard, "w.example.com"), refTo(kinds.WebService, "https://wild1.w.example.com"),
		refTo(kinds.WebService, "https://tenant.w.example.com"))
	if want := "wildcard DNS under w.example.com serves the page of tenant.w.example.com"; x.FoundText() != want {
		t.Errorf("found text = %q, want %q", x.FoundText(), want)
	}
}

// A matching body is enough, whatever the titles.
func TestWildcard_DefaultVhostByBody(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.service("http://wild1.w.example.com", "wild1.w.example.com", 200, "body_hash", "abc123")
	f.service("http://www.example.com", "www.example.com", 200, "title", "Acme Home", "body_hash", "abc123")
	got := f.derive(t)
	wantSet(t, got, "wildcard/default-vhost=medium")
	if x := findingAt(t, got, findings.Wildcard, "w.example.com"); !slices.Equal(x.Attrs["same_page_as"].([]string), []string{"www.example.com"}) {
		t.Errorf("same_page_as = %v", x.Attrs["same_page_as"])
	}
}

// Only a 2xx page that is not a bot challenge counts, and a generic server page's title matches
// nothing.
func TestWildcard_WhatDoesNotCount(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rep  []any // the representative's status and attributes
		want []string
	}{
		"redirect":           {[]any{302, "redirect", "https://www.example.com/"}, nil},
		"not found":          {[]any{404, "title", "Acme Home"}, nil},
		"server error":       {[]any{503}, nil},
		"bot challenge":      {[]any{200, "title", "Acme Home", "challenge", "Cloudflare"}, nil},
		"generic title":      {[]any{200, "title", "Welcome to nginx!"}, []string{"wildcard/live-app=low"}},
		"different page":     {[]any{200, "title", "Something else", "body_hash", "other"}, []string{"wildcard/live-app=low"}},
		"matches named host": {[]any{204, "title", "ACME HOME"}, []string{"wildcard/default-vhost=medium"}},
	} {
		f := wildcardFixture()
		f.service("https://wild1.w.example.com", "wild1.w.example.com", c.rep[0].(int), c.rep[1:]...)
		f.service("https://www.example.com", "www.example.com", 200, "title", "Acme Home", "body_hash", "home")
		f.service("https://nginx.example.com", "www.example.com", 200, "title", "Welcome to nginx!")
		t.Run(name, func(t *testing.T) { wantSet(t, f.derive(t), c.want...) })
	}
}

// A named host's page counts only when it is a 2xx page that is not a challenge, and a name only
// a wildcard answers is no named host: two wildcard zones that serve one page are two low
// findings.
func TestWildcard_NamedPagesOnly(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.wildcard("v.example.com", "203.0.113.21")
	f.host("wild1.v.example.com", "203.0.113.21")
	f.host("down.example.com", "203.0.113.6")
	f.host("cf.example.com", "203.0.113.7")
	f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Shared", "body_hash", "same")
	f.service("https://wild1.v.example.com", "wild1.v.example.com", 200, "title", "Shared", "body_hash", "same")
	f.service("https://down.example.com", "down.example.com", 500, "title", "Shared")
	f.service("https://cf.example.com", "cf.example.com", 200, "title", "Shared", "challenge", "Cloudflare")
	wantSet(t, f.derive(t), "wildcard/live-app=low", "wildcard/live-app=low")
}

// Of the representative's services, the one whose page matches is reported, then HTTPS.
func TestWildcard_ChoosesTheService(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.service("http://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Plain")
	f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Secure")
	x := findingAt(t, f.derive(t), findings.Wildcard, "w.example.com")
	if x.Attrs["url"] != "https://wild1.w.example.com" {
		t.Errorf("url = %v, want the HTTPS service", x.Attrs["url"])
	}

	f.service("https://www.example.com", "www.example.com", 200, "title", "Plain")
	x = findingAt(t, f.derive(t), findings.Wildcard, "w.example.com")
	if x.Type != "default-vhost" || x.Attrs["url"] != "http://wild1.w.example.com" {
		t.Errorf("finding = %s %v, want default-vhost on the HTTP service whose page matches", x.Type, x.Attrs["url"])
	}
}

// Many matching hosts are summarised in the detail and all listed in same_page_as.
func TestWildcard_ManyMatchingHosts(t *testing.T) {
	t.Parallel()
	f := wildcardFixture()
	f.service("https://wild1.w.example.com", "wild1.w.example.com", 200, "title", "Portal")
	var hosts []string
	for _, h := range []string{"a", "b", "c", "d", "e"} {
		name := h + ".example.com"
		hosts = append(hosts, name)
		f.host(name, "203.0.113.5")
		f.service("https://"+name, name, 200, "title", "Portal")
	}
	x := findingAt(t, f.derive(t), findings.Wildcard, "w.example.com")
	if !slices.Equal(x.Attrs["same_page_as"].([]string), hosts) {
		t.Errorf("same_page_as = %v, want %v", x.Attrs["same_page_as"], hosts)
	}
	if !strings.Contains(x.Detail, "a.example.com, b.example.com, c.example.com and 2 more") {
		t.Errorf("detail = %q", x.Detail)
	}
}
