package findings_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// owner gives an address an origin AS.
func (f *fixture) owner(addr string, asn int) {
	if f.owners == nil {
		f.owners = map[netip.Addr]provider.Owner{}
	}
	f.owners[netip.MustParseAddr(addr)] = provider.Owner{ASN: asn, Holder: "AS", Known: true}
}

// silent records that nothing answered HTTP or HTTPS on the name's standard ports.
func (f *fixture) silent(name string) {
	f.add(rec("no_web_service", "http://"+name, "host", name, "reason", "refused"))
	f.add(rec("no_web_service", "https://"+name, "host", name, "reason", "timeout"))
}

// gcpASN is Google Cloud's, a hyperscaler in providers.yaml.
const gcpASN = 396982

// An in-scope A record to a cloud machine's address where nothing answers is a low takeover.
func TestTakeoverDanglingAddress(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("old.example.com", "203.0.113.10")
	f.add(rec("resolution", "old.example.com|A|203.0.113.10", "name", "old.example.com", "type", "A", "value", "203.0.113.10"))
	f.owner("203.0.113.10", gcpASN)
	f.silent("old.example.com")
	got := f.derive(t)
	wantSet(t, got, "takeover/dangling-address=low")
	if len(got) != 1 {
		return
	}
	g := got[0]
	if g.Target != "old.example.com" || g.Attrs["provider"] != "gcp" || g.Attrs["service"] != "gcp" {
		t.Errorf("finding = %+v", g)
	}
	if want := "old.example.com has an address record to 203.0.113.10 (gcp), where nothing answered HTTP on port 80 or HTTPS on 443 and no port is known to be open"; g.Detail != want {
		t.Errorf("detail = %q, want %q", g.Detail, want)
	}
	for _, want := range []kinds.Ref{
		{Kind: "no_web_service", Key: "http://old.example.com"},
		{Kind: "no_web_service", Key: "https://old.example.com"},
		{Kind: "resolution", Key: "old.example.com|A|203.0.113.10"},
	} {
		if !slices.Contains(g.Evidence, want) {
			t.Errorf("evidence %v lacks %v", g.Evidence, want)
		}
	}
}

// Only a silent name whose own address is a cloud machine's qualifies.
func TestTakeoverDanglingAddress_Not(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*fixture){
		"never probed, as under --passive": func(f *fixture) { f.recs["no_web_service"] = nil },
		"only HTTP probed": func(f *fixture) {
			f.recs["no_web_service"] = f.recs["no_web_service"][:1]
		},
		"the silence is not current": func(f *fixture) {
			for i := range f.recs["no_web_service"] {
				f.recs["no_web_service"][i].Current = false
			}
		},
		"a web service answered on another port": func(f *fixture) {
			f.service("https://old.example.com:8443", "old.example.com", 200)
		},
		"a port is open": func(f *fixture) {
			f.add(rec("open_port", "203.0.113.10:22", "ip", "203.0.113.10", "port", 22, "banner", "SSH-2.0"))
		},
		"a third party reports a port": func(f *fixture) {
			f.add(rec("reported_port", "203.0.113.10:8080", "ip", "203.0.113.10", "port", 8080))
		},
		"owner unknown": func(f *fixture) { f.owners = nil },
		"a CDN's address": func(f *fixture) {
			f.owners = nil
			f.owner("203.0.113.10", 13335) // Cloudflare
		},
		"an alias, not an address of its own": func(f *fixture) {
			f.cname("old.example.com", "app.cloud.test")
		},
		"excluded host": func(f *fixture) { f.excl = []string{"old.example.com"} },
	} {
		f := newFixture()
		f.host("old.example.com", "203.0.113.10")
		f.owner("203.0.113.10", gcpASN)
		f.silent("old.example.com")
		mod(f)
		for _, g := range f.derive(t) {
			if g.Category == "takeover" {
				t.Errorf("%s: finding %s/%s %s", name, g.Category, g.Type, g.Target)
			}
		}
	}
}

// A name whose every service, redirects aside, is the CDN's error for its origin is one low
// finding, on its HTTPS service.
func TestOriginDown(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("cf.example.com", "203.0.113.20")
	f.service("http://cf.example.com", "cf.example.com", 301, "server", "cloudflare")
	f.service("https://cf.example.com", "cf.example.com", 521, "server", "cloudflare")
	f.host("cfront.example.com", "203.0.113.21")
	f.service("http://cfront.example.com", "cfront.example.com", 502, "server", "CloudFront",
		"title", "ERROR: The request could not be satisfied")
	f.service("https://cfront.example.com", "cfront.example.com", 504, "server", "CloudFront",
		"title", "ERROR: The request could not be satisfied")
	got := f.derive(t)
	wantSet(t, got, "web-posture/origin-down=low", "web-posture/origin-down=low")
	by := map[string]findings.Finding{}
	for _, g := range got {
		by[g.Target] = g
	}
	cf, ok := by["https://cf.example.com"]
	if !ok {
		t.Fatalf("findings = %v", got)
	}
	if want := "Cloudflare answers for cf.example.com but cannot reach the site behind it: https://cf.example.com answered 521"; cf.Detail != want {
		t.Errorf("detail = %q, want %q", cf.Detail, want)
	}
	if cf.Attrs["url"] != "https://cf.example.com" || len(cf.Evidence) != 2 {
		t.Errorf("finding = %+v", cf)
	}
	if g, ok := by["https://cfront.example.com"]; !ok ||
		g.Detail != "CloudFront answers for cfront.example.com but cannot reach the site behind it: http://cfront.example.com answered 502, https://cfront.example.com answered 504" {
		t.Errorf("CloudFront finding = %+v", g)
	}
}

// A site that answers on any service, or an error that is not the CDN's, is no origin-down.
func TestOriginDown_Not(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*fixture){
		"one service answers": func(f *fixture) {
			f.service("http://cf.example.com", "cf.example.com", 200, "server", "cloudflare")
		},
		"not Cloudflare's 52x": func(f *fixture) {
			f.recs["web_service"] = nil
			f.service("https://cf.example.com", "cf.example.com", 521, "server", "nginx")
		},
		"Cloudflare's 500 is the origin's": func(f *fixture) {
			f.recs["web_service"] = nil
			f.service("https://cf.example.com", "cf.example.com", 500, "server", "cloudflare")
		},
		"a 502 without CloudFront's page": func(f *fixture) {
			f.recs["web_service"] = nil
			f.service("https://cf.example.com", "cf.example.com", 502, "server", "CloudFront", "title", "Bad gateway")
		},
		"only redirects": func(f *fixture) {
			f.recs["web_service"] = nil
			f.service("http://cf.example.com", "cf.example.com", 301)
		},
	} {
		f := newFixture()
		f.host("cf.example.com", "203.0.113.20")
		f.service("https://cf.example.com", "cf.example.com", 522, "server", "cloudflare")
		mod(f)
		for _, g := range f.derive(t) {
			if g.Type == "origin-down" {
				t.Errorf("%s: finding %s", name, g.Target)
			}
		}
	}
}
