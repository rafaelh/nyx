package web

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/weburl"
)

// Crawl limits version work but cannot inflate candidate evidence beyond the service identity.
func TestCrawlEvidenceDropsTheLimits(t *testing.T) {
	t.Parallel()
	var s *Crawl
	for _, key := range []string{"https://a.example.com|depth=2|pages=100", "https://a.example.com|depth=3|pages=50"} {
		if src, item := s.Evidence(key); src != "crawl" || item != "https://a.example.com" {
			t.Errorf("Evidence(%q) = %q, %q", key, src, item)
		}
	}
}

// A normalised URL's origin is the service key weburl.Origin builds.
func TestOriginOfMatchesTheServiceKey(t *testing.T) {
	t.Parallel()
	if u, _ := weburl.NormaliseURL("http://[2001:db8:0::1]:8080/x"); weburl.OriginOfURL(u) != weburl.Origin("http", "2001:db8::1", 8080) {
		t.Errorf("weburl.OriginOfURL(%q) = %q", u, weburl.OriginOfURL(u))
	}
}

func TestLinksReadsTheFirstBaseHref(t *testing.T) {
	t.Parallel()
	pg, ok := parsePage([]byte(`<html><head><base href="/static/app/"><base href="/other/"></head><body><a href="login">x</a></body></html>`))
	if !ok {
		t.Fatal("unparsable page")
	}
	if l := pg.links(); l.base != "/static/app/" || len(l.follow) != 1 || l.follow[0] != "login" {
		t.Errorf("links = %+v", l)
	}
}

// nyx runs no script, so it follows the links a browser without scripting shows, and frames.
func TestLinksFollowsNoscriptLinksAndFrames(t *testing.T) {
	t.Parallel()
	pg, ok := parsePage([]byte(`<html><body><noscript><a href="/plain">x</a></noscript></body></html>`))
	if !ok {
		t.Fatal("unparsable page")
	}
	if l := pg.links(); !slices.Equal(l.follow, []string{"/plain"}) {
		t.Errorf("noscript links = %+v", l)
	}
	pg, _ = parsePage([]byte(`<html><frameset><frame src="/menu"><frame src="/main"></frameset></html>`))
	if l := pg.links(); !slices.Equal(l.follow, []string{"/menu", "/main"}) {
		t.Errorf("frameset links = %+v", l)
	}
}

// A redirect to the responding host's own name, written another way, is not another host.
func TestOtherHostIgnoresTheSameNameWrittenDifferently(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"www.example.com.", "www.example.com"} {
		if d, ok := otherHost(host, "www.example.com"); ok {
			t.Errorf("otherHost(%q) = %q", host, d)
		}
	}
	if d, ok := otherHost("login.example.com", "www.example.com"); !ok || d != "login.example.com" {
		t.Errorf("otherHost(login) = %q, %v", d, ok)
	}
}
