package procedures_test

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// sgChallenge answers as SiteGround's bot challenge does, with a cookie of its own.
func sgChallenge(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Sg-Captcha", "challenge")
	w.Header().Set("Set-Cookie", "nevercache-b39818=Y; Max-Age=-1")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`<html><head><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2F"></meta></head></html>`))
}

// A service that answers with a bot challenge is recorded as one: its row names the provider,
// and it has no posture, whose cookies would be the challenge's.
func TestChallenge_FirstSightingIsMarked(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, sgChallenge)
	x.mustRun()

	svc := x.service("http://a.example.com")
	if svc["status"] != "202" || svc["challenge"] != "SiteGround" || svc["cookie_missing_flags"] != "" || svc["current"] != "true" {
		t.Errorf("service = %v, want status 202, challenge SiteGround and no posture", svc)
	}
	root := clitest.Find(x.urls(), "url", "http://a.example.com/")
	if root == nil || root["challenge"] != "SiteGround" || root["status"] != "202" {
		t.Errorf("root URL = %v, want the challenge's status and provider", root)
	}
	if w := x.warnings(); !strings.Contains(w, "crawl: 1 job got a SiteGround bot challenge instead of an answer; its earlier results are kept") ||
		!strings.Contains(w, "httpprobe: 1 job got a SiteGround bot challenge") {
		t.Errorf("warnings = %q, want one for each procedure the challenge answered", w)
	}
}

// Once an origin answers with a bot challenge, the run sends it no archived page, sensitive path
// or favicon request, which would get one too: only the probe's and the crawl's requests for /.
func TestChallenge_LaterRequestsToTheOriginAreNotSent(t *testing.T) {
	t.Parallel()
	x := newWebWith(t, "sensitive-paths")
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, sgChallenge)
	x.waybackURLs("http://a.example.com/contact-us/", "http://a.example.com/day.php?date=20080404")
	x.mustRun()

	if got := s.uris(); !slices.Equal(got, []string{"/"}) || s.hits() != 2 {
		t.Errorf("requests = %v (%d), want / from the probe and the crawl only", got, s.hits())
	}
	if w := x.warnings(); !strings.Contains(w, "archived-pages: 2 jobs got a SiteGround bot challenge") ||
		!strings.Contains(w, "sensitive-paths: ") {
		t.Errorf("warnings = %q", w)
	}
	if r := clitest.Find(x.urls(), "url", "http://a.example.com/contact-us/"); r == nil || r["status"] != "" {
		t.Errorf("an archived page of a challenged origin = %v, want it unfetched", r)
	}
}

// A refresh that meets a bot challenge keeps what earlier runs found: nothing becomes gone, and
// the challenge replaces neither the service's page nor a crawled page's.
func TestChallenge_RefreshKeepsEarlierResults(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	var challenged atomic.Bool
	site := routes(map[string]http.HandlerFunc{
		"/":        page(`<title>Home</title><a href="/contact">contact</a>`),
		"/contact": page(`<title>Contact us</title>`),
	})
	x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) {
		if challenged.Load() {
			sgChallenge(w, r)
			return
		}
		site(w, r)
	})
	x.mustRun()
	challenged.Store(true)
	x.mustRun()

	svc := x.service("http://a.example.com")
	if svc["status"] != "200" || svc["title"] != "Home" || svc["challenge"] != "" || svc["current"] != "true" {
		t.Errorf("service = %v, want the earlier answer kept", svc)
	}
	for url, title := range map[string]string{"http://a.example.com/": "Home", "http://a.example.com/contact": "Contact us"} {
		r := clitest.Find(x.urls(), "url", url)
		if r == nil || r["current"] != "true" || r["status"] != "200" || r["title"] != title || r["challenge"] != "" {
			t.Errorf("%s = %v, want the earlier answer kept and current", url, r)
		}
	}
	if got := x.file(clitest.Engagement, "changes.csv"); strings.Contains(got, ",gone,") {
		t.Errorf("a challenge made results gone:\n%s", got)
	}

	// Once the challenge lifts, a refresh updates the results as usual.
	challenged.Store(false)
	x.mustRun()
	if r := clitest.Find(x.urls(), "url", "http://a.example.com/contact"); r == nil || r["current"] != "true" {
		t.Errorf("contact page after the challenge lifted = %v", r)
	}
}
