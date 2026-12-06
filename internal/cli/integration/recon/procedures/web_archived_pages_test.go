package procedures_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Each page an archive lists on a current service is requested once, without its query; the
// variants stay unfetched, and a page the crawl fetched is not requested again.
func TestArchivedPages_EachPathOnceWithoutItsQuery(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":            page(`<title>Home</title><a href="/linked">linked</a>`),
		"/linked":      page(`<title>Linked</title>`),
		"/day.php":     page(`<title>Calendar</title><a href="/never">never</a>`),
		"/contact-us/": page(`<title>Contact us</title>`),
	}))
	x.waybackURLs(
		"http://a.example.com/day.php?date=20080404",
		"http://a.example.com/day.php?date=20080405",
		"http://a.example.com/contact-us/",
		"http://a.example.com/linked?utm=1",
		"http://a.example.com/linked",
		"http://a.example.com/gone",
	)
	x.mustRun()

	for uri, want := range map[string]int{"/day.php": 1, "/contact-us/": 1, "/linked": 1, "/gone": 1, "/never": 0,
		"/day.php?date=20080404": 0, "/linked?utm=1": 0} {
		if got := s.count(uri); got != want {
			t.Errorf("%s requested %d times, want %d", uri, got, want)
		}
	}
	fetched := x.table(clitest.Engagement, "urls.csv")
	for url, want := range map[string][2]string{
		"http://a.example.com/day.php":     {"200", "Calendar"},
		"http://a.example.com/contact-us/": {"200", "Contact us"},
		"http://a.example.com/gone":        {"404", ""},
	} {
		r := clitest.Find(fetched, "url", url)
		if r == nil || r["status"] != want[0] || r["title"] != want[1] || !strings.Contains(r["found_by"], "archived-pages") {
			t.Errorf("urls.csv %s = %v, want status %s, title %q, found by archived-pages", url, r, want[0], want[1])
		}
	}
	if r := clitest.Find(fetched, "url", "http://a.example.com/linked"); r == nil || strings.Contains(r["found_by"], "archived-pages") {
		t.Errorf("a page the crawl fetched was also fetched by archived-pages: %v", r)
	}
	unfetched := col(x.table(clitest.Engagement, "unfetched-urls.csv"), "url")
	for _, u := range []string{"http://a.example.com/day.php?date=20080404", "http://a.example.com/linked?utm=1"} {
		if !slices.Contains(unfetched, u) {
			t.Errorf("unfetched-urls.csv lacks %s: %v", u, unfetched)
		}
	}
	if slices.Contains(unfetched, "http://a.example.com/never") {
		t.Error("archived-pages recorded a link of the page it fetched")
	}
}

// A page the crawl links to but does not fetch is still requested by archived-pages, once, and
// its status does not later make it look fetched by the crawl: the run ends rather than
// retiring and requesting the page again in every pass. The timeout turns a loop into a failure.
func TestArchivedPages_PageTheCrawlListsButDoesNotFetch(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":       page(`<title>Home</title><a href="/linked">linked</a>`),
		"/linked": page(`<title>Linked</title>`),
	}))
	x.waybackURLs("http://a.example.com/linked")
	x.mustRun("--crawl-pages", "1", "--timeout", "20s")

	if got := s.count("/linked"); got != 1 {
		t.Errorf("/linked requested %d times, want 1", got)
	}
	r := clitest.Find(x.table(clitest.Engagement, "urls.csv"), "url", "http://a.example.com/linked")
	if r == nil || r["status"] != "200" || !strings.Contains(r["found_by"], "archived-pages") {
		t.Errorf("urls.csv /linked = %v, want status 200, found by archived-pages", r)
	}
}

// A host's HTTPS service is preferred for a page archived over HTTP, and the per-origin cap
// keeps the pages already requested.
func TestArchivedPages_PrefersHTTPSAndCapsEachOrigin(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	plain := x.plain("203.0.113.5", 80, page("plain"))
	secure := x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "a.example.com"}), page("secure"))
	x.waybackURLs("http://a.example.com/b", "http://a.example.com/c", "http://a.example.com/a")
	x.mustRun("--crawl-pages", "1", "--archived-pages-max-per-origin", "2")

	if got := plain.count("/a") + plain.count("/b") + plain.count("/c"); got != 0 {
		t.Errorf("%d archived pages were requested over HTTP while HTTPS answers", got)
	}
	if got := []int{secure.count("/a"), secure.count("/b"), secure.count("/c")}; !slices.Equal(got, []int{1, 1, 0}) {
		t.Errorf("requests for /a, /b, /c = %v, want the first two in URL order", got)
	}
	if w := x.warnings(); !strings.Contains(w, "archived-pages: 1 archived page of https://a.example.com not requested: at most 2 are requested per origin (archived_pages.max_per_origin)") {
		t.Errorf("warnings = %q", w)
	}
}

// Archived pages are target contact: --passive turns them off.
func TestArchivedPages_OffUnderPassive(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.waybackURLs("http://a.example.com/day.php?date=1")
	x.mustPassive()
	if s, reason := stateOf(x.world, "archived-pages"); s != "not-configured" || reason != "passive-only" {
		t.Errorf("archived-pages = %s (%s), want not-configured (passive-only)", s, reason)
	}
}
