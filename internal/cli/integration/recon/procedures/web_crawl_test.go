package procedures_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- The light crawl ---

const crawlRootHTML = `<html><body>
<a href="/p1">1</a> <a href="/p2">2</a> <a href="/p3">3</a>
<a href="/robots.txt">robots</a> <a href="/sitemap.xml">sitemap</a>
<a href="/img/logo.png">logo</a>
<a href="https://a.example.com/other-scheme">different scheme</a>
<a href="http://b.example.com/x">another in-scope host</a>
<a href="http://off.example.net/y">off scope</a>
<form action="/submit" method="post"><input name="q"></form>
<script src="/app.js"></script><link rel="stylesheet" href="/s.css">
<iframe src="/frame"></iframe><map><area href="/area" shape="rect" coords="0,0,1,1"></map>
</body></html>`

func crawlFixture(t *testing.T) (*web, *site) {
	t.Helper()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":                  page(crawlRootHTML),
		"/p1":                page("<title>  Page\n\tone </title><a href=\"/p1/deeper\">d</a>"),
		"/p1/deeper":         page(`<a href="/p1/deeper/deepest">dd</a>`),
		"/p1/deeper/deepest": page("end"),
		"/p2":                page("p2"), "/p3": page("p3"), "/frame": page("frame"), "/area": page("area"),
	}))
	return x, s
}

func TestCrawl_FetchesAndRecords(t *testing.T) {
	t.Parallel()
	x, s := crawlFixture(t)
	x.mustRun("--crawl-depth", "2", "--crawl-pages", "100")

	for _, u := range []string{"/", "/p1", "/p2", "/p3", "/frame", "/area", "/p1/deeper"} {
		if s.count(u) == 0 {
			t.Errorf("%s was not crawled: %v", u, s.uris())
		}
	}
	if s.count("/") != 2 {
		t.Errorf("/ requested %d times, want 2 (the probe and the crawl's root)", s.count("/"))
	}
	if s.count("/p1/deeper/deepest") != 0 {
		t.Error("depth 3 was fetched with a depth limit of 2")
	}
	for _, u := range []string{"/robots.txt", "/sitemap.xml"} {
		if s.count(u) != 1 {
			t.Errorf("%s fetched %d times, want once (read as a list, not crawled as a page)", u, s.count(u))
		}
	}
	for _, u := range []string{"/submit", "/s.css", "/img/logo.png", "/other-scheme", "/x", "/y"} {
		if s.count(u) != 0 {
			t.Errorf("%s must be recorded or ignored, never fetched", u)
		}
	}
	// Crawling records script references; jsparse fetches them separately.
	if s.count("/app.js") != 1 {
		t.Errorf("/app.js fetched %d times, want once (by jsparse, not the crawl)", s.count("/app.js"))
	}
	if !s.onlyGET() {
		t.Errorf("non-GET request: %+v", s.requests())
	}

	rows := x.urls()
	for url, status := range map[string]string{
		"http://a.example.com/p1": "200", "http://a.example.com/p1/deeper": "200", "http://a.example.com/p1/deeper/deepest": "",
		"http://a.example.com/submit": "", "http://a.example.com/app.js": "", "http://a.example.com/s.css": "",
		"http://a.example.com/img/logo.png": "", "https://a.example.com/other-scheme": "", "http://b.example.com/x": "",
	} {
		r := clitest.Find(rows, "url", url)
		if r == nil || r["status"] != status || !strings.Contains(r["found_by"], "crawl") {
			t.Errorf("%s = %v, want status %q found by crawl", url, r, status)
		}
	}
	// A fetched HTML page's title is recorded with its URL, whitespace collapsed; a page with
	// none, or a URL never fetched, has an empty title.
	for url, title := range map[string]string{
		"http://a.example.com/p1": "Page one", "http://a.example.com/p2": "", "http://a.example.com/app.js": "",
	} {
		if r := clitest.Find(rows, "url", url); r == nil || r["title"] != title {
			t.Errorf("%s = %v, want title %q", url, r, title)
		}
	}
	for _, u := range x.urlSet() {
		if strings.Contains(u, "off.example.net") {
			t.Errorf("an off-scope link was recorded: %s", u)
		}
	}
	// An in-scope link host becomes a hostname; an off-scope one is neither a hostname nor a candidate.
	if got := x.observedBy("hostname", "crawl"); !slices.Equal(got, []string{"b.example.com"}) {
		t.Errorf("crawl hostnames = %v, want only b.example.com", got)
	}
	if hosts := x.lines(clitest.Engagement, "subdomains.txt"); !slices.Contains(hosts, "b.example.com") {
		t.Errorf("subdomains.txt = %v", hosts)
	}
	for _, c := range x.table(clitest.Engagement, "candidates.csv") {
		if strings.Contains(c["value"], "example.net") {
			t.Errorf("an off-scope link host became a candidate: %v", c)
		}
	}
}

func TestCrawl_RelativeLinksResolveAgainstBaseHref(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":                 page(`<html><head><base href="/static/app/"></head><body><a href="login">l</a><a href="/abs">a</a></body></html>`),
		"/static/app/login": page("login"),
		"/abs":              page("abs"),
	}))
	x.mustRun()

	if s.count("/static/app/login") != 1 || s.count("/login") != 0 || s.count("/abs") != 1 {
		t.Errorf("crawled %v, want /static/app/login and /abs", s.uris())
	}
	urls := x.urlSet()
	if !slices.Contains(urls, "http://a.example.com/static/app/login") || slices.Contains(urls, "http://a.example.com/login") {
		t.Errorf("urls.csv = %v", urls)
	}
}

func TestCrawl_PageAndDepthCaps(t *testing.T) {
	t.Parallel()
	t.Run("pages count the root", func(t *testing.T) {
		t.Parallel()
		x, s := crawlFixture(t)
		x.mustRun("--crawl-pages", "3", "--skip", "jsparse") // the page limit is the crawl's; jsparse would add the script
		if got := s.pageURIs(); !slices.Equal(got, []string{"/", "/p1", "/p2"}) {
			t.Errorf("fetched %v, want the root and the first two links in document order", got)
		}
	})
	t.Run("depth 0 is the root only", func(t *testing.T) {
		t.Parallel()
		x, s := crawlFixture(t)
		x.mustRun("--crawl-depth", "0", "--skip", "jsparse")
		if got := s.pageURIs(); !slices.Equal(got, []string{"/"}) {
			t.Errorf("fetched %v", got)
		}
		if u := clitest.Find(x.urls(), "url", "http://a.example.com/p1"); u == nil || u["status"] != "" {
			t.Errorf("links on the root are still recorded: %v", u)
		}
	})
}

func TestCrawl_RecordedURLsAreCappedAt20TimesPages(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	var links strings.Builder
	for i := range 100 {
		fmt.Fprintf(&links, `<a href="/l%d">l</a>`, i)
	}
	x.plain("203.0.113.5", 80, page(links.String()))
	x.mustRun("--crawl-pages", "2")
	n := 0
	for _, r := range x.urls() {
		if r["found_by"] == "crawl" {
			n++
		}
	}
	if n != 40 {
		t.Errorf("crawl recorded %d urls, want the 20×P = 40 cap", n)
	}
}

func TestCrawl_Errors(t *testing.T) {
	t.Parallel()
	t.Run("a failing non-root page is skipped and the job completes", func(t *testing.T) {
		t.Parallel()
		x := newWeb(t)
		x.names("a.example.com")
		x.host("a.example.com", "203.0.113.5")
		s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
			"/":   page(`<a href="/ok">ok</a><a href="/slow">slow</a>`),
			"/ok": page("ok"),
			"/slow": func(w http.ResponseWriter, r *http.Request) { // past the 1 s timeout
				select {
				case <-r.Context().Done():
				case <-time.After(1500 * time.Millisecond):
				}
			},
		}))
		x.mustRun()
		if got := x.completedKeys("crawl"); !slices.Equal(got, []string{"http://a.example.com|depth=2|pages=100"}) {
			t.Errorf("crawl jobs = %v", got)
		}
		if s.count("/ok") == 0 {
			t.Error("pages after the failing one were not crawled")
		}
		if !slices.Contains(x.urlSet(), "http://a.example.com/slow") {
			t.Errorf("the link to the slow page is still recorded: %v", x.urlSet())
		}
	})
	t.Run("a failing root page fails the job and is retried next run", func(t *testing.T) {
		t.Parallel()
		x := newWeb(t)
		x.names("a.example.com")
		x.host("a.example.com", "203.0.113.5")
		var n atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) {
			// Request 1 for / is the probe's; request 2 is the crawl's root, which dies mid-body.
			if r.URL.Path == "/" && n.Add(1) >= 2 && fail.Load() {
				w.Header().Set("Content-Length", "1000")
				_, _ = w.Write([]byte("short"))
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}
			page(`<a href="/next">n</a>`)(w, r)
		})
		x.partialRun("crawl", 1)
		if got := x.completedKeys("crawl"); len(got) != 0 {
			t.Errorf("a failed root must not complete the job: %v", got)
		}
		if st, _ := stateOf(x.world, "crawl"); st != "failed" {
			t.Errorf("crawl = %s, want failed", st)
		}
		fail.Store(false)
		x.mustRun()
		if got := x.completedKeys("crawl"); !slices.Equal(got, []string{"http://a.example.com|depth=2|pages=100"}) {
			t.Errorf("retry: crawl jobs = %v", got)
		}
	})
}

func TestCrawl_RootRedirectToAnotherOriginEndsTheCrawl(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, redirectTo(301, "https://a.example.com/landing"))
	s443 := x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "a.example.com", dns: []string{"a.example.com"}}),
		routes(map[string]http.HandlerFunc{
			"/":        page("home"),
			"/landing": page(`<a href="/inner">i</a>`),
			"/inner":   page("inner"),
		}))
	x.mustRun()

	// Probe/icon redirects may follow to HTTPS, but the original HTTP-origin crawl must
	// stay within its origin.
	if s443.count("/landing") != 2 {
		t.Errorf("/landing requested %d times, want 2 (the probe and its icon request only)", s443.count("/landing"))
	}
	if s443.count("/inner") != 0 {
		t.Error("the http service's crawl continued on another origin")
	}
	if u := clitest.Find(x.urls(), "url", "https://a.example.com/landing"); u == nil || !strings.Contains(u["found_by"], "crawl") {
		t.Errorf("the redirect target must be recorded by the crawl: %v", u)
	}
	if got := x.completedKeys("crawl"); !slices.Contains(got, "http://a.example.com|depth=2|pages=100") {
		t.Errorf("the http service's crawl must complete: %v", got)
	}
}

func TestCrawl_SameOriginRedirectsAreFollowedAndOnlyHTMLIsParsed(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":           page(`<a href="/old">o</a><a href="/notes">n</a><a href="/to-robots">r</a>`),
		"/old":        redirectTo(301, "/new"),
		"/to-robots":  redirectTo(301, "/robots.txt"),
		"/robots.txt": page("User-agent: *"),
		"/new":        page(`<a href="/newer">x</a>`),
		"/newer":      page("newer"),
		"/notes": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`<a href="/hidden">h</a>`))
		},
		"/hidden": page("hidden"),
	}))
	x.mustRun("--crawl-depth", "3")
	if s.count("/new") == 0 || s.count("/newer") == 0 {
		t.Errorf("a same-origin redirect was not followed: %v", s.uris())
	}
	if s.count("/hidden") != 0 {
		t.Error("links in a text/plain body were followed")
	}
	if s.count("/robots.txt") != 1 {
		t.Errorf("robots.txt fetched %d times, want once", s.count("/robots.txt"))
	}
}

// robots/sitemaps supply crawl paths; Disallow is discovery evidence rather than a crawl
// prohibition.
func TestCrawl_ReadsRobotsAndSitemaps(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	xml := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(body))
		}
	}
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/": page(`<a href="/linked">l</a>`),
		"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /\nDisallow: /private/ # staff only\nAllow: /api/*.json\n" +
				"Sitemap: http://a.example.com/index.xml\nSitemap: http://off.example.net/sm.xml\n"))
		},
		"/sitemap.xml": xml(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc> http://a.example.com/from-sitemap </loc></url><url><loc>http://off.example.net/z</loc></url></urlset>`),
		"/index.xml": xml(`<sitemapindex><sitemap><loc>http://a.example.com/more.xml</loc></sitemap></sitemapindex>`),
		"/more.xml":  xml(`<urlset><url><loc>http://a.example.com/from-index</loc></url></urlset>`),
		"/linked":    page("linked"), "/private/": page("private"), "/api/": page("api"),
		"/from-sitemap": page("s"), "/from-index": page("i"),
	}))
	x.mustRun()

	for _, u := range []string{"/linked", "/private/", "/api/", "/index.xml", "/more.xml", "/from-sitemap", "/from-index"} {
		if s.count(u) != 1 {
			t.Errorf("%s fetched %d times, want once: %v", u, s.count(u), s.uris())
		}
	}
	rows := x.urls()
	for _, u := range []string{"http://a.example.com/robots.txt", "http://a.example.com/sitemap.xml", "http://a.example.com/private/", "http://a.example.com/from-index"} {
		if r := clitest.Find(rows, "url", u); r == nil || r["status"] != "200" || !strings.Contains(r["found_by"], "crawl") {
			t.Errorf("%s = %v, want status 200 found by crawl", u, r)
		}
	}
	for _, u := range x.urlSet() {
		if strings.Contains(u, "off.example.net") {
			t.Errorf("an off-scope URL from a list was recorded: %s", u)
		}
	}
}

// A sitemap that robots.txt names is read as a sitemap even when the root page links to it.
func TestCrawl_ReadsASitemapThePageAlsoLinks(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	xml := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(body))
		}
	}
	s := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/": page(`<a href="/index.xml">sitemap</a>`),
		"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Sitemap: http://a.example.com/index.xml\n"))
		},
		"/index.xml":  xml(`<sitemapindex><sitemap><loc>http://a.example.com/more.xml</loc></sitemap></sitemapindex>`),
		"/more.xml":   xml(`<urlset><url><loc>http://a.example.com/from-index</loc></url></urlset>`),
		"/from-index": page("i"),
	}))
	x.mustRun()
	for _, u := range []string{"/index.xml", "/more.xml", "/from-index"} {
		if s.count(u) != 1 {
			t.Errorf("%s fetched %d times, want once: %v", u, s.count(u), s.uris())
		}
	}
}

// A robots.txt path starting with "//" is a path on the service, not a link to another host.
func TestCrawl_RobotsPathWithTwoSlashesStaysOnTheService(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com", "b.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/": page("root"),
		"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Disallow: //b.example.com/x\n"))
		},
	}))
	x.mustRun()
	urls := x.urlSet()
	if slices.Contains(urls, "http://b.example.com/x") {
		t.Errorf("a robots path was recorded as another host: %v", urls)
	}
	if !slices.Contains(urls, "http://a.example.com//b.example.com/x") {
		t.Errorf("urls = %v, want http://a.example.com//b.example.com/x", urls)
	}
}

// A service without robots.txt or a sitemap adds no rows for them.
func TestCrawl_MissingListsAreNotRecorded(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("a.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{"/": page("root")}))
	x.mustRun()
	for _, u := range x.urlSet() {
		if strings.HasSuffix(u, "/robots.txt") || strings.HasSuffix(u, "/sitemap.xml") {
			t.Errorf("a missing list was recorded: %s", u)
		}
	}
}

func TestCrawl_DisabledAndSettingsAreInTheJobKey(t *testing.T) {
	t.Parallel()
	x, s := crawlFixture(t)
	x.mustRun("--crawl-pages", "0")
	if st, reason := stateOf(x.world, "crawl"); st != "not-configured" || reason != "disabled" {
		t.Errorf("crawl = %s (%s), want not-configured (disabled)", st, reason)
	}
	if s.hits() != 2 || len(x.completedKeys("crawl")) != 0 { // the probe's GET / and its favicon
		t.Errorf("a disabled crawl sent requests or completed jobs: hits=%d keys=%v", s.hits(), x.completedKeys("crawl"))
	}
	x.mustRun("--resume")
	key := func(d, p int) string { return fmt.Sprintf("http://a.example.com|depth=%d|pages=%d", d, p) }
	if got := x.completedKeys("crawl"); !slices.Equal(got, []string{key(2, 100)}) {
		t.Errorf("default crawl keys = %v", got)
	}
	x.mustRun("--resume", "--crawl-depth", "1")
	x.mustRun("--resume", "--crawl-pages", "50")
	want := []string{key(1, 100), key(2, 100), key(2, 50)}
	slices.Sort(want)
	if got := x.completedKeys("crawl"); !slices.Equal(got, want) {
		t.Errorf("crawl keys = %v, want %v: changing depth or pages must create new jobs", got, want)
	}
}
