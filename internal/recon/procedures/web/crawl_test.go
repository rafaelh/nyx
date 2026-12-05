package web

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

const testOrigin = "https://www.example.com"

// testCrawler is a crawler with a budget of pages and nothing fetched.
func testCrawler(pages int) *crawler {
	return &crawler{
		ctx:      context.Background(),
		in:       crawlInput{host: "www.example.com", origin: testOrigin, pages: pages, unit: serviceUnit(testOrigin, nil)},
		recorded: map[string]int{}, storage: map[string]*storageRef{}, scripts: map[string]bool{},
		ids:  newIdentifierSet(testOrigin, "www.example.com", newObsSet()),
		keep: func(string) bool { return true },
	}
}

// keysOf returns the keys of the observations of kind.
func keysOf(obs []run.Observation, kind string) map[string]bool {
	out := map[string]bool{}
	for _, o := range obs {
		if o.Kind == kind {
			out[o.Key] = true
		}
	}
	return out
}

// A script on a host the names' cap left out is not recorded, like a URL on that host.
func TestCrawlLeavesOutTheScriptsOfAHostTheCapLeftOut(t *testing.T) {
	t.Parallel()
	c := testCrawler(10)
	names := hostsFrom("h", 0, maxTextNames+1)
	for _, n := range names {
		c.names.add(n)
	}
	taken, late := "https://"+names[0]+"/a.js", "https://"+names[maxTextNames]+"/a.js"
	external := "https://cdn.other.test/lib.js"
	for _, u := range []string{taken, late, external} {
		c.scriptRef(u)
	}
	got := keysOf(c.observations(), kinds.Script.Name())
	if !got[taken] || !got[external] {
		t.Errorf("scripts = %v, want %s and %s", got, taken, external)
	}
	if got[late] {
		t.Errorf("scripts = %v, recorded %s whose host the cap left out", got, late)
	}
}

// Storage references are capped like recorded URLs and scripts.
func TestCrawlCapsStorageReferences(t *testing.T) {
	t.Parallel()
	const pages = 2
	c := testCrawler(pages)
	for i := range urlsPerPage*pages + 5 {
		c.storageRef(fmt.Sprintf("https://bucket.s3.amazonaws.com/%d.png", i), "img", testOrigin+"/")
	}
	if got := len(keysOf(c.observations(), kinds.StorageRef.Name())); got != urlsPerPage*pages {
		t.Errorf("recorded %d storage references, want the cap %d", got, urlsPerPage*pages)
	}
}

// A line past bufio's 64 KiB default does not stop the robots.txt lines after it being read.
func TestParseRobotsReadsPastALongLine(t *testing.T) {
	t.Parallel()
	body := "# " + strings.Repeat("x", 100<<10) + "\nDisallow: /admin\nSitemap: https://www.example.com/s.xml\n"
	paths, sitemaps := parseRobots([]byte(body))
	if len(paths) != 1 || paths[0] != "/admin" || len(sitemaps) != 1 || sitemaps[0] != "https://www.example.com/s.xml" {
		t.Errorf("parseRobots = %v, %v, want [/admin], [https://www.example.com/s.xml]", paths, sitemaps)
	}
}

// A sitemap declaring an encoding other than UTF-8 still gives its URLs.
func TestParseSitemapReadsADeclaredEncoding(t *testing.T) {
	t.Parallel()
	body := `<?xml version="1.0" encoding="ISO-8859-1"?><urlset><url><loc>https://www.example.com/a</loc></url></urlset>`
	if locs, index := parseSitemap([]byte(body)); len(locs) != 1 || locs[0] != "https://www.example.com/a" || index {
		t.Errorf("parseSitemap = %v, %v, want [https://www.example.com/a], false", locs, index)
	}
}

// An image sitemap's image:loc names an image, not a page.
func TestParseSitemapSkipsExtensionLocs(t *testing.T) {
	t.Parallel()
	body := `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">` +
		`<url><loc>https://www.example.com/a</loc><image:image><image:loc>https://cdn.example.com/a.jpg</image:loc></image:image></url></urlset>`
	if locs, _ := parseSitemap([]byte(body)); len(locs) != 1 || locs[0] != "https://www.example.com/a" {
		t.Errorf("parseSitemap = %v, want [https://www.example.com/a]", locs)
	}
}

// A byte order mark does not hide the first robots.txt line.
func TestParseRobotsSkipsAByteOrderMark(t *testing.T) {
	t.Parallel()
	if _, sitemaps := parseRobots([]byte("\xef\xbb\xbfSitemap: https://www.example.com/s.xml\n")); len(sitemaps) != 1 {
		t.Errorf("parseRobots sitemaps = %v, want [https://www.example.com/s.xml]", sitemaps)
	}
}

// jsparse's evidence is the script URL, even when the URL's query holds the key's separator.
func TestJSParseEvidenceKeepsTheWholeScriptURL(t *testing.T) {
	t.Parallel()
	var p *JSParse
	for _, u := range []string{"https://a.example.com/x.js", "https://a.example.com/x.js?v|p=1"} {
		if src, item := p.Evidence(u + "|p=" + parserHash); src != "jsparse" || item != u {
			t.Errorf("Evidence(%q) = %q, %q, want jsparse, %q", u+"|p="+parserHash, src, item, u)
		}
	}
}
