package procedures_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

func TestWebPlumbing_FilesAreSortedSafeDatedAndCounted(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("b.example.com", "a.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.host("b.example.com", "203.0.113.6")
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<title>=HYPERLINK("http://evil/","x")</title><a href="/z">z</a><a href="/a">a</a>`)
		},
		"/z": page("z"), "/a": page("a"),
	}))
	x.plain("203.0.113.6", 80, page("<title>plain</title>"))
	x.mustRun()

	if hdr, _, _ := strings.Cut(x.file(clitest.Engagement, "web-services.csv"), "\n"); hdr !=
		"url,host,port,scheme,status,title,server,technologies,redirect,final_url,tls_subject,tls_sans,tls_issuer,tls_expiry,tls_version,tls_cipher,tls_trust,hsts,insecure_cookies,directory_listing,version_disclosure,analytics_ids,pixel_ids,favicon_hash,copyright,current,first_seen,last_seen" {
		t.Errorf("web-services.csv header = %q", hdr)
	}
	if hdr, _, _ := strings.Cut(x.file(clitest.Engagement, "urls.csv"), "\n"); hdr != "url,host,status,title,found_by,technologies,current,first_seen,last_seen" {
		t.Errorf("urls.csv header = %q", hdr)
	}
	for _, f := range []string{"web-services.csv", "urls.csv"} {
		var urls []string
		for _, r := range x.table(clitest.Engagement, f) {
			urls = append(urls, r["url"])
			if r["first_seen"] != "2026-11-01" || r["last_seen"] != "2026-11-01" || r["current"] != "true" {
				t.Errorf("%s dates: %v", f, r)
			}
		}
		if len(urls) == 0 || !slices.IsSorted(urls) {
			t.Errorf("%s must be non-empty and sorted: %v", f, urls)
		}
	}
	if raw := x.file(clitest.Engagement, "web-services.csv"); strings.Contains(raw, ",=HYPERLINK") || !strings.Contains(raw, `'=HYPERLINK`) {
		t.Errorf("a title starting with = must be neutralised:\n%s", raw)
	}

	// Discovery kinds differ deliberately: web services print, URLs count, HTTP-port
	// evidence stays internal.
	evs := x.h.Events()
	var printed []string
	for _, e := range clitest.OfType(evs, "found") {
		switch c := e.StringValue("category"); {
		case c == "web service":
			printed = append(printed, e.StringValue("value"))
		case c == "url" || strings.Contains(c, "http"):
			t.Errorf("unexpected found line: %v", e)
		}
	}
	slices.Sort(printed)
	if strings.Join(printed, ",") != "http://a.example.com,http://b.example.com" {
		t.Errorf("printed web services = %v", printed)
	}
	for _, cat := range []string{"web services", "urls"} {
		file := map[string]string{"web services": "web-services.csv", "urls": "urls.csv"}[cat]
		rows := len(current(x.table(clitest.Engagement, file)))
		if got := x.h.Total(cat); got != rows || rows == 0 {
			t.Errorf("summary %s = %d, %s has %d current rows", cat, got, file, rows)
		}
	}
	sums := clitest.OfType(evs, "summary")
	for k := range sums[len(sums)-1]["totals"].(map[string]any) {
		if strings.Contains(k, "http") {
			t.Errorf("summary counts the internal kind: %q", k)
		}
	}

	// An idle rerun preserves output and state.
	before := map[string]string{}
	for _, f := range []string{"web-services.csv", "urls.csv", "subdomains.txt"} {
		before[f] = x.file(clitest.Engagement, f)
	}
	x.mustRun()
	for f, b := range before {
		if after := x.file(clitest.Engagement, f); after != b {
			t.Errorf("%s changed on an idle re-run", f)
		}
	}
}
