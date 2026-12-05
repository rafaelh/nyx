package output_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// technologies.csv has a row per technology, version, host and port, from probed services,
// fetched URLs and Shodan's HTTP banners, with Wappalyzer's categories and CPE.
func TestTechnologiesFile(t *testing.T) {
	t.Parallel()
	dir := newDir(t)
	withProducers := func(r store.Record, p ...string) store.Record { r.Producers = p; return r }
	snap := snapshot(map[string][]store.Record{
		"web_service": {
			srec("web_service", "https://www.example.com", true, "host", "www.example.com", "port", 443.0, "scheme", "https",
				"technologies", "Nginx:1.25.3;PHP"),
			srec("web_service", "https://old.example.com", false, "host", "old.example.com", "port", 443.0),
		},
		"url": {
			// The crawl saw PHP with its version on a page and Nginx without one: each technology
			// seen without a version joins its versioned row, which keeps the service's URL.
			withProducers(srec("url", "https://www.example.com/blog/", true, "host", "www.example.com",
				"technologies", "Nginx;PHP:8.1.2;WordPress"), "crawl", "wayback"),
			withProducers(srec("url", "https://www.example.com/a", true, "host", "www.example.com",
				"technologies", "WordPress"), "crawl"),
			withProducers(srec("url", "http://dev.example.com:8080/", true, "host", "dev.example.com",
				"technologies", "Jetty"), "httpprobe"),
			withProducers(srec("url", "https://outside.test/", true, "host", "outside.test",
				"technologies", "Nginx"), "crawl"),
		},
		"reported_port": {
			withProducers(srec("reported_port", "198.51.100.7:8443", true, "ip", "198.51.100.7", "port", 8443.0,
				"technologies", "Apache HTTP Server:2.4.41"), "shodan"),
		},
	})
	if err := output.Render(dir, []output.File{file(t, "technologies.csv")}, snap, false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"technology,version,categories,cpe,host,port,url,found_by,current,first_seen,last_seen",
		"Apache HTTP Server,2.4.41,Web servers,cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*,198.51.100.7,8443,,shodan,true,2026-10-01,2026-11-01",
		"Jetty,,Web servers,,dev.example.com,8080,http://dev.example.com:8080/,httpprobe,true,2026-10-01,2026-11-01",
		"Nginx,1.25.3,Web servers;Reverse proxies,cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*,www.example.com,443,https://www.example.com,crawl;httpprobe,true,2026-10-01,2026-11-01",
		"PHP,8.1.2,Programming languages,cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*,www.example.com,443,https://www.example.com,crawl;httpprobe,true,2026-10-01,2026-11-01",
		"WordPress,,CMS;Blogs,cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*,www.example.com,443,https://www.example.com/a,crawl,true,2026-10-01,2026-11-01",
	}
	if got := read(t, dir, "technologies.csv"); got != strings.Join(want, "\n")+"\n" {
		t.Errorf("technologies.csv =\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
}

// A URL on an address places its technologies on the canonical address whether or not it names
// its port, so one place has one row.
func TestTechnologiesURLAddressCanonical(t *testing.T) {
	t.Parallel()
	dir := newDir(t)
	withProducers := func(r store.Record, p ...string) store.Record { r.Producers = p; return r }
	snap := snapshot(map[string][]store.Record{
		"url": {
			withProducers(srec("url", "http://[::ffff:198.51.100.7]/", true, "host", "198.51.100.7",
				"technologies", "Nginx"), "crawl"),
			withProducers(srec("url", "http://[::ffff:198.51.100.7]:80/a", true, "host", "198.51.100.7",
				"technologies", "Nginx"), "crawl"),
		},
	})
	if err := output.Render(dir, []output.File{file(t, "technologies.csv")}, snap, false); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, dir, "technologies.csv")
	if len(rows) != 2 || rows[1][4] != "198.51.100.7" || rows[1][5] != "80" {
		t.Errorf("technologies.csv rows = %q, want one row on 198.51.100.7 port 80", rows)
	}
}
