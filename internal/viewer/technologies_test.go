package viewer

import (
	"strings"
	"testing"
)

// A row's detail in any tab ends with the technologies seen on the hosts and addresses it names,
// after its findings: "technology: name version (categories)". A row with a port shows only those
// seen on that port, and a row naming no host with technologies shows none.
func TestTechnologies_RowDetailShowsTheTechnologiesOfItsHosts(t *testing.T) {
	t.Parallel()
	techCols := dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by")
	res := build(tabs{
		"Hosts": {
			csvFile("resolutions.csv", dated("name", "type", "value", "source"),
				current("b.example.com", "A", "192.0.2.20", "resolve"),
				current("c.example.com", "A", "192.0.2.30", "resolve")),
		},
		"Web": {
			csvFile("technologies.csv", techCols,
				current("Nginx", "1.25.3", "Web servers;Reverse proxies", "", "b.example.com", "443", "https://b.example.com", "httpprobe"),
				current("WordPress", "", "CMS;Blogs", "", "b.example.com", "443", "https://b.example.com/blog/", "crawl"),
				current("Apache HTTP Server", "2.4.41", "Web servers", "", "192.0.2.20", "8080", "", "shodan"),
				notCurrent("Gone", "", "", "", "b.example.com", "443", "", "crawl")),
		},
		"Services": {
			csvFile("open-ports.csv", dated("ip", "port", "banner", "hostnames"),
				current("192.0.2.20", "8080", "", "b.example.com"),
				current("192.0.2.20", "22", "ssh-banner", "b.example.com")),
		},
		"Findings": {
			csvFile("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "8080", "", "b.example.com", "yes")),
		},
	})
	h := open(t, res, atSize(120, 40))

	i := openDetail(t, h, "Hosts", "192.0.2.20", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	for _, want := range []string{
		"technology: Apache HTTP Server 2.4.41 (Web servers)",
		"technology: Nginx 1.25.3 (Web servers, Reverse proxies)",
		"technology: WordPress (CMS, Blogs)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the resolution's detail lacks %q:\n%s", want, got)
		}
	}
	mustNotHave(t, got, "Gone")
	h.press("enter")

	i = openDetail(t, h, "Hosts", "192.0.2.30", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "technology:")
	h.press("enter")

	i = openDetail(t, h, "Services", "8080", 10)
	got = strings.Join(detail(h, i, 10), "\n")
	if !strings.Contains(got, "technology: Apache HTTP Server 2.4.41 (Web servers)") {
		t.Errorf("the open port's detail lacks its technology:\n%s", got)
	}
	if f, tc := strings.Index(got, "finding:"), strings.Index(got, "technology:"); f < 0 || tc < f {
		t.Errorf("the open port's detail does not show its finding before its technology:\n%s", got)
	}
	mustNotHave(t, got, "Nginx", "WordPress")
	h.press("enter")

	i = openDetail(t, h, "Services", "ssh-banner", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "technology:")
}
