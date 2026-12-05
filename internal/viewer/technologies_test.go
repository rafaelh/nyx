package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A row's detail in any tab ends with the technologies seen on the hosts and addresses it names,
// after its findings: "technologies:" once, then one "name version (categories)" a line, each
// hanging under the first. A row with a port shows only those seen on that port, and a row
// naming no host with technologies shows none.
func TestTechnologies_RowDetailShowsTheTechnologiesOfItsHosts(t *testing.T) {
	t.Parallel()
	techCols := dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by")
	res := build(tabs{
		"Hosts": {
			results.NewCSV("resolutions.csv", dated("name", "type", "value", "source"),
				current("b.example.com", "A", "192.0.2.20", "resolve"),
				current("c.example.com", "A", "192.0.2.30", "resolve")),
		},
		"Web": {
			results.NewCSV("technologies.csv", techCols,
				current("Nginx", "1.25.3", "Web servers;Reverse proxies", "", "b.example.com", "443", "https://b.example.com", "httpprobe"),
				current("WordPress", "", "CMS;Blogs", "", "b.example.com", "443", "https://b.example.com/blog/", "crawl"),
				current("Apache HTTP Server", "2.4.41", "Web servers", "", "192.0.2.20", "8080", "", "shodan"),
				notCurrent("Gone", "", "", "", "b.example.com", "443", "", "crawl")),
		},
		"Services": {
			results.NewCSV("open-ports.csv", dated("ip", "port", "banner", "hostnames"),
				current("192.0.2.20", "8080", "", "b.example.com"),
				current("192.0.2.20", "22", "ssh-banner", "b.example.com")),
		},
		"Findings": {
			results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "8080", "", "b.example.com", "yes")),
		},
	})
	h := open(t, res, atSize(120, 40))

	i := openDetail(t, h, "Hosts", "192.0.2.20", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	hang := strings.Repeat(" ", len("technologies: "))
	if want := "technologies: Apache HTTP Server 2.4.41 (Web servers)\n" +
		hang + "Nginx 1.25.3 (Web servers, Reverse proxies)\n" +
		hang + "WordPress (CMS, Blogs)"; !strings.Contains(got, want) {
		t.Errorf("the resolution's detail lacks\n%s\nin:\n%s", want, got)
	}
	if n := strings.Count(got, "technologies:"); n != 1 {
		t.Errorf("the resolution's detail names its technologies %d times, want once:\n%s", n, got)
	}
	screentest.MustNotHave(t, got, "Gone", "technology:")
	h.press("enter")

	noDetail(t, h, "Hosts", "192.0.2.30")

	i = openDetail(t, h, "Services", "8080", 10)
	got = strings.Join(detail(h, i, 10), "\n")
	if !strings.Contains(got, "technologies: Apache HTTP Server 2.4.41 (Web servers)") {
		t.Errorf("the open port's detail lacks its technology:\n%s", got)
	}
	if f, tc := strings.Index(got, "findings:"), strings.Index(got, "technologies:"); f < 0 || tc < f {
		t.Errorf("the open port's detail does not show its finding before its technology:\n%s", got)
	}
	screentest.MustNotHave(t, got, "Nginx", "WordPress")
	h.press("enter")

	noDetail(t, h, "Services", "ssh-banner")
}

// A technology's name, version and categories are each drawn in a role of their own.
func TestTechnologies_NameVersionAndCategoriesHaveTheirOwnColours(t *testing.T) {
	t.Parallel()
	res := build(tabs{
		"Hosts": {
			results.NewCSV("resolutions.csv", dated("name", "type", "value", "source"),
				current("b.example.com", "A", "192.0.2.20", "resolve")),
		},
		"Web": {
			results.NewCSV("technologies.csv", dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by"),
				current("Nginx", "1.25.3", "Web servers;Reverse proxies", "", "b.example.com", "443", "", "httpprobe")),
		},
	})
	d := palette.TrueColor
	h := open(t, res, atSize(120, 40), atDepth(d))
	i := openDetail(t, h, "Hosts", "192.0.2.20", 10)
	raw := strings.Join(h.rawBody()[i+1:], "\n")
	for text, role := range map[string]string{
		"Nginx":                          "technology",
		"1.25.3":                         "technology-version",
		"(Web servers, Reverse proxies)": "technology-category",
	} {
		want := roleStart(d, palette.Viewer, role)
		if want == "" {
			t.Errorf("the palette has no %s role", role)
			continue
		}
		if styles := stylesAt(raw, text); !slices.Contains(styles, want) {
			t.Errorf("%q is drawn with %q, want %q (%s)", text, styles, want, role)
		}
	}
}

// A row's own technologies column is left out of its detail when technologies.csv gives
// technologies for it, so they are not listed twice. A row with none from technologies.csv still
// shows the column.
func TestTechnologies_RowDetailDropsItsOwnColumnWhenTheFileHasSome(t *testing.T) {
	t.Parallel()
	res := build(tabs{
		"Web": {
			results.NewCSV("technologies.csv", dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by"),
				current("Nginx", "1.25.3", "Web servers", "", "192.0.2.20", "8080", "", "shodan")),
		},
		"Services": {
			results.NewCSV("open-ports.csv", dated("ip", "port", "banner", "hostnames", "technologies"),
				current("192.0.2.20", "8080", "", "b.example.com", "Nginx:1.25.3;PHP;Plugin00:1.0;Plugin01:1.0;Plugin02:1.0;Plugin03:1.0;Plugin04:1.0;Plugin05:1.0;Plugin06:1.0;Plugin07:1.0;Plugin08:1.0;Plugin09:1.0;Plugin10:1.0;Plugin11:1.0"),
				current("192.0.2.20", "22", "ssh-banner", "b.example.com", "OpenSSH:9.6;Plugin00:1.0;Plugin01:1.0;Plugin02:1.0;Plugin03:1.0;Plugin04:1.0;Plugin05:1.0;Plugin06:1.0;Plugin07:1.0;Plugin08:1.0;Plugin09:1.0;Plugin10:1.0;Plugin11:1.0")),
		},
	})
	h := open(t, res, atSize(120, 40))

	i := openDetail(t, h, "Services", "8080", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	if n := strings.Count(got, "technologies:"); n != 1 {
		t.Errorf("the open port's detail names technologies %d times, want once:\n%s", n, got)
	}
	if !strings.Contains(got, "technologies: Nginx 1.25.3 (Web servers)") {
		t.Errorf("the open port's detail lacks its technology from technologies.csv:\n%s", got)
	}
	screentest.MustNotHave(t, got, "Nginx:1.25.3", "PHP")
	h.press("enter")

	i = openDetail(t, h, "Services", "ssh-banner", 10)
	if got := strings.Join(detail(h, i, 10), "\n"); !strings.Contains(got, "technologies: OpenSSH:9.6") {
		t.Errorf("the open port's detail lacks its own technologies column:\n%s", got)
	}
}

// technologies.csv's group headings note each technology's categories, which its rows and their
// detail leave out. A row leads with its host and ports, then its version, and a technology seen
// on a host's ports 80 and 443 is one row listing both.
func TestTechnologies_TabLeadsWithHostsAndCombinesPorts(t *testing.T) {
	t.Parallel()
	techCols := dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by")
	res := build(tabs{
		"Web": {
			results.NewCSV("technologies.csv", techCols,
				current("Amazon S3", "", "CDN", "", "a.example.com", "443", "https://a.example.com", "crawl;httpprobe"),
				current("Amazon S3", "", "CDN", "", "a.example.com", "80", "http://a.example.com", "httpprobe"),
				current("Microsoft HTTPAPI", "2.0", "Web servers", "", "b.example.com", "80", "http://b.example.com", "httpprobe")),
		},
	})
	h := open(t, res, atSize(120, 40))
	h.toTab("Web")
	body := h.bodyText()
	for _, want := range []string{
		"▾ Amazon S3  CDN  1 row",
		"▾ Microsoft HTTPAPI  Web servers  1 row",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the tab lacks %q:\n%s", want, body)
		}
	}
	header := h.body()[h.find("host")]
	if host, port, version := colOf(header, "host"), colOf(header, "port"), colOf(header, "version"); host >= port || port >= version {
		t.Errorf("the header does not lead with host, port, then version: %q", header)
	}
	screentest.MustNotHave(t, header, "categories")
	s3 := h.body()[h.find("a.example.com")]
	if !strings.Contains(s3, "a.example.com  80, 443") {
		t.Errorf("Amazon S3's row does not list both ports after its host: %q", s3)
	}
	if n := strings.Count(body, "▸ a.example.com"); n != 1 {
		t.Errorf("a.example.com leads %d rows, want 1:\n%s", n, body)
	}

	i := openDetail(t, h, "Web", "a.example.com", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	if want := "url: http://a.example.com\n     https://a.example.com"; !strings.Contains(got, want) {
		t.Errorf("the combined row's detail lacks\n%s\nin:\n%s", want, got)
	}
	screentest.MustNotHave(t, got, "categories", "CDN")
}
