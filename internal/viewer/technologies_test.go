package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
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
	hang := strings.Repeat(" ", len("technologies: "))
	if want := "technologies: Apache HTTP Server 2.4.41 (Web servers)\n" +
		hang + "Nginx 1.25.3 (Web servers, Reverse proxies)\n" +
		hang + "WordPress (CMS, Blogs)"; !strings.Contains(got, want) {
		t.Errorf("the resolution's detail lacks\n%s\nin:\n%s", want, got)
	}
	if n := strings.Count(got, "technologies:"); n != 1 {
		t.Errorf("the resolution's detail names its technologies %d times, want once:\n%s", n, got)
	}
	mustNotHave(t, got, "Gone", "technology:")
	h.press("enter")

	i = openDetail(t, h, "Hosts", "192.0.2.30", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "technologies:")
	h.press("enter")

	i = openDetail(t, h, "Services", "8080", 10)
	got = strings.Join(detail(h, i, 10), "\n")
	if !strings.Contains(got, "technologies: Apache HTTP Server 2.4.41 (Web servers)") {
		t.Errorf("the open port's detail lacks its technology:\n%s", got)
	}
	if f, tc := strings.Index(got, "findings:"), strings.Index(got, "technologies:"); f < 0 || tc < f {
		t.Errorf("the open port's detail does not show its finding before its technology:\n%s", got)
	}
	mustNotHave(t, got, "Nginx", "WordPress")
	h.press("enter")

	i = openDetail(t, h, "Services", "ssh-banner", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "technologies:")
}

// A technology's name, version and categories are each drawn in a role of their own.
func TestTechnologies_NameVersionAndCategoriesHaveTheirOwnColours(t *testing.T) {
	t.Parallel()
	res := build(tabs{
		"Hosts": {
			csvFile("resolutions.csv", dated("name", "type", "value", "source"),
				current("b.example.com", "A", "192.0.2.20", "resolve")),
		},
		"Web": {
			csvFile("technologies.csv", dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by"),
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
			csvFile("technologies.csv", dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by"),
				current("Nginx", "1.25.3", "Web servers", "", "192.0.2.20", "8080", "", "shodan")),
		},
		"Services": {
			csvFile("open-ports.csv", dated("ip", "port", "banner", "hostnames", "technologies"),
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
	mustNotHave(t, got, "Nginx:1.25.3", "PHP")
	h.press("enter")

	i = openDetail(t, h, "Services", "ssh-banner", 10)
	if got := strings.Join(detail(h, i, 10), "\n"); !strings.Contains(got, "technologies: OpenSSH:9.6") {
		t.Errorf("the open port's detail lacks its own technologies column:\n%s", got)
	}
}
