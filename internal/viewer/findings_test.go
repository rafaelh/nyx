package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// fndResults has a.example.com named by one low finding, b.example.com by a high and a medium
// one, and c.example.com by none, in the Hosts tab's resolutions and subdomains and in the Web tab.
func fndResults() results.Results {
	resolutionCols := dated("name", "type", "value", "source")
	return build(tabs{
		"Hosts": {
			txtFile("subdomains.txt", "a.example.com", "b.example.com", "c.example.com"),
			csvFile("resolutions.csv", resolutionCols,
				current("a.example.com", "CNAME", "target-a.example.net", "resolve"),
				current("b.example.com", "A", "192.0.2.20", "resolve"),
				current("c.example.com", "A", "192.0.2.30", "resolve"),
			),
		},
		"Web": {csvFile("urls.csv", dated("url", "host", "status"),
			current("https://b.example.com/", "b.example.com", "200"))},
		"Findings": {
			csvFile("risk-takeover.csv", dated("severity", "target", "type", "service", "cname", "detail"),
				current("low", "a.example.com", "dangling-alias", "", "target-a.example.net",
					"a.example.com is an alias of target-a.example.net, which leads to no address")),
			csvFile("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "23", "", "b.example.com", "yes")),
			csvFile("risk-web-posture.csv", dated("severity", "url", "type", "detail"),
				current("medium", "https://b.example.com", "missing-hsts", "no HSTS"),
				notCurrent("high", "https://c.example.com", "missing-hsts", "no HSTS")),
		},
	})
}

// In the Hosts tab, a group heading and a TXT line whose host a current finding names are tagged
// "(finding)", or "(N findings)", in the colour of the worst severity; no other tab tags a host.
func TestFindings_TagHostsInTheHostsTab(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	h := open(t, fndResults(), atSize(120, 40), atDepth(d))
	h.toTab("Hosts")
	raw := h.rawBody()
	for _, c := range []struct{ line, tag, role string }{
		{"▾ a.example.com (finding)  1 row", "(finding)", "severity-low"},
		{"▾ b.example.com (2 findings)  1 row", "(2 findings)", "severity-high"},
		{"a.example.com (finding)", "(finding)", "severity-low"},
		{"b.example.com (2 findings)", "(2 findings)", "severity-high"},
	} {
		i := h.find(c.line)
		if i < 0 {
			t.Errorf("no line holds %q:\n%s", c.line, h.bodyText())
			continue
		}
		checkCell(t, d, raw[i], c.tag, c.role, c.line)
	}
	if text := h.bodyText(); strings.Count(text, "c.example.com") != 2 || strings.Contains(text, "c.example.com (") {
		t.Errorf("c.example.com, named only by a finding no longer current, is tagged:\n%s", text)
	}
	h.toTab("Web")
	mustNotHave(t, h.bodyText(), "(finding", "(2 findings)")
}

// Opening a row in a tagged group shows each finding after its columns: "finding:", the severity
// and what it is in the severity's colour, then its detail hanging under it.
func TestFindings_RowDetailShowsTheFindings(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	h := open(t, fndResults(), atSize(120, 40), atDepth(d))
	i := openDetail(t, h, "Hosts", "target-a.example.net", 10)
	got := detail(h, i, 10)
	want := []string{
		"name: a.example.com",
		"type: CNAME",
		"value: target-a.example.net",
		"source: resolve",
		"first_seen: 2026-10-01",
		"last_seen: 2026-10-30",
		"finding: low takeover dangling-alias",
		"         a.example.com is an alias of target-a.example.net, which leads to no address",
	}
	trimmed := make([]string, len(got))
	for k, l := range got {
		trimmed[k] = strings.TrimRight(l, " ")
	}
	if !slices.Equal(trimmed, want) {
		t.Fatalf("the detail is\n%s\nwant\n%s", strings.Join(trimmed, "\n"), strings.Join(want, "\n"))
	}
	at := h.find("finding: low takeover")
	checkCell(t, d, h.rawBody()[at], "low takeover dangling-alias", "severity-low", "the finding")

	// A row of a group no finding names shows none.
	h.press("enter")
	i = openDetail(t, h, "Hosts", "192.0.2.30", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "finding:")
}

// Outside the Hosts tab, a row's detail ends with the current findings about it, as its file's
// links match them: an email-posture.csv row the email findings of its root and no finding of
// another category, an open-ports.csv row the ports findings of its address and port. The
// Services tab tags no host.
func TestFindings_RowDetailShowsTheFindingsAboutIt(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	res := build(tabs{
		"Services": {
			csvFile("open-ports.csv", dated("ip", "port", "banner", "hostnames"),
				current("192.0.2.20", "23", "telnetd", "example.com"),
				current("192.0.2.20", "443", "", "example.com")),
			csvFile("email-posture.csv", dated("root", "mx", "spf", "dmarc", "dmarc_policy"),
				current("example.com", "mx.example.com", "present", "absent", ""),
				current("example.org", "mx.example.org", "present", "present", "reject")),
		},
		"Findings": {
			csvFile("risk-email.csv", dated("severity", "root", "type", "detail"),
				current("medium", "example.com", "dmarc-missing", "no DMARC record at _dmarc.example.com"),
				notCurrent("high", "example.com", "spf-missing", "no SPF record")),
			csvFile("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "23", "", "example.com", "yes")),
			csvFile("risk-web-posture.csv", dated("severity", "url", "type", "detail"),
				current("medium", "https://example.com", "missing-hsts", "no HSTS")),
		},
	})
	h := open(t, res, atSize(120, 40), atDepth(d))
	h.toTab("Services")
	mustNotHave(t, h.bodyText(), "(finding", "findings)")

	i := openDetail(t, h, "Services", "mx.example.com", 8)
	got := strings.Join(detail(h, i, 8), "\n")
	for _, want := range []string{"root: example.com", "finding: medium email dmarc-missing", "no DMARC record at _dmarc.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("the detail lacks %q:\n%s", want, got)
		}
	}
	mustNotHave(t, got, "spf-missing", "ports", "missing-hsts")
	at := h.find("finding: medium email")
	checkCell(t, d, h.rawBody()[at], "medium email dmarc-missing", "severity-medium", "the finding")

	// A root no finding names shows none.
	h.press("enter")
	i = openDetail(t, h, "Services", "mx.example.org", 8)
	mustNotHave(t, strings.Join(detail(h, i, 8), "\n"), "finding:")
	h.press("enter")
	h.press("home")

	i = openDetail(t, h, "Services", "telnetd", 10)
	if got := strings.Join(detail(h, i, 10), "\n"); !strings.Contains(got, "finding: high ports") {
		t.Errorf("the detail of port 23 lacks its finding:\n%s", got)
	}
	h.press("enter")
	i = openDetail(t, h, "Services", "443", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "finding:")
}
