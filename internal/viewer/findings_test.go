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

// Opening a row in a tagged group shows its findings after the columns its line does not draw:
// "findings:", then each finding after a bullet, the severity and what it is in the severity's
// colour, then its detail hanging under it, past the bullet.
func TestFindings_RowDetailShowsTheFindings(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	h := open(t, fndResults(), atSize(120, 40), atDepth(d))
	i := openDetail(t, h, "Hosts", "target-a.example.net", 10)
	got := detail(h, i, 10)
	want := []string{
		"name: a.example.com", // the grouping column; at 120 columns the line draws every other
		"findings: • low takeover dangling-alias",
		"            a.example.com is an alias of target-a.example.net, which leads to no address",
	}
	trimmed := make([]string, len(got))
	for k, l := range got {
		trimmed[k] = strings.TrimRight(l, " ")
	}
	if !slices.Equal(trimmed, want) {
		t.Fatalf("the detail is\n%s\nwant\n%s", strings.Join(trimmed, "\n"), strings.Join(want, "\n"))
	}
	at := h.find("findings: • low takeover")
	checkCell(t, d, h.rawBody()[at], "low takeover dangling-alias", "severity-low", "the finding")

	// A row of a group no finding names shows none.
	h.press("enter")
	i = openDetail(t, h, "Hosts", "192.0.2.30", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "findings:")
}

// In the Hosts tab, a TXT line whose host a current finding names has a fold marker, and enter
// opens the findings under it, from where an ungrouped row's detail starts; enter on one of them
// closes it again, selecting the line. A line no finding names has no marker and does not open.
func TestFindings_TextLineOpensItsFindings(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	h := open(t, fndResults(), atSize(120, 40), atDepth(d))
	h.toTab("Hosts")
	for _, c := range []struct{ line, marked string }{
		{"a.example.com (finding)", "▸ a.example.com"},
		{"b.example.com (2 findings)", "▸ b.example.com"},
	} {
		if i := h.find(c.line); i < 0 || !strings.Contains(h.body()[i], c.marked) {
			t.Errorf("the TXT line %q is not marked %q:\n%s", c.line, c.marked, h.bodyText())
		}
	}

	i := openDetail(t, h, "Hosts", "b.example.com (2 findings)", detailAt)
	if _, l := h.selected(); !strings.Contains(l, "▾ b.example.com") {
		t.Errorf("the opened TXT line is not marked open: %q", l)
	}
	got := strings.Join(detail(h, i, detailAt), "\n")
	for _, want := range []string{"findings: • high ports", "• medium web-posture missing-hsts", "no HSTS"} {
		if !strings.Contains(got, want) {
			t.Errorf("the findings of b.example.com lack %q:\n%s", want, got)
		}
	}
	at := h.find("findings: • high ports")
	checkCell(t, d, h.rawBody()[at], "high ports", "severity-high", "the finding")

	h.press("down")
	if _, l2 := h.footer(); !strings.Contains(l2, "Hide details") {
		t.Errorf("on a finding of a TXT line the footer is %q, want Hide details", l2)
	}
	h.press("enter")
	if j, l := h.selected(); j != i || !strings.Contains(l, "▸ b.example.com") {
		t.Errorf("enter on a finding selects %d %q, want the closed line %d", j, l, i)
	}
	if strings.Contains(h.bodyText(), "findings: • high ports") {
		t.Errorf("the findings stay open:\n%s", h.bodyText())
	}

	for range 40 {
		if _, l := h.selected(); strings.TrimSpace(strings.TrimPrefix(l, ">")) == "c.example.com" {
			break
		}
		h.press("down")
	}
	before := h.bodyText()
	if _, l2 := h.footer(); strings.Contains(l2, "Details") {
		t.Errorf("on c.example.com, which no current finding names, the footer offers %q", l2)
	}
	h.press("enter")
	if h.bodyText() != before {
		t.Errorf("enter on c.example.com changed the body:\n%s", h.bodyText())
	}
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
	for _, want := range []string{"findings: • medium email dmarc-missing", "no DMARC record at _dmarc.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("the detail lacks %q:\n%s", want, got)
		}
	}
	mustNotHave(t, got, "spf-missing", "ports", "missing-hsts")
	at := h.find("findings: • medium email")
	checkCell(t, d, h.rawBody()[at], "medium email dmarc-missing", "severity-medium", "the finding")

	// A root no finding names shows none, and here leaves its row nothing to open.
	h.press("enter")
	grpSelect(t, h, "mx.example.org")
	h.press("enter")
	if i, l := h.selected(); strings.ContainsAny(l, "▸▾") || len(detail(h, i, 8)) > 0 {
		t.Errorf("the row %q, which its line shows whole and no finding names, opens:\n%s", l, h.bodyText())
	}
	h.press("home")

	i = openDetail(t, h, "Services", "telnetd", 10)
	if got := strings.Join(detail(h, i, 10), "\n"); !strings.Contains(got, "findings: • high ports") {
		t.Errorf("the detail of port 23 lacks its finding:\n%s", got)
	}
	h.press("enter")
	i = openDetail(t, h, "Services", "443", 10)
	mustNotHave(t, strings.Join(detail(h, i, 10), "\n"), "findings:")
}

// A detail's findings are a list under one "findings:" label, highest severity first, each
// after a bullet with its detail hanging past the bullet; findings of a severity keep their order.
func TestFindings_ListedHighestSeverityFirst(t *testing.T) {
	t.Parallel()
	fs := []results.Finding{
		{Severity: "info", What: "email spf-soft"},
		{Severity: "low", What: "takeover dangling-alias", Detail: "a leads nowhere"},
		{Severity: "high", What: "ports"},
		{Severity: "medium", What: "web-posture missing-hsts", Detail: "no HSTS"},
		{Severity: "high", What: "storage public-bucket"},
	}
	var got []string
	for _, dl := range partLines([]detailPart{findingPart(fs)}, 0, 0, 80) {
		lead := pad(dl.indent)
		if dl.name != "" {
			lead = dl.name + ": "
		}
		got = append(got, lead+dl.text)
	}
	want := []string{
		"findings: • high ports",
		"          • high storage public-bucket",
		"          • medium web-posture missing-hsts",
		"            no HSTS",
		"          • low takeover dangling-alias",
		"            a leads nowhere",
		"          • info email spf-soft",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the findings are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
