package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// In the Hosts tab, a DNS record's detail shows only the technologies and findings that fit its
// type: an A record the domain's stack and its non-email findings, an MX record the mail server's
// mail technologies and the email findings, and an NS record neither.
func TestRecords_RowDetailShowsWhatFitsTheRecordType(t *testing.T) {
	t.Parallel()
	techCols := dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by")
	res := build(tabs{
		"Hosts": {
			results.NewCSV("resolutions.csv", dated("name", "type", "value", "source"),
				current("example.com", "A", "192.0.2.20", "resolve"),
				current("example.com", "MX", "10 mail.example.com", "dnsroot"),
				current("example.com", "NS", "ns1.example.net", "dnsroot")),
		},
		"Web": {
			results.NewCSV("technologies.csv", techCols,
				current("Nginx", "1.25.3", "Web servers", "", "example.com", "443", "https://example.com", "httpprobe"),
				current("Outlook Web App", "", "Webmail", "", "mail.example.com", "443", "https://mail.example.com", "httpprobe"),
				current("IIS", "10.0", "Web servers", "", "mail.example.com", "443", "https://mail.example.com", "httpprobe")),
		},
		"Findings": {
			results.NewCSV("risk-email.csv", dated("severity", "root", "type", "detail"),
				current("medium", "example.com", "dmarc-missing", "no DMARC record")),
			results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "23", "", "example.com", "yes")),
		},
	})
	h := open(t, res, atSize(120, 40))

	i := openDetail(t, h, "Hosts", "192.0.2.20", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	screentest.MustHave(t, got, "findings: • high ports", "technologies: Nginx 1.25.3")
	screentest.MustNotHave(t, got, "email", "Outlook", "IIS")
	h.press("enter")

	i = openDetail(t, h, "Hosts", "mail.example.com", 10)
	got = strings.Join(detail(h, i, 10), "\n")
	screentest.MustHave(t, got, "findings: • medium email dmarc-missing", "technologies: Outlook Web App (Webmail)")
	screentest.MustNotHave(t, got, "ports", "Nginx", "IIS")
	h.press("enter")

	noDetail(t, h, "Hosts", "ns1.example.net")
}
