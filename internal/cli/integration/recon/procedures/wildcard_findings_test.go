package procedures_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// wildcardRows are the current rows of risk-wildcard.csv.
func (x *web) wildcardRows() []map[string]string {
	return current(x.table(clitest.Engagement, "risk-wildcard.csv"))
}

// A wildcard zone whose made-up name serves a named host's page is a medium finding on the zone;
// one whose made-up name serves a page of its own is a low one. Neither costs a request beyond the
// probe's own.
func TestWildcardFindings_FromTheRepresentativesProbe(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("wild1.w.example.com", "wild1.v.example.com", "tenant.example.com")
	x.dns.Wildcard("w.example.com", "203.0.113.20")
	x.dns.Wildcard("v.example.com", "203.0.113.21")
	x.ips["203.0.113.20"], x.ips["203.0.113.21"] = true, true
	x.host("tenant.example.com", "203.0.113.5")
	signIn := page("<html><head><title>Tenant Sign In</title></head><body>form</body></html>")
	wild := x.plain("203.0.113.20", 80, signIn)
	other := x.plain("203.0.113.21", 80, page("<title>Coming soon</title>"))
	tenant := x.plain("203.0.113.5", 80, signIn)
	x.mustRun("--crawl-pages", "0")

	rows := x.wildcardRows()
	got := make([]string, len(rows))
	for i, r := range rows {
		got[i] = r["severity"] + " " + r["type"] + " " + r["zone"] + " " + r["url"] + " " + r["status"] + " " + r["title"] + " [" + r["same_page_as"] + "]"
	}
	slices.Sort(got)
	want := []string{
		"low live-app v.example.com http://wild1.v.example.com 200 Coming soon []",
		"medium default-vhost w.example.com http://wild1.w.example.com 200 Tenant Sign In [tenant.example.com]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("risk-wildcard.csv = %v, want %v\n%s", got, want, x.file(clitest.Engagement, "risk-wildcard.csv"))
	}
	for _, r := range rows {
		if !strings.Contains(r["detail"], "phishing") || r["addresses"] == "" {
			t.Errorf("row = %v", r)
		}
	}
	// The medium finding is a headline.
	if got := clitest.OfType(x.h.Events(), "summary"); len(got) != 1 || len(got[0]["findings"].([]any)) != 1 {
		t.Errorf("summary = %v, want only the default-vhost finding", got)
	}
	for name, s := range map[string]*site{"wild": wild, "other": other, "tenant": tenant} {
		if !s.onlyGET() || !slices.Equal(s.uris(), []string{"/", "/favicon.ico"}) {
			t.Errorf("%s was sent %v, want only GET / and GET /favicon.ico", name, s.requests())
		}
	}
}
