package procedures_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Three hostnames whose names share no word, all serving one tenant's page, are a low finding on
// the tenant's host in risk-same-page.csv. Hosts with a page of their own are left out, and the
// finding costs no request beyond the probe's own.
func TestSamePageFindings_FromTheProbe(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("acme.app.example.com", "globex.app.example.com", "initech.app.example.com", "www.example.com")
	for _, h := range []string{"acme.app.example.com", "globex.app.example.com", "initech.app.example.com"} {
		x.host(h, "203.0.113.5")
	}
	x.host("www.example.com", "203.0.113.6")
	shared := x.plain("203.0.113.5", 80, page("<html><head><title>Acme Portal</title></head><body>sign in</body></html>"))
	own := x.plain("203.0.113.6", 80, page("<title>Example Home</title>"))
	x.mustRun("--crawl-pages", "0")

	rows := current(x.table(clitest.Engagement, "risk-same-page.csv"))
	if len(rows) != 1 {
		t.Fatalf("risk-same-page.csv has %d current rows, want 1\n%s", len(rows), x.file(clitest.Engagement, "risk-same-page.csv"))
	}
	r := rows[0]
	got := r["severity"] + " " + r["type"] + " " + r["hostname"] + " " + r["title"] + " [" + r["hostnames"] + "]"
	if want := "low unrelated-names acme.app.example.com Acme Portal [acme.app.example.com;globex.app.example.com;initech.app.example.com]"; got != want {
		t.Errorf("row = %q, want %q", got, want)
	}
	if r["urls"] != "http://acme.app.example.com;http://globex.app.example.com;http://initech.app.example.com" ||
		!strings.Contains(r["detail"], "wrong site") {
		t.Errorf("row = %v", r)
	}
	for name, s := range map[string]*site{"shared": shared, "own": own} {
		for _, uri := range s.uris() {
			if uri != "/" && uri != "/favicon.ico" {
				t.Errorf("%s was sent %v, want only GET / and GET /favicon.ico", name, s.requests())
			}
		}
		if !s.onlyGET() || !slices.Contains(s.uris(), "/") {
			t.Errorf("%s was sent %v", name, s.requests())
		}
	}
}
