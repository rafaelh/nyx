package results

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A finding carries its value, by category and asset, as its risk file's row offers it: for each
// risk file, and for the findings listed beside the hosts they name.
func TestFinding_Value(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, col, value string // the row of file whose col holds value
		want             string // the finding's value
	}{
		{"risk-takeover.csv", "target", "old.example.com", "takeover old.example.com"},
		{"risk-takeover.csv", "target", "s3:acme-assets", "takeover s3:acme-assets"},
		{"risk-storage.csv", "name", "acme-backup", "storage https://s3.amazonaws.com/acme-backup"},
		{"risk-sensitive-paths.csv", "path", "/.git/config", "sensitive-paths https://www.example.com:8443"},
		{"risk-email.csv", "root", "example.com", "email example.com"},
		{"risk-dns.csv", "root", "example.com", "dns example.com"},
		{"risk-ports.csv", "port", "3389", "ports 192.0.2.10:3389"},
		{"risk-ports.csv", "port", "23", "ports [2001:db8::1]:23"},
		{"risk-certificates.csv", "type", "expired", "certificates https://www.example.com"},
		{"risk-certificates.csv", "type", "expiring", "certificates https://www.example.com"},
		{"risk-web-posture.csv", "type", "missing-hsts", "web-posture http://www.example.com"},
		{"risk-eol-software.csv", "seen", "web", "eol-software https://www.example.com"},
		{"risk-eol-software.csv", "seen", "banner", "eol-software 192.0.2.10:22"},
		{"risk-origin-exposure.csv", "hostname", "www.example.com", "origin-exposure www.example.com 198.51.100.20"},
		{"risk-abusive-network.csv", "ip", "203.0.113.5", "abusive-network 203.0.113.5"},
		{"risk-wildcard.csv", "zone", "w.example.com", "wildcard w.example.com"},
		{"risk-same-page.csv", "hostname", "acme.example.com", "same-page acme.example.com"},
		{"risk-shared-certificate.csv", "wildcard", "*.example.com", "shared-certificate *.example.com"},
		{"risk-code-secret.csv", "url", "https://github.com/acme/site/blob/main/.env", "code-secret https://github.com/acme/site/blob/main/.env"},
	} {
		sec := section(t, r, c.file)
		row := rowWhere(t, sec, c.col, c.value)
		got := FindingOfRow(sec, row).Value
		if !sameValue(got, finding(c.want)) {
			t.Errorf("the %s row whose %s is %s has the finding value %s, want %s", c.file, c.col, c.value,
				labels([]notes.Value{got}), c.want)
		}
	}

	fs := FindingsOf(r.Tabs)
	n := 0
	for _, host := range []string{"www.example.com", "192.0.2.10", "old.example.com", "example.com", "203.0.113.5"} {
		for _, f := range fs.Of(host) {
			if f.Category == "zzz" {
				// risk-zzz.csv is a risk file the schema doesn't know: it offers nothing, so its
				// findings have no value.
				continue
			}
			n++
			what := fmt.Sprintf("the %s finding listed beside %s", f.What, host)
			if _, ok := f.Value.Key(); f.Value.Kind != notes.Finding || !ok {
				t.Errorf("%s has the value %s, want its finding", what, labels([]notes.Value{f.Value}))
				continue
			}
			if !strings.HasPrefix(f.Value.Text, f.Category+" ") {
				t.Errorf("%s has the value %s, want a finding of its category %s", what, labels([]notes.Value{f.Value}), f.Category)
			}
		}
	}
	if n == 0 {
		t.Fatal("the fixture lists no finding beside its hosts")
	}
}

// A finding whose row has no asset has no value.
func TestFinding_ValueWithNoAsset(t *testing.T) {
	t.Parallel()
	sec := NewCSV("risk-ports.csv", []string{"severity", "ip", "port"}, []string{"high", "192.0.2.10", ""})
	if v := FindingOfRow(sec, sec.Rows[0]).Value; v != (notes.Value{}) {
		t.Errorf("a risk-ports.csv row with no port has the finding value %s, want none", labels([]notes.Value{v}))
	}
}
