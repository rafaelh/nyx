package results

import (
	"fmt"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// changesHeader is changes.csv's header as nyx recon writes it.
var changesHeader = []string{"change", "kind", "key", "scope", "severity", "current", "first_seen", "last_seen"}

// changeCase is a row of changes.csv, by its kind and key and, for a finding, its severity, and
// the values it offers.
type changeCase struct {
	kind, key, severity string
	want, maybe         []notes.Value
}

// changesOf is the prepared changes.csv section with a row for each case, in order.
func changesOf(cases []changeCase) Section {
	rows := make([][]string, 0, len(cases))
	for _, c := range cases {
		rows = append(rows, []string{"new", c.kind, c.key, "in-scope", c.severity, "true", "2026-12-01", "2026-12-01"})
	}
	return NewCSV("changes.csv", changesHeader, rows...)
}

// appTechnologies are technologies seen on app.example.com and www.example.com, which a Changes
// row doesn't offer.
func appTechnologies(t *testing.T) Technologies {
	t.Helper()
	header := defaultHeader(t, TechnologiesFile)
	sec := Prepare(csvSection(t, TechnologiesFile, header,
		fields{"technology": "nginx", "version": "1.18.0", "host": "app.example.com", "port": "443",
			"url": "https://app.example.com", "current": "true"},
		fields{"technology": "React", "host": "www.example.com", "port": "443",
			"url": "https://www.example.com", "current": "true"},
	))
	ts := TechnologiesOf([]Tab{{Name: "Technologies", Sections: []Section{sec}}})
	ws := NewCSV("web-services.csv", []string{"url", "host", "port"}, []string{"https://app.example.com", "app.example.com", "443"})
	if len(ts.About(ws, ws.Rows[0])) == 0 {
		t.Fatal("the technologies fixture shows no technology on app.example.com's web service")
	}
	return ts
}

// A Changes row offers the values its key names, read as a row of the file its kind describes:
// every change label, and every finding category with its asset and its target's values. A code
// mention, an unknown label and an unknown category offer nothing, and a row that offers nothing
// leaves its neighbours' values as they are.
func TestRowOffers_ChangesRows(t *testing.T) {
	t.Parallel()
	cases := []changeCase{
		{kind: "hostname", key: "new.example.com", want: []notes.Value{hostname("new.example.com")}},
		{kind: "candidate", key: "example.org", want: []notes.Value{hostname("example.org")}},
		{kind: "candidate", key: "203.0.113.0/24", want: []notes.Value{netblock("203.0.113.0/24")}},
		{kind: "candidate", key: "AS64501", want: []notes.Value{asn("AS64501")}},
		{kind: "excluded", key: "dev.example.com", want: []notes.Value{hostname("dev.example.com")}},
		{kind: "excluded", key: "192.0.2.99", want: []notes.Value{ip("192.0.2.99")}},
		{kind: "excluded", key: "192.0.2.128/25", want: []notes.Value{netblock("192.0.2.128/25")}},
		{kind: "unresolved name", key: "gone.example.com", want: []notes.Value{hostname("gone.example.com")}},
		{kind: "email posture", key: "example.net", want: []notes.Value{hostname("example.net")}},
		{kind: "address", key: "192.0.2.10", want: []notes.Value{ip("192.0.2.10")}},
		{kind: "address", key: "2001:db8::5", want: []notes.Value{ip("2001:db8::5")}},
		{kind: "netblock", key: "198.51.100.0/24", want: []notes.Value{netblock("198.51.100.0/24")}},
		{kind: "open port", key: "192.0.2.10:443", want: []notes.Value{ip("192.0.2.10"), ipPort("192.0.2.10:443")}},
		{kind: "open port", key: "[2001:db8::1]:22", want: []notes.Value{ip("2001:db8::1"), ipPort("[2001:db8::1]:22")}},
		{kind: "web service", key: "https://app.example.com", want: []notes.Value{webURL("https://app.example.com")}},
		{kind: "url", key: "https://app.example.com/a?x=1", want: []notes.Value{webURL("https://app.example.com/a?x=1")}},
		{kind: "resolution", key: "www.example.com|A|192.0.2.11", want: []notes.Value{hostname("www.example.com"), ip("192.0.2.11")}},
		{kind: "resolution", key: "example.com|MX|10 mail.example.com", want: []notes.Value{hostname("example.com"), hostname("mail.example.com")}},
		{kind: "resolution", key: "shop.example.com|CNAME|shops.myshopify.com", want: []notes.Value{hostname("shop.example.com"), hostname("shops.myshopify.com")}},
		{kind: "resolution", key: "txt.example.com|TXT|v=spf1 include:a|b ~all", want: []notes.Value{hostname("txt.example.com")}},
		{kind: "historical address", key: "hist.example.com|A|198.51.100.7", want: []notes.Value{hostname("hist.example.com"), ip("198.51.100.7")}},
		// The domain of a third party offers nothing, as in third-parties.csv.
		{kind: "third party", key: "example.com|mx|google.com", want: []notes.Value{hostname("example.com")}},
		{kind: "code mention", key: "https://github.com/acme/site/blob/main/config.yml"},
		{kind: "widget", key: "widget.example.com"},

		{kind: "finding", key: "takeover|old.example.com", severity: "high",
			want: []notes.Value{hostname("old.example.com"), finding("takeover old.example.com")}},
		{kind: "finding", key: "takeover|s3:acme-assets", severity: "low", want: []notes.Value{finding("takeover s3:acme-assets")}},
		{kind: "finding", key: "origin-exposure|origin.example.com|198.51.100.20", severity: "high",
			want: []notes.Value{hostname("origin.example.com"), ip("198.51.100.20"), finding("origin-exposure origin.example.com 198.51.100.20")}},
		// The product is no technology. The key carries no type, unless an older engagement stored it.
		{kind: "finding", key: "eol-software|https://eol.example.com|nginx", severity: "high",
			want: []notes.Value{webURL("https://eol.example.com"), finding("eol-software https://eol.example.com")}},
		{kind: "finding", key: "eol-software|192.0.2.12:22|OpenSSH", severity: "medium",
			want: []notes.Value{ipPort("192.0.2.12:22"), finding("eol-software 192.0.2.12:22")}},
		{kind: "finding", key: "eol-software|eol|https://eol.example.com|nginx", severity: "high",
			want: []notes.Value{webURL("https://eol.example.com"), finding("eol-software https://eol.example.com")}},
		{kind: "finding", key: "eol-software|eol-approaching|192.0.2.12:22|OpenSSH", severity: "medium",
			want: []notes.Value{ipPort("192.0.2.12:22"), finding("eol-software 192.0.2.12:22")}},
		{kind: "finding", key: "abusive-network|203.0.113.5", severity: "high",
			want: []notes.Value{ip("203.0.113.5"), finding("abusive-network 203.0.113.5")}},
		{kind: "finding", key: "storage|public|https://s3.amazonaws.com/acme-backup", severity: "high",
			want: []notes.Value{webURL("https://s3.amazonaws.com/acme-backup"), finding("storage https://s3.amazonaws.com/acme-backup")}},
		{kind: "finding", key: "sensitive-paths|/.git/config|https://paths.example.com:8443/.git/config", severity: "high",
			want:  []notes.Value{webURL("https://paths.example.com:8443/.git/config"), finding("sensitive-paths https://paths.example.com:8443")},
			maybe: []notes.Value{webURL("https://paths.example.com:8443")}},
		{kind: "finding", key: "email|dmarc-none|mail-root.example.com", severity: "medium",
			want: []notes.Value{hostname("mail-root.example.com"), finding("email mail-root.example.com")}},
		{kind: "finding", key: "ports|risky-port|192.0.2.13:3389", severity: "high",
			want: []notes.Value{ip("192.0.2.13"), ipPort("192.0.2.13:3389"), finding("ports 192.0.2.13:3389")}},
		{kind: "finding", key: "ports|risky-port|[2001:db8::2]:23", severity: "high",
			want: []notes.Value{ip("2001:db8::2"), ipPort("[2001:db8::2]:23"), finding("ports [2001:db8::2]:23")}},
		{kind: "finding", key: "certificates|expired|https://cert.example.com", severity: "high",
			want: []notes.Value{webURL("https://cert.example.com"), finding("certificates https://cert.example.com")}},
		{kind: "finding", key: "web-posture|missing-hsts|http://posture.example.com", severity: "low",
			want: []notes.Value{webURL("http://posture.example.com"), finding("web-posture http://posture.example.com")}},
		// An unattributed bucket is a storage finding when the change has a severity.
		{kind: "finding", key: "storage-unattributed|listable|https://s3.amazonaws.com/acme-dev", severity: "low",
			want: []notes.Value{webURL("https://s3.amazonaws.com/acme-dev"), finding("storage https://s3.amazonaws.com/acme-dev")}},
		{kind: "finding", key: "storage-unattributed|listable|https://s3.amazonaws.com/acme-private",
			want: []notes.Value{webURL("https://s3.amazonaws.com/acme-private")}},
		{kind: "finding", key: "quantum|weird|www.quantum.example.com", severity: "high"},
		// The technologies of the host a key names are not offered.
		{kind: "hostname", key: "app.example.com", want: []notes.Value{hostname("app.example.com")}},
	}
	sec := changesOf(cases)
	ts := appTechnologies(t)
	for i, c := range cases {
		row := sec.Rows[i]
		if got := sec.Value(row, "key"); got != c.key {
			t.Fatalf("row %d of changes.csv has the key %q, want %q", i, got, c.key)
		}
		what := fmt.Sprintf("the %s change %q", c.kind, c.key)
		checkSet(t, what, RowOffers(sec, row, ts), c.want, c.maybe)
	}
}

// A Changes row shows the values its key names and the host of its URL, but not the technologies
// of that host.
func TestRowShows_ChangesRows(t *testing.T) {
	t.Parallel()
	cases := []changeCase{
		{kind: "web service", key: "https://app.example.com",
			want: []notes.Value{webURL("https://app.example.com"), hostname("app.example.com")}},
		{kind: "url", key: "https://192.0.2.10:8443/a", want: []notes.Value{webURL("https://192.0.2.10:8443/a"), ip("192.0.2.10")}},
		{kind: "open port", key: "192.0.2.14:443", want: []notes.Value{ipPort("192.0.2.14:443"), ip("192.0.2.14")}},
		{kind: "finding", key: "web-posture|missing-hsts|https://www.example.com/", severity: "low",
			want: []notes.Value{webURL("https://www.example.com/"), hostname("www.example.com"), finding("web-posture https://www.example.com")}},
		{kind: "code mention", key: "https://github.com/acme/site/blob/main/config.yml"},
	}
	sec := changesOf(cases)
	ts := appTechnologies(t)
	for i, c := range cases {
		what := fmt.Sprintf("the %s change %q", c.kind, c.key)
		checkSet(t, what, RowShows(sec, sec.Rows[i], ts, nil), c.want, nil)
	}
}
