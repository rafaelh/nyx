package results

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// The values a selection offers, by kind.
func hostname(s string) notes.Value { return notes.Value{Kind: notes.Hostname, Text: s} }
func ip(s string) notes.Value       { return notes.Value{Kind: notes.IP, Text: s} }
func ipPort(s string) notes.Value   { return notes.Value{Kind: notes.IPPort, Text: s} }
func webURL(s string) notes.Value   { return notes.Value{Kind: notes.URL, Text: s} }
func asn(s string) notes.Value      { return notes.Value{Kind: notes.ASN, Text: s} }
func netblock(s string) notes.Value { return notes.Value{Kind: notes.Netblock, Text: s} }
func tech(s string) notes.Value     { return notes.Value{Kind: notes.Technology, Text: s} }
func finding(s string) notes.Value  { return notes.Value{Kind: notes.Finding, Text: s} }

// longURL is a URL too long for one line of a narrow detail, and longURLParts the two lines it
// wraps to there.
const longURL = "https://www.example.com/products/catalogue/2026/summer-sale/index.html"

var longURLParts = []string{"https://www.example.com/products/cat", "alogue/2026/summer-sale/index.html"}

// schemaCSV is file as nyx recon writes it: the schema's columns and then the run columns, with
// rows given by column name. A row is current and seen in 2026 unless it says otherwise. A
// column the file doesn't have fails the test.
func schemaCSV(t *testing.T, file string, rows ...fields) string {
	t.Helper()
	header := slices.Concat(schema.MustLookup(file).Names(), schema.RunColumns)
	run := fields{"current": "true", "first_seen": "2026-11-01", "last_seen": "2026-12-01"}
	return csvOf(t, file, header, run, rows...)
}

// csvOf is a CSV with header and rows given by column name, run filling a column a row leaves
// out.
func csvOf(t *testing.T, file string, header []string, run fields, rows ...fields) string {
	t.Helper()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		for name := range r {
			if !slices.Contains(header, name) {
				t.Fatalf("%s has no column %q", file, name)
			}
		}
		rec := make([]string, len(header))
		for i, h := range header {
			v, ok := r[h]
			if !ok {
				v = run[h]
			}
			rec[i] = v
		}
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	return buf.String()
}

// writeOffersFixture writes every file the schema describes into dir, with rows that name each
// kind of value its columns can, and a risk file, a CSV and a TXT file the schema doesn't know.
//
// Only app.example.com and api.example.com have technologies, so that the technologies part of
// a row's detail adds to what it offers only where a case expects it.
func writeOffersFixture(t *testing.T, dir string) {
	t.Helper()
	csvs := map[string][]fields{
		"scope.csv": {
			{"type": "root", "value": "example.com", "source": "input"},
			{"type": "asn", "value": "AS64500", "source": "input"},
			{"type": "cidr", "value": "192.0.2.0/24", "source": "input"},
			// An organisation's name that reads as a hostname.
			{"type": "org", "value": "Acme.com", "source": "input"},
			{"type": "netblock", "value": "198.51.100.0/24", "source": "AS64500"},
			{"type": "hostname", "value": "www.example.com", "source": "192.0.2.10 in 192.0.2.0/24"},
		},
		"candidates.csv": {
			{"type": "root", "value": "example.org", "sources": "whois;crtsh", "evidence_count": "2", "confidence": "medium"},
			{"type": "organisation", "value": "Acme.com", "sources": "whois", "evidence_count": "1", "confidence": "low"},
			{"type": "asn", "value": "AS64501", "sources": "bgp", "evidence_count": "1", "confidence": "low"},
			{"type": "netblock", "value": "203.0.113.0/24", "sources": "rdap", "evidence_count": "1", "confidence": "low"},
			{"type": "hostname", "value": "shop.example.org", "sources": "crtsh", "evidence_count": "1", "confidence": "low"},
		},
		"excluded.csv": {
			{"value": "dev.example.com", "reason": "excluded: dev.example.com"},
			{"value": "192.0.2.99", "reason": "excluded: 192.0.2.99"},
			{"value": "192.0.2.128/25", "reason": "excluded: 192.0.2.128/25"},
		},
		"resolutions.csv": {
			{"name": "www.example.com", "type": "A", "value": "192.0.2.10", "source": "resolve"},
			{"name": "shop.example.com", "type": "CNAME", "value": "shops.myshopify.com", "source": "resolve"},
			{"name": "example.com", "type": "MX", "value": "10 mail.example.com", "source": "resolve"},
			{"name": "_sip._tcp.example.com", "type": "SRV", "value": "10 5 5060 sip.example.com", "source": "resolve"},
			{"name": "example.com", "type": "TXT", "value": "v=spf1 include:_spf.example.com ~all", "source": "resolve"},
			{"name": "www.example.com", "type": "A-historical", "value": "198.51.100.7", "source": "dnshistory",
				"historical_first_seen": "2024-01-01", "historical_last_seen": "2025-01-01"},
		},
		"ips.csv": {
			{"ip": "192.0.2.10", "asn": "AS64500", "owner": "Example Net", "in_scope": "true", "port_eligible": "true",
				"hostnames": "www.example.com;mail.example.com", "registrant": "Example Pty Ltd",
				"registrant_netblock": "192.0.2.0/24", "registry": "apnic", "geo_country": "AU", "geo_city": "Sydney"},
		},
		"provider-hosts.csv": {
			{"hostname": "shop.example.com", "provider": "Shopify", "evidence": "cname", "cname": "shops.myshopify.com", "resolves": "true"},
		},
		"web-services.csv": {
			{"url": "https://app.example.com", "host": "app.example.com", "port": "443", "scheme": "https", "status": "200",
				"title": "Home", "server": "nginx/1.18.0", "technologies": "nginx:1.18.0;Bootstrap:5.0",
				"redirect": "https://app.example.com/login", "final_url": "https://app.example.com/login",
				"tls_subject": "CN=app.example.com", "tls_sans": "app.example.com;example.com", "tls_trust": "trusted", "hsts": "yes"},
			{"url": "http://192.0.2.10:8080", "host": "192.0.2.10", "port": "8080", "scheme": "http", "status": "200", "title": "Admin"},
			// No longer current: it has lost its host, and its group takes the URL's.
			{"url": "https://legacy.example.com", "port": "443", "scheme": "https", "status": "200", "current": "false"},
		},
		"urls.csv": {
			{"url": "https://app.example.com/a", "host": "app.example.com", "status": "200", "title": "A", "found_by": "crawl",
				"technologies": "PHP:8.1"},
			{"url": longURL, "host": "www.example.com", "status": "200", "title": "Sale", "found_by": "crawl"},
		},
		"technologies.csv": {
			{"technology": "nginx", "version": "1.18.0", "categories": "Web servers;Reverse proxies",
				"cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "host": "app.example.com", "port": "443",
				"url": "https://app.example.com", "found_by": "httpprobe"},
			{"technology": "React", "categories": "JavaScript frameworks", "host": "app.example.com", "port": "443",
				"url": "https://app.example.com", "found_by": "httpprobe"},
			// Two rows that nyx view combines into one, with both URLs.
			{"technology": "jQuery", "version": "3.5.1", "categories": "JavaScript libraries", "host": "api.example.com",
				"port": "80", "url": "http://api.example.com", "found_by": "httpprobe"},
			{"technology": "jQuery", "version": "3.5.1", "categories": "JavaScript libraries", "host": "api.example.com",
				"port": "443", "url": "https://api.example.com", "found_by": "httpprobe"},
		},
		"unfetched-urls.csv": {
			// Variants of the page urls.csv has as https://app.example.com/a.
			{"url": "https://app.example.com/a?page=2", "host": "app.example.com", "found_by": "wayback"},
			{"url": "http://app.example.com/a", "host": "app.example.com", "found_by": "wayback"},
			{"url": "https://old.example.com/b", "host": "old.example.com", "found_by": "wayback"},
		},
		"open-ports.csv": {
			{"ip": "192.0.2.10", "port": "443", "hostnames": "www.example.com", "source": "shodan", "confirmed": "no",
				"shodan_last_seen": "2026-11-20", "technologies": "Apache:2.4.57"},
			{"ip": "2001:db8::1", "port": "22", "banner": "SSH-2.0-OpenSSH_9.6", "source": "nyx", "confirmed": "yes",
				"product": "OpenSSH", "version": "9.6"},
		},
		"email-posture.csv": {
			{"root": "example.com", "mx": "mail.example.com", "spf": "v=spf1 -all", "spf_lookups": "0",
				"dmarc": "v=DMARC1; p=none", "dmarc_policy": "none", "mta_sts": "absent", "mx_self_hosted": "mail.example.com"},
		},
		"third-parties.csv": {
			{"root": "example.com", "mechanism": "mx", "domain": "google.com", "provider": "Google Workspace", "depth": "0"},
		},
		"code-mentions.csv": {
			{"repository": "acme/site", "path": "config.yml", "url": "https://github.com/acme/site/blob/main/config.yml",
				"hostnames": "cdn.example.com", "root": "example.com", "archived": "false", "snippet": "cdn: cdn.example.com"},
		},
		"risk-takeover.csv": {
			{"severity": "high", "target": "old.example.com", "type": "dns-nxdomain", "service": "Heroku",
				"cname": "old.herokuapp.com", "detail": "old.example.com is an alias of a name that does not exist"},
			{"severity": "low", "target": "s3:acme-assets", "type": "storage-missing-link",
				"detail": "s3:acme-assets does not exist and can be claimed"},
		},
		"risk-storage.csv": {
			{"severity": "high", "provider": "aws", "name": "acme-backup", "url": "https://s3.amazonaws.com/acme-backup",
				"exists": "true", "public": "yes", "listable": "true", "object_count": "2", "first_keys": "a.txt;b.txt",
				"referenced_by": "www.example.com"},
		},
		"risk-sensitive-paths.csv": {
			{"severity": "high", "url": "https://www.example.com:8443/.git/config", "path": "/.git/config", "status": "200",
				"size": "120", "signature": "git-config"},
		},
		"risk-email.csv": {
			{"severity": "medium", "root": "example.com", "type": "dmarc-none", "detail": "DMARC policy is none"},
		},
		"risk-dns.csv": {
			{"severity": "low", "root": "example.com", "type": "caa-missing", "detail": "no CAA record applies to example.com"},
		},
		"risk-ports.csv": {
			{"severity": "high", "ip": "192.0.2.10", "port": "3389", "hostnames": "www.example.com", "confirmed": "yes"},
			{"severity": "high", "ip": "2001:db8::1", "port": "23", "confirmed": "yes"},
		},
		"risk-certificates.csv": {
			// The same certificate's finding, before and after it expired.
			{"severity": "high", "url": "https://www.example.com", "type": "expired", "tls_subject": "CN=www.example.com",
				"tls_issuer": "Example CA", "tls_expiry": "2026-11-30"},
			{"severity": "low", "url": "https://www.example.com", "type": "expiring", "tls_subject": "CN=www.example.com",
				"tls_issuer": "Example CA", "tls_expiry": "2026-11-30", "current": "false"},
		},
		"risk-web-posture.csv": {
			{"severity": "low", "url": "http://www.example.com", "type": "missing-hsts", "detail": "no HSTS"},
		},
		"risk-eol-software.csv": {
			{"severity": "high", "target": "https://www.example.com", "type": "eol", "product": "nginx", "version": "1.18.0",
				"end_date": "2021-04-20", "seen": "web", "confirmed": "yes"},
			{"severity": "medium", "target": "192.0.2.10:22", "hostnames": "www.example.com", "type": "eol-approaching",
				"product": "OpenSSH", "version": "8.9", "end_date": "2027-04-01", "seen": "banner", "confirmed": "yes"},
		},
		"risk-origin-exposure.csv": {
			{"severity": "high", "hostname": "www.example.com", "provider": "Cloudflare", "address": "198.51.100.20",
				"found_by": "historical", "confirmed": "no"},
		},
		"risk-exposure.csv": {
			{"severity": "high", "hostname": "db.example.com", "type": "public-database", "provider": "aws", "service": "RDS",
				"cname": "app.cluster-abc123.ap-southeast-2.rds.amazonaws.com", "addresses": "203.0.113.10;203.0.113.11",
				"detail": "db.example.com resolves to a public address"},
		},
		"risk-wildcard.csv": {
			{"severity": "medium", "zone": "w.example.com", "type": "default-vhost", "url": "https://wild1.w.example.com", "status": "200",
				"title": "Sign in", "same_page_as": "www.example.com", "addresses": "203.0.113.20",
				"detail": "wild1.w.example.com serves the page of www.example.com"},
		},
		"risk-same-page.csv": {
			{"severity": "low", "hostname": "acme.example.com", "type": "unrelated-names", "title": "Acme Portal",
				"favicon_hash": "-123456", "hostnames": "acme.example.com;beta.example.com;gamma.example.com",
				"urls": "https://acme.example.com;https://beta.example.com;https://gamma.example.com",
				"detail": "3 hostnames whose names share no word serve the page titled \"Acme Portal\""},
		},
		"risk-shared-certificate.csv": {
			{"severity": "low", "wildcard": "*.example.com", "type": "wildcard", "servers": "awselb;fortigate",
				"hostnames": "lb.example.com;vpn.example.com", "urls": "https://lb.example.com;https://vpn.example.com",
				"detail": "The wildcard certificate *.example.com is presented by 2 server products"},
		},
		"risk-code-secret.csv": {
			{"severity": "medium", "url": "https://github.com/acme/site/blob/main/.env", "type": "secret", "secret_types": "password",
				"repository": "acme/site", "path": ".env", "root": "example.com", "hostnames": "db.example.com",
				"snippet": "DB_HOST=db.example.com\nDB_PASS=[redacted]", "detail": ".env in the public repository acme/site appears to hold a secret"},
		},
		"risk-abusive-network.csv": {
			{"severity": "high", "ip": "203.0.113.5", "hostnames": "bad.example.com", "type": "drop-network",
				"drop_networks": "203.0.113.0/24", "asn": "AS64511", "drop_networks_updated": "2026-12-01"},
		},
		"risk-threatfox.csv": {
			{"severity": "high", "asset": "203.0.113.5", "asset_type": "ip", "ioc": "203.0.113.5:4444;http://203.0.113.5/x",
				"ioc_type": "ip:port;url", "threat_type": "botnet_cc;payload_delivery", "malware": "Mozi;Unknown malware",
				"confidence_level": "100;50", "is_compromised": "no;yes", "ioc_first_seen": "2026-10-01;2026-10-02",
				"ioc_last_seen": ";2026-10-03", "link": "https://threatfox.abuse.ch/ioc/1/;https://threatfox.abuse.ch/ioc/2/"},
			{"severity": "high", "asset": "Bad.Example.com", "asset_type": "hostname", "ioc": "bad.example.com", "ioc_type": "domain",
				"threat_type": "botnet_cc", "malware": "Mozi", "confidence_level": "75", "is_compromised": "no",
				"ioc_first_seen": "2026-10-01", "ioc_last_seen": "", "link": "https://threatfox.abuse.ch/ioc/3/"},
		},
		"storage-unattributed.csv": {
			{"provider": "aws", "name": "acme-dev", "url": "https://s3.amazonaws.com/acme-dev", "exists": "true",
				"public": "yes", "listable": "true", "object_count": "1", "generated_from": "acme", "severity": "low"},
			// A private bucket, which is no finding.
			{"provider": "aws", "name": "acme-private", "url": "https://s3.amazonaws.com/acme-private", "exists": "true",
				"public": "no", "listable": "false", "generated_from": "acme"},
		},
		"changes.csv": {
			{"change": "new", "kind": "hostname", "key": "new.example.com", "scope": "in-scope"},
		},
	}
	for file, rows := range csvs {
		write(t, dir, file, schemaCSV(t, file, rows...))
	}
	write(t, dir, "subdomains.txt", "www.example.com\n_sip._tcp.example.com\n")
	write(t, dir, "unresolved.txt", "old.example.com\n")
	write(t, dir, "wildcard-excluded.txt", "random.wild.example.com\n")

	// Files the schema doesn't know: a risk file, which the Findings tab shows, and a CSV and a
	// TXT file in Other.
	riskHeader := []string{"severity", "url", "type", "current", "first_seen", "last_seen"}
	write(t, dir, "risk-zzz.csv", csvOf(t, "risk-zzz.csv", riskHeader, nil,
		fields{"severity": "high", "url": "https://www.example.com", "type": "weird", "current": "true"}))
	write(t, dir, "extra.csv", csvOf(t, "extra.csv", []string{"host", "url"}, nil,
		fields{"host": "www.example.com", "url": "https://www.example.com"}))
	write(t, dir, "extra.txt", "www.example.com\n")

	for _, f := range schema.Files() {
		if _, ok := csvs[f.Name]; !ok && f.Format == schema.CSV {
			t.Fatalf("the fixture has no rows for %s", f.Name)
		}
	}
}

// readOffersFixture reads the fixture, failing the test on a file with a problem or a file the
// schema describes with no rows.
func readOffersFixture(t *testing.T) (Results, Technologies) {
	t.Helper()
	dir := t.TempDir()
	writeOffersFixture(t, dir)
	r := mustRead(t, dir)
	for _, tab := range r.Tabs {
		for _, s := range tab.Sections {
			if s.Problem != "" {
				t.Fatalf("%s: %s", s.File, s.Problem)
			}
		}
	}
	for _, f := range schema.Files() {
		if len(section(t, r, f.Name).Rows) == 0 {
			t.Fatalf("the fixture's %s has no rows", f.Name)
		}
	}
	return r, TechnologiesOf(r.Tabs)
}

// rowWhere is the row of sec whose column col holds value, failing the test when there is none.
func rowWhere(t *testing.T, sec Section, col, value string) []Cell {
	t.Helper()
	for _, row := range sec.Rows {
		if sec.Value(row, col) == value {
			return row
		}
	}
	t.Fatalf("%s has no row whose %s is %q: %q", sec.File, col, value, rowTexts(sec.Rows))
	return nil
}

// groupWhere is the index of the group of sec whose value is value, or of its GroupNone group
// when value is "", failing the test when there is none.
func groupWhere(t *testing.T, sec Section, value string) int {
	t.Helper()
	for gi, g := range sec.Groups {
		if value == "" && g.Kind == GroupNone || value != "" && g.Kind == GroupValue && g.Value.Text == value {
			return gi
		}
	}
	t.Fatalf("%s has no group %q: %+v", sec.File, value, sec.Groups)
	return -1
}

// lineWhere is the index of the line of the TXT section sec that is text.
func lineWhere(t *testing.T, sec Section, text string) int {
	t.Helper()
	for ri, row := range sec.Rows {
		if CellAt(row, 0).Text == text {
			return ri
		}
	}
	t.Fatalf("%s has no line %q", sec.File, text)
	return -1
}

// sameValue reports whether a and b are the same value: of one kind, with equal keys, or equal
// text when either has no key.
func sameValue(a, b notes.Value) bool {
	if a.Kind != b.Kind {
		return false
	}
	ka, oka := a.Key()
	kb, okb := b.Key()
	if oka && okb {
		return ka == kb
	}
	return a.Text == b.Text
}

// labels names values in a failure message without relying on the code under test.
func labels(vs []notes.Value) string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, fmt.Sprintf("%d:%s", int(v.Kind), v.Text))
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// ordered reports whether k is a kind of value that one column's cell names, whose place in a
// list of offers is the place of its column.
func ordered(k notes.Kind) bool {
	switch k {
	case notes.Hostname, notes.IP, notes.URL, notes.ASN, notes.Netblock:
		return true
	case notes.IPPort, notes.Finding, notes.Technology:
	}
	return false
}

// checkOffers checks that got offers each of want and nothing else but, optionally, maybe: each
// once, each a value with a key, and the values of want that one column names in want's order.
func checkOffers(t *testing.T, what string, got, want, maybe []notes.Value) {
	t.Helper()
	for i, g := range got {
		if _, ok := g.Key(); !ok {
			t.Errorf("%s offers %s, which has no key as a value of its kind", what, labels(got[i:i+1]))
		}
		if j := slices.IndexFunc(got[:i], func(o notes.Value) bool { return sameValue(o, g) }); j >= 0 {
			t.Errorf("%s offers %s twice: %s", what, labels(got[i:i+1]), labels(got))
		}
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(g notes.Value) bool { return sameValue(g, w) }) {
			t.Errorf("%s offers %s, which lacks %s", what, labels(got), labels([]notes.Value{w}))
		}
	}
	for _, g := range got {
		allowed := slices.Concat(want, maybe)
		if !slices.ContainsFunc(allowed, func(w notes.Value) bool { return sameValue(g, w) }) {
			t.Errorf("%s offers %s, which it shouldn't: want %s", what, labels([]notes.Value{g}), labels(want))
		}
	}
	at := -1
	for _, w := range want {
		if !ordered(w.Kind) {
			continue
		}
		i := slices.IndexFunc(got, func(g notes.Value) bool { return sameValue(g, w) })
		if i < 0 {
			continue // reported above
		}
		if i < at {
			t.Errorf("%s offers %s out of order: want the values its columns name in the order %s", what, labels(got), labels(want))
			return
		}
		at = i
	}
}

// Each row offers the values its same-asset columns name, its technologies and, in a findings
// file, its finding identified by category and asset; a row of changes.csv offers the values its
// key names, and a row of a file the schema doesn't know offers nothing.
func TestRowOffers(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	for _, c := range []struct {
		file, col, value string // the row of file whose col holds value
		want, maybe      []notes.Value
	}{
		{file: "scope.csv", col: "type", value: "root", want: []notes.Value{hostname("example.com")}},
		{file: "scope.csv", col: "type", value: "asn", want: []notes.Value{asn("AS64500")}},
		{file: "scope.csv", col: "type", value: "cidr", want: []notes.Value{netblock("192.0.2.0/24")}},
		{file: "scope.csv", col: "type", value: "org"},
		{file: "scope.csv", col: "type", value: "netblock", want: []notes.Value{netblock("198.51.100.0/24")}},
		{file: "scope.csv", col: "type", value: "hostname", want: []notes.Value{hostname("www.example.com")}},

		{file: "candidates.csv", col: "type", value: "root", want: []notes.Value{hostname("example.org")}},
		{file: "candidates.csv", col: "type", value: "organisation"},
		{file: "candidates.csv", col: "type", value: "asn", want: []notes.Value{asn("AS64501")}},
		{file: "candidates.csv", col: "type", value: "netblock", want: []notes.Value{netblock("203.0.113.0/24")}},
		{file: "candidates.csv", col: "type", value: "hostname", want: []notes.Value{hostname("shop.example.org")}},

		{file: "excluded.csv", col: "value", value: "dev.example.com", want: []notes.Value{hostname("dev.example.com")}},
		{file: "excluded.csv", col: "value", value: "192.0.2.99", want: []notes.Value{ip("192.0.2.99")}},
		{file: "excluded.csv", col: "value", value: "192.0.2.128/25", want: []notes.Value{netblock("192.0.2.128/25")}},

		{file: "resolutions.csv", col: "type", value: "A", want: []notes.Value{hostname("www.example.com"), ip("192.0.2.10")}},
		{file: "resolutions.csv", col: "type", value: "CNAME", want: []notes.Value{hostname("shop.example.com"), hostname("shops.myshopify.com")}},
		{file: "resolutions.csv", col: "type", value: "MX", want: []notes.Value{hostname("example.com"), hostname("mail.example.com")}},
		{file: "resolutions.csv", col: "type", value: "SRV", want: []notes.Value{hostname("sip.example.com")}},
		{file: "resolutions.csv", col: "type", value: "TXT", want: []notes.Value{hostname("example.com")}},
		{file: "resolutions.csv", col: "type", value: "A-historical", want: []notes.Value{hostname("www.example.com"), ip("198.51.100.7")}},

		// The asn and registrant_netblock columns offer nothing.
		{file: "ips.csv", col: "ip", value: "192.0.2.10",
			want: []notes.Value{ip("192.0.2.10"), hostname("www.example.com"), hostname("mail.example.com")}},

		// The cname column offers nothing.
		{file: "provider-hosts.csv", col: "hostname", value: "shop.example.com", want: []notes.Value{hostname("shop.example.com")}},

		// The technologies column and the technologies part each offer theirs, nginx once; the
		// redirect, final_url and tls_sans columns offer nothing, nor do the findings about it.
		{file: "web-services.csv", col: "url", value: "https://app.example.com", want: []notes.Value{
			webURL("https://app.example.com"), hostname("app.example.com"),
			tech("nginx:1.18.0"), tech("Bootstrap:5.0"), tech("React"),
		}},
		// A host holding an IP is an IP, and the row offers no IP:port.
		{file: "web-services.csv", col: "url", value: "http://192.0.2.10:8080", want: []notes.Value{
			webURL("http://192.0.2.10:8080"), ip("192.0.2.10"),
		}},
		// A row no longer current offers what it names.
		{file: "web-services.csv", col: "url", value: "https://legacy.example.com", want: []notes.Value{webURL("https://legacy.example.com")}},

		// A page's variants offer their full URLs.
		{file: "urls.csv", col: "url", value: "https://app.example.com/a", want: []notes.Value{
			webURL("https://app.example.com/a"), hostname("app.example.com"),
			webURL("https://app.example.com/a?page=2"), webURL("http://app.example.com/a"),
			tech("PHP:8.1"), tech("nginx:1.18.0"), tech("React"),
		}},
		{file: "urls.csv", col: "url", value: longURL, want: []notes.Value{webURL(longURL), hostname("www.example.com")}},

		// A technology with a version, one without, and one whose rows were combined.
		{file: "technologies.csv", col: "technology", value: "nginx", want: []notes.Value{
			tech("nginx:1.18.0"), hostname("app.example.com"), webURL("https://app.example.com"),
		}},
		{file: "technologies.csv", col: "technology", value: "React", want: []notes.Value{
			tech("React"), hostname("app.example.com"), webURL("https://app.example.com"),
		}},
		{file: "technologies.csv", col: "technology", value: "jQuery", want: []notes.Value{
			tech("jQuery:3.5.1"), hostname("api.example.com"), webURL("http://api.example.com"), webURL("https://api.example.com"),
		}},

		{file: "unfetched-urls.csv", col: "url", value: "https://old.example.com/b", want: []notes.Value{
			webURL("https://old.example.com/b"), hostname("old.example.com"),
		}},

		{file: "open-ports.csv", col: "ip", value: "192.0.2.10", want: []notes.Value{
			ip("192.0.2.10"), ipPort("192.0.2.10:443"), hostname("www.example.com"), tech("Apache:2.4.57"),
		}},
		// The banner's product and version are no technology.
		{file: "open-ports.csv", col: "ip", value: "2001:db8::1", want: []notes.Value{ip("2001:db8::1"), ipPort("[2001:db8::1]:22")}},

		// The mx columns offer nothing.
		{file: "email-posture.csv", col: "root", value: "example.com", want: []notes.Value{hostname("example.com")}},
		// The domain column offers nothing.
		{file: "third-parties.csv", col: "root", value: "example.com", want: []notes.Value{hostname("example.com")}},
		// The link to GitHub offers nothing.
		{file: "code-mentions.csv", col: "repository", value: "acme/site", want: []notes.Value{
			hostname("cdn.example.com"), hostname("example.com"),
		}},

		// Each risk file's finding, by its category and asset.
		{file: "risk-takeover.csv", col: "target", value: "old.example.com", want: []notes.Value{
			hostname("old.example.com"), finding("takeover old.example.com"),
		}},
		{file: "risk-takeover.csv", col: "target", value: "s3:acme-assets", want: []notes.Value{finding("takeover s3:acme-assets")}},
		{file: "risk-storage.csv", col: "name", value: "acme-backup", want: []notes.Value{
			webURL("https://s3.amazonaws.com/acme-backup"), finding("storage https://s3.amazonaws.com/acme-backup"),
		}},
		// The asset is the URL with the path cut from its end: the origin.
		{file: "risk-sensitive-paths.csv", col: "path", value: "/.git/config", want: []notes.Value{
			webURL("https://www.example.com:8443/.git/config"), finding("sensitive-paths https://www.example.com:8443"),
		}, maybe: []notes.Value{webURL("https://www.example.com:8443")}},
		{file: "risk-email.csv", col: "root", value: "example.com", want: []notes.Value{
			hostname("example.com"), finding("email example.com"),
		}},
		{file: "risk-dns.csv", col: "root", value: "example.com", want: []notes.Value{
			hostname("example.com"), finding("dns example.com"),
		}},
		{file: "risk-ports.csv", col: "port", value: "3389", want: []notes.Value{
			ip("192.0.2.10"), ipPort("192.0.2.10:3389"), hostname("www.example.com"), finding("ports 192.0.2.10:3389"),
		}},
		{file: "risk-ports.csv", col: "port", value: "23", want: []notes.Value{
			ip("2001:db8::1"), ipPort("[2001:db8::1]:23"), finding("ports [2001:db8::1]:23"),
		}},
		{file: "risk-certificates.csv", col: "type", value: "expired", want: []notes.Value{
			webURL("https://www.example.com"), finding("certificates https://www.example.com"),
		}},
		{file: "risk-certificates.csv", col: "type", value: "expiring", want: []notes.Value{
			webURL("https://www.example.com"), finding("certificates https://www.example.com"),
		}},
		{file: "risk-web-posture.csv", col: "type", value: "missing-hsts", want: []notes.Value{
			webURL("http://www.example.com"), finding("web-posture http://www.example.com"),
		}},
		// The product is no technology, and an ip:port target is no URL.
		{file: "risk-eol-software.csv", col: "seen", value: "web", want: []notes.Value{
			webURL("https://www.example.com"), finding("eol-software https://www.example.com"),
		}},
		{file: "risk-eol-software.csv", col: "seen", value: "banner", want: []notes.Value{
			ipPort("192.0.2.10:22"), hostname("www.example.com"), finding("eol-software 192.0.2.10:22"),
		}},
		{file: "risk-origin-exposure.csv", col: "hostname", value: "www.example.com", want: []notes.Value{
			hostname("www.example.com"), ip("198.51.100.20"), finding("origin-exposure www.example.com 198.51.100.20"),
		}},
		// The database endpoint is the provider's name, which offers nothing.
		{file: "risk-exposure.csv", col: "hostname", value: "db.example.com", want: []notes.Value{
			hostname("db.example.com"), ip("203.0.113.10"), ip("203.0.113.11"), finding("exposure db.example.com"),
		}},
		// The zone, the probed name's service, the named hosts with its page and the wildcard's
		// addresses.
		{file: "risk-wildcard.csv", col: "zone", value: "w.example.com", want: []notes.Value{
			hostname("w.example.com"), webURL("https://wild1.w.example.com"), hostname("www.example.com"), ip("203.0.113.20"),
			finding("wildcard w.example.com"),
		}},
		// The owner, then each hostname and service that serves the page.
		{file: "risk-same-page.csv", col: "hostname", value: "acme.example.com", want: []notes.Value{
			hostname("acme.example.com"), hostname("beta.example.com"), hostname("gamma.example.com"),
			webURL("https://acme.example.com"), webURL("https://beta.example.com"), webURL("https://gamma.example.com"),
			finding("same-page acme.example.com"),
		}},
		// Each hostname and service that presents the certificate; the wildcard is no hostname.
		{file: "risk-shared-certificate.csv", col: "wildcard", value: "*.example.com", want: []notes.Value{
			hostname("lb.example.com"), hostname("vpn.example.com"),
			webURL("https://lb.example.com"), webURL("https://vpn.example.com"),
			finding("shared-certificate *.example.com"),
		}},
		// The root and hostnames; the link to GitHub offers nothing.
		{file: "risk-code-secret.csv", col: "url", value: "https://github.com/acme/site/blob/main/.env", want: []notes.Value{
			hostname("example.com"), hostname("db.example.com"), finding("code-secret https://github.com/acme/site/blob/main/.env"),
		}},
		// The listed networks and AS numbers offer nothing.
		{file: "risk-abusive-network.csv", col: "ip", value: "203.0.113.5", want: []notes.Value{
			ip("203.0.113.5"), hostname("bad.example.com"), finding("abusive-network 203.0.113.5"),
		}},
		// The asset is an address or a hostname, and either offers the finding.
		{file: "risk-threatfox.csv", col: "asset", value: "203.0.113.5", want: []notes.Value{
			ip("203.0.113.5"), finding("threatfox 203.0.113.5"),
		}},
		{file: "risk-threatfox.csv", col: "asset", value: "Bad.Example.com", want: []notes.Value{
			hostname("bad.example.com"), finding("threatfox bad.example.com"),
		}},
		// A bucket with a severity is a storage finding; one without isn't.
		{file: "storage-unattributed.csv", col: "name", value: "acme-dev", want: []notes.Value{
			webURL("https://s3.amazonaws.com/acme-dev"), finding("storage https://s3.amazonaws.com/acme-dev"),
		}},
		{file: "storage-unattributed.csv", col: "name", value: "acme-private", want: []notes.Value{webURL("https://s3.amazonaws.com/acme-private")}},

		// Nothing from a risk file the schema doesn't know or an Other-tab file.
		{file: "risk-zzz.csv", col: "type", value: "weird"},
		{file: "extra.csv", col: "host", value: "www.example.com"},
		// A Changes row offers the values its key names.
		{file: "changes.csv", col: "key", value: "new.example.com", want: []notes.Value{hostname("new.example.com")}},
	} {
		sec := section(t, r, c.file)
		row := rowWhere(t, sec, c.col, c.value)
		what := fmt.Sprintf("the %s row whose %s is %s", c.file, c.col, c.value)
		checkOffers(t, what, RowOffers(sec, row, ts), c.want, c.maybe)
	}
}

// A finding is identified by its category and asset: two rows of one certificate that differ in
// type and severity offer the same finding.
func TestRowOffers_FindingIgnoresTypeAndSeverity(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	sec := section(t, r, "risk-certificates.csv")
	var found []notes.Value
	for _, typ := range []string{"expired", "expiring"} {
		for _, v := range RowOffers(sec, rowWhere(t, sec, "type", typ), ts) {
			if v.Kind == notes.Finding {
				found = append(found, v)
			}
		}
	}
	if len(found) != 2 {
		t.Fatalf("the two certificate rows offer findings %s, want one each", labels(found))
	}
	if !sameValue(found[0], found[1]) {
		t.Errorf("the expired and expiring rows offer %s, want the same finding", labels(found))
	}
	if strings.Contains(found[0].Text, "expir") || strings.Contains(found[0].Text, "high") || strings.Contains(found[1].Text, "low") {
		t.Errorf("the findings %s name a type or severity, want only the category and asset", labels(found))
	}
}

// A group heading offers the values of its group value: the technologies file's offers its
// technology with no version, and a heading whose value is a severity, change, type or
// repository, or a group with no value, offers nothing.
func TestGroupOffers(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, value string // the group of file whose value is value, or its group with no value when ""
		want        []notes.Value
	}{
		{"technologies.csv", "nginx", []notes.Value{tech("nginx")}},
		{"technologies.csv", "jQuery", []notes.Value{tech("jQuery")}},
		{"resolutions.csv", "www.example.com", []notes.Value{hostname("www.example.com")}},
		{"web-services.csv", "app.example.com", []notes.Value{hostname("app.example.com")}},
		{"web-services.csv", "192.0.2.10", []notes.Value{ip("192.0.2.10")}},
		// The host of a URL stands in for the host a row no longer current has lost.
		{"web-services.csv", "legacy.example.com", []notes.Value{hostname("legacy.example.com")}},
		{"urls.csv", "app.example.com", []notes.Value{hostname("app.example.com")}},
		{"open-ports.csv", "2001:db8::1", []notes.Value{ip("2001:db8::1")}},
		{"third-parties.csv", "example.com", []notes.Value{hostname("example.com")}},

		{"scope.csv", "root", nil},
		{"code-mentions.csv", "acme/site", nil},
		{"risk-takeover.csv", "high", nil},
		{"storage-unattributed.csv", "low", nil},
		{"storage-unattributed.csv", "", nil},
		{"risk-zzz.csv", "high", nil},
		{"changes.csv", "new", nil},
	} {
		sec := section(t, r, c.file)
		what := fmt.Sprintf("the %s heading %q", c.file, c.value)
		checkOffers(t, what, GroupOffers(sec, groupWhere(t, sec, c.value)), c.want, nil)
	}
}

// The technologies file's heading offers a technology with no version, which isn't the value of
// any of its versions.
func TestGroupOffers_TechnologyHeadingHasNoVersion(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	sec := section(t, r, "technologies.csv")
	got := GroupOffers(sec, groupWhere(t, sec, "nginx"))
	if len(got) != 1 || !got[0].Unversioned() {
		t.Fatalf("the nginx heading offers %s, want one technology with no version", labels(got))
	}
	for _, v := range RowOffers(sec, rowWhere(t, sec, "technology", "nginx"), ts) {
		if v.Kind == notes.Technology && sameValue(v, got[0]) {
			t.Errorf("the nginx heading offers %s, the value of its row with a version", labels(got))
		}
	}
}

// A line of a TXT file the schema describes as holding names offers its hostname; one that isn't
// a hostname, and a line of a TXT file the schema doesn't know, offer nothing.
func TestLineOffers(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, line string
		want       []notes.Value
	}{
		{"subdomains.txt", "www.example.com", []notes.Value{hostname("www.example.com")}},
		{"subdomains.txt", "_sip._tcp.example.com", nil},
		{"unresolved.txt", "old.example.com", []notes.Value{hostname("old.example.com")}},
		{"wildcard-excluded.txt", "random.wild.example.com", []notes.Value{hostname("random.wild.example.com")}},
		{"extra.txt", "www.example.com", nil},
	} {
		sec := section(t, r, c.file)
		what := fmt.Sprintf("the %s line %q", c.file, c.line)
		checkOffers(t, what, LineOffers(sec, lineWhere(t, sec, c.line)), c.want, nil)
	}
}

// A line of a row's detail offers the items of its column whose text appears on it, an item
// wrapped across lines on each of them; a line that names no value offers its row's values.
func TestDetailOffers(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	appService := []notes.Value{
		webURL("https://app.example.com"), hostname("app.example.com"), tech("nginx:1.18.0"), tech("Bootstrap:5.0"), tech("React"),
	}
	for _, c := range []struct {
		file, col, value string // the row of file whose col holds value
		column, line     string // the column the detail line shows, and its text
		want             []notes.Value
	}{
		// One item of a list.
		{"ips.csv", "ip", "192.0.2.10", "hostnames", "mail.example.com", []notes.Value{hostname("mail.example.com")}},
		// A URL wrapped across two lines.
		{"urls.csv", "url", longURL, "url", longURLParts[0], []notes.Value{webURL(longURL)}},
		{"urls.csv", "url", longURL, "url", longURLParts[1], []notes.Value{webURL(longURL)}},
		// A variant listed by its query, and one listed in full.
		{"urls.csv", "url", "https://app.example.com/a", "variants", "?page=2", []notes.Value{webURL("https://app.example.com/a?page=2")}},
		{"urls.csv", "url", "https://app.example.com/a", "variants", "http://app.example.com/a", []notes.Value{webURL("http://app.example.com/a")}},
		// An MX record names its host.
		{"resolutions.csv", "type", "MX", "value", "10 mail.example.com", []notes.Value{hostname("mail.example.com")}},
		// One URL of a combined cell.
		{"technologies.csv", "technology", "jQuery", "url", "http://api.example.com", []notes.Value{webURL("http://api.example.com")}},
		{"technologies.csv", "technology", "jQuery", "url", "https://api.example.com", []notes.Value{webURL("https://api.example.com")}},
		// One technology of a technologies column.
		{"web-services.csv", "url", "https://app.example.com", "technologies", "Bootstrap:5.0", []notes.Value{tech("Bootstrap:5.0")}},

		// Lines that name no value offer the row's values.
		{"web-services.csv", "url", "https://app.example.com", "final_url", "https://app.example.com/login", appService},
		{"web-services.csv", "url", "https://app.example.com", "title", "Home", appService},
		{"ips.csv", "ip", "192.0.2.10", "asn", "AS64500", []notes.Value{
			ip("192.0.2.10"), hostname("www.example.com"), hostname("mail.example.com"),
		}},
		{"resolutions.csv", "type", "TXT", "value", "v=spf1 include:_spf.example.com ~all", []notes.Value{hostname("example.com")}},
	} {
		sec := section(t, r, c.file)
		row := rowWhere(t, sec, c.col, c.value)
		col := ColumnIndex(sec.Header, c.column)
		if col < 0 {
			t.Fatalf("%s has no column %s: %q", c.file, c.column, texts(sec.Header))
		}
		what := fmt.Sprintf("the %s detail line %q of the %s row whose %s is %s", c.column, c.line, c.file, c.col, c.value)
		checkOffers(t, what, DetailOffers(sec, row, col, c.line, ts), c.want, nil)
	}
}

// A detail line names only the values of the items it shows; a line that names no value names
// none, rather than its row's values as DetailOffers offers.
func TestLineNames(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, col, value string // the row of file whose col holds value
		column, line     string // the column the detail line shows, and its text
		want             []notes.Value
	}{
		{"ips.csv", "ip", "192.0.2.10", "hostnames", "mail.example.com", []notes.Value{hostname("mail.example.com")}},
		{"urls.csv", "url", longURL, "url", longURLParts[1], []notes.Value{webURL(longURL)}},
		{"ips.csv", "ip", "192.0.2.10", "asn", "AS64500", nil},
		{"web-services.csv", "url", "https://app.example.com", "title", "Home", nil},
	} {
		sec := section(t, r, c.file)
		what := fmt.Sprintf("the %s detail line %q of the %s row whose %s is %s", c.column, c.line, c.file, c.col, c.value)
		checkOffers(t, what, LineNames(sec, rowWhere(t, sec, c.col, c.value), ColumnIndex(sec.Header, c.column), c.line), c.want, nil)
	}
}

// A cell names the values of its items, and in technologies.csv the row's technology is named by
// its version, or by its technology when it has no version. A column that names no value, and a
// column out of range, name none.
func TestCellOffers(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, col, value string // the row of file whose col holds value
		column           string // the cell's column
		want             []notes.Value
	}{
		{"ips.csv", "ip", "192.0.2.10", "ip", []notes.Value{ip("192.0.2.10")}},
		{"ips.csv", "ip", "192.0.2.10", "hostnames", []notes.Value{hostname("www.example.com"), hostname("mail.example.com")}},
		{"ips.csv", "ip", "192.0.2.10", "asn", nil},
		{"technologies.csv", "technology", "nginx", "version", []notes.Value{tech("nginx:1.18.0")}},
		{"technologies.csv", "technology", "nginx", "technology", nil},
		{"technologies.csv", "technology", "React", "technology", []notes.Value{tech("React")}},
		{"technologies.csv", "technology", "React", "version", nil},
		{"web-services.csv", "url", "https://app.example.com", "technologies", []notes.Value{tech("nginx:1.18.0"), tech("Bootstrap:5.0")}},
	} {
		sec := section(t, r, c.file)
		col := ColumnIndex(sec.Header, c.column)
		if col < 0 {
			t.Fatalf("%s has no column %s: %q", c.file, c.column, texts(sec.Header))
		}
		what := fmt.Sprintf("the %s cell of the %s row whose %s is %s", c.column, c.file, c.col, c.value)
		checkOffers(t, what, CellOffers(sec, rowWhere(t, sec, c.col, c.value), col), c.want, nil)
	}
	sec := section(t, r, "ips.csv")
	if got := CellOffers(sec, rowWhere(t, sec, "ip", "192.0.2.10"), len(sec.Header)); got != nil {
		t.Errorf("a column past the header names %s, want none", labels(got))
	}
}

// A line of a row's technologies part offers its technology: its name and version, or its name
// alone when it has no version.
func TestTechnology_Value(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		tc   Technology
		want notes.Value
	}{
		{Technology{Name: "nginx", Version: "1.18.0", Categories: []string{"Web servers"}}, tech("nginx:1.18.0")},
		{Technology{Name: "React", Categories: []string{"JavaScript frameworks"}}, tech("React")},
	} {
		if got := c.tc.Value(); got.Kind != c.want.Kind || got.Text != c.want.Text {
			t.Errorf("%+v.Value() = %s, want %s", c.tc, labels([]notes.Value{got}), labels([]notes.Value{c.want}))
		}
	}
}
