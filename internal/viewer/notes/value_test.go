package notes_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// allKinds are every kind a note can be about.
var allKinds = []notes.Kind{notes.Hostname, notes.IP, notes.IPPort, notes.URL, notes.Finding, notes.Technology, notes.ASN, notes.Netblock}

// riskCategories are the finding categories the schema has a findings file for.
func riskCategories(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, f := range schema.Files() {
		if schema.IsRiskFile(f.Name) {
			out = append(out, strings.TrimSuffix(strings.TrimPrefix(f.Name, schema.RiskPrefix), schema.RiskSuffix))
		}
	}
	if len(out) == 0 {
		t.Fatal("the schema has no findings files")
	}
	return out
}

// categoryOf is the category of a finding's text, in lower case.
func categoryOf(text string) string {
	c, _, _ := strings.Cut(strings.TrimSpace(text), " ")
	return strings.ToLower(c)
}

// The kind words are read ignoring case, and unknown is not one of them.
func TestParseKind(t *testing.T) {
	t.Parallel()
	for word, want := range map[string]notes.Kind{
		"hostname": notes.Hostname, "HOSTNAME": notes.Hostname, "ip": notes.IP, "IP": notes.IP,
		"ip:port": notes.IPPort, "IP:Port": notes.IPPort, "url": notes.URL, "Finding": notes.Finding,
		"technology": notes.Technology, "asn": notes.ASN, "NetBlock": notes.Netblock,
	} {
		if got, ok := notes.ParseKind(word); !ok || got != want {
			t.Errorf("ParseKind(%q) = %d, %v; want %d (%s)", word, int(got), ok, int(want), want)
		}
	}
	for _, word := range []string{"", "unknown", "host", "ipport", "tech", "finding ports", " IP"} {
		if got, ok := notes.ParseKind(word); ok {
			t.Errorf("ParseKind(%q) = %d (%s), want no kind", word, int(got), got)
		}
	}
}

// canonicalValues are values as they might be typed, and each in nyx's usual form.
var canonicalValues = []struct {
	kind     notes.Kind
	in, want string
}{
	{notes.Hostname, "WWW.Example.com.", "www.example.com"},
	{notes.Hostname, "  api.example.com ", "api.example.com"},
	{notes.IP, "::ffff:192.0.2.1", "192.0.2.1"},
	{notes.IP, "2001:DB8:0::1", "2001:db8::1"},
	{notes.IP, " 203.0.113.7 ", "203.0.113.7"},
	{notes.IPPort, "[::ffff:192.0.2.1]:443", "192.0.2.1:443"},
	{notes.IPPort, "[2001:DB8::1]:80", "[2001:db8::1]:80"},
	{notes.URL, "HTTPS://WWW.Example.com:443/Login?x=1#top", "https://www.example.com/Login?x=1"},
	{notes.URL, "http://192.0.2.1:8080", "http://192.0.2.1:8080/"},
	{notes.Technology, "  Nginx:1.25.3 ", "Nginx:1.25.3"},
	{notes.Technology, "WordPress", "WordPress"},
	{notes.ASN, "as13335", "AS13335"},
	{notes.ASN, "13335", "AS13335"},
	{notes.Netblock, "192.0.2.77/24", "192.0.2.0/24"},
	{notes.Netblock, "2001:DB8::1/32", "2001:db8::/32"},
	{notes.Finding, "Takeover Old.Example.com.", "takeover old.example.com"},
	{notes.Finding, "takeover S3:Acme-Assets", "takeover S3:Acme-Assets"},
	{notes.Finding, "web-posture HTTP://WWW.Example.com:80/login?x=1", "web-posture http://www.example.com"},
	{notes.Finding, "certificates https://www.example.com:443/", "certificates https://www.example.com"},
	{notes.Finding, "sensitive-paths HTTPS://www.example.com:8443/.git/config", "sensitive-paths https://www.example.com:8443"},
	{notes.Finding, "email Example.COM.", "email example.com"},
	{notes.Finding, "DNS Example.COM.", "dns example.com"},
	{notes.Finding, "PORTS [2001:DB8::1]:23", "ports [2001:db8::1]:23"},
	{notes.Finding, "ports [::ffff:192.0.2.10]:3389", "ports 192.0.2.10:3389"},
	{notes.Finding, "eol-software [::ffff:192.0.2.10]:22", "eol-software 192.0.2.10:22"},
	{notes.Finding, "eol-software HTTPS://WWW.Example.com/app", "eol-software https://www.example.com"},
	{notes.Finding, "origin-exposure WWW.Example.com.   2001:DB8::5", "origin-exposure www.example.com 2001:db8::5"},
	{notes.Finding, "abusive-network ::ffff:203.0.113.5", "abusive-network 203.0.113.5"},
	{notes.Finding, "exposure DB.Example.com.", "exposure db.example.com"},
	{notes.Finding, "wildcard W.Example.com.", "wildcard w.example.com"},
	{notes.Finding, "same-page Acme.Example.com.", "same-page acme.example.com"},
	{notes.Finding, "shared-certificate *.Example.com.", "shared-certificate *.example.com"},
	{notes.Finding, "code-secret HTTPS://GitHub.com/acme/site/blob/main/.env", "code-secret https://github.com/acme/site/blob/main/.env"},
	{notes.Finding, "threatfox ::ffff:203.0.113.5", "threatfox 203.0.113.5"},
	{notes.Finding, "threatfox WWW.Example.com.", "threatfox www.example.com"},
	{notes.Finding, "storage HTTPS://S3.amazonaws.com/acme-backup", "storage https://s3.amazonaws.com/acme-backup"},
	{notes.Finding, "storage s3:Acme-Backup", "storage s3:Acme-Backup"},
}

// NewValue gives each kind's value, and each finding category's asset, in nyx's usual form.
func TestNewValue_Canonical(t *testing.T) {
	t.Parallel()
	for _, c := range canonicalValues {
		got, err := notes.NewValue(c.kind, c.in)
		if err != nil {
			t.Errorf("NewValue(%s, %q): %v, want %q", c.kind, c.in, err, c.want)
			continue
		}
		if want := (notes.Value{Kind: c.kind, Text: c.want}); got != want {
			t.Errorf("NewValue(%s, %q) = %s, want %s", c.kind, c.in, label(got), label(want))
		}
	}
}

// NewValue refuses text that isn't a value of its kind, and text that would make a heading that
// can't be read back or shows other than it is written.
func TestNewValue_Refused(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		kind notes.Kind
		in   string
	}{
		{"a bad IP", notes.IP, "999.1.1.1"},
		{"an IP that is a hostname", notes.IP, "www.example.com"},
		{"a URL with no scheme", notes.URL, "www.example.com"},
		{"a URL with no scheme and a path", notes.URL, "www.example.com/login"},
		{"an unknown finding category", notes.Finding, "quantum www.example.com"},
		{"a finding with no asset", notes.Finding, "takeover"},
		{"a shared certificate that is not a wildcard", notes.Finding, "shared-certificate www.example.com"},
		{"an empty technology", notes.Technology, ""},
		{"an empty technology name", notes.Technology, ":1.0"},
		{"a bad hostname", notes.Hostname, "not a host"},
		{"a bad IP:port", notes.IPPort, "192.0.2.1"},
		{"a bad ASN", notes.ASN, "AS0"},
		{"a bad netblock", notes.Netblock, "192.0.2.0/33"},
		{"an LF", notes.Hostname, "www.example.com\n"},
		{"a CR", notes.Technology, "nginx\r1.25"},
		{"an LF in a finding", notes.Finding, "takeover s3:a\nb"},
		{"invalid UTF-8", notes.Technology, "nginx\xff"},
		{"invalid UTF-8 in a finding", notes.Finding, "takeover s3:\xffbucket"},
		{"an ESC in a technology name", notes.Technology, "ng\x1b[31minx"},
		{"a bidi control in a technology name", notes.Technology, "ng\u202einx"},
	} {
		if got, err := notes.NewValue(c.kind, c.in); err == nil {
			t.Errorf("%s: NewValue(%s, %q) = %s, want an error", c.name, c.kind, c.in, label(got))
		}
	}
}

// The drift table: for every kind and finding category, the value NewValue gives has the key the
// typed text has, so a note written from its value is the note the viewer finds for that text.
func TestNewValue_SameKey(t *testing.T) {
	t.Parallel()
	kinds := map[notes.Kind]bool{}
	categories := map[string]bool{}
	for _, c := range canonicalValues {
		kinds[c.kind] = true
		if c.kind == notes.Finding {
			categories[categoryOf(c.in)] = true
		}
		typed := notes.Value{Kind: c.kind, Text: c.in}
		want, ok := typed.Key()
		if !ok {
			t.Errorf("%s has no key; the table should hold only values", label(typed))
			continue
		}
		if k, ok := (notes.Value{Kind: c.kind, Text: c.want}).Key(); !ok || k != want {
			t.Errorf("the table's usual form %q of %s has the key %q, %v; want %q", c.want, label(typed), k, ok, want)
		}
		got, err := notes.NewValue(c.kind, c.in)
		if err != nil {
			t.Errorf("NewValue(%s, %q): %v, want a value with the key %q", c.kind, c.in, err, want)
			continue
		}
		if k, ok := got.Key(); !ok || k != want {
			t.Errorf("NewValue(%s, %q) = %s with key %q, %v; want the key %q", c.kind, c.in, label(got), k, ok, want)
		}
	}
	for _, k := range allKinds {
		if !kinds[k] {
			t.Errorf("the drift table has no %s", k)
		}
	}
	for _, c := range riskCategories(t) {
		if !categories[c] {
			t.Errorf("the drift table has no finding of category %s", c)
		}
	}
}

// findingRows are a row of each findings file, keyed by column, with values as a run might write
// them, and storage-unattributed.csv's row of a finding.
var findingRows = []struct {
	file string
	row  map[string]string
}{
	{"risk-takeover.csv", map[string]string{"severity": "high", "target": "Old.Example.com"}},
	{"risk-takeover.csv", map[string]string{"severity": "high", "target": "S3:Acme-Assets"}},
	{"risk-storage.csv", map[string]string{"severity": "high", "name": "acme-backup", "url": "HTTPS://S3.amazonaws.com/acme-backup"}},
	{"risk-sensitive-paths.csv", map[string]string{"severity": "high", "url": "HTTPS://WWW.Example.com:8443/.git/config", "path": "/.git/config"}},
	{"risk-email.csv", map[string]string{"severity": "low", "root": "Example.COM", "type": "spf-missing"}},
	{"risk-dns.csv", map[string]string{"severity": "low", "root": "Example.COM", "type": "caa-missing"}},
	{"risk-ports.csv", map[string]string{"severity": "high", "ip": "2001:DB8::1", "port": "23"}},
	{"risk-ports.csv", map[string]string{"severity": "high", "ip": "192.0.2.10", "port": "3389"}},
	{"risk-certificates.csv", map[string]string{"severity": "medium", "url": "https://WWW.example.com/", "type": "expired"}},
	{"risk-web-posture.csv", map[string]string{"severity": "low", "url": "HTTP://www.example.com:80/login", "type": "missing-hsts"}},
	{"risk-eol-software.csv", map[string]string{"severity": "medium", "target": "[2001:DB8::1]:22", "seen": "banner"}},
	{"risk-eol-software.csv", map[string]string{"severity": "medium", "target": "HTTPS://www.example.com/app", "seen": "web"}},
	{"risk-origin-exposure.csv", map[string]string{"severity": "medium", "hostname": "WWW.Example.com", "address": "198.51.100.20"}},
	{"risk-abusive-network.csv", map[string]string{"severity": "high", "ip": "::ffff:203.0.113.5"}},
	{"risk-exposure.csv", map[string]string{"severity": "high", "hostname": "DB.Example.com."}},
	{"risk-wildcard.csv", map[string]string{"severity": "medium", "zone": "W.Example.com.", "url": "HTTPS://Wild1.W.Example.com"}},
	{"risk-same-page.csv", map[string]string{"severity": "low", "hostname": "Acme.Example.com."}},
	{"risk-shared-certificate.csv", map[string]string{"severity": "low", "wildcard": "*.Example.com."}},
	{"risk-code-secret.csv", map[string]string{"severity": "medium", "url": "HTTPS://GitHub.com/acme/site/blob/main/.env"}},
	{"risk-threatfox.csv", map[string]string{"severity": "high", "asset": "::ffff:203.0.113.5"}},
	{"risk-threatfox.csv", map[string]string{"severity": "high", "asset": "WWW.Example.com."}},
	{"storage-unattributed.csv", map[string]string{"severity": "high", "url": "HTTPS://acme-logs.s3.amazonaws.com/"}},
}

// NewValue accepts the value the viewer gives each finding row (results.FindingOfRow), with the
// same key, so a finding's value as the viewer and queries name it can be written to.
func TestNewValue_AcceptsFindingValues(t *testing.T) {
	t.Parallel()
	categories := map[string]bool{}
	for _, fr := range findingRows {
		var header, row []string
		if f, ok := schema.Lookup(fr.file); ok {
			for _, c := range f.Columns {
				header = append(header, c.Name)
				row = append(row, fr.row[c.Name])
			}
		} else {
			for _, name := range slices.Sorted(maps.Keys(fr.row)) {
				header = append(header, name)
				row = append(row, fr.row[name])
			}
		}
		sec := results.NewCSV(fr.file, header, row)
		fv := results.FindingOfRow(sec, sec.Rows[0]).Value
		want, ok := fv.Key()
		if fv.Kind != notes.Finding || !ok {
			t.Errorf("the %s row %v has the finding value %s with no key; the table should give each row a finding", fr.file, fr.row, label(fv))
			continue
		}
		categories[categoryOf(fv.Text)] = true
		got, err := notes.NewValue(notes.Finding, fv.Text)
		if err != nil {
			t.Errorf("NewValue(finding, %q), the value of the %s row: %v, want it accepted", fv.Text, fr.file, err)
			continue
		}
		if k, ok := got.Key(); !ok || k != want {
			t.Errorf("NewValue(finding, %q), the value of the %s row, = %s with key %q, %v; want the key %q", fv.Text, fr.file, label(got), k, ok, want)
		}
	}
	for _, c := range riskCategories(t) {
		if !categories[c] {
			t.Errorf("no finding row of category %s is checked", c)
		}
	}
}

// A value holding a Unicode line or paragraph separator is refused, as it would be a heading
// that editors draw as two lines.
func TestNewValue_UnicodeLineBreakRefused(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"nginx\u20281.25", "nginx\u20291.25"} {
		if v, err := notes.NewValue(notes.Technology, text); err == nil {
			t.Errorf("NewValue(technology, %q) = %+v, want it refused", text, v)
		}
	}
}

// A technology's name and version are each trimmed, so white space around the colon gives the
// value technologies.csv rows have, and a name of only white space is refused.
func TestNewValue_TechnologyTrimmedAroundTheColon(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{"nginx : 1.25": "nginx:1.25", " Nginx:  ": "Nginx"} {
		v, err := notes.NewValue(notes.Technology, text)
		if err != nil || v.Text != want {
			t.Errorf("NewValue(technology, %q) = %+v, %v, want %q", text, v, err, want)
		}
	}
	if v, err := notes.NewValue(notes.Technology, "  : 1.25"); err == nil {
		t.Errorf("NewValue(technology, %q) = %+v, want it refused", "  : 1.25", v)
	}
}
