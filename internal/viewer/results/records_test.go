package results

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

func TestResolutionsFile_IsInTheSchema(t *testing.T) {
	t.Parallel()
	if _, ok := schema.Lookup(ResolutionsFile); !ok {
		t.Fatalf("the schema has no %s", ResolutionsFile)
	}
}

// A resolution's detail shows the technologies that fit its record type: an A or AAAA record
// every one seen on its name and address, an MX record only those that serve mail, and any other
// record none. A row of another file naming the same host shows them all.
func TestTechnologies_AboutFitTheRecordType(t *testing.T) {
	t.Parallel()
	techs := csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		fields{"technology": "Nginx", "categories": "Web servers", "host": "example.com", "port": "443", "current": "true"},
		fields{"technology": "Outlook Web App", "categories": "Webmail", "host": "mail.example.com", "port": "443", "current": "true"},
		fields{"technology": "IIS", "categories": "Web servers", "host": "mail.example.com", "port": "443", "current": "true"},
		fields{"technology": "Apache HTTP Server", "categories": "Web servers", "host": "ns1.example.com", "port": "80", "current": "true"},
		fields{"technology": "jQuery", "categories": "JavaScript libraries", "host": "192.0.2.7", "port": "443", "current": "true"},
	)
	resolutions := csvSection(t, ResolutionsFile, defaultHeader(t, ResolutionsFile),
		fields{"name": "example.com", "type": "A", "value": "192.0.2.7", "current": "true"},
		fields{"name": "example.com", "type": "aaaa", "value": "2001:db8::7", "current": "true"},
		fields{"name": "example.com", "type": "MX", "value": "10 mail.example.com", "current": "true"},
		fields{"name": "example.com", "type": "MX", "value": "0 .", "current": "true"},
		fields{"name": "example.com", "type": "NS", "value": "ns1.example.com", "current": "true"},
		fields{"name": "www.example.com", "type": "CNAME", "value": "example.com", "current": "true"},
		fields{"name": "example.com", "type": "TXT", "value": "v=spf1 -all", "current": "true"},
		fields{"name": "example.com", "type": "A-historical", "value": "192.0.2.7", "current": "true"},
	)
	provider := csvSection(t, "provider-hosts.csv", defaultHeader(t, "provider-hosts.csv"),
		fields{"hostname": "mail.example.com", "current": "true"},
	)
	ts := TechnologiesOf([]Tab{{Name: "Web", Sections: []Section{techs}}})
	for _, c := range []struct {
		name string
		sec  Section
		row  int
		want string
	}{
		{"an A record, its name's and address's", resolutions, 0, "jQuery JavaScript libraries | Nginx Web servers"},
		{"an AAAA record, its name's", resolutions, 1, "Nginx Web servers"},
		{"an MX record, only its host's mail ones", resolutions, 2, "Outlook Web App Webmail"},
		{"a null MX record, which names no host, none", resolutions, 3, ""},
		{"an NS record, none", resolutions, 4, ""},
		{"a CNAME record, none", resolutions, 5, ""},
		{"a TXT record, none", resolutions, 6, ""},
		{"an address from DNS history, as an A record", resolutions, 7, "jQuery JavaScript libraries | Nginx Web servers"},
		{"another file's row, all", provider, 0, "IIS Web servers | Outlook Web App Webmail"},
	} {
		if got := techNames(ts.About(c.sec, c.sec.Rows[c.row])); got != c.want {
			t.Errorf("%s: About = %q, want %q", c.name, got, c.want)
		}
	}
}

// A resolution's detail shows the findings that fit its record type: an A or AAAA record all but
// email, dns and takeover ones, a CNAME record takeover ones, an MX or TXT record email ones, a
// CAA, SOA or NS record dns ones, and any other record none. A row of another file shows every
// finding.
func TestFinding_FitsTheRecordType(t *testing.T) {
	t.Parallel()
	resolutions := csvSection(t, ResolutionsFile, defaultHeader(t, ResolutionsFile),
		fields{"type": "A"}, fields{"type": "AAAA"}, fields{"type": "CNAME"}, fields{"type": "MX"},
		fields{"type": "TXT"}, fields{"type": "NS"}, fields{"type": "SOA"}, fields{"type": "AAAA-historical"},
		fields{"type": "CAA"},
	)
	ips := csvSection(t, "ips.csv", defaultHeader(t, "ips.csv"), fields{"ip": "192.0.2.7"})
	categories := []string{"email", "dns", "takeover", "ports", "web-posture"}
	for _, c := range []struct {
		sec  Section
		row  int
		want []string
	}{
		{resolutions, 0, []string{"ports", "web-posture"}},
		{resolutions, 1, []string{"ports", "web-posture"}},
		{resolutions, 2, []string{"takeover"}},
		{resolutions, 3, []string{"email"}},
		{resolutions, 4, []string{"email"}},
		{resolutions, 5, []string{"dns"}},
		{resolutions, 6, []string{"dns"}},
		{resolutions, 7, []string{"ports", "web-posture"}},
		{resolutions, 8, []string{"dns"}},
		{ips, 0, categories},
	} {
		var got []string
		for _, cat := range categories {
			if (Finding{Category: cat}).Fits(c.sec, c.sec.Rows[c.row]) {
				got = append(got, cat)
			}
		}
		if typ := CellAt(c.sec.Rows[c.row], ColumnIndex(c.sec.Header, "type")).Text; !slices.Equal(got, c.want) {
			t.Errorf("%s %s: fits %q, want %q", c.sec.File, typ, got, c.want)
		}
	}
}
