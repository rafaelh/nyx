package notes_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A cell of a same-asset column names a value by its content, after what the row's type column
// says it holds.
func TestClassify(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, typ string
		want      notes.Value
	}{
		// By content, in a column with no type column.
		{"192.0.2.1", "", v(notes.IP, "192.0.2.1")},
		{"2001:db8::1", "", v(notes.IP, "2001:db8::1")},
		{"192.0.2.0/24", "", v(notes.Netblock, "192.0.2.0/24")},
		{"2001:db8::/32", "", v(notes.Netblock, "2001:db8::/32")},
		{"AS13335", "", v(notes.ASN, "AS13335")},
		{"www.example.com", "", v(notes.Hostname, "www.example.com")},
		{"example.com", "", v(notes.Hostname, "example.com")},

		// The content decides whatever the type column says, but for the types below.
		{"example.com", "root", v(notes.Hostname, "example.com")},
		{"www.example.com", "hostname", v(notes.Hostname, "www.example.com")},
		{"AS64500", "asn", v(notes.ASN, "AS64500")},
		{"192.0.2.0/24", "cidr", v(notes.Netblock, "192.0.2.0/24")},
		{"198.51.100.0/24", "netblock", v(notes.Netblock, "198.51.100.0/24")},
		{"192.0.2.10", "A", v(notes.IP, "192.0.2.10")},
		{"2001:db8::10", "AAAA", v(notes.IP, "2001:db8::10")},
		{"example.cdn.net", "CNAME", v(notes.Hostname, "example.cdn.net")},
		{"ns1.example.net", "NS", v(notes.Hostname, "ns1.example.net")},

		// MX and SRV records name their host.
		{"10 mail.example.com", "MX", v(notes.Hostname, "mail.example.com")},
		{"10 5 5060 sip.example.com", "SRV", v(notes.Hostname, "sip.example.com")},

		// A -historical suffix is ignored.
		{"198.51.100.7", "A-historical", v(notes.IP, "198.51.100.7")},
		{"2001:db8::7", "AAAA-historical", v(notes.IP, "2001:db8::7")},
		{"10 mail.example.com", "MX-historical", v(notes.Hostname, "mail.example.com")},
	} {
		got, ok := notes.Classify(c.text, c.typ)
		if !ok || got != c.want {
			t.Errorf("Classify(%q, %q) = %s, %v; want %s", c.text, c.typ, label(got), ok, label(c.want))
		}
	}
}

// A cell names nothing when its type column says it holds no value of a listed kind, when it is
// a null MX or SRV record, or when its content is none of them.
func TestClassify_Nothing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ text, typ string }{
		// An organisation's name, even one that reads as a hostname.
		{"Acme.com", "org"},
		{"Acme.com", "organisation"},
		// A TXT record's text, even one that is a hostname.
		{"v=spf1 include:_spf.example.com ~all", "TXT"},
		{"www.example.com", "TXT"},
		{"www.example.com", "TXT-historical"},
		// Null records, which name no host.
		{"0 .", "MX"},
		{"0 0 0 .", "SRV"},
		// Content that is none of the kinds.
		{"Example Pty Ltd", ""},
		{"", ""},
		{"localhost", ""},
		{"_sip._tcp.example.com", ""},
		{"10 mail.example.com", ""},
	} {
		if got, ok := notes.Classify(c.text, c.typ); ok || got != (notes.Value{}) {
			t.Errorf("Classify(%q, %q) = %s, %v; want nothing", c.text, c.typ, label(got), ok)
		}
	}
}

// A technology with no version is unversioned; one with a version, and any other kind, isn't.
func TestValue_Unversioned(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		val  notes.Value
		want bool
	}{
		{v(notes.Technology, "nginx"), true},
		{v(notes.Technology, "React"), true},
		{v(notes.Technology, "nginx:1.18.0"), false},
		{v(notes.Hostname, "nginx.example.com"), false},
		{v(notes.Finding, "takeover www.example.com"), false},
	} {
		if got := c.val.Unversioned(); got != c.want {
			t.Errorf("%s.Unversioned() = %v, want %v", label(c.val), got, c.want)
		}
	}
}

// A name of only digits and dots, such as an invalid address, is not a hostname.
func TestClassify_DigitsOnlyName(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"256.1.1.1", "1.2.3"} {
		if got, ok := notes.Classify(text, ""); ok || got != (notes.Value{}) {
			t.Errorf("Classify(%q, \"\") = %s, %v; want nothing", text, label(got), ok)
		}
	}
}
