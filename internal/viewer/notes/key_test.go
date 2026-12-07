package notes_test

import (
	"fmt"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

func v(k notes.Kind, text string) notes.Value { return notes.Value{Kind: k, Text: text} }

// label names a value in a failure message without relying on the code under test.
func label(val notes.Value) string { return fmt.Sprintf("kind %d %q", int(val.Kind), val.Text) }

// Values of each kind compare by their canonical key: the same value written differently is the
// same value, and anything else isn't.
func TestKey(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		a, b notes.Value
		same bool
	}{
		// Hostnames ignore case and a trailing dot.
		{"hostname case and trailing dot", v(notes.Hostname, "WWW.Example.com"), v(notes.Hostname, "www.example.com."), true},
		{"another hostname", v(notes.Hostname, "www.example.com"), v(notes.Hostname, "api.example.com"), false},

		// IPs compare in canonical form.
		{"IPv6 forms", v(notes.IP, "2001:DB8:0::1"), v(notes.IP, "2001:db8::1"), true},
		{"another IP", v(notes.IP, "192.0.2.1"), v(notes.IP, "192.0.2.10"), false},

		// IP:ports compare by canonical IP and port.
		{"IPv6 IP:port forms", v(notes.IPPort, "[2001:DB8:0::1]:443"), v(notes.IPPort, "[2001:db8::1]:443"), true},
		{"another port", v(notes.IPPort, "192.0.2.1:443"), v(notes.IPPort, "192.0.2.1:8443"), false},
		{"an IP:port is not its IP", v(notes.IPPort, "192.0.2.1:443"), v(notes.IP, "192.0.2.1"), false},
		{"an IP:port is not a URL", v(notes.IPPort, "192.0.2.1:443"), v(notes.URL, "https://192.0.2.1:443"), false},
		{"an IP:port is not a URL of the same text", v(notes.IPPort, "192.0.2.1:8080"), v(notes.URL, "192.0.2.1:8080"), false},

		// URLs ignore the case of scheme and host and a default port, but not the path or query.
		{"URL scheme and host case", v(notes.URL, "HTTPS://WWW.Example.COM/admin"), v(notes.URL, "https://www.example.com/admin"), true},
		{"URL default port", v(notes.URL, "https://www.example.com:443/admin"), v(notes.URL, "https://www.example.com/admin"), true},
		{"URL default http port and empty path", v(notes.URL, "http://www.example.com:80"), v(notes.URL, "http://www.example.com/"), true},
		{"URL another path", v(notes.URL, "https://www.example.com/admin"), v(notes.URL, "https://www.example.com/login"), false},
		{"URL with a query", v(notes.URL, "https://www.example.com/admin"), v(notes.URL, "https://www.example.com/admin?x=1"), false},
		{"URL another query", v(notes.URL, "https://www.example.com/admin?x=1"), v(notes.URL, "https://www.example.com/admin?x=2"), false},
		{"URL path in another case", v(notes.URL, "https://www.example.com/Admin"), v(notes.URL, "https://www.example.com/admin"), false},
		{"URL query in another case", v(notes.URL, "https://www.example.com/a?X=1"), v(notes.URL, "https://www.example.com/a?x=1"), false},
		{"URL non-default port", v(notes.URL, "https://www.example.com:8443/"), v(notes.URL, "https://www.example.com/"), false},
		{"URL that doesn't normalise compares exactly", v(notes.URL, "ftp://Files.example.com/x"), v(notes.URL, "ftp://files.example.com/x"), false},
		{"URL that doesn't normalise equals itself", v(notes.URL, "ftp://files.example.com/x"), v(notes.URL, "ftp://files.example.com/x"), true},

		// ASNs and netblocks.
		{"ASN case", v(notes.ASN, "as13335"), v(notes.ASN, "AS13335"), true},
		{"another ASN", v(notes.ASN, "AS13335"), v(notes.ASN, "AS13336"), false},
		{"netblock host bits", v(notes.Netblock, "192.0.2.7/24"), v(notes.Netblock, "192.0.2.0/24"), true},
		{"another netblock length", v(notes.Netblock, "192.0.2.0/24"), v(notes.Netblock, "192.0.2.0/25"), false},

		// Technologies ignore case, and no version is its own value.
		{"technology case", v(notes.Technology, "NGINX:1.18.0"), v(notes.Technology, "nginx:1.18.0"), true},
		{"technology name case", v(notes.Technology, "Nginx"), v(notes.Technology, "nginx"), true},
		{"technology without a version", v(notes.Technology, "nginx"), v(notes.Technology, "nginx:1.18.0"), false},
		{"technology another version", v(notes.Technology, "nginx:1.18.0"), v(notes.Technology, "nginx:1.20.0"), false},

		// Findings compare by category, then their asset's key by the asset's kind.
		{"finding asset origin forms", v(notes.Finding, "certificates HTTPS://WWW.Example.com:443"), v(notes.Finding, "certificates https://www.example.com"), true},
		{"finding another category", v(notes.Finding, "certificates https://www.example.com"), v(notes.Finding, "web-posture https://www.example.com"), false},
		{"finding hostname asset", v(notes.Finding, "takeover WWW.Example.com."), v(notes.Finding, "takeover www.example.com"), true},
		{"finding IP:port asset", v(notes.Finding, "ports [2001:DB8::1]:443"), v(notes.Finding, "ports [2001:db8::1]:443"), true},
		{"finding another port", v(notes.Finding, "ports 192.0.2.1:443"), v(notes.Finding, "ports 192.0.2.1:8443"), false},
		{"finding pair asset", v(notes.Finding, "origin-exposure WWW.Example.com 2001:DB8::1"), v(notes.Finding, "origin-exposure www.example.com 2001:db8::1"), true},
		{"finding pair, another address", v(notes.Finding, "origin-exposure www.example.com 192.0.2.1"), v(notes.Finding, "origin-exposure www.example.com 192.0.2.2"), false},
		{"finding IP asset", v(notes.Finding, "abusive-network 2001:DB8::1"), v(notes.Finding, "abusive-network 2001:db8::1"), true},
		{"finding is not its asset", v(notes.Finding, "takeover www.example.com"), v(notes.Hostname, "www.example.com"), false},
	} {
		ka, oka := c.a.Key()
		kb, okb := c.b.Key()
		if !oka || !okb {
			t.Errorf("%s: %s.Key() ok %v, %s.Key() ok %v; want both values valid", c.name, label(c.a), oka, label(c.b), okb)
			continue
		}
		if got := ka == kb; got != c.same {
			t.Errorf("%s: %s and %s compare equal = %v, want %v", c.name, label(c.a), label(c.b), got, c.same)
		}
	}
}

// Text that isn't a value of its kind has no key.
func TestKey_Invalid(t *testing.T) {
	t.Parallel()
	for _, val := range []notes.Value{
		v(notes.Hostname, "not a hostname"),
		v(notes.IP, "999.1.1.1"),
		v(notes.IPPort, "192.0.2.1"),
		v(notes.IPPort, "192.0.2.1:99999"),
		v(notes.ASN, "ASx"),
		v(notes.Netblock, "192.0.2.1"),
		v(notes.Finding, "ports not-an-address"),
	} {
		if _, ok := val.Key(); ok {
			t.Errorf("%s.Key() ok, want no key for text that isn't of its kind", label(val))
		}
	}
	// A valid value of each kind has a key, so the cases above fail for their text alone.
	for _, val := range []notes.Value{
		v(notes.Hostname, "www.example.com"),
		v(notes.IP, "192.0.2.1"),
		v(notes.IPPort, "192.0.2.1:443"),
		v(notes.ASN, "AS13335"),
		v(notes.Netblock, "192.0.2.0/24"),
		v(notes.Finding, "ports 192.0.2.1:443"),
	} {
		if _, ok := val.Key(); !ok {
			t.Errorf("%s.Key() not ok, want a key", label(val))
		}
	}
}
