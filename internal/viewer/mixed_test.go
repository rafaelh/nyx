package viewer

import "testing"

// In a mixed column, a row whose type names no role is coloured by its value's content, so a
// hostname or an address is coloured whatever record type or change kind carries it; a type that
// names a role still decides, and a value that is neither stays plain.
func TestRoles_AnUnlistedTypeFallsBackToTheValue(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, typeCol, typ, value, want string
	}{
		{"resolutions.csv", "type", "CNAME", "acme.cdn.example.net", "host"},
		{"resolutions.csv", "type", "NS", "ns1.example.org", "host"},
		{"resolutions.csv", "type", "MX", "mail.example.com", "host"},
		{"resolutions.csv", "type", "TXT", "v=spf1 -all", ""},
		{"resolutions.csv", "type", "A", "not-an-address", "address"}, // a listed type still decides
		{"changes.csv", "kind", "candidate", "shop.example.com", "host"},
		{"changes.csv", "kind", "excluded", "192.0.2.7", "address"},
		{"changes.csv", "kind", "finding", "takeover of x", ""},
	} {
		valueCol := "value"
		if c.file == "changes.csv" {
			valueCol = "key"
		}
		hdr := cellsOf([]string{c.typeCol, valueCol})
		s := styleOf(c.file, valueCol, hdr)
		if got := s.role(c.value, cellsOf([]string{c.typ, c.value})); got != c.want {
			t.Errorf("%s %s=%s value %q: role %q, want %q", c.file, c.typeCol, c.typ, c.value, got, c.want)
		}
	}
}
