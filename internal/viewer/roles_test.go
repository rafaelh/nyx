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

func TestRoles_StatusLevelsTypesAndContent(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"200": "status-2xx", "301": "status-3xx", "404": "status-4xx", "503": "status-5xx", "100": "", "20": "", "2xx": "", "600": ""} {
		if got := statusRole(in); got != want {
			t.Errorf("statusRole(%q) = %q, want %q", in, got, want)
		}
	}
	if got := levelRole("severity-", "medium"); got != "severity-medium" {
		t.Errorf("levelRole = %q", got)
	}
	if got := levelRole("severity-", "critical"); got != "" {
		t.Errorf("levelRole(critical) = %q, want plain", got)
	}
	for in, want := range map[string]string{
		"hostname": "host", "root": "host", "cidr": "address", "netblock": "address", "asn": "address", "A": "address", "AAAA": "address", "ip": "",
		"A-historical": "address", "AAAA-historical": "address", "address": "address", "CNAME": "", "finding": "",
	} {
		if got := roleOfType(in); got != want {
			t.Errorf("roleOfType(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"192.0.2.1": "address", "2001:db8::/32": "address", "AS64500": "address", "AS": "", "ASx1": "",
		"a.example.com": "host", "A.Example.COM": "host", "localhost": "", "a..b": "", "-a.example": "", "a b.example": "",
	} {
		if got := roleOfContent(in); got != want {
			t.Errorf("roleOfContent(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every role column is found again by roleColumns, and a file-qualified rule is not in every file.
func TestRoles_AFileRuleAppliesOnlyToItsFile(t *testing.T) {
	t.Parallel()
	hdr := cellsOf([]string{"type", "value", "confidence"})
	if s := styleOf("scope.csv", "value", hdr); s.spec.rule != ruleByType || s.byIdx != 0 {
		t.Errorf("scope.csv value = %+v, want a rule by type, from column 0", s)
	}
	if s := styleOf("notes.csv", "value", hdr); s.spec.rule != ruleFixed || s.spec.role != "" {
		t.Errorf("notes.csv value = %+v, want plain", s)
	}
	if s := styleOf("notes.csv", "confidence", hdr); s.spec.role != "" || s.spec.rule != ruleFixed {
		t.Errorf("notes.csv confidence = %+v, want plain", s)
	}
	if s := styleOf("scope.csv", "value", cellsOf([]string{"value"})); s.byIdx != -1 || s.role("x.example.com", nil) != "" {
		t.Errorf("a file without a type column gives %+v", s)
	}
}
