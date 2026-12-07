package query

import (
	"cmp"
	"encoding/json"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/results"
)

// Findings sort by severity, then category, then the first name each has: its first hostname, else
// its address, else its URL. Hostnames come before addresses and addresses before URLs, then by
// value, an address by number. A finding that names nothing comes last of its category, and
// findings that are alike keep their order.
func TestSortFindings(t *testing.T) {
	t.Parallel()
	f := func(sev, cat string, host, addr, url *string) Finding {
		return Finding{Severity: sev, Category: cat, Hostname: host, Address: addr, URL: url, Type: sev + cat}
	}
	got := []Finding{
		f("low", "a", nil, nil, nil),
		f("medium", "ports", nil, new("198.51.100.20"), nil),
		f("medium", "ports", nil, new("198.51.100.5"), nil),
		f("medium", "ports", nil, nil, new("https://a.com")),
		f("medium", "ports", new("z.example.com"), new("192.0.2.1"), nil),
		f("medium", "email", new("b.example.com"), nil, nil),
		f("HIGH", "z", nil, nil, nil),
		f("odd", "a", nil, nil, nil),
		f("medium", "ports", new("a.example.com"), new("203.0.113.9"), new("https://z.example.com")),
		f("medium", "ports", nil, nil, nil),
	}
	sortFindings(got)
	var order []string
	for _, x := range got {
		name := cmp.Or(deref(x.Hostname), deref(x.Address), deref(x.URL))
		order = append(order, x.Severity+" "+x.Category+" "+name)
	}
	want := []string{
		"HIGH z ",
		"medium email b.example.com",
		"medium ports a.example.com",
		"medium ports z.example.com",
		"medium ports 198.51.100.5",
		"medium ports 198.51.100.20",
		"medium ports https://a.com",
		"medium ports ",
		"low a ",
		"odd a ",
	}
	if !slices.Equal(order, want) {
		t.Errorf("order\n %q\nwant\n %q", order, want)
	}
}

// SeverityRank ranks high, medium and low in any case, then any other value.
func TestSeverityRank(t *testing.T) {
	t.Parallel()
	for sev, want := range map[string]int{"high": 0, "Medium": 1, "LOW": 2, "": 3, "critical": 3} {
		if got := SeverityRank(sev); got != want {
			t.Errorf("SeverityRank(%q) = %d, want %d", sev, got, want)
		}
	}
}

// The columns whose types name an asset are read as the viewer reads them: a hostname or address
// column, each item of a list; a URL column; a column typed by its row's type, where an MX record
// names its host, an SRV record its target and a TXT record nothing; and an address column holds
// addresses only, not a netblock or AS number.
func TestNamedBy(t *testing.T) {
	t.Parallel()
	row := func(file string, fields map[string]string) (results.Section, []results.Cell) {
		f := schemaFile(t, file)
		header := f.Names()
		cells := make([]string, len(header))
		for i, h := range header {
			cells[i] = fields[h]
		}
		sec := results.NewCSV(file, append(header, "current", "first_seen", "last_seen"), append(cells, "true", "", ""))
		return sec, sec.Rows[0]
	}
	for _, c := range []struct {
		name   string
		file   string
		fields map[string]string
		want   []named
	}{
		{"a list of hostnames and an address", "open-ports.csv",
			map[string]string{"ip": "198.51.100.5", "port": "80", "hostnames": "App.a.com;www.a.com"},
			[]named{{TypeAddress, "198.51.100.5"}, {TypeHostname, "app.a.com"}, {TypeHostname, "www.a.com"}}},
		{"an address column holds no netblock or AS number", "ips.csv",
			map[string]string{"ip": "10.0.0.5", "asn": "AS64500", "registrant_netblock": "10.0.0.0/8"},
			[]named{{TypeAddress, "10.0.0.5"}}},
		{"an MX record names its host", "resolutions.csv",
			map[string]string{"name": "a.com", "type": "MX", "value": "10 mail.a.com"},
			[]named{{TypeHostname, "a.com"}, {TypeHostname, "mail.a.com"}}},
		{"a TXT record names nothing", "resolutions.csv",
			map[string]string{"name": "a.com", "type": "TXT", "value": "198.51.100.5"},
			[]named{{TypeHostname, "a.com"}}},
		{"a historical A record names its address", "resolutions.csv",
			map[string]string{"name": "a.com", "type": "A-historical", "value": "198.51.100.20"},
			[]named{{TypeHostname, "a.com"}, {TypeAddress, "198.51.100.20"}}},
		{"a URL, and an ip:port target as its address", "risk-eol-software.csv",
			map[string]string{"target": "198.51.100.5:8080", "hostnames": "a.com"},
			[]named{{TypeAddress, "198.51.100.5"}, {TypeHostname, "a.com"}}},
		{"a URL column", "web-services.csv",
			map[string]string{"url": "https://a.com:8443/x", "host": "a.com"},
			[]named{{TypeURL, "https://a.com:8443/x"}, {TypeHostname, "a.com"}}},
	} {
		sec, r := row(c.file, c.fields)
		got := namedBy(sec, r)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: namedBy = %v, want %v", c.name, got, c.want)
		}
	}
}

// A URL names its host, but a host does not name its URLs, and a URL is named only by itself.
func TestNamesAsset(t *testing.T) {
	t.Parallel()
	ns := []named{{TypeURL, "https://www.a.com/login"}, {TypeAddress, "198.51.100.5"}}
	for _, c := range []struct {
		item string
		want bool
	}{
		{"www.a.com", true}, {"WWW.A.COM", true}, {"198.51.100.5", true}, {"198.51.100.6", false},
		{"https://www.a.com/login", true}, {"https://www.a.com", false}, {"a.com", false},
	} {
		it, err := ParseItem(c.item)
		if err != nil {
			t.Fatal(err)
		}
		if got := namesAsset(ns, it); got != c.want {
			t.Errorf("namesAsset(%s) = %v, want %v", c.item, got, c.want)
		}
	}
}

// A storage risk row's type is the state its columns show, and a sensitive-path row's is its path:
// those files have no type column.
func TestFindingTypeWithoutARecord(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, category string
		fields         map[string]string
		want           string
	}{
		{"risk-storage.csv", "storage", map[string]string{"listable": "true", "public": "yes"}, "listable"},
		{"risk-storage.csv", "storage", map[string]string{"listable": "false", "public": "yes"}, "public"},
		{"risk-storage.csv", "storage", map[string]string{"listable": "false", "public": "no"}, "exists"},
		{"risk-sensitive-paths.csv", "sensitive-paths", map[string]string{"path": "/.git/config"}, "/.git/config"},
		{"risk-email.csv", "email", map[string]string{"type": "dmarc-missing"}, "dmarc-missing"},
		{"risk-ports.csv", "ports", map[string]string{"ip": "192.0.2.1"}, ""},
	} {
		header := schemaFile(t, c.file).Names()
		cells := make([]string, len(header))
		for i, h := range header {
			cells[i] = c.fields[h]
		}
		sec := results.NewCSV(c.file, append(header, "current", "first_seen", "last_seen"), append(cells, "true", "", ""))
		if got := findingType(c.category, sec, sec.Rows[0]); got != c.want {
			t.Errorf("%s %v: type = %q, want %q", c.file, c.fields, got, c.want)
		}
	}
}

// Fields encode as a JSON object in the order of the columns, with their values escaped.
func TestFieldsMarshalInOrder(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(Fields{{"zeta", `a"b`}, {"alpha", "x\ny"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"zeta":"a\"b","alpha":"x\ny"}`; string(b) != want {
		t.Errorf("Fields = %s, want %s", b, want)
	}
	if b, _ := json.Marshal(Fields{}); string(b) != "{}" {
		t.Errorf("empty Fields = %s, want {}", b)
	}
}

// ParseAsset takes a hostname, an address or a URL, and refuses the other kinds of item.
func TestParseAsset(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"www.a.com", "198.51.100.5", "https://www.a.com/x"} {
		if _, err := ParseAsset(ok); err != nil {
			t.Errorf("ParseAsset(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"198.51.100.0/24", "AS64500", "", "not a host"} {
		if _, err := ParseAsset(bad); err == nil {
			t.Errorf("ParseAsset(%q) succeeded", bad)
		}
	}
}
