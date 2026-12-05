package kinds_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// world is example.com and 198.51.100.0/24, with www resolving to a dedicated
// address and cdn to a shared provider address, minus the exclusions.
func world(t *testing.T, excl ...string) *kinds.Visibility {
	t.Helper()
	d := inventory.Data{
		Resolutions: []inventory.Resolution{{Name: "www.example.com", Type: "A", Value: "203.0.113.5"}, {Name: "cdn.example.com", Type: "A", Value: "104.16.0.1"}},
		IPs:         []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("104.16.0.1")},
		Owners: map[netip.Addr]provider.Owner{
			netip.MustParseAddr("203.0.113.5"): {ASN: 64500, Holder: "ACME-NET", Known: true},
			netip.MustParseAddr("104.16.0.1"):  {ASN: 13335, Holder: "CLOUDFLARENET", Known: true},
		},
	}
	inv := inventory.New(d, provider.Default())
	sc := fixture.Scope(t, "example.com").Netblocks("198.51.100.0/24").Exclude(excl...).Inventory(inv).Build()
	return kinds.NewVisibility(sc, inv)
}

func rec(key string, kv ...string) store.Record {
	a := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	return store.Record{Key: key, Current: true, Attrs: a}
}

// An open_port is shown only while its address is port-eligible.
func TestPortShown(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, key string
		excl      []string
		want      bool
	}{
		{"hostname-resolved address", "203.0.113.5:8080", nil, true},
		{"address in an in-scope netblock", "198.51.100.7:22", nil, true},
		{"IPv4-mapped IPv6 key", "[::ffff:203.0.113.5]:8080", nil, true},
		{"shared provider address", "104.16.0.1:443", nil, false},
		{"address nothing is known about", "192.0.2.9:80", nil, false},
		{"address excluded later", "203.0.113.5:8080", []string{"203.0.113.5/32"}, false},
		{"netblock address excluded later", "198.51.100.7:22", []string{"198.51.100.0/28"}, false},
		{"key that is not an address and port", "203.0.113.5", nil, false},
	} {
		if got := world(t, c.excl...).Shown(kinds.OpenPort, rec(c.key)); got != c.want {
			t.Errorf("%s: Shown(open_port %s) = %v, want %v", c.name, c.key, got, c.want)
		}
	}
}

// A web record is shown while its host is in scope; without a host
// attribute the host comes from its key.
func TestWebShown(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		r    store.Record
		excl []string
		want bool
	}{
		{"in-scope host", rec("https://www.example.com", "host", "www.example.com"), nil, true},
		{"host excluded later", rec("https://www.example.com", "host", "www.example.com"), []string{"www.example.com"}, false},
		{"candidate host", rec("https://www.other.org", "host", "www.other.org"), nil, false},
		{"host from the key", rec("https://www.example.com/a"), nil, true},
		{"candidate host from the key", rec("https://www.other.org/a"), nil, false},
	} {
		v := world(t, c.excl...)
		for _, kind := range []kinds.Named{kinds.WebService, kinds.URL} {
			if got := v.Shown(kind, c.r); got != c.want {
				t.Errorf("%s: Shown(%s) = %v, want %v", c.name, kind.Name(), got, c.want)
			}
		}
	}
}

// A record no longer current has lost its attributes, but a keyed kind's key still names its
// host, so the showing rule hides it once that host is excluded.
func TestStaleKeyedShown(t *testing.T) {
	t.Parallel()
	stale := func(key string) store.Record { return store.Record{Key: key} }
	for _, c := range []struct {
		name string
		kind kinds.Named
		key  string
		excl []string
		want bool
	}{
		{"historical address", kinds.HistoricalAddress, "www.example.com|A|192.0.2.7", nil, true},
		{"historical address, host excluded", kinds.HistoricalAddress, "www.example.com|A|192.0.2.7", []string{"www.example.com"}, false},
		{"historical IPv6 address, host excluded", kinds.HistoricalAddress, "www.example.com|AAAA|2001:db8::7", []string{"www.example.com"}, false},
		{"third party", kinds.ThirdParty, "example.com|mx|mail.org", nil, true},
		{"third party, root excluded", kinds.ThirdParty, "example.com|mx|mail.org", []string{"example.com"}, false},
		{"third party, domain in scope", kinds.ThirdParty, "example.com|mx|example.com", nil, false},
	} {
		if got := world(t, c.excl...).Shown(c.kind, stale(c.key)); got != c.want {
			t.Errorf("%s: Shown(%s %s) = %v, want %v", c.name, c.kind.Name(), c.key, got, c.want)
		}
	}
}

func TestOtherKindsShown(t *testing.T) {
	t.Parallel()
	v := world(t)
	if !v.Shown(kinds.Finding, rec("ports|risky-port|192.0.2.9:445")) || !v.Shown(kinds.Hostname, rec("www.other.org")) {
		t.Error("kinds without a showing rule, and entities, are always shown")
	}
	var none *kinds.Visibility // before the first Scope is built
	if !none.Shown(kinds.Finding, rec("x")) || none.Shown(kinds.WebService, rec("https://www.example.com")) || none.Shown(kinds.OpenPort, rec("203.0.113.5:80")) {
		t.Error("with no Scope, only kinds whose rules need none are shown")
	}
}

func TestCategory(t *testing.T) {
	t.Parallel()
	v := world(t, "old.example.com")
	for _, c := range []struct {
		kind      kinds.Named
		key, want string
	}{
		{kinds.Hostname, "www.example.com", kinds.Hosts},
		{kinds.Hostname, "www.other.org", kinds.Candidates},
		{kinds.Hostname, "old.example.com", kinds.Excluded},
		{kinds.Root, "example.com", ""},
		{kinds.Root, "other.org", kinds.Candidates},
		{kinds.Netblock, "198.51.100.0/24", kinds.Netblocks},
		{kinds.Netblock, "192.0.2.0/24", kinds.Candidates},
		{kinds.ExcludedKind, "192.0.2.9", kinds.Excluded},
		{kinds.OpenPort, "203.0.113.5:80", "open ports (confirmed)"},
		{kinds.OpenPort, "104.16.0.1:80", ""},
		{kinds.WebService, "https://www.other.org", ""},
		{kinds.Resolution, "www.example.com|A|203.0.113.5", ""},
	} {
		if got := v.Category(c.kind, rec(c.key)); got != c.want {
			t.Errorf("Category(%s %s) = %q, want %q", c.kind.Name(), c.key, got, c.want)
		}
	}
}

func TestPrinted(t *testing.T) {
	t.Parallel()
	v := world(t)
	for _, c := range []struct {
		kind, key string
		want      bool
	}{
		{"hostname", "www.example.com", true},
		{"hostname", "www.other.org", false}, // candidates are not printed
		{"web_service", "https://www.example.com", true},
		{"web_service", "https://www.other.org", false},
		{"open_port", "104.16.0.1:80", false},
		{"finding", "email|spf-missing|example.com", true},
		{"url", "https://www.example.com/a", false}, // counted, never printed
		{"resolution", "www.example.com|A|203.0.113.5", false},
	} {
		if got := v.Printed(c.kind, rec(c.key)); got != c.want {
			t.Errorf("Printed(%s %s) = %v, want %v", c.kind, c.key, got, c.want)
		}
		// A newly found record arrives without Current set; it has just been observed.
		fresh := rec(c.key)
		fresh.Current = false
		if got := v.Printed(c.kind, fresh); got != c.want {
			t.Errorf("Printed(%s %s) for a new record = %v, want %v", c.kind, c.key, got, c.want)
		}
	}
	var none *kinds.Visibility
	if none.Printed("hostname", rec("www.example.com")) || !none.Printed("finding", rec("x")) {
		t.Error("with no Scope, only kinds whose rules need none are printed")
	}
}

// Totals count current, shown records, and list empty categories.
func TestTotals(t *testing.T) {
	t.Parallel()
	gone := rec("https://www.example.com/b")
	gone.Current = false
	got := world(t).Totals(map[string][]store.Record{
		"hostname": {rec("www.example.com"), rec("www.other.org")},
		"url":      {rec("https://www.example.com/a"), rec("https://www.other.org/a"), gone},
	})
	want := map[string]int{kinds.Hosts: 1, kinds.Candidates: 1, "urls": 1, "ips": 0, "unresolved names": 0, "web services": 0, "open ports (confirmed)": 0, "open ports (third-party reported)": 0, "findings": 0, "third parties": 0, "code mentions": 0}
	if len(got) != len(want) {
		t.Errorf("totals = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("totals[%s] = %d, want %d", k, got[k], n)
		}
	}
}

// With no Scope, counts agree with Shown: kinds whose rules need none are counted, and no
// entity is placed.
func TestNilVisibilityCounts(t *testing.T) {
	t.Parallel()
	var none *kinds.Visibility
	finding := rec("email|spf-missing|example.com")
	if got := none.Category(kinds.Finding, finding); got != "findings" {
		t.Errorf("Category(finding) = %q, want findings", got)
	}
	if got := none.Category(kinds.Hostname, rec("www.example.com")); got != "" {
		t.Errorf("Category(hostname) = %q, want none", got)
	}
	if got := none.Category(kinds.WebService, rec("https://www.example.com")); got != "" {
		t.Errorf("Category(web_service) = %q, want none", got)
	}
	got := none.Totals(map[string][]store.Record{
		"finding":  {finding},
		"hostname": {rec("www.example.com")},
	})
	if got["findings"] != 1 || got[kinds.Hosts] != 0 {
		t.Errorf("totals = %v, want findings 1 and hosts 0", got)
	}
}

// ASNs stop being candidates when input; organisations need allocation support and no --org
// match.
func TestVisibility_ASNAndOrganisation(t *testing.T) {
	t.Parallel()
	regs := []inventory.Registration{}
	for i, n := range []string{"203.0.113.0", "203.0.114.0", "203.0.115.0"} {
		regs = append(regs, inventory.Registration{Key: string(rune('a' + i)), Start: netip.MustParseAddr(n), End: netip.MustParseAddr(n).Next(), Registrant: "Globex Holdings Ltd", Registry: "arin"})
	}
	inv := inventory.New(inventory.Data{Registrations: regs}, provider.Default())
	vis := func(c scope.Config) *kinds.Visibility { return kinds.NewVisibility(scope.New(c), inv) }
	asn, org := store.Record{Key: "AS64501"}, store.Record{Key: "Globex Holdings Ltd"}

	v := vis(scope.Config{})
	if got := v.Category(kinds.ASN, asn); got != kinds.Candidates {
		t.Errorf("asn category = %q", got)
	}
	if got := v.Category(kinds.Organisation, org); got != kinds.Candidates {
		t.Errorf("organisation category = %q", got)
	}
	if got := v.Category(kinds.Organisation, store.Record{Key: "Other Co"}); got != "" {
		t.Errorf("an organisation on no netblock is counted as %q", got)
	}
	v = vis(scope.Config{ASNs: []string{"AS64501"}, Orgs: []string{"Globex"}})
	if got := v.Category(kinds.ASN, asn); got != "" {
		t.Errorf("an asn input is counted as %q", got)
	}
	if got := v.Category(kinds.Organisation, org); got != "" {
		t.Errorf("an organisation named by an --org input is counted as %q", got)
	}
}

// Entity placement, summary counts and candidate output must agree, including unlisted stored
// entities.
func TestPlacement_AgreesWithCategory(t *testing.T) {
	t.Parallel()
	regs := []inventory.Registration{}
	for i, n := range []string{"203.0.113.0", "203.0.114.0", "203.0.115.0"} {
		regs = append(regs, inventory.Registration{Key: string(rune('a' + i)), Start: netip.MustParseAddr(n), End: netip.MustParseAddr(n).Next(), Registrant: "Globex Holdings Ltd", Registry: "arin"})
	}
	regs = append(regs, inventory.Registration{Key: "d", Start: netip.MustParseAddr("192.0.2.0"), End: netip.MustParseAddr("192.0.2.255"), Registrant: "Initech", Registry: "arin"})
	inv := inventory.New(inventory.Data{Registrations: regs}, provider.Default())
	v := kinds.NewVisibility(scope.New(scope.Config{Orgs: []string{"Acme"}}), inv)
	for _, c := range []struct {
		kind   kinds.Named
		key    string
		placed bool
		class  scope.Class
		cat    string
	}{
		{kinds.Organisation, "Globex Holdings Ltd", true, scope.Candidate, kinds.Candidates},
		{kinds.Organisation, "Initech", false, 0, ""}, // one netblock: below the candidate rule
		{kinds.Organisation, "Other Co", false, 0, ""},
		{kinds.Organisation, "Acme Pty Ltd", true, scope.InScope, ""},
		{kinds.Netblock, "not a cidr", false, 0, ""},
		{kinds.Netblock, "192.0.2.0/24", true, scope.Candidate, kinds.Candidates},
		{kinds.ASN, "AS64501", true, scope.Candidate, kinds.Candidates},
		{kinds.ExcludedKind, "203.0.113.9", true, scope.Excluded, kinds.Excluded},
		{kinds.URL, "https://www.example.com/", false, 0, ""}, // not an entity: shown or hidden instead
	} {
		class, placed := v.Placement(c.kind, rec(c.key))
		if placed != c.placed || placed && class != c.class {
			t.Errorf("Placement(%s %s) = %v, %v, want %v, %v", c.kind.Name(), c.key, class, placed, c.class, c.placed)
		}
		if got := v.Category(c.kind, rec(c.key)); got != c.cat {
			t.Errorf("Category(%s %s) = %q, want %q", c.kind.Name(), c.key, got, c.cat)
		}
	}
}
