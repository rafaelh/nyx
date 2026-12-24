package findings_test

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/store"
	fx "github.com/rafaelh/nyx/internal/testkit/fixture"
)

// fixture builds a findings.Input: a scope for example.com and 198.51.100.0/24.
type fixture struct {
	hosts []inventory.Host
	res   []inventory.Resolution
	wild  []inventory.Wildcard
	roots []string // input roots besides example.com
	recs  map[string][]store.Record
	excl  []string
	set   config.Settings
	today string
	// owners are the origin ASes of addresses, which classify their providers.
	owners map[netip.Addr]provider.Owner
}

func newFixture() *fixture {
	return &fixture{recs: map[string][]store.Record{}, set: config.Defaults(), today: "2026-11-01"}
}

// attrs builds an attribute map from key and value pairs.
func attrs(kv ...any) map[string]any {
	a := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i].(string)] = kv[i+1]
	}
	return a
}

func rec(kind, key string, kv ...any) store.Record {
	return store.Record{Kind: kind, Key: key, Current: true, Attrs: attrs(kv...), FirstSeen: "2026-11-01", LastSeen: "2026-11-01"}
}

func (f *fixture) add(r store.Record) { f.recs[r.Kind] = append(f.recs[r.Kind], r) }

func (f *fixture) host(name string, addrs ...string) {
	f.hosts = append(f.hosts, inventory.Host{Name: name, Producers: []string{"crtsh"}})
	for _, a := range addrs {
		f.res = append(f.res, inventory.Resolution{Name: name, Type: "A", Value: a})
	}
}

func (f *fixture) cname(name, target string) {
	f.res = append(f.res, inventory.Resolution{Name: name, Type: "CNAME", Value: target})
	f.add(rec("resolution", name+"|CNAME|"+target, "name", name, "type", "CNAME", "value", target))
}

func (f *fixture) input(t *testing.T) findings.Input {
	t.Helper()
	roots := append([]string{"example.com"}, f.roots...)
	inv := inventory.New(inventory.Data{Hosts: f.hosts, Resolutions: f.res, Wildcards: f.wild, Roots: roots, Owners: f.owners},
		provider.Default())
	sc := fx.Scope(t, roots...).Netblocks("198.51.100.0/24").Exclude(f.excl...).Inventory(inv).Build()
	recs := f.recs
	return findings.Input{Scope: sc, Inv: inv, Settings: f.set, Today: f.today,
		Records: func(k kinds.Named) []store.Record { return recs[k.Name()] }}
}

func (f *fixture) derive(t *testing.T) []findings.Finding {
	t.Helper()
	return derive(f.input(t))
}

func derive(in findings.Input) []findings.Finding {
	return findings.Derive(in)
}

// types lists "category/type=severity" of the findings, sorted.
func summarise(fs []findings.Finding) []string {
	var out []string
	for _, x := range fs {
		out = append(out, fmt.Sprintf("%s/%s=%s", x.Category, x.Type, x.Severity))
	}
	slices.Sort(out)
	return out
}

func wantSet(t *testing.T, got []findings.Finding, want ...string) {
	t.Helper()
	slices.Sort(want)
	if g := summarise(got); !slices.Equal(g, want) {
		t.Errorf("findings = %v, want %v", g, want)
	}
}

// Every finding type has a documented severity and each is exactly this.
func TestSeverityTable(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"takeover/dns-nxdomain":          "high",
		"takeover/dangling-alias":        "medium",
		"takeover/dangling-address":      "low",
		"takeover/http-fingerprint":      "high",
		"takeover/storage-missing":       "high",
		"takeover/storage-missing-link":  "low",
		"storage/listable":               "high",
		"storage/public":                 "medium",
		"storage/exists":                 "low",
		"storage-unattributed/listable":  "low",
		"storage-unattributed/public":    "low",
		"email/spf-all-plus":             "high",
		"email/spf-missing":              "medium",
		"email/spf-all-neutral":          "medium",
		"email/spf-invalid":              "medium",
		"email/spf-lookups":              "low",
		"email/spf-lookups-at-limit":     "low",
		"email/spf-cidr-host-bits":       "low",
		"email/dmarc-missing":            "medium",
		"email/dmarc-none":               "low",
		"email/no-mx-spf":                "low",
		"email/mta-sts-missing":          "low",
		"dns/caa-missing":                "low",
		"dns/dnssec-unsigned":            "low",
		"ports/risky-port":               "medium",
		"certificates/expired":           "medium",
		"certificates/expiring":          "low",
		"certificates/self-signed":       "low",
		"certificates/legacy-tls":        "low",
		"certificates/hostname-mismatch": "low",
		"sensitive-paths/<path>":         "medium",
		"web-posture/missing-hsts":       "low",
		"web-posture/insecure-session":   "medium",
		"web-posture/insecure-cookie":    "low",
		"web-posture/directory-listing":  "low",
		"web-posture/version-disclosure": "low",
		"web-posture/origin-down":        "low",
		"web-posture/debug-page":         "medium",
		"web-posture/cors-credentials":   "medium",
		"origin-exposure/confirmed":      "medium",
		"origin-exposure/possible":       "low",
		"eol-software/eol":               "medium",
		"eol-software/eol-approaching":   "low",
		"abusive-network/drop-network":   "high",
		"abusive-network/drop-asn":       "medium",
		"abusive-network/network":        "medium",
		"abusive-network/asn":            "low",
		"threatfox/ioc":                  "high",
		"exposure/public-database":       "high",
		"exposure/non-production":        "low",
		"exposure/firebase-readable":     "high",
		"wildcard/live-app":              "low",
		"wildcard/default-vhost":         "medium",
		"same-page/unrelated-names":      "low",
		"shared-certificate/wildcard":    "low",
		"code-secret/secret":             "medium",
	}
	got := map[string]string{}
	for _, r := range findings.SeverityTable() {
		if r.Meaning == "" {
			t.Errorf("%s/%s has no meaning", r.Category, r.Type)
		}
		got[r.Category+"/"+r.Type] = r.Severity
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("severity of %s = %q, want %q", k, got[k], sev)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("table row %s is not covered by the test", k)
		}
	}
	for _, sev := range got {
		if sev != "high" && sev != "medium" && sev != "low" {
			t.Errorf("severity %q is not high, medium or low", sev)
		}
	}
	// Unattributed storage is never high or medium, by construction.
	for k, sev := range got {
		if strings.HasPrefix(k, "storage-unattributed/") && sev != "low" {
			t.Errorf("%s = %s", k, sev)
		}
	}
	if s := findings.Severity("sensitive-paths", "/anything"); s != "medium" {
		t.Errorf("sensitive path default = %q", s)
	}
	help := findings.HelpTable()
	for _, w := range []string{"dns-nxdomain", "spf-all-plus", "risky-port", "self-signed", "high", "medium", "low"} {
		if !strings.Contains(help, w) {
			t.Errorf("help table lacks %q", w)
		}
	}
}

// SPF, DMARC and MX cases.
func TestEmailFindings(t *testing.T) {
	t.Parallel()
	good := map[string]any{
		"mx": "mail.example.com", "spf": "v=spf1 include:_spf.example.net -all", "spf_records": 1.0, "spf_all": "-all", "spf_lookups": 2.0,
		"dmarc": "v=DMARC1; p=reject", "dmarc_policy": "reject", "dmarc_source": "root",
	}
	with := func(kv ...any) map[string]any {
		m := maps.Clone(good)
		maps.Copy(m, attrs(kv...))
		return m
	}
	posture := func(a map[string]any) store.Record {
		r := rec("email_posture", "example.com")
		r.Attrs = a
		return r
	}
	cases := []struct {
		name  string
		attrs map[string]any
		want  []string
	}{
		{"all good", with(), nil},
		{"+all", with("spf", "v=spf1 +all", "spf_all", "+all"), []string{"email/spf-all-plus=high"}},
		{"bare all is +all", with("spf", "v=spf1 all", "spf_all", "+all"), []string{"email/spf-all-plus=high"}},
		{"?all", with("spf", "v=spf1 ?all", "spf_all", "?all"), []string{"email/spf-all-neutral=medium"}},
		{"~all is fine", with("spf", "v=spf1 ~all", "spf_all", "~all"), nil},
		{"spf missing", with("spf", "", "spf_records", 0.0, "spf_all", "", "spf_lookups", 0.0), []string{"email/spf-missing=medium"}},
		{"several records", with("spf_records", 2.0, "spf_error", "2 v=spf1 records"), []string{"email/spf-invalid=medium"}},
		{"unresolvable include", with("spf_error", "include:gone.example.net: NXDOMAIN"), []string{"email/spf-invalid=medium"}},
		{"include loop", with("spf_error", "include loop at a.example.net"), []string{"email/spf-invalid=medium"}},
		{"eight lookups is fine", with("spf_lookups", 8.0), nil},
		{"nine lookups is at the limit", with("spf_lookups", 9.0), []string{"email/spf-lookups-at-limit=low"}},
		{"ten lookups is at the limit", with("spf_lookups", 10.0), []string{"email/spf-lookups-at-limit=low"}},
		{"eleven lookups", with("spf_lookups", 11.0), []string{"email/spf-lookups=low"}},
		{"an invalid record is not at the limit", with("spf_lookups", 10.0, "spf_error", "include loop at a.example.net"), []string{"email/spf-invalid=medium"}},
		{"ip4 with host bits", with("spf", "v=spf1 ip4:192.0.2.227/27 -all"), []string{"email/spf-cidr-host-bits=low"}},
		{"ip6 with host bits", with("spf", "v=spf1 ip6:2001:db8::1/64 -all"), []string{"email/spf-cidr-host-bits=low"}},
		{"host bits in an invalid record", with("spf", "v=spf1 ip4:192.0.2.227/27 include:gone.example.net -all", "spf_error", "include gone.example.net: 0 SPF records"),
			[]string{"email/spf-invalid=medium", "email/spf-cidr-host-bits=low"}},
		{"masked networks and bare addresses are fine", with("spf", "v=spf1 ip4:192.0.2.224/27 ip4:192.0.2.227 ip4:192.0.2.227/32 ip6:2001:db8::/64 ip6:2001:db8::1 -all"), nil},
		{"a malformed network is not host bits", with("spf", "v=spf1 ip4:192.0.2.227/33 -all"), nil},
		{"terms after all are not host bits", with("spf", "v=spf1 -all ip4:192.0.2.227/27"), nil},
		{"dmarc missing", with("dmarc", "", "dmarc_policy", "", "dmarc_source", ""), []string{"email/dmarc-missing=medium"}},
		{"p=none", with("dmarc", "v=DMARC1; p=none", "dmarc_policy", "none"), []string{"email/dmarc-none=low"}},
		{"applicable sp=none", with("dmarc", "v=DMARC1; p=reject; sp=none", "dmarc_policy", "none", "dmarc_source", "org"), []string{"email/dmarc-none=low"}},
		{"null MX with -all", with("mx", "", "spf", "v=spf1 -all"), nil},
		{"no MX lacking -all", with("mx", "", "spf", "v=spf1 include:x.example.net ~all", "spf_all", "~all"), []string{"email/no-mx-spf=low"}},
		{"no MX, no spf", with("mx", "", "spf", "", "spf_records", 0.0, "spf_all", "", "spf_lookups", 0.0), []string{"email/spf-missing=medium", "email/no-mx-spf=low"}},
		{"mta-sts absent", with("mta_sts", "absent"), []string{"email/mta-sts-missing=low"}},
		{"mta-sts present", with("mta_sts", "present"), nil},
		{"mta-sts empty (no MX) is not a finding", with("mta_sts", ""), nil},
		{"selectors found are not findings", with("dkim_selectors", "google;selector1"), nil},
		{"no selector found is informational", with("dkim_selectors", ""), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture()
			f.add(posture(c.attrs))
			wantSet(t, f.derive(t), c.want...)
		})
	}
	t.Run("out of scope root", func(t *testing.T) {
		f := newFixture()
		f.excl = []string{"example.com"}
		f.add(posture(with("spf", "")))
		wantSet(t, f.derive(t))
	})
}

// Risky open ports are medium, filtered by port visibility.
func TestRiskyPorts(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.add(rec("open_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389.0, "banner", ""))
	f.add(rec("open_port", "198.51.100.5:8080", "ip", "198.51.100.5", "port", 8080.0, "banner", ""))
	f.add(rec("open_port", "203.0.113.9:445", "ip", "203.0.113.9", "port", 445.0, "banner", "")) // not port-eligible
	got := f.derive(t)
	wantSet(t, got, "ports/risky-port=medium")
	if got[0].Target != "198.51.100.5:3389" || got[0].Key() != "ports|risky-port|198.51.100.5:3389" {
		t.Errorf("finding = %+v key %q", got[0], got[0].Key())
	}
	f.set.RiskyPorts = []int{8080}
	wantSet(t, f.derive(t), "ports/risky-port=medium")
	f.excl = []string{"198.51.100.0/24"}
	wantSet(t, f.derive(t))
}

// Certificate findings follow the date.
func TestCertificates(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("old.example.com")
	f.host("soon.example.com")
	f.host("far.example.com")
	f.host("self.example.com")
	f.host("both.example.com")
	f.host("edge.example.com")
	svc := func(host, expiry string, self bool) store.Record {
		return rec("web_service", "https://"+host, "host", host, "scheme", "https", "tls_expiry", expiry, "tls_self_signed", self,
			"tls_subject", "CN="+host, "tls_issuer", "CN=Test CA")
	}
	f.add(svc("old.example.com", "2026-10-31", false))
	f.add(svc("soon.example.com", "2026-11-30", false))
	f.add(svc("far.example.com", "2026-12-01", false)) // today + 30 days exactly: not within the window
	f.add(svc("self.example.com", "2030-01-01", true))
	f.add(svc("both.example.com", "2020-01-01", true))
	f.add(svc("edge.example.com", "2026-11-01", false)) // expires today
	f.add(rec("web_service", "http://plain.example.com", "host", "plain.example.com", "scheme", "http"))
	got := f.derive(t)
	wantSet(t, got,
		"certificates/expired=medium", "certificates/expiring=low", "certificates/self-signed=low",
		"certificates/expired;self-signed=medium", "certificates/expiring=low")
	byTarget := map[string]findings.Finding{}
	for _, x := range got {
		byTarget[x.Target] = x
	}
	if x := byTarget["https://old.example.com"]; x.Type != "expired" || x.Attrs["tls_expiry"] != "2026-10-31" || x.Attrs["tls_issuer"] != "CN=Test CA" {
		t.Errorf("old = %+v", x)
	}
	if x := byTarget["https://both.example.com"]; x.Type != "expired;self-signed" || x.Severity != "medium" {
		t.Errorf("both = %+v", x)
	}
	if _, ok := byTarget["https://far.example.com"]; ok {
		t.Error("far.example.com is outside the window")
	}

	// The clock moves the same data: no new requests, the expiring certificate is now expired.
	f.today = "2026-12-05"
	if x := byKey(f.derive(t))["certificates|expired|https://soon.example.com"]; x.Severity != "medium" {
		t.Errorf("after the clock moved: %+v", x)
	}
	// --cert-expiry-days changes the window.
	f.today = "2026-11-01"
	f.set.CertExpiryDays = 0
	if _, ok := byKey(f.derive(t))["certificates|expiring|https://soon.example.com"]; ok {
		t.Error("a 0-day window flags nothing as expiring")
	}
	f.set.CertExpiryDays = 60
	if _, ok := byKey(f.derive(t))["certificates|expiring|https://far.example.com"]; !ok {
		t.Error("a 60-day window flags far.example.com")
	}
	// An excluded host is not reported.
	f.excl = []string{"old.example.com"}
	if _, ok := byKey(f.derive(t))["certificates|expired|https://old.example.com"]; ok {
		t.Error("excluded host reported")
	}
}

func byKey(fs []findings.Finding) map[string]findings.Finding {
	m := map[string]findings.Finding{}
	for _, x := range fs {
		m[x.Key()] = x
	}
	return m
}

// A sensitive hit is a finding only while its service is current and visible.
func TestSensitiveHits(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com")
	f.add(rec("web_service", "https://www.example.com", "host", "www.example.com", "scheme", "https"))
	entry := config.SensitivePath{Path: "/.git/config", Signature: `\[core\]`, Status: 200, Severity: "high"}
	f.set.SensitivePathEntries = []config.SensitivePath{entry}
	f.add(rec("sensitive_hit", "https://www.example.com|/.git/config", "service", "https://www.example.com", "host", "www.example.com",
		"url", "https://www.example.com/.git/config", "path", "/.git/config", "status", 200.0, "size", 120.0, "signature", `\[core\]`, "hash", entry.Hash()))
	f.add(rec("sensitive_hit", "https://www.example.com|/.env", "service", "https://www.example.com", "host", "www.example.com",
		"url", "https://www.example.com/.env", "path", "/.env", "status", 200.0, "size", 10.0, "signature", "X", "hash", "deadbeef"))
	f.add(rec("sensitive_hit", "https://gone.example.com|/.env", "service", "https://gone.example.com", "host", "gone.example.com",
		"url", "https://gone.example.com/.env", "path", "/.env", "status", 200.0, "size", 10.0, "signature", "X", "hash", "deadbeef"))
	got := f.derive(t)
	wantSet(t, got, "sensitive-paths//.git/config=high", "sensitive-paths//.env=medium")
	m := byKey(got)
	x := m["sensitive-paths|/.git/config|https://www.example.com/.git/config"]
	if x.Attrs["status"] == nil || x.Attrs["size"] == nil || x.Attrs["signature"] != `\[core\]` || x.Attrs["path"] != "/.git/config" {
		t.Errorf("attrs = %+v", x.Attrs)
	}
	// The entry's severity follows the current configuration without a new request...
	f.set.SensitivePathEntries = []config.SensitivePath{{Path: "/.git/config", Signature: `\[core\]`, Status: 200, Severity: "low"}}
	if m := byKey(f.derive(t)); m["sensitive-paths|/.git/config|https://www.example.com/.git/config"].Severity != "low" {
		t.Errorf("a severity edit applies at once: %+v", m)
	}
	// ...but an entry whose signature changed no longer matches the hit's hash: the default applies.
	f.set.SensitivePathEntries = []config.SensitivePath{{Path: "/.git/config", Signature: `different`, Status: 200, Severity: "low"}}
	if m := byKey(f.derive(t)); m["sensitive-paths|/.git/config|https://www.example.com/.git/config"].Severity != "medium" {
		t.Errorf("a hit whose entry changed gets the default severity: %+v", m)
	}
	f.excl = []string{"www.example.com"}
	wantSet(t, f.derive(t))
}

// Two entries for one path with different matchers share a finding: the more severe hit names
// it, whatever the order of their hashes.
func TestSensitiveHits_SamePathKeepsMostSevere(t *testing.T) {
	t.Parallel()
	low := config.SensitivePath{Path: "/.env", Signature: "A", Status: 200, Severity: "low"}
	high := config.SensitivePath{Path: "/.env", Signature: "B", Status: 200, Severity: "high"}
	for _, entries := range [][]config.SensitivePath{{low, high}, {high, low}} {
		f := newFixture()
		f.host("www.example.com")
		f.add(rec("web_service", "https://www.example.com", "host", "www.example.com", "scheme", "https"))
		f.set.SensitivePathEntries = entries
		for _, e := range entries {
			f.add(rec("sensitive_hit", "https://www.example.com|/.env|"+e.Hash(), "service", "https://www.example.com", "host", "www.example.com",
				"url", "https://www.example.com/.env", "path", "/.env", "status", 200.0, "size", 10.0, "signature", e.Signature, "hash", e.Hash()))
		}
		got := f.derive(t)
		wantSet(t, got, "sensitive-paths//.env=high")
		if x := byKey(got)["sensitive-paths|/.env|https://www.example.com/.env"]; x.Attrs["signature"] != "B" {
			t.Errorf("kept the less severe hit: %+v", x.Attrs)
		}
	}
}

func storageRec(provider, name, container string, kv ...any) store.Record {
	kv = append([]any{"provider", provider, "name", name, "container", container}, kv...)
	return rec("storage", cloudstorage.Key(provider, name, container), kv...)
}

// Attributed storage findings.
func TestAttributedStorage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		recs  []store.Record
		want  []string
		check func(*testing.T, findings.Finding)
	}{
		{"listable is high", []store.Record{storageRec("s3", "acme-assets", "", "exists", true, "listable", true, "object_count", "3", "first_keys", []any{"a", "b", "c"})},
			[]string{"storage/listable=high"}, func(t *testing.T, x findings.Finding) {
				if x.Attrs["object_count"] != "3" || x.Attrs["referenced_by"] != "static.example.com" || x.Attrs["url"] != "https://s3.amazonaws.com/acme-assets" || x.Attrs["exists"] != "true" {
					t.Errorf("attrs = %+v", x.Attrs)
				}
				// first_keys is a list column of the storage risk file, joined as the schema says
				if want := schema.MustLookup(schema.RiskFile(findings.Storage)).Join("first_keys", []string{"a", "b", "c"}); x.Attrs["first_keys"] != want {
					t.Errorf("attrs = %+v", x.Attrs)
				}
			}},
		{"public, not listable, is medium", []store.Record{
			storageRec("s3", "acme-assets", "", "exists", true, "listable", false),
			rec("storage_object", "s3|acme-assets/a.png", "bucket", "s3|acme-assets", "public", true)},
			[]string{"storage/public=medium"}, nil},
		{"private object leaves it low", []store.Record{
			storageRec("s3", "acme-assets", "", "exists", true, "listable", false),
			rec("storage_object", "s3|acme-assets/a.png", "bucket", "s3|acme-assets", "public", false)},
			[]string{"storage/exists=low"}, nil},
		{"exists and private is low", []store.Record{storageRec("s3", "acme-assets", "", "exists", true, "listable", false)}, []string{"storage/exists=low"}, nil},
		{"missing is a takeover", []store.Record{storageRec("s3", "acme-assets", "", "exists", false),
			// the takeover procedure's HTTP evidence
			rec("web_service", "https://static.example.com", "host", "static.example.com", "scheme", "https"),
			rec("takeover_http", "https://static.example.com", "host", "static.example.com", "service", "https://static.example.com",
				"url", "https://static.example.com/", "status", 404.0)},
			[]string{"takeover/http-fingerprint;storage-missing=high"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture()
			f.host("static.example.com")
			f.cname("static.example.com", "acme-assets.s3.amazonaws.com")
			for _, r := range c.recs {
				f.add(r)
			}
			got := f.derive(t)
			wantSet(t, got, c.want...)
			if c.check != nil && len(got) == 1 {
				c.check(t, got[0])
			}
		})
	}
}

// A bucket a reference attributes is a storage finding; an unattributed one is a low
// storage-unattributed finding only when listable or public, and a reference later makes it a
// storage finding.
func TestStorageAttribution(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("static.example.com")
	f.cname("static.example.com", "acme-assets.s3.amazonaws.com")
	f.add(storageRec("s3", "acme-assets", "", "exists", true, "listable", true))
	f.add(storageRec("s3", "example-backup", "", "exists", true, "listable", true))
	f.add(storageRec("gcs", "example-dev", "", "exists", true, "listable", false))
	f.add(rec("storage_object", "gcs|example-dev/x", "bucket", "gcs|example-dev", "public", true))
	f.add(storageRec("s3", "example-logs", "", "exists", true, "listable", false)) // private guess: not a finding
	f.add(storageRec("s3", "example-nothing", "", "exists", false))
	wantSet(t, f.derive(t), "storage/listable=high", "storage-unattributed/listable=low", "storage-unattributed/public=low")
	// References establish attribution even when the resource was also guessed.
	f.cname("cdn.example.com", "example-backup.s3.amazonaws.com")
	f.host("cdn.example.com")
	wantSet(t, f.derive(t), "storage/listable=high", "storage/listable=high", "storage-unattributed/public=low")
}

// Azure references attribute the account's containers.
func TestAzureAttribution(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.add(rec("storage_ref", "https://www.example.com/|https://acctone.blob.core.windows.net/media/a.png",
		"provider", "azure", "name", "acctone", "container", "media", "object", "a.png",
		"page", "https://www.example.com/", "page_host", "www.example.com", "via", "asset"))
	f.host("www.example.com")
	f.add(storageRec("azure", "acctone", "media", "exists", true, "listable", true))
	f.add(storageRec("azure", "acctone", "$web", "exists", true, "listable", false))
	f.add(storageRec("azure", "other", "media", "exists", true, "listable", true)) // unreferenced account
	wantSet(t, f.derive(t), "storage/listable=high", "storage/exists=low", "storage-unattributed/listable=low")
}

// A dangling alias that cannot be claimed is a stale record, reported once per hostname.
func TestTakeoverDanglingAlias(t *testing.T) {
	t.Parallel()
	// A provider not marked nxdomain, or one no entry lists, cannot be claimed that way: the alias
	// is a stale record, reported medium.
	t.Run("dangling alias that is not claimable", func(t *testing.T) {
		f := newFixture()
		f.host("blog.example.com")
		f.cname("blog.example.com", "acme.cloudfront.net")
		f.add(rec("unresolved", "blog.example.com", "rcode", "NXDOMAIN"))
		f.host("mail-test.example.com")
		f.cname("mail-test.example.com", "u1.wl.vendor-mail.test")
		f.add(rec("unresolved", "mail-test.example.com", "rcode", "NODATA"))
		f.host("shop.example.com") // claimable: reported as a takeover, and only as one
		f.cname("shop.example.com", "acme.cloudapp.net")
		f.add(rec("unresolved", "shop.example.com", "rcode", "NXDOMAIN"))
		got := f.derive(t)
		wantSet(t, got, "takeover/dangling-alias=medium", "takeover/dangling-alias=medium", "takeover/dns-nxdomain=high")
		for _, g := range got {
			if g.Target != "mail-test.example.com" {
				continue
			}
			if g.Attrs["cname"] != "u1.wl.vendor-mail.test" || g.Attrs["provider"] != "vendor-mail.test" {
				t.Errorf("attrs = %+v", g.Attrs)
			}
			if want := "mail-test.example.com is an alias of u1.wl.vendor-mail.test, which leads to no address"; g.Detail != want {
				t.Errorf("detail = %q, want %q", g.Detail, want)
			}
		}
	})
	t.Run("not a dangling alias", func(t *testing.T) {
		for name, mod := range map[string]func(*fixture){
			"servfail is no answer": func(f *fixture) {
				f.recs["unresolved"] = []store.Record{rec("unresolved", "blog.example.com", "rcode", "SERVFAIL")}
			},
			"not yet resolved": func(f *fixture) { f.recs["unresolved"] = nil },
			"it resolves": func(f *fixture) {
				f.recs["unresolved"] = nil
				f.res = append(f.res, inventory.Resolution{Name: "blog.example.com", Type: "A", Value: "203.0.113.1"})
			},
			"the alias stays under the root": func(f *fixture) {
				f.res = nil
				f.cname("blog.example.com", "gone.example.com")
			},
			"excluded host": func(f *fixture) { f.excl = []string{"blog.example.com"} },
		} {
			f := newFixture()
			f.host("blog.example.com")
			f.cname("blog.example.com", "acme.cloudfront.net")
			f.add(rec("unresolved", "blog.example.com", "rcode", "NXDOMAIN"))
			mod(f)
			if got := f.derive(t); len(got) != 0 {
				t.Errorf("%s: findings = %v", name, summarise(got))
			}
		}
	})
}

// One takeover finding per hostname, merging every kind of evidence.
func TestTakeoverDNS(t *testing.T) {
	t.Parallel()
	t.Run("dangling cname into an nxdomain provider", func(t *testing.T) {
		f := newFixture()
		f.host("shop.example.com")
		f.cname("shop.example.com", "acme.cloudapp.net")
		f.add(rec("unresolved", "shop.example.com", "rcode", "NXDOMAIN"))
		got := f.derive(t)
		wantSet(t, got, "takeover/dns-nxdomain=high")
		if got[0].Key() != "takeover|shop.example.com" || got[0].Target != "shop.example.com" {
			t.Errorf("finding = %+v", got[0])
		}
		if got[0].Attrs["cname"] != "acme.cloudapp.net" || got[0].Attrs["service"] != "Cloud Services" {
			t.Errorf("attrs = %+v", got[0].Attrs)
		}
	})
	t.Run("not claimable", func(t *testing.T) {
		for name, mod := range map[string]func(*fixture){
			"servfail, not nxdomain": func(f *fixture) {
				f.recs["unresolved"] = []store.Record{rec("unresolved", "shop.example.com", "rcode", "SERVFAIL")}
			},
			"it resolves": func(f *fixture) {
				f.recs["unresolved"] = nil
				f.res = append(f.res, inventory.Resolution{Name: "shop.example.com", Type: "A", Value: "203.0.113.1"})
			},
			"excluded host": func(f *fixture) { f.excl = []string{"shop.example.com"} },
		} {
			f := newFixture()
			f.host("shop.example.com")
			f.cname("shop.example.com", "acme.cloudapp.net")
			f.add(rec("unresolved", "shop.example.com", "rcode", "NXDOMAIN"))
			mod(f)
			if got := f.derive(t); len(got) != 0 {
				t.Errorf("%s: findings = %v", name, summarise(got))
			}
		}
	})
	t.Run("one finding for dns and storage evidence", func(t *testing.T) {
		f := newFixture()
		f.host("files.example.com")
		f.cname("files.example.com", "acctone.blob.core.windows.net")
		f.add(rec("unresolved", "files.example.com", "rcode", "NXDOMAIN"))
		f.add(rec("storage_account", "acctone", "exists", false))
		got := f.derive(t)
		wantSet(t, got, "takeover/dns-nxdomain;storage-missing=high")
	})
	// A NODATA alias of a missing account is claimable, so it is not also a stale record.
	t.Run("missing storage is not also a dangling alias", func(t *testing.T) {
		f := newFixture()
		f.host("files.example.com")
		f.cname("files.example.com", "acctone.blob.core.windows.net")
		f.add(rec("unresolved", "files.example.com", "rcode", "NODATA"))
		f.add(rec("storage_account", "acctone", "exists", false))
		got := f.derive(t)
		wantSet(t, got, "takeover/storage-missing=high")
		if want := "files.example.com is an alias of azure-account:acctone, which does not exist and can be claimed"; len(got) == 1 && got[0].Detail != want {
			t.Errorf("detail = %q, want %q", got[0].Detail, want)
		}
	})
	// A name aliased to two missing buckets lists them in the same order on every run.
	t.Run("missing storage details keep their order", func(t *testing.T) {
		f := newFixture()
		f.host("www.example.com")
		f.cname("www.example.com", "b-lost.s3.amazonaws.com")
		f.cname("www.example.com", "a-lost.s3.amazonaws.com")
		f.add(storageRec("s3", "a-lost", "", "exists", false))
		f.add(storageRec("s3", "b-lost", "", "exists", false))
		want := "www.example.com is an alias of s3:a-lost, which does not exist and can be claimed; " +
			"www.example.com is an alias of s3:b-lost, which does not exist and can be claimed"
		for range 50 {
			got := f.derive(t)
			wantSet(t, got, "takeover/storage-missing=high")
			if len(got) == 1 && got[0].Detail != want {
				t.Fatalf("detail = %q, want %q", got[0].Detail, want)
			}
		}
	})
	t.Run("http evidence", func(t *testing.T) {
		f := newFixture()
		f.host("app.example.com", "203.0.113.7")
		f.cname("app.example.com", "acme.herokuapp.com")
		f.add(rec("web_service", "https://app.example.com", "host", "app.example.com", "scheme", "https"))
		f.add(rec("takeover_http", "https://app.example.com", "host", "app.example.com", "service", "https://app.example.com",
			"url", "https://app.example.com/", "status", 404.0))
		wantSet(t, f.derive(t), "takeover/http-fingerprint=high")
		// Not current service: not reported.
		f.recs["web_service"] = nil
		wantSet(t, f.derive(t))
	})
}

// A missing bucket referenced only by a link is low; by an asset, high.
func TestMissingBucketReferences(t *testing.T) {
	t.Parallel()
	ref := func(via, key string) store.Record {
		return rec("storage_ref", key, "provider", "s3", "name", "lost-bucket", "container", "", "object", "x.js",
			"page", "https://www.example.com/", "page_host", "www.example.com", "via", via)
	}
	f := newFixture()
	f.host("www.example.com")
	f.add(storageRec("s3", "lost-bucket", "", "exists", false))
	f.add(ref("link", "https://www.example.com/|a"))
	got := f.derive(t)
	wantSet(t, got, "takeover/storage-missing-link=low")
	if got[0].Key() != "takeover|s3:lost-bucket" {
		t.Errorf("key = %q", got[0].Key())
	}
	f.add(ref("asset", "https://www.example.com/|b"))
	wantSet(t, f.derive(t), "takeover/storage-missing=high")
	// A reference from an out-of-scope page does not count.
	f2 := newFixture()
	f2.add(storageRec("s3", "lost-bucket", "", "exists", false))
	r := ref("asset", "https://elsewhere.test/|c")
	r.Attrs["page_host"] = "elsewhere.test"
	f2.add(r)
	wantSet(t, f2.derive(t))
}

// A missing container in an existing Azure account cannot be claimed, so it
// is not a takeover; a missing account is.
func TestMissingAzureContainerIsNotTakeover(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com")
	f.add(rec("storage_ref", "https://www.example.com/|a", "provider", "azure", "name", "acctone", "container", "gone",
		"object", "x.js", "page", "https://www.example.com/", "page_host", "www.example.com", "via", "asset"))
	f.add(rec("storage_account", "acctone", "exists", true))
	f.add(storageRec("azure", "acctone", "gone", "exists", false))
	wantSet(t, f.derive(t))

	f.recs["storage_account"] = []store.Record{rec("storage_account", "acctone", "exists", false)}
	wantSet(t, f.derive(t), "takeover/storage-missing=high")
}

// Derivation is deterministic: the same input gives the same findings in the same order.
func TestDeriveDeterministic(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.add(rec("open_port", "198.51.100.5:3389", "banner", ""))
	f.add(rec("open_port", "198.51.100.5:445", "banner", ""))
	f.add(rec("email_posture", "example.com", "mx", "m", "spf", "", "dmarc", "", "spf_records", 0.0))
	a, b := f.derive(t), f.derive(t)
	if fmt.Sprint(a) != fmt.Sprint(b) || len(a) < 4 {
		t.Errorf("\n%v\n%v", a, b)
	}
	for i := 1; i < len(a); i++ {
		if a[i-1].Key() > a[i].Key() {
			t.Errorf("not sorted by key: %s before %s", a[i-1].Key(), a[i].Key())
		}
	}
}

// Findings cannot depend on third_party because derived writes do not invalidate findings; such
// a dependency would become stale.
func TestDerivationNeverReadsThirdParties(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.add(rec("email_posture", "example.com", "mx", "m", "spf", "", "dmarc", "", "spf_records", 0.0, "mta_sts", "absent"))
	f.add(rec("third_party", "example.com|mx|vendor.test", "root", "example.com", "mechanism", "mx", "domain", "vendor.test"))
	in := f.input(t)
	records := in.Records
	in.Records = func(k kinds.Named) []store.Record {
		if k.Name() == kinds.ThirdParty.Name() {
			t.Errorf("derivation read %s", k.Name())
		}
		return records(k)
	}
	if fs := findings.Derive(in); len(fs) == 0 {
		t.Error("no findings derived")
	}
}
