package results

import (
	"fmt"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// The viewer can't import kinds or findings, so it reads change keys from its own table. These
// tests make keys with the recon packages' own code, so that the table can't drift from them.

// changeLabels are the labels changes.csv's kind column can hold: each kind's Change label, and
// the labels of a candidate and an excluded placement and of a web service's certificate.
func changeLabels() []string {
	out := []string{kinds.LabelCandidate, kinds.LabelExcluded, kinds.LabelCertificate}
	for _, k := range kinds.All() {
		if k.Change != "" && !slices.Contains(out, k.Change) {
			out = append(out, k.Change)
		}
	}
	return out
}

// A Changes row of every change label, with a key made by its kind's own key code, offers the
// values that key names.
func TestRowOffers_ChangesRowsOfEveryLabel(t *testing.T) {
	t.Parallel()
	type keyCase struct {
		key  string
		want []notes.Value
	}
	cases := map[string][]keyCase{
		kinds.LabelHostname: {{"www.example.com", []notes.Value{hostname("www.example.com")}}},
		kinds.LabelCandidate: {
			{"example.org", []notes.Value{hostname("example.org")}},
			{"203.0.113.0/24", []notes.Value{netblock("203.0.113.0/24")}},
		},
		kinds.LabelExcluded: {
			{"192.0.2.99", []notes.Value{ip("192.0.2.99")}},
			{"dev.example.com", []notes.Value{hostname("dev.example.com")}},
		},
		kinds.LabelNetblock: {{"198.51.100.0/24", []notes.Value{netblock("198.51.100.0/24")}}},
		kinds.LabelAddress:  {{"2001:db8::5", []notes.Value{ip("2001:db8::5")}}},
		"unresolved name":   {{"gone.example.com", []notes.Value{hostname("gone.example.com")}}},
		"email posture":     {{"example.com", []notes.Value{hostname("example.com")}}},
		kinds.LabelOpenPort: {
			{kinds.OpenPort.Key(kinds.OpenPortAttrs{IP: "2001:db8::1", Port: 22}),
				[]notes.Value{ip("2001:db8::1"), ipPort("[2001:db8::1]:22")}},
			{kinds.ReportedPort.Key(kinds.ReportedPortAttrs{IP: "192.0.2.10", Port: 443}),
				[]notes.Value{ip("192.0.2.10"), ipPort("192.0.2.10:443")}},
		},
		kinds.LabelWebService: {{"https://app.example.com:8443", []notes.Value{webURL("https://app.example.com:8443")}}},
		kinds.LabelCertificate: {{kinds.CertificateKey("https://app.example.com:8443",
			kinds.WebServiceAttrs{TLSSubject: "CN=app.example.com", TLSIssuer: "CN=R3,O=Let's Encrypt,C=US", TLSExpiry: "2027-03-01"}),
			[]notes.Value{webURL("https://app.example.com:8443")}}},
		"url":                 {{"https://app.example.com/a?x=1", []notes.Value{webURL("https://app.example.com/a?x=1")}}},
		"resolution": {
			{kinds.Resolution.Key(kinds.ResolutionAttrs{Name: "www.example.com", Type: "AAAA", Value: "2001:db8::10"}),
				[]notes.Value{hostname("www.example.com"), ip("2001:db8::10")}},
			{kinds.DNSClaim.Key(kinds.DNSClaimAttrs{Name: "example.com", Type: "MX", Value: "10 mail.example.com"}),
				[]notes.Value{hostname("example.com"), hostname("mail.example.com")}},
		},
		"historical address": {{kinds.HistoricalAddress.Key(kinds.HistoricalAddressAttrs{Host: "www.example.com", Type: "A", Addr: "198.51.100.7"}),
			[]notes.Value{hostname("www.example.com"), ip("198.51.100.7")}}},
		"third party": {{kinds.ThirdParty.Key(kinds.ThirdPartyAttrs{Root: "example.com", Mechanism: kinds.MechanismMX, Domain: "google.com"}),
			[]notes.Value{hostname("example.com")}}},
		"code mention": {{"https://github.com/acme/site/blob/main/config.yml", nil}},
		kinds.LabelFinding: {{findings.Finding{Category: findings.Takeover, Type: "dns-nxdomain", Target: "old.example.com"}.Key(),
			[]notes.Value{hostname("old.example.com"), finding("takeover old.example.com")}}},
	}
	all := changeLabels()
	for _, label := range all {
		if _, ok := cases[label]; !ok {
			t.Errorf("changes.csv can hold the change label %q, which this test has no case for: add one, and read it in the viewer's table of change keys", label)
		}
	}
	for label, kcs := range cases {
		if !slices.Contains(all, label) {
			t.Errorf("the case for %q is for no change label nyx recon writes: %q", label, all)
		}
		for _, kc := range kcs {
			sec := changesOf([]changeCase{{kind: label, key: kc.key, severity: "high"}})
			what := fmt.Sprintf("the %s change %q", label, kc.key)
			checkSet(t, what, RowOffers(sec, sec.Rows[0], Technologies{}), kc.want, nil)
		}
	}
}

// riskRowOf is the row the findings package writes to its risk file for the finding whose record
// key is key, as it writes a finding no longer derived: from the key alone.
func riskRowOf(t *testing.T, key string) Section {
	t.Helper()
	category, _, _ := findings.ParseKey(key)
	for _, f := range findings.Files() {
		if f.Name != "risk-"+category+".csv" {
			continue
		}
		rows := f.Rows(findings.Listing{Records: map[string][]store.Record{
			kinds.Finding.Name(): {{Kind: kinds.Finding.Name(), Key: key}},
		}})
		if len(rows) != 1 {
			t.Fatalf("%s lists %d rows for the finding %q, want 1", f.Name, len(rows), key)
		}
		return NewCSV(f.Name, f.Columns, rows[0].Cells)
	}
	t.Fatalf("no risk file for the finding %q", key)
	return Section{}
}

// The Changes row of a finding of every category, with the key the findings package makes for
// it, offers the same finding and values as the row the findings package writes to the risk file
// from that key; an unattributed bucket's change offers what its storage-unattributed.csv row does.
func TestRowOffers_FindingChangesMatchTheirRiskRows(t *testing.T) {
	t.Parallel()
	cases := []findings.Finding{
		{Category: findings.Takeover, Type: "dns-nxdomain", Target: "old.example.com"},
		{Category: findings.Takeover, Type: "storage-missing-link", Target: "s3:acme-assets"},
		{Category: findings.Storage, Type: "public", Target: "https://acme-backup.s3.amazonaws.com/"},
		{Category: findings.SensitivePaths, Type: "/.git/config", Target: "https://www.example.com:8443/.git/config"},
		{Category: findings.Email, Type: "dmarc-none", Target: "example.com"},
		{Category: findings.DNS, Type: "caa-missing", Target: "example.com"},
		{Category: findings.Ports, Type: "risky-port", Target: "192.0.2.10:3389"},
		{Category: findings.Ports, Type: "risky-port", Target: "[2001:db8::1]:23"},
		{Category: findings.Certificates, Type: "expired", Target: "https://www.example.com"},
		{Category: findings.WebPosture, Type: "missing-hsts", Target: "http://www.example.com"},
		{Category: findings.OriginExposure, Type: "possible", Target: "www.example.com -> 198.51.100.20"},
		{Category: findings.EOLSoftware, Type: "eol", Target: "https://www.example.com", Attrs: map[string]any{"product": "nginx"}},
		{Category: findings.EOLSoftware, Type: "eol-approaching", Target: "192.0.2.10:22", Attrs: map[string]any{"product": "OpenSSH"}},
		{Category: findings.AbusiveNetwork, Type: "drop-network", Target: "203.0.113.5"},
		{Category: findings.Exposure, Type: "public-database", Target: "db.example.com"},
		{Category: findings.Wildcard, Type: "default-vhost", Target: "w.example.com"},
		{Category: findings.SamePage, Type: "unrelated-names", Target: "acme.example.com"},
		{Category: findings.SharedCertificate, Type: "wildcard", Target: "*.example.com"},
		{Category: findings.CodeSecret, Type: "secret", Target: "https://github.com/acme/site/blob/main/.env"},
		{Category: findings.ThreatFox, Type: "ioc", Target: "203.0.113.5"},
		{Category: findings.ThreatFox, Type: "ioc", Target: "www.example.com"},
	}
	for _, f := range findings.Files() {
		if !slices.ContainsFunc(cases, func(c findings.Finding) bool { return "risk-"+c.Category+".csv" == f.Name }) {
			t.Errorf("the findings package writes %s, which this test has no finding for: add one", f.Name)
		}
	}
	for _, f := range cases {
		key := f.Key()
		risk := riskRowOf(t, key)
		want := RowOffers(risk, risk.Rows[0], Technologies{})
		fd := slices.IndexFunc(want, func(v notes.Value) bool { return v.Kind == notes.Finding })
		if fd < 0 {
			t.Errorf("the %s row %q written for %q offers no finding: %s", risk.File, texts(risk.Rows[0]), key, labels(want))
			continue
		}
		changes := changesOf([]changeCase{{kind: kinds.LabelFinding, key: key, severity: "high"}})
		got := RowOffers(changes, changes.Rows[0], Technologies{})
		checkSet(t, fmt.Sprintf("the finding change %q", key), got, want, nil)
		if v := FindingOfRow(risk, risk.Rows[0]).Value; !sameValue(v, want[fd]) {
			t.Errorf("the %s row written for %q has the finding value %s, want %s", risk.File, key, labels([]notes.Value{v}), labels(want[fd:fd+1]))
		}
	}

	url := "https://acme-dev.s3.amazonaws.com/"
	key := findings.Finding{Category: findings.StorageUnattributed, Type: "listable", Target: url}.Key()
	bucket := NewCSV("storage-unattributed.csv", []string{"url", "severity"}, []string{url, "low"})
	want := RowOffers(bucket, bucket.Rows[0], Technologies{})
	if !holds(want, finding("storage "+url)) {
		t.Fatalf("the storage-unattributed.csv row %s offers %s, want its storage finding", url, labels(want))
	}
	changes := changesOf([]changeCase{{kind: kinds.LabelFinding, key: key, severity: "low"}})
	checkSet(t, fmt.Sprintf("the finding change %q", key), RowOffers(changes, changes.Rows[0], Technologies{}), want, nil)
}
