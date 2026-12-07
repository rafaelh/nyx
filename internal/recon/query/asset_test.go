package query_test

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/testkit"
)

// historical is a procedure that says its addresses come from DNS history.
type historical struct{ *testkit.Procedure }

func (historical) HistoricalAddresses() {}

// worldModel records an engagement and builds the query model over a read-only view of it. The
// root is a.com and the netblock 198.51.100.0/24; the records are:
//   - www.a.com at .5, with RDP open on it (a ports finding) and a web service;
//   - addresses only the DNS history procedure observed: .20 with nothing else, .21 with a
//     port_check record, .22 with an HTTP response (a web service whose host is the address) and
//     .23 with an open port; and .30, which another procedure observed too;
//   - findings: an email one on a.com, the ports one, and two guessed buckets, one of which a
//     later job retired.
func worldModel(t *testing.T) *query.Model {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	at := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	s, err := store.Open(path, store.Options{Clock: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	for kind, value := range map[string]string{"root": "a.com", "cidr": "198.51.100.0/24"} {
		if err := s.AddInput(kind, value); err != nil {
			t.Fatal(err)
		}
	}
	finding := func(cat, typ, target, sev string, more ...any) run.Observation {
		return testkit.Obs("finding", cat+"|"+typ+"|"+target, append([]any{"category", cat, "type", typ, "target", target, "severity", sev,
			"detail", cat + " " + typ}, more...)...)
	}
	s.Complete("seed", "k", []store.Obs{
		testkit.Obs("hostname", "www.a.com"), testkit.ResolutionObs("www.a.com", "A", "198.51.100.5"), kinds.IP.Obs("198.51.100.5"),
		kinds.IP.Obs("198.51.100.30"),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: "198.51.100.5", Port: 3389}),
		testkit.Obs("web_service", "https://www.a.com", "url", "https://www.a.com", "host", "www.a.com", "port", float64(443), "title", "Welcome"),
		finding("email", "spf-all-plus", "a.com", "high", "root", "a.com"),
		finding("ports", "risky-port", "198.51.100.5:3389", "medium", "ip", "198.51.100.5", "port", "3389", "hostnames", "www.a.com",
			"confirmed", "yes"),
		finding("storage-unattributed", "listable", "https://s3.example.net/guess-one", "low", "url", "https://s3.example.net/guess-one"),
	})
	s.Complete("old", "k", []store.Obs{
		finding("storage-unattributed", "public", "https://s3.example.net/guess-two", "low", "url", "https://s3.example.net/guess-two"),
	})
	s.Complete("old", "k", nil) // retires the second bucket
	s.Complete("history", "k", []store.Obs{
		kinds.IP.Obs("198.51.100.20"), kinds.IP.Obs("198.51.100.21"), kinds.IP.Obs("198.51.100.22"), kinds.IP.Obs("198.51.100.23"),
		kinds.IP.Obs("198.51.100.24"), kinds.IP.Obs("198.51.100.25"), kinds.IP.Obs("198.51.100.30"),
	})
	s.Complete("checker", "k", []store.Obs{
		kinds.PortCheck.Obs("198.51.100.21:47124", kinds.PortCheckAttrs{Result: kinds.PortClosed}),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: "198.51.100.23", Port: 22}),
		testkit.Obs("web_service", "http://198.51.100.22", "url", "http://198.51.100.22", "host", "198.51.100.22", "port", float64(80)),
		kinds.URL.Obs("http://198.51.100.24/old", kinds.URLAttrs{URL: "http://198.51.100.24/old", Host: "198.51.100.24"}),
		kinds.HTTPPort.Obs("198.51.100.25:8080", kinds.HTTPPortAttrs{Scheme: "http", Host: "www.a.com"}),
	})
	if err := s.StartRunWith(nil, store.RunSettings{Ports: []int{22}}); err != nil {
		t.Fatal(err)
	}
	if err := s.EndRun(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var m *query.Model
	err = ro.View(func(r store.Reader) (err error) {
		m, err = query.Build(r, query.Options{Settings: config.Defaults(), Today: "2026-11-02",
			Procedures: []run.Procedure{
				&testkit.Procedure{ProcedureName: "seed", Kind: run.ThirdParty},
				historical{&testkit.Procedure{ProcedureName: "history", Kind: run.ThirdParty}},
				&testkit.Procedure{ProcedureName: "old", Kind: run.ThirdParty},
				&testkit.Procedure{ProcedureName: "checker", Kind: run.ThirdParty},
			},
			Running: func() (bool, error) { return false, nil }})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func asset(t *testing.T, raw string) query.Item {
	t.Helper()
	it, err := query.ParseAsset(raw)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

// An address is known only from DNS history when every procedure that observed it is historical,
// and never contacted when, besides, no port check, open port or HTTP response from the address
// itself is recorded. A name's response says nothing of which of its addresses answered.
func TestLabelHistoryAndContact(t *testing.T) {
	t.Parallel()
	m := worldModel(t)
	for addr, want := range map[string][2]bool{ // history only, never contacted
		"198.51.100.20": {true, true},
		"198.51.100.21": {true, false}, // a port_check record
		"198.51.100.22": {true, false}, // an HTTP response from the address as an IP literal
		"198.51.100.23": {true, false}, // an open_port record
		"198.51.100.24": {true, true},  // only an archived URL, never fetched
		"198.51.100.25": {true, false}, // an http_port record keyed by the address a name was probed at
		"198.51.100.30": {false, false},
		"198.51.100.5":  {false, false},
	} {
		l, ok := m.Label(asset(t, addr))
		if !ok || l.DNSHistoryOnly == nil || l.NeverContacted == nil {
			t.Fatalf("%s: label %+v, want both flags set for an address", addr, l)
		}
		if got := [2]bool{*l.DNSHistoryOnly, *l.NeverContacted}; got != want {
			t.Errorf("%s: history only and never contacted = %v, want %v", addr, got, want)
		}
	}
	for _, item := range []string{"www.a.com", "https://www.a.com"} {
		if l, _ := m.Label(asset(t, item)); l.DNSHistoryOnly != nil || l.NeverContacted != nil {
			t.Errorf("%s: a hostname or URL has history flags: %+v", item, l)
		}
	}
	if _, ok := m.Label(query.Item{Type: query.TypeNetblock, Prefix: netip.MustParsePrefix("198.51.100.0/24")}); ok {
		t.Error("a netblock has a label")
	}
}

// A label is the scope check's answer for the item.
func TestLabelIsTheCheck(t *testing.T) {
	t.Parallel()
	m := worldModel(t)
	for _, item := range []string{"www.a.com", "198.51.100.5", "https://www.a.com", "other.a.com", "203.0.113.9"} {
		it := asset(t, item)
		want := m.Check(it).(*query.ContactEntry)
		l, _ := m.Label(it)
		if l.Class != want.Class || l.Reason != want.Reason || l.Recorded != want.Recorded || l.Type != want.Type {
			t.Errorf("%s: label %+v, scope check %+v", item, l, want.Entry)
		}
		if got, wantV := l.Verdict, want.Verdict; got.HTTP.Allowed != wantV.HTTP.Allowed || len(got.Ports) != len(wantV.Ports) {
			t.Errorf("%s: label verdict %+v, scope check %+v", item, got, wantV)
		}
	}
}

// An asset view holds the current rows that name the asset, in each kind, with their files; an
// asset with no record, and no row, is not recorded.
func TestAssetView(t *testing.T) {
	t.Parallel()
	m := worldModel(t)
	files := func(es []query.AssetEntry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.File)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	v := m.Asset(asset(t, "www.a.com"))
	if !v.Recorded {
		t.Error("www.a.com is not recorded")
	}
	for _, c := range []struct {
		kind string
		got  []query.AssetEntry
		want []string
	}{
		{"resolutions", v.Resolutions, []string{"ips.csv", "resolutions.csv"}},
		{"open ports", v.OpenPorts, []string{"open-ports.csv"}},
		{"web services", v.WebServices, []string{"web-services.csv"}},
		{"technologies", v.Technologies, nil},
	} {
		if got := files(c.got); !slices.Equal(got, c.want) {
			t.Errorf("%s of www.a.com come from %v, want %v", c.kind, got, c.want)
		}
	}
	if len(v.Findings) != 1 || v.Findings[0].Category != "ports" || v.Findings[0].Type != "risky-port" || v.Findings[0].File != "risk-ports.csv" {
		t.Errorf("findings of www.a.com = %+v, want the ports one, typed from its record", v.Findings)
	}
	for _, name := range []string{"www.a.com", "198.51.100.5", "https://www.a.com"} {
		if _, ok := v.Assets[name]; !ok {
			t.Errorf("the view of www.a.com does not label %s: %v", name, slices.Collect(func(yield func(string) bool) {
				for k := range v.Assets {
					if !yield(k) {
						return
					}
				}
			}))
		}
	}
	if n := v.Entries(); n != len(v.Resolutions)+len(v.OpenPorts)+len(v.WebServices)+len(v.Providers)+len(v.Findings) {
		t.Errorf("Entries = %d, want the sum of the kinds", n)
	}

	none := m.Asset(asset(t, "nothing.a.com"))
	if none.Recorded || none.Entries() != 0 {
		t.Errorf("an asset with no record: recorded %v with %d entries", none.Recorded, none.Entries())
	}
	if _, ok := none.Assets["nothing.a.com"]; !ok {
		t.Error("an asset with no record is not labelled")
	}
}

// The findings list is sorted, filtered by severity, asset and contact, and holds the guessed
// buckets apart: only current stored records of them, and only the severity filter applies.
func TestFindingsList(t *testing.T) {
	t.Parallel()
	m := worldModel(t)
	brief := func(fs []query.Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Severity+" "+f.Category+" "+f.Type)
		}
		return out
	}
	all := m.Findings(query.FindingsOptions{})
	if got, want := brief(all.Findings), []string{"high email spf-all-plus", "medium ports risky-port"}; !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
	if got, want := brief(all.StorageUnattributed), []string{"low storage-unattributed listable"}; !slices.Equal(got, want) {
		t.Errorf("storage group = %q, want %q (the retired bucket left out)", got, want)
	}
	if f := all.StorageUnattributed[0]; f.URL == nil || *f.URL != "https://s3.example.net/guess-one" || f.File != query.StorageFile {
		t.Errorf("the guessed bucket = %+v, want its URL and %s", f, query.StorageFile)
	}
	if all.Total() != 3 {
		t.Errorf("Total = %d, want 3", all.Total())
	}

	medium := m.Findings(query.FindingsOptions{MinSeverity: "medium"})
	if len(medium.Findings) != 2 || len(medium.StorageUnattributed) != 0 {
		t.Errorf("--min-severity medium: %d findings and %d buckets, want 2 and 0", len(medium.Findings), len(medium.StorageUnattributed))
	}
	byAsset := m.Findings(query.FindingsOptions{Asset: new(asset(t, "www.a.com"))})
	if got := brief(byAsset.Findings); !slices.Equal(got, []string{"medium ports risky-port"}) || len(byAsset.StorageUnattributed) != 0 {
		t.Errorf("--asset www.a.com: %q with %d buckets, want the ports finding alone", got, len(byAsset.StorageUnattributed))
	}
	if got := m.Findings(query.FindingsOptions{Asset: new(asset(t, "198.51.100.6"))}); got.Total() != 0 {
		t.Errorf("--asset of an address no finding names: %d findings", got.Total())
	}
	contact := m.Findings(query.FindingsOptions{Contactable: true})
	if got := brief(contact.Findings); !slices.Equal(got, []string{"medium ports risky-port"}) || len(contact.StorageUnattributed) != 0 {
		t.Errorf("--contactable: %q with %d buckets, want the ports finding alone (a.com has no permitted address)", got, len(contact.StorageUnattributed))
	}
	for _, name := range []string{"a.com", "198.51.100.5", "www.a.com"} {
		if _, ok := all.Assets[name]; !ok {
			t.Errorf("the list does not label %s", name)
		}
	}
}
