package origin_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/origin"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// A candidate names the history records that gave its address, and the web services of the
// siblings that matched it, each for the ways that matched.
func TestCandidates_EvidenceNamesTheRecordsThatGaveTheAddress(t *testing.T) {
	t.Parallel()
	inv, sc := standard().build()
	hist := []origin.HistoricalAddr{
		{Host: "www.example.com", Addr: ip("203.0.113.22"), LastSeen: "2026-01-01", Key: "www.example.com|A|203.0.113.22"},
		{Host: "www.example.com", Addr: ip("203.0.113.50"), LastSeen: "2020-01-01", Key: "www.example.com|A|203.0.113.50"},
		{Host: "www.example.com", Addr: ip("203.0.113.21"), LastSeen: "2020-01-01"}, // no record to name
	}
	svcs := []origin.Service{
		{Host: "origin.example.com", Title: "Acme", Names: []string{"www.example.com"}, Key: "https://origin.example.com"},
		{Host: "origin.example.com", Title: "Other", Names: []string{"origin.example.com"}, Key: "http://origin.example.com"},
		{Host: "title.example.com", Title: "Acme", Names: []string{"title.example.com"}, Key: "https://title.example.com"},
	}
	got := origin.Candidates(front, hist, svcs, inv, sc, 20)
	web := func(key string) kinds.Ref { return kinds.RefTo(kinds.WebService, key) }
	hs := func(key string) kinds.Ref { return kinds.RefTo(kinds.HistoricalAddress, key) }
	for addr, want := range map[string][]kinds.Ref{
		"203.0.113.22":  {hs("www.example.com|A|203.0.113.22")},
		"203.0.113.50":  {hs("www.example.com|A|203.0.113.50"), web("https://title.example.com")}, // history, then a title sibling
		"198.51.100.10": {web("https://origin.example.com")},                                      // certificate and title from one service
		"203.0.113.21":  nil,
	} {
		c, ok := find(got, addr)
		if !ok {
			t.Errorf("%s is not a candidate", addr)
			continue
		}
		if !slices.Equal(c.Evidence, want) {
			t.Errorf("%s evidence = %v, want %v", addr, c.Evidence, want)
		}
	}
}

// A pair names the web_service record its probe was read from.
func TestPairs_NameTheProbeRecord(t *testing.T) {
	t.Parallel()
	inv, sc := standard().build()
	recs := []store.Record{
		webService(kinds.WebServiceAttrs{URL: "https://www.example.com", Host: "www.example.com", Port: 443, Scheme: "https", Status: 200, Title: "Acme"}),
		webService(kinds.WebServiceAttrs{URL: "http://www.example.com", Host: "www.example.com", Port: 80, Scheme: "http", Status: 200, Title: "Acme"}),
		webService(kinds.WebServiceAttrs{URL: "https://title.example.com", Host: "title.example.com", Port: 443, Scheme: "https", Status: 200, Title: "Acme"}),
	}
	records := func(k kinds.Named) []store.Record {
		if k.Name() == kinds.WebService.Name() {
			return recs
		}
		return nil
	}
	pairs := origin.Pairs(sc, inv, kinds.NewVisibility(sc, inv), records, 5)
	if len(pairs) == 0 {
		t.Fatal("no pairs")
	}
	for _, p := range pairs {
		if p.ProbeKey != "https://www.example.com" {
			t.Errorf("%s probe key = %q, want https://www.example.com", p.Addr, p.ProbeKey)
		}
	}
	if want := kinds.RefTo(kinds.WebService, "https://title.example.com"); !slices.ContainsFunc(pairs, func(p origin.Pair) bool { return slices.Contains(p.Evidence, want) }) {
		t.Errorf("no pair names the title sibling's service %v among its evidence", want)
	}
}
