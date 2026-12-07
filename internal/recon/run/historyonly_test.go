package run_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/testkit"
)

// historical is a fake procedure that reports past DNS addresses.
type historical struct{ *testkit.Procedure }

func (historical) HistoricalAddresses() {}

func ipRecord(key string, current bool, producers ...string) store.Record {
	return store.Record{Kind: "ip", Key: key, Current: current, Producers: producers}
}

// HistoryOnly, lifted out of the runner, holds for a current ip record that only Historical
// procedures observe, and is nil when no procedure is Historical.
func TestHistoryOnly(t *testing.T) {
	t.Parallel()
	procedures := []run.Procedure{
		historical{&testkit.Procedure{ProcedureName: "dnshistory", Kind: run.ThirdParty}},
		historical{&testkit.Procedure{ProcedureName: "otherhistory", Kind: run.ThirdParty}},
		&testkit.Procedure{ProcedureName: "resolve", Kind: run.ThirdParty},
	}
	ips := []store.Record{
		ipRecord("203.0.113.80", true, "dnshistory"),
		ipRecord("203.0.113.81", true, "dnshistory", "otherhistory"),
		ipRecord("203.0.113.82", true, "dnshistory", "resolve"),
		ipRecord("203.0.113.83", false, "dnshistory"), // no longer current
		ipRecord("203.0.113.84", true),                // no producer observes it
		ipRecord("203.0.113.85", true, "resolve"),
		ipRecord("::ffff:203.0.113.86", true, "dnshistory"),
		ipRecord("not-an-address", true, "dnshistory"),
	}
	only := run.HistoryOnly(procedures, ips)
	if only == nil {
		t.Fatal("HistoryOnly = nil with a Historical procedure registered")
	}
	for a, want := range map[string]bool{
		"203.0.113.80":        true,
		"203.0.113.81":        true,
		"203.0.113.82":        false,
		"203.0.113.83":        false,
		"203.0.113.84":        false,
		"203.0.113.85":        false,
		"203.0.113.86":        true,
		"::ffff:203.0.113.80": true,
		"203.0.113.99":        false, // no record
	} {
		if got := only(netip.MustParseAddr(a)); got != want {
			t.Errorf("HistoryOnly(%s) = %v, want %v", a, got, want)
		}
	}
	if run.HistoryOnly(procedures[2:], ips) != nil {
		t.Error("HistoryOnly with no Historical procedure is not nil")
	}
}
