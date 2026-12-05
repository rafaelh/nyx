package dns

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// An address with several PTR names gives its ip row once, with a hostname and an ip_hostname
// row per name; outside the netblocks it gives only the ip_hostname rows.
func TestRDNS_SeveralPTRNamesGiveTheIPOnce(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.PTR("203.0.113.5", "a.example.com")
	d.PTR("203.0.113.5", "b.example.com")
	addr := netip.MustParseAddr("203.0.113.5")
	for _, tc := range []struct {
		outside bool
		want    []string
	}{
		{false, []string{
			"hostname a.example.com {}",
			"hostname b.example.com {}",
			"ip 203.0.113.5 {}",
			`ip_hostname 203.0.113.5|a.example.com {"hostname":"a.example.com","ip":"203.0.113.5","source":"rdns"}`,
			`ip_hostname 203.0.113.5|b.example.com {"hostname":"b.example.com","ip":"203.0.113.5","source":"rdns"}`,
		}},
		{true, []string{
			`ip_hostname 203.0.113.5|a.example.com {"hostname":"a.example.com","ip":"203.0.113.5","source":"rdns"}`,
			`ip_hostname 203.0.113.5|b.example.com {"hostname":"b.example.com","ip":"203.0.113.5","source":"rdns"}`,
		}},
	} {
		obs, err := NewRDNS().Run(context.Background(), run.Job{Key: addr.String(), Input: rdnsInput{addr, tc.outside}}, inNetblockClients(t, d))
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalObs(t, obs); !slices.Equal(got, tc.want) {
			t.Errorf("outside=%v:\n got %q\nwant %q", tc.outside, got, tc.want)
		}
	}
}
