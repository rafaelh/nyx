// Package ipdetail describes each address nyx has found, for the detail of its row in ips.csv: the
// geolocation procedure asks RIPEstat where it is, and the internetdb procedure asks Shodan's
// InternetDB what is exposed on it. Both ask only about the public addresses that are not shared
// infrastructure (run.View.UnsharedAddrs), since what is known of a CDN's edge describes the CDN.
// Neither contacts the address, and neither needs a key.
package ipdetail

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// base is what both procedures share: one job per unshared address, keyed by the address, asked
// once per engagement and refreshed only by --redo. An address that becomes unshared later is
// asked then.
type base struct{ name, host string }

func (b base) Name() string                    { return b.name }
func (base) Contact() run.Contact              { return run.ThirdParty }
func (b base) Sources() []string               { return []string{b.host} }
func (base) Configured(run.Env) (bool, string) { return true, "" }

// Workers asks one address at a time: the sources are paced to one request a second anyway, and
// a 429 then stops the procedure before another request is sent.
func (base) Workers(config.Settings) int { return 1 }

func (base) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	return run.JobsOf(v.UnsharedAddrs(), func(a netip.Addr) run.Job { return run.Job{Key: a.String(), Input: a} })
}

// get fetches u. A 404 is an answer of nothing (nil, nil). A 429 stops the procedure for the run,
// so the jobs it did not do are retried on the next.
func get(ctx context.Context, e egress.Clients, u string) ([]byte, error) {
	body, err := httpsrc.GetQuota(ctx, e, egress.ThirdPartyRequest{Method: "GET", URL: u, Accept: "application/json"})
	if errors.Is(err, httpsrc.ErrNotFound) {
		return nil, nil
	}
	return body, err
}

// Geolocation records the country and city of each address.
type Geolocation struct{ base }

// NewGeolocation returns the geolocation procedure.
func NewGeolocation() *Geolocation {
	return &Geolocation{base{"geolocation", ipsource.RIPEstatHost}}
}

func (*Geolocation) Describe() run.Description {
	return run.Description{Does: "Country and city of each address not on shared infrastructure (RIPEstat)"}
}

// Run records the location RIPEstat gives. An address it cannot place completes with nothing.
func (*Geolocation) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	addr := c.Input.(netip.Addr)
	body, err := get(ctx, e, ipsource.GeolocationURL(addr))
	if err != nil {
		return nil, fmt.Errorf("RIPEstat geolocation of %s: %w", addr, err)
	}
	loc, err := ipsource.ParseGeolocation(body)
	if err != nil {
		return nil, fmt.Errorf("RIPEstat geolocation of %s: %w", addr, err)
	}
	if loc == (ipsource.Location{}) {
		return nil, nil
	}
	return []run.Observation{kinds.IPGeo.Obs(addr.String(), kinds.IPGeoAttrs{Country: loc.Country, City: loc.City})}, nil
}

// InternetDB records the tags, CPEs and CVE IDs InternetDB has for each address.
type InternetDB struct{ base }

// NewInternetDB returns the internetdb procedure.
func NewInternetDB() *InternetDB {
	return &InternetDB{base{"internetdb", ipsource.InternetDBHost}}
}

func (*InternetDB) Describe() run.Description {
	return run.Description{Does: "Tags, CPEs and CVE IDs Shodan's InternetDB has for each address not on shared infrastructure"}
}

// Run records InternetDB's tags, CPEs and CVE IDs. An address InternetDB does not know, or knows
// nothing of these for, completes with nothing.
func (*InternetDB) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	addr := c.Input.(netip.Addr)
	body, err := get(ctx, e, ipsource.InternetDBURL(addr))
	if err != nil {
		return nil, fmt.Errorf("InternetDB %s: %w", addr, err)
	}
	ans, err := ipsource.ParseInternetDB(body)
	if err != nil {
		return nil, fmt.Errorf("InternetDB %s: %w", addr, err)
	}
	if len(ans.Tags)+len(ans.CPEs)+len(ans.Vulns) == 0 {
		return nil, nil
	}
	return []run.Observation{kinds.IPInternetDB.Obs(addr.String(), kinds.IPInternetDBAttrs{Tags: ans.Tags, CPEs: ans.CPEs, Vulns: ans.Vulns})}, nil
}
