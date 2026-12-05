package dns

import (
	"context"
	"iter"
	"net/netip"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// RDNS sweeps guarded in-scope IPv4 netblocks and looks up other discovered in-scope-netblock
// addresses individually, covering IPv6 without expanding it. A PTR name of one of these is a
// hostname, and a candidate when it is under no root.
//
// It also looks up the other public addresses in ips.csv that are not shared infrastructure, for
// their rows' hostnames only: a PTR name of an address outside the netblocks is the address
// owner's name for it, no evidence of a hostname the target runs. Those jobs are keyed
// "<address>|outside", so an address that comes into a netblock later is looked up again as one
// of the netblock's.
type RDNS struct{ base }

// NewRDNS returns the rdns procedure.
func NewRDNS() *RDNS { return &RDNS{base{"rdns"}} }

func (*RDNS) Describe() run.Description {
	return run.Description{Does: "PTR records of the addresses in in-scope netblocks, and of other addresses not on shared infrastructure"}
}

// CandidateSources: reverse DNS is a family of its own.
func (*RDNS) CandidateSources() map[string]string { return map[string]string{"rdns": "rdns"} }

// rdnsInput is the address a job looks up, and whether it is outside the in-scope netblocks.
type rdnsInput struct {
	addr    netip.Addr
	outside bool
}

// Jobs yields one job per address in the in-scope netblocks, then one per other address.
func (*RDNS) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		sc := v.Scope()
		for a := range sc.IPv4Addrs() {
			if !yield(run.Job{Key: a.String(), Input: rdnsInput{addr: a}}, nil) {
				return
			}
		}
		// IPv4 netblock addresses were all yielded above.
		for _, a := range v.IPs(func(a netip.Addr) bool { return !a.Is4() && sc.InScopeIP(a) }) {
			if !yield(run.Job{Key: a.String(), Input: rdnsInput{addr: a}}, nil) {
				return
			}
		}
		for _, a := range v.UnsharedAddrs() {
			if ctx.Err() != nil {
				return
			}
			if !sc.InScopeIP(a) && !yield(run.Job{Key: a.String() + "|outside", Input: rdnsInput{a, true}}, nil) {
				return
			}
		}
	}
}

// Run queries the PTR record. No answer is a completed job.
func (*RDNS) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(rdnsInput)
	res, err := lookup(ctx, e, dnsname.ReverseName(in.addr), egress.TypePTR)
	if err != nil {
		return nil, err
	}
	var obs []run.Observation
	seen := map[string]bool{}
	for _, a := range res.Answers {
		if a.Type != "PTR" {
			continue
		}
		host := dnsname.Normalise(a.Value)
		if _, err := netip.ParseAddr(host); err == nil || host == "" || seen[host] {
			continue // an address written where a name belongs is no hostname
		}
		if !in.outside {
			if len(seen) == 0 { // the address's ip row once, however many names it has
				obs = append(obs, kinds.IP.Obs(in.addr.String()))
			}
			obs = append(obs, kinds.Hostname.Obs(host, kinds.HostnameAttrs{}))
		}
		seen[host] = true
		obs = append(obs, kinds.IPHostname.Obs(kinds.IPHostnameAttrs{IP: in.addr.String(), Hostname: host, Source: "rdns"}))
	}
	return obs, nil
}
