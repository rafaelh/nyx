package shodan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/analysis/candidates"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// Host retrieves services/names for eligible addresses outside netblock-search coverage,
// including addresses missed by capped searches. Jobs are keyed by address (see hostKey) and
// refresh through --redo shodan-host. Newly promoted hostname roots need redo for reclassification.
// shodan.max_hosts defers excess addresses in sorted order to later runs.
type Host struct{ shodanAPI }

// NewHost returns the shodan-host procedure.
func NewHost() *Host { return &Host{} }

func (*Host) Name() string { return "shodan-host" }

func (p *Host) Describe() run.Description {
	return p.describe("Ports, banners and hostnames Shodan holds for addresses its search missed")
}

// CandidateSources classifies Shodan evidence as passive DNS.
func (*Host) CandidateSources() map[string]string {
	return map[string]string{"shodan-host": candidates.PassiveDNS}
}

// Budget is shodan.max_hosts: each job is one address.
func (*Host) Budget(s config.Settings) int { return s.Shodan.MaxHosts }

// hostInput carries scope to classify returned names under input roots.
type hostInput struct {
	addr netip.Addr
	sc   *scope.Scope
	// tenants says every in-scope name on the address is served by a third party's platform:
	// the other names Shodan lists there are that platform's other customers, not candidates.
	tenants bool
}

// Jobs selects sorted eligible addresses outside completed search coverage.
func (*Host) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		sc := v.Scope()
		cut := truncated(v)
		// Keep every address returned by netblock search, including UDP-only results,
		// to avoid redundant host lookups.
		returned := map[netip.Addr]bool{}
		for _, rec := range v.Records(kinds.IP) {
			if a, ok := ipaddr.Parse(rec.Key); ok && slices.Contains(rec.Producers, "shodan") {
				returned[a] = true
			}
		}
		for _, a := range v.KnownAddrs() {
			if ctx.Err() != nil {
				return
			}
			if !v.PortEligible(a) {
				continue
			}
			if sc.InScopeIP(a) {
				inCut := slices.ContainsFunc(cut, func(p netip.Prefix) bool { return p.Contains(a) })
				if !inCut || returned[a] {
					continue // a complete search would have returned it, or it did
				}
			}
			hosts := v.HostsFor(a)
			tenants := len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h string) bool { return !v.SaaSServed(h) })
			if !yield(run.Job{Key: hostKey(a, tenants), Input: hostInput{a, sc, tenants}, Cost: 1}, nil) {
				return
			}
		}
	}
}

// hostKey is the address, marked when its names are a platform's tenants, which drops the
// candidate roots the lookup would otherwise record. An address that is not keeps its plain key.
func hostKey(a netip.Addr, tenants bool) string {
	if tenants {
		return a.String() + "|tenants"
	}
	return a.String()
}

// hostAnswer is Shodan's answer for an address.
type hostAnswer struct {
	Hostnames []string `json:"hostnames"`
	Data      []struct {
		Port      int       `json:"port"`
		Transport string    `json:"transport"`
		Data      string    `json:"data"`
		Timestamp string    `json:"timestamp"`
		Hostnames []string  `json:"hostnames"`
		HTTP      *httpPage `json:"http"`
	} `json:"data"`
}

// Run completes empty for unknown addresses. TCP services become reports; in-scope names are
// tied to the address, while other names contribute candidate registrable roots, unless the
// address is a third party's platform (hostInput.tenants). UDP is ignored.
func (*Host) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(hostInput)
	body, err := httpsrc.Get(ctx, e, egress.ThirdPartyRequest{
		Method: "GET", URL: "https://api.shodan.io/shodan/host/" + in.addr.String(), KeySource: "shodan",
	})
	if errors.Is(err, httpsrc.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("shodan-host %s: %w", in.addr, err)
	}
	var r hostAnswer
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("shodan-host %s: unreadable response: %w", in.addr, err)
	}
	var obs []run.Observation
	seen := map[string]bool{}
	names := slices.Clone(r.Hostnames)
	for _, d := range r.Data {
		// Keep the first report when several Shodan modules describe one service.
		if o, ok := reportedPort(in.addr.String(), d.Port, d.Transport, d.Data, d.Timestamp, d.HTTP); ok && !seen[o.Key] {
			seen[o.Key] = true
			obs = append(obs, o)
		}
		if isTCP(d.Transport) {
			names = append(names, d.Hostnames...)
		}
	}
	found := nameObs(in.sc, seen, names, in.addr, true)
	if in.tenants {
		found = slices.DeleteFunc(found, func(o run.Observation) bool { return o.Kind == kinds.Root.Name() })
	}
	return append(obs, found...), nil
}

// nameObs cleans and deduplicates the names Shodan returned for addr. A name under an input root
// is a hostname, paired with addr when pair is set; an excluded name is a hostname too (recorded
// as excluded), as reverseip records one. Other names, those in scope by address included,
// contribute candidate roots, unless the name is generic for addr (dnsname.Generic): that is the
// reverse name its network gives the address, and its domain is the network's. seen uses
// type-prefixed keys to keep both distinct.
func nameObs(sc *scope.Scope, seen map[string]bool, names []string, addr netip.Addr, pair bool) []run.Observation {
	var obs []run.Observation
	for _, n := range names {
		if n = input.CleanName(n); n == "" || seen["name|"+n] {
			continue
		}
		seen["name|"+n] = true
		switch sc.ClassifyName(n).Class {
		case scope.InScope:
			obs = append(obs, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
			if pair {
				obs = append(obs, kinds.IPHostname.Obs(kinds.IPHostnameAttrs{IP: addr.String(), Hostname: n, Source: "shodan"}))
			}
		case scope.Excluded:
			obs = append(obs, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
		case scope.Candidate:
			if root, ok := dnsname.ETLDPlusOne(n); ok && !seen["root|"+root] && !dnsname.Generic(n, addr) {
				seen["root|"+root] = true
				obs = append(obs, kinds.Root.Obs(root))
			}
		}
	}
	return obs
}
