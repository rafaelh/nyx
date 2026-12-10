// Package dnshistory retrieves past addresses of CDN/WAF-fronted hosts as possible
// origin-server evidence.
package dnshistory

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/origin"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// maxPages caps the result pages read for one hostname and record type (one query credit each).
const maxPages = 5

// Procedure queries SecurityTrails A/AAAA history for in-scope CDN/WAF hosts. It records
// historical_address and ip evidence for reporting and ownership lookup, never current DNS
// resolution or permission to probe.
//
// Each hostname has one job per record type, so a failed AAAA lookup is retried without paying
// for the A pages again. A plain run refreshes each history, except that a job completed the same
// day (UTC) is kept so two runs in one day don't spend the quota twice. Hosts becoming fronted
// later become eligible then. dnshistory.max_hosts budgets hostnames in name order, leaving the
// rest for later runs.
type Procedure struct{}

// New returns the dnshistory procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string         { return "dnshistory" }
func (*Procedure) Contact() run.Contact { return run.ThirdParty }
func (*Procedure) Sources() []string    { return []string{"api.securitytrails.com"} }

func (*Procedure) Describe() run.Description {
	return run.Description{Does: "Addresses each CDN- or WAF-fronted hostname resolved to in the past (SecurityTrails)", Key: "securitytrails"}
}

// Configured: only the key Describe names gates it.
func (*Procedure) Configured(run.Env) (bool, string) { return true, "" }

// recordTypes are the history types asked for each hostname, in the order its jobs run.
var recordTypes = []string{"a", "aaaa"}

// Budget is dnshistory.max_hosts: each job is one record type of a hostname.
func (*Procedure) Budget(s config.Settings) int { return s.DNSHistory.MaxHosts * len(recordTypes) }

// lookup is one record type's history of one hostname.
type lookup struct{ host, typ string }

// Jobs yields, in name order, each fronted in-scope hostname's lookups.
func (*Procedure) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		for _, f := range origin.FrontedHosts(v.Scope(), v.Inventory()) {
			for _, typ := range recordTypes {
				if !yield(run.Job{Key: f.Host + "|" + typ, Input: lookup{f.Host, typ}, Cost: 1}, nil) {
					return
				}
			}
		}
	}
}

// record is one period of a history: the addresses a name had, and when it was seen to.
type record struct {
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Values    []struct {
		IP   string `json:"ip"`
		IPv6 string `json:"ipv6"`
	} `json:"values"`
}

// history is one page of the SecurityTrails answer for a record type.
type history struct {
	Pages   int      `json:"pages"`
	Records []record `json:"records"`
}

// Run fetches the lookup's history. A 404 completes without discoveries. Repeated address
// periods merge using earliest first_seen and latest last_seen.
func (*Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(lookup)
	recs, err := fetch(ctx, e, in.host, in.typ)
	if err != nil {
		return nil, fmt.Errorf("dnshistory %s %s: %w", in.host, strings.ToUpper(in.typ), err)
	}
	sp := &spans{byAddr: map[netip.Addr]*span{}}
	for _, r := range recs {
		for _, v := range r.Values {
			if a, ok := historyAddr(in.typ, cmp.Or(v.IP, v.IPv6)); ok {
				sp.add(a, date(r.FirstSeen), date(r.LastSeen))
			}
		}
	}
	var obs []run.Observation
	for _, a := range sp.order {
		s := sp.byAddr[a]
		obs = append(obs,
			kinds.HistoricalAddress.Obs(
				kinds.HistoricalAddressAttrs{Host: in.host, Addr: a.String(), Type: strings.ToUpper(in.typ), FirstSeen: s.first, LastSeen: s.last}),
			kinds.IP.Obs(a.String()))
	}
	return obs, nil
}

// historyAddr accepts unzoned global-unicast addresses matching the requested A/AAAA family.
func historyAddr(typ, s string) (netip.Addr, bool) {
	a, ok := input.IPLiteral(s)
	if !ok || !a.IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	if (typ == "a") != a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// span is when an address was seen: the earliest first_seen and the latest last_seen.
type span struct{ first, last string }

// spans collects one span per address, in the order the addresses were first seen.
type spans struct {
	byAddr map[netip.Addr]*span
	order  []netip.Addr
}

// add widens the address's span to cover a period from first to last; an
// empty date is ignored.
func (sp *spans) add(a netip.Addr, first, last string) {
	s, ok := sp.byAddr[a]
	if !ok {
		s = &span{}
		sp.byAddr[a] = s
		sp.order = append(sp.order, a)
	}
	if first != "" && (s.first == "" || first < s.first) {
		s.first = first
	}
	if last != "" && last > s.last {
		s.last = last
	}
}

// date is a YYYY-MM-DD date, or "" for anything else.
func date(s string) string {
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return ""
	}
	return s
}

// fetch paginates one host/type through the reported last page or maxPages, warning if capped.
func fetch(ctx context.Context, e egress.Clients, host, typ string) ([]record, error) {
	var out []record
	for page := 1; ; page++ {
		raw, err := httpsrc.Get(ctx, e, egress.ThirdPartyRequest{
			Method: "GET", URL: "https://api.securitytrails.com/v1/history/" + url.PathEscape(host) + "/dns/" + typ + "?page=" + strconv.Itoa(page),
			KeySource: "securitytrails",
		})
		if errors.Is(err, httpsrc.ErrNotFound) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		var h history
		if err := json.Unmarshal(raw, &h); err != nil {
			return nil, fmt.Errorf("unreadable SecurityTrails response: %w", err)
		}
		// A body without the list is not an empty history: completing on it would never ask again.
		if h.Records == nil {
			return nil, errors.New("unreadable SecurityTrails response: no records list")
		}
		out = append(out, h.Records...)
		if page >= h.Pages {
			return out, nil
		}
		if page == maxPages {
			run.Warnf(ctx, "dnshistory %s: SecurityTrails %s history truncated after %d pages", host, typ, page)
			return out, nil
		}
	}
}

// HistoricalAddresses marks DNS-history evidence, which alone cannot establish that the
// engagement still uses an address.
func (*Procedure) HistoricalAddresses() {}
