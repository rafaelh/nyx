// Package shodan retrieves netblock search results, individual hosts not covered by search and
// root DNS claims. Reported services use reported_port and never expand permission to contact
// targets.
package shodan

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/recon/analysis/candidates"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// maxPages caps the result pages read per netblock (each page past the first costs a credit).
const maxPages = 10

// reportedPort accepts TCP services, treating missing transport as TCP and rejecting UDP or
// invalid addresses. It keeps the date from Shodan's timestamp, and the technologies an HTTP
// service's banner (its response head) and page show.
func reportedPort(ip string, port int, transport, banner, timestamp string, page *httpPage) (run.Observation, bool) {
	addr, ok := ipaddr.Parse(ip)
	if !ok || port < 1 || port > 65535 || !isTCP(transport) {
		return run.Observation{}, false
	}
	seen := ""
	if len(timestamp) >= len(time.DateOnly) {
		if _, err := time.Parse(time.DateOnly, timestamp[:len(time.DateOnly)]); err == nil {
			seen = timestamp[:len(time.DateOnly)]
		}
	}
	return kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{
		IP: addr.String(), Port: port, Banner: kinds.ShodanBanner(banner), LastSeen: seen,
		Technologies: strings.Join(technologies(banner, page), technology.Sep)}), true
}

// httpPage is the page Shodan read from an HTTP service.
type httpPage struct {
	HTML string `json:"html"`
}

// technologies are those an HTTP service's banner and page show; none for another service.
func technologies(banner string, page *httpPage) []string {
	header := technology.HeaderOf(banner)
	if header == nil {
		return nil
	}
	var body []byte
	if page != nil {
		body = []byte(page.HTML)
	}
	return technology.Detect(header, body)
}

// shodanAPI shares the configured Shodan credential across API procedures.
type shodanAPI struct{}

func (shodanAPI) Contact() run.Contact { return run.ThirdParty }
func (shodanAPI) Sources() []string    { return []string{"api.shodan.io"} }

func (shodanAPI) Configured(run.Env) (bool, string) { return true, "" }

// keySource names the keys.<source> every Shodan procedure needs.
const keySource = "shodan"

// describe gives a Shodan procedure's description, which needs the Shodan key.
func (shodanAPI) describe(does string) run.Description {
	return run.Description{Does: does, Key: keySource}
}

// Procedure is the shodan procedure.
type Procedure struct{ shodanAPI }

// New returns the shodan procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string { return "shodan" }

func (p *Procedure) Describe() run.Description {
	return p.describe("Addresses, hostnames and ports Shodan reports in each in-scope netblock")
}

// Paid: a net: search needs a paid Shodan plan. shodan-host is not Paid: host lookups work on a
// free key.
func (*Procedure) Paid() {}

// CandidateSources classifies Shodan evidence as passive DNS.
func (*Procedure) CandidateSources() map[string]string {
	return map[string]string{"shodan": candidates.PassiveDNS}
}

// Notes reports capped netblock searches so missing results are not mistaken for Shodan having
// no data.
func (*Procedure) Notes(v run.View) []string {
	// Host lookup shares the search credential; --skip controls it independently.
	then := "shodan-host looks up the addresses in it that the search missed"
	if slices.Contains(v.Settings().Skip, (&Host{}).Name()) {
		then = "shodan-host is skipped, so addresses in it may be missing"
	}
	var notes []string
	for _, p := range truncated(v) {
		notes = append(notes, fmt.Sprintf("shodan: the search of %s was truncated at %d pages; %s", p, maxPages, then))
	}
	return notes
}

// truncated lists capped, incomplete netblock searches sorted by textual CIDR.
func truncated(v run.View) []netip.Prefix {
	sc := v.Scope()
	var out []netip.Prefix
	for _, rec := range v.Records(kinds.ShodanNetblock) {
		if p, ok := ipaddr.ParsePrefix(rec.Key); ok && kinds.ShodanNetblock.Attrs(rec).Truncated && sc.HasNetblock(rec.Key) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// isTCP reports whether a Shodan transport is TCP; a service with none is.
func isTCP(transport string) bool { return transport == "" || strings.EqualFold(transport, "tcp") }

// Jobs yields one job per in-scope netblock, keyed by its CIDR.
func (*Procedure) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return run.JobsOf(v.Scope().Netblocks(), func(p netip.Prefix) run.Job {
		return run.Job{Key: p.Masked().String(), Input: p.Masked().String()}
	})
}

type search struct {
	Matches []match `json:"matches"`
	Total   int     `json:"total"`
}

type match struct {
	IPStr     string    `json:"ip_str"`
	Port      int       `json:"port"`
	Transport string    `json:"transport"`
	Data      string    `json:"data"`
	Timestamp string    `json:"timestamp"`
	Hostnames []string  `json:"hostnames"`
	HTTP      *httpPage `json:"http"`
}

// Run searches net:<cidr>, recording addresses, names, TCP services and whether the page cap
// left results unread.
func (*Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	var obs []run.Observation
	seen := map[string]bool{}
	got := 0
	complete := false
	for page := 1; page <= maxPages; page++ {
		q := url.Values{"query": {"net:" + c.Key}, "page": {strconv.Itoa(page)}}
		// Pages past the first spend query credits, so an exhausted allowance (402) stops the
		// procedure for the run, as it does identifier-pivot.
		body, err := httpsrc.GetCredits(ctx, e, egress.ThirdPartyRequest{
			Method: "GET", URL: "https://api.shodan.io/shodan/host/search?" + q.Encode(), KeySource: "shodan",
		})
		if err != nil {
			return nil, fmt.Errorf("shodan %s: %w", c.Key, err)
		}
		var r search
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, fmt.Errorf("shodan %s: unreadable response: %w", c.Key, err)
		}
		for _, m := range r.Matches {
			obs = recordMatch(obs, seen, m)
		}
		got += len(r.Matches)
		if len(r.Matches) == 0 || got >= r.Total {
			complete = true
			break
		}
	}
	// Warn when the page cap leaves fewer read matches than the reported total.
	return append(obs, kinds.ShodanNetblock.Obs(c.Key, kinds.ShodanNetblockAttrs{Truncated: !complete})), nil
}

// recordMatch appends the address, TCP service and names of one search match not already in seen.
func recordMatch(obs []run.Observation, seen map[string]bool, m match) []run.Observation {
	a, ok := input.IPLiteral(m.IPStr)
	if !ok {
		return obs // no address to record its services or names against
	}
	ip := a.String()
	if !seen["ip|"+ip] {
		seen["ip|"+ip] = true
		obs = append(obs, kinds.IP.Obs(ip))
	}
	if o, ok := reportedPort(ip, m.Port, m.Transport, m.Data, m.Timestamp, m.HTTP); ok && !seen["port|"+o.Key] {
		seen["port|"+o.Key] = true
		obs = append(obs, o)
	}
	for _, h := range m.Hostnames {
		// Clean as shodan-host does: an address or public suffix is no hostname, and a wildcard
		// is the name it stands under.
		if h = input.CleanName(h); h == "" {
			continue
		}
		back := kinds.IPHostname.Obs(kinds.IPHostnameAttrs{IP: ip, Hostname: h, Source: "shodan"})
		if seen[back.Key] {
			continue
		}
		seen[back.Key] = true
		obs = append(obs, kinds.Hostname.Obs(h, kinds.HostnameAttrs{}), back)
	}
	return obs
}
