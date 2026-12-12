package origin

import (
	"strings"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// Records adapts procedure and findings readers to current-kind access.
type Records func(kinds.Named) []store.Record

// Pair includes a candidate and the fronted host's HTTPS probe data needed for jobs and
// findings.
type Pair struct {
	Candidate
	Probe       Probe
	CertSubject string // the subject of the certificate the probe saw
	// ProbeKey is the key of the web_service record the probe is read from, or "" when the host
	// has no probe.
	ProbeKey string
}

// Probed requires a 2xx HTTPS baseline before checking candidate origins.
func (p Pair) Probed() bool { return p.Probe.Status >= 200 && p.Probe.Status < 300 }

// Key is the key of the pair's origin_check record.
func (p Pair) Key() string {
	return kinds.OriginCheck.Key(kinds.OriginCheckAttrs{Host: p.Host, Addr: p.Addr.String()})
}

// JobKey includes the pair and a hash of the probed title/certificate subject so changes
// trigger another origin check.
func (p Pair) JobKey() string {
	return p.Key() + "|" + digest.Short([]byte(p.Probe.Title+"\x00"+p.CertSubject), 4)
}

// FrontedHosts returns sorted in-scope probe names on a CDN/WAF with provider labels, using one
// representative per wildcard zone.
func FrontedHosts(sc *scope.Scope, inv *inventory.Inventory) []Front {
	var out []Front
	for _, h := range inv.ProbeHostnames(sc) {
		if sc.InScopeByAddress(h) {
			continue // its own address brought it in, so it has no origin to find
		}
		if p, ok := inv.Fronted(h); ok {
			out = append(out, Front{Host: h, Provider: p})
		}
	}
	return out
}

// Pairs combines current DNS history and probed services into at most max candidates per
// fronted host, using the caller's visibility rules.
func Pairs(sc *scope.Scope, inv *inventory.Inventory, vis *kinds.Visibility, records Records, max int) []Pair {
	fronts := FrontedHosts(sc, inv)
	if len(fronts) == 0 {
		return nil
	}
	var services []Service
	type probe struct {
		attrs kinds.WebServiceAttrs
		key   string
	}
	probes := map[string]probe{} // the https service of each host
	for _, r := range records(kinds.WebService) {
		if !r.Current || !vis.Shown(kinds.WebService, r) {
			continue
		}
		a := kinds.WebService.Attrs(r)
		var names []string
		for n := range strings.SplitSeq(a.TLSSANs, ";") {
			if n != "" {
				names = append(names, n)
			}
		}
		services = append(services, Service{Host: a.Host, Title: ownTitle(a), Names: names, Key: r.Key})
		if a.Scheme == "https" && a.Port == 443 {
			probes[a.Host] = probe{a, r.Key}
		}
	}
	for i := range fronts {
		fronts[i].Title = ownTitle(probes[fronts[i].Host].attrs)
	}
	// Only fronted in-scope hosts need history for candidate selection.
	var hist []HistoricalAddr
	for _, r := range records(kinds.HistoricalAddress) {
		if !r.Current {
			continue
		}
		a := kinds.HistoricalAddress.Attrs(r)
		if addr, ok := ipaddr.Parse(a.Addr); ok {
			hist = append(hist, HistoricalAddr{Host: a.Host, Addr: addr, LastSeen: a.LastSeen, Key: r.Key})
		}
	}
	cands := Candidates(fronts, hist, services, inv, sc, max)
	out := make([]Pair, len(cands))
	for i, c := range cands {
		p := probes[c.Host]
		out[i] = Pair{Candidate: c, Probe: Probe{Status: p.attrs.Status, Title: p.attrs.Title, BodyLen: p.attrs.BodyLen},
			CertSubject: p.attrs.TLSSubject, ProbeKey: p.key}
	}
	return out
}

// ownTitle is the service's title when its page is the host's own, and "" when the probe followed
// a redirect to another host: that page's title is the other host's, so matching it would pair
// a redirector with the site it sends visitors to.
func ownTitle(a kinds.WebServiceAttrs) string {
	if a.FinalURL != "" && !strings.EqualFold(weburl.HostOfURL(a.FinalURL), a.Host) {
		return ""
	}
	return a.Title
}

// Answers indexes current origin_check evidence by host/address pair.
func Answers(records Records) map[string]Answer {
	out := map[string]Answer{}
	for _, r := range records(kinds.OriginCheck) {
		if r.Current {
			a := kinds.OriginCheck.Attrs(r)
			out[r.Key] = Answer{Status: a.Status, Title: a.Title, BodyLen: a.BodyLen, CertNamesHost: a.CertNamesHost}
		}
	}
	return out
}
