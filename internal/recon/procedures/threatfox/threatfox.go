// Package threatfox checks the engagement's own addresses and hostnames against ThreatFox, abuse.ch's
// list of indicators of compromise (IOCs), and stores the IOCs that name them.
package threatfox

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// Procedure asks ThreatFox about each public address that is not shared infrastructure and each
// in-scope hostname, one search for each. It stores the IOCs that name the asset itself, and
// completes a job that has none with nothing.
type Procedure struct{}

// New returns the threatfox procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string         { return "threatfox" }
func (*Procedure) Contact() run.Contact { return run.ThirdParty }
func (*Procedure) Sources() []string    { return []string{ipsource.ThreatFoxHost} }

func (*Procedure) Configured(run.Env) (bool, string) { return true, "" }

func (*Procedure) Describe() run.Description {
	return run.Description{
		Does: "Indicators of compromise (botnet C2, payload delivery) ThreatFox lists for the in-scope addresses not on shared infrastructure and for the in-scope hostnames; names under 6 characters aren't checked",
		Key:  "abusech",
	}
}

// asset is what a job asks ThreatFox about: an address or a hostname.
type asset struct {
	typ  string // kinds.ThreatFoxAssetIP or kinds.ThreatFoxAssetHostname
	text string // the address's canonical text, or the hostname normalised
	addr netip.Addr
}

// Jobs yields a job for each address, then one for each hostname, in order. An address is one the
// abusive-network check applies to, less the non-public ones and those on shared infrastructure,
// which are not matched by address. A hostname is an in-scope current hostname record or input
// root, whether or not it resolves. Keys are "ip|<address>" and "host|<name>".
func (*Procedure) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	var jobs []run.Job
	for _, a := range findings.ThreatFoxAddrs(v.Scope(), v.Inventory(), v.Records(kinds.IP), v.HistoryOnly(), v.Public) {
		term := ipsource.ThreatFoxAddrTerm(a)
		jobs = append(jobs, run.Job{Key: "ip|" + term, Input: asset{typ: kinds.ThreatFoxAssetIP, text: term, addr: a.Unmap()}})
	}
	// The names come normalised, as their search terms are.
	for _, name := range findings.ThreatFoxHosts(v.Scope(), v.Records(kinds.Hostname), v.InScopeRoots()) {
		if utf8.RuneCountInString(name) >= ipsource.ThreatFoxMinTerm { // a shorter one is skipped without a word
			jobs = append(jobs, run.Job{Key: "host|" + name, Input: asset{typ: kinds.ThreatFoxAssetHostname, text: name}})
		}
	}
	return run.JobsOf(jobs, func(j run.Job) run.Job { return j })
}

// Run searches ThreatFox for the asset and records the IOCs that name it. A rejected key or a
// rate limit aborts the procedure (httpsrc.Get); any other failure, or an answer that is not a
// result, fails the job.
func (*Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	a := c.Input.(asset)
	body, err := httpsrc.Get(ctx, e, ipsource.ThreatFoxRequest(a.text))
	if err != nil {
		return nil, fmt.Errorf("ThreatFox search for %s: %w", a.text, err)
	}
	iocs, err := ipsource.ParseThreatFox(body)
	if errors.Is(err, ipsource.ErrKeyRejected) {
		return nil, fmt.Errorf("ThreatFox search for %s: %w: %w", a.text, err, run.ErrKeyRejected)
	}
	if err != nil {
		return nil, fmt.Errorf("ThreatFox search for %s: %w", a.text, err)
	}
	if a.typ == kinds.ThreatFoxAssetIP {
		iocs = ipsource.MatchThreatFoxAddr(iocs, a.addr)
	} else {
		iocs = ipsource.MatchThreatFoxHost(iocs, a.text)
	}
	obs := make([]run.Observation, 0, len(iocs))
	for _, i := range iocs {
		obs = append(obs, kinds.ThreatFoxIOC.Obs(kinds.ThreatFoxIOCAttrs{Asset: a.text, AssetType: a.typ, ID: i.ID, IOC: i.Value,
			IOCType: i.Type, ThreatType: i.ThreatType, Malware: i.Malware, Confidence: i.Confidence, IsCompromised: i.Compromised,
			FirstSeen: i.FirstSeen, LastSeen: i.LastSeen}))
	}
	return obs, nil
}
