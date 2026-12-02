// Package nsreverse discovers candidate domains sharing self-hosted DNS/mail infrastructure
// with the organisation.
package nsreverse

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/analysis/candidates"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// maxPages bounds per-server credits; results beyond it already exceed useful shared-hosting
// limits.
const maxPages = 100

// The roles of a server: the SecurityTrails filter field and the job key's first part. A role's
// candidates get the evidence source "shared-<role>".
const (
	roleNS = "ns"
	roleMX = "mx"
)

// Procedure searches SecurityTrails for domains sharing self-hosted name servers or MX hosts with
// in-scope roots. Managed providers and shared/unknown-owner addresses provide no ownership
// signal. Results are candidate roots with shared-ns/shared-mx evidence; they are never
// contacted (while a netblock is in scope, in-netblock looks them up through public resolvers).
//
// Servers exceeding nsreverse.max_domains are discarded as shared hosting. The first-page total
// avoids extra requests. The cap is in job keys; scope and later self-hosting changes do not
// repeat completed jobs without --redo nsreverse.
type Procedure struct{}

// New returns the nsreverse procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string         { return "nsreverse" }
func (*Procedure) Contact() run.Contact { return run.ThirdParty }
func (*Procedure) Sources() []string    { return []string{"api.securitytrails.com"} }

func (*Procedure) Describe() run.Description {
	return run.Description{Does: "Domains hosted on the name servers and mail hosts the organisation runs itself (SecurityTrails)", Key: "securitytrails"}
}

// Configured: only the key Describe names gates it.
func (*Procedure) Configured(run.Env) (bool, string) { return true, "" }

// server is the Job.Input.
type server struct {
	role, host string
	max        int
}

// Jobs emits sorted NS/MX server jobs only for self-hosted servers of in-scope roots. Keys
// include host, mechanism and max-domain cap.
func (*Procedure) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	limit := v.Settings().NSReverse.MaxDomains
	sc := v.Scope()
	var servers []server
	seen := map[string]bool{}
	add := func(role, host string) {
		// The host comes from the target's DNS: a name that is not a valid hostname (a "|"
		// would split the job key in Evidence) is never searched.
		host, err := input.ParseHostname(host, false)
		if k := role + "|" + host; err == nil && !seen[k] && v.Inventory().SelfHosted(host, sc) {
			seen[k] = true
			servers = append(servers, server{role, host, limit})
		}
	}
	for _, rec := range v.Records(kinds.Resolution) {
		// A subdomain's name servers are never searched: only an input root's are.
		if a := kinds.Resolution.Attrs(rec); a.Type == "NS" && sc.HostInScope(a.Name) && sc.RootOf(a.Name) == a.Name {
			add(roleNS, a.Value)
		}
	}
	for _, rec := range v.Records(kinds.EmailPosture) {
		if !sc.HostInScope(rec.Key) {
			continue
		}
		for h := range strings.SplitSeq(kinds.EmailPosture.Attrs(rec).MX, ";") {
			add(roleMX, h)
		}
	}
	slices.SortFunc(servers, func(a, b server) int { return strings.Compare(a.key(), b.key()) })
	return run.JobsOf(servers, func(s server) run.Job { return run.Job{Key: s.key(), Input: s} })
}

func (s server) key() string { return fmt.Sprintf("%s|%s|max=%d", s.role, s.host, s.max) }

// CandidateSources: a self-hosted name server or mail host shared with another
// domain is shared infrastructure.
func (*Procedure) CandidateSources() map[string]string {
	return map[string]string{"shared-ns": candidates.SharedInfra, "shared-mx": candidates.SharedInfra}
}

// Evidence uses server identity under shared-ns/shared-mx without the cap, avoiding duplicate
// support after limit changes.
func (*Procedure) Evidence(jobKey string) (source, item string) {
	role, rest, _ := strings.Cut(jobKey, "|")
	host, _, _ := strings.Cut(rest, "|")
	return "shared-" + role, host
}

// Run completes empty for unknown or domainless servers. Keyed refusals/rate limits abort
// through httpsrc.Get.
func (*Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	s := c.Input.(server)
	var obs []run.Observation
	roots := map[string]bool{}
	seen := 0 // domains listed so far
	err := httpsrc.SecurityTrailsDomains(ctx, e, s.role, s.host, maxPages, "nsreverse "+s.host, func(total int, names []string) bool {
		// Check first-page totals before recording anything, then count actual domains
		// too. This enforces the cap even when reported totals are missing or too
		// small.
		seen += len(names)
		if n := max(total, seen); n > s.max {
			run.Warnf(ctx, "nsreverse %s: at least %d domains, more than nsreverse.max_domains (%d): treated as shared hosting, nothing recorded",
				s.host, n, s.max)
			obs = nil
			return true
		}
		for _, n := range names {
			if root, ok := dnsname.ETLDPlusOne(input.CleanName(n)); ok && !roots[root] {
				roots[root] = true
				obs = append(obs, kinds.Root.Obs(root))
			}
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("nsreverse %s: %w", s.host, err)
	}
	return obs, nil
}
