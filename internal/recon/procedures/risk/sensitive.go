package risk

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"strconv"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/knowledge/debugpage"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// SensitivePaths checks configured paths on live non-SaaS services, once for a host whose HTTP
// service only redirects to its HTTPS one. An entry with a when condition is asked only of the
// services whose probe showed its product. It stores matching exposure evidence without response
// bodies.
type SensitivePaths struct{}

// NewSensitivePaths returns the sensitive-paths procedure.
func NewSensitivePaths() *SensitivePaths { return &SensitivePaths{} }

func (*SensitivePaths) Name() string                      { return "sensitive-paths" }
func (*SensitivePaths) Contact() run.Contact              { return run.Target }
func (*SensitivePaths) Sources() []string                 { return nil }
func (*SensitivePaths) Configured(run.Env) (bool, string) { return true, "" }

func (*SensitivePaths) Describe() run.Description {
	return run.Description{Does: "Requests for the sensitive-path list on each web service, product-specific paths only where the probe identified the product"}
}

// RetiresUnlistedJobs replaces evidence from edited path entries.
func (*SensitivePaths) RetiresUnlistedJobs() {}

type pathInput struct {
	service string // the web_service key
	svc     egress.Service
	facts   config.ServiceFacts // what the probe read, for entries with a when condition
	index   int
	entry   config.SensitivePath
}

// Budget is the most requests the procedure sends in one run.
func (*SensitivePaths) Budget(s config.Settings) int { return s.SensitivePathMaxRequests }

// Jobs visits paths by severity then list order, cycling services for each path. This
// prioritises high-risk coverage and spreads requests across hosts. Keys hash response
// matchers; egress indexes the original list position. A service gets a product-specific entry
// only while its probe record shows the product, so one that stops showing it loses the job.
func (*SensitivePaths) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		var svcs []pathInput
		facts := serviceFacts(v)
		for _, ws := range askedServices(v) {
			svcs = append(svcs, pathInput{service: ws.Key, svc: ws.Svc, facts: facts[ws.Key]})
		}
		entries := v.Settings().SensitivePathList()
		order := make([]int, len(entries))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int { return entries[a].SeverityRank() - entries[b].SeverityRank() })
		for _, i := range order {
			entry := entries[i]
			hash := entry.Hash()
			for _, in := range svcs {
				if !entry.When.Applies(in.facts) {
					continue
				}
				in.index, in.entry = i, entry
				key := fmt.Sprintf("%s|%s|%s", in.service, entry.Path, hash)
				if !yield(run.Job{Key: key, Input: in}, nil) {
					return
				}
			}
		}
	}
}

// askedServices are the web services the sensitive-path and CORS checks ask: the live ones that
// are not SaaS-served, leaving out an HTTP service that only redirects to its HTTPS one.
func askedServices(v run.View) []run.WebService {
	all := v.WebServices()
	upgraded := upgradedServices(v, all)
	var out []run.WebService
	for _, ws := range all {
		if !v.SaaSServed(ws.Svc.Host) && !upgraded[ws.Key] {
			out = append(out, ws)
		}
	}
	return out
}

// serviceFacts is what each web service's probe read, by service key.
func serviceFacts(v run.View) map[string]config.ServiceFacts {
	out := map[string]config.ServiceFacts{}
	for _, rec := range v.Records(kinds.WebService) {
		a := kinds.WebService.Attrs(rec)
		out[rec.Key] = config.ServiceFacts{Server: a.Server, Title: a.Title, Technologies: technology.Parse(a.Technologies)}
	}
	return out
}

// upgradedServices are the HTTP services whose own answer redirects to an HTTPS service of the
// same host that is itself listed: the paths are asked of that service, so asking this one too
// would send every request twice.
func upgradedServices(v run.View, all []run.WebService) map[string]bool {
	listed := map[string]bool{}
	for _, ws := range all {
		listed[ws.Key] = true
	}
	out := map[string]bool{}
	for _, rec := range v.Records(kinds.WebService) {
		svc, ok := egress.ParseService(rec.Key)
		if !ok || svc.Scheme != "http" || !listed[rec.Key] {
			continue
		}
		to, ok := egress.ParseService(kinds.WebService.Attrs(rec).Redirect)
		if ok && to.Scheme == "https" && to.Host == svc.Host && listed[weburl.Origin(to.Scheme, to.Host, to.Port)] {
			out[rec.Key] = true
		}
	}
	return out
}

// Run stores sensitive_hit only for the expected status and matcher. Nonmatches, missing
// services and policy refusals complete without evidence. A bot challenge keeps any earlier hit:
// see run.Challenged. Once the service has answered this run with one, the path is not requested.
func (*SensitivePaths) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(pathInput)
	if p := run.ChallengeAt(ctx, in.service); p != "" {
		return nil, &run.Challenged{Provider: p}
	}
	res, err := e.HTTP.Get(ctx, egress.SensitivePath(in.svc, in.index))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.Key, err)
	}
	r, ok := res.(egress.Response)
	if !ok {
		return nil, nil
	}
	if p := challenge.Detect(r.Header, r.Body); p != "" {
		run.NoteChallenge(ctx, in.service, p)
		return nil, &run.Challenged{Provider: p}
	}
	var obs []run.Observation
	// Any answer can be a debug page, whether or not it matches the path's signature.
	if o, ok := kinds.DebugPageObs(r.URL(), r.Status, debugpage.Detect(r.Header, r.Body)); ok {
		obs = append(obs, o)
	}
	sig, ok := in.entry.Match(r.Status, r.Body)
	if !ok {
		return obs, nil
	}
	hash := in.entry.Hash()
	return append(obs, kinds.SensitiveHit.Obs(in.service+"|"+in.entry.Path+"|"+hash, kinds.SensitiveHitAttrs{
		Service: in.service, Host: in.svc.Host, URL: in.service + in.entry.Path, Path: in.entry.Path,
		Status: r.Status, Size: bodySize(r), Signature: sig, Hash: hash,
	})), nil
}

// bodySize prefers Content-Length for capped bodies when valid, otherwise reports the read
// length with "+" for unknown totals.
func bodySize(r egress.Response) kinds.Size {
	if !r.Truncated {
		return kinds.SizeOf(int64(len(r.Body)))
	}
	if n, err := strconv.ParseInt(r.HeaderValue("Content-Length"), 10, 64); err == nil && n >= int64(len(r.Body)) {
		return kinds.SizeOf(n)
	}
	return kinds.Size(fmt.Sprintf("%d+", len(r.Body)))
}
