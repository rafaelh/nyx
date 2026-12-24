package risk

import (
	"context"
	"fmt"
	"iter"
	"strings"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// CORS asks each web service's root page twice, once with the Origin of a made-up site and once
// with Origin: null, and records a service that repeats the origin in
// Access-Control-Allow-Origin while allowing credentials: any website can then read that
// service's responses as a signed-in visitor. It asks the services the sensitive-path check asks,
// and follows no redirect.
type CORS struct{}

// NewCORS returns the cors procedure.
func NewCORS() *CORS { return &CORS{} }

func (*CORS) Name() string                      { return "cors" }
func (*CORS) Contact() run.Contact              { return run.Target }
func (*CORS) Sources() []string                 { return nil }
func (*CORS) Configured(run.Env) (bool, string) { return true, "" }

func (*CORS) Describe() run.Description {
	return run.Description{Does: "Two requests for each web service's root page with a made-up Origin header, to find CORS that lets any website read a signed-in user's responses"}
}

// RetiresUnlistedJobs ends the evidence of a service that is no longer asked, and of an older
// set of origins.
func (*CORS) RetiresUnlistedJobs() {}

// corsOrigins are the Origin values sent, in the order a finding names them.
var corsOrigins = []string{egress.CORSOriginSite, egress.CORSOriginNull}

// corsOriginsDigest identifies the origins sent, so a job is asked again when they change.
var corsOriginsDigest = digest.Short([]byte(strings.Join(corsOrigins, "\n")), 4)

// Jobs is one job per asked service.
func (*CORS) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return run.JobsOf(askedServices(v), func(ws run.WebService) run.Job {
		return run.Job{Key: ws.Key + "|" + corsOriginsDigest, Input: ws}
	})
}

// Run sends the two requests and stores cors_check only when the service accepted an origin. A
// service that answered both without accepting one completes with nothing, and so does a policy
// refusal. A request that gets no answer fails the job, whatever the reason, so that one slow
// answer leaves an earlier record standing and the next run asks again. A bot challenge keeps
// any earlier record: see run.Challenged.
func (*CORS) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	ws := c.Input.(run.WebService)
	if p := run.ChallengeAt(ctx, ws.Key); p != "" {
		return nil, &run.Challenged{Provider: p}
	}
	var accepted []kinds.CORSAccepted
	for _, origin := range corsOrigins {
		res, err := e.HTTP.Get(ctx, egress.RootWithOrigin(ws.Svc, origin))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Key, err)
		}
		switch r := res.(type) {
		case egress.NoService:
			if r.Reason == egress.NoServiceTimeout {
				return nil, fmt.Errorf("%s: %w", c.Key, egress.ErrHTTPTimeout)
			}
			return nil, fmt.Errorf("%s: no HTTP answer (%s)", c.Key, r.Reason)
		case egress.Response:
			if p := challenge.Detect(r.Header, r.Body); p != "" {
				run.NoteChallenge(ctx, ws.Key, p)
				return nil, &run.Challenged{Provider: p}
			}
			if originAccepted(r, origin) {
				accepted = append(accepted, kinds.CORSAccepted{
					Origin: origin, Status: r.Status,
					AllowOrigin:      r.HeaderValue("Access-Control-Allow-Origin"),
					AllowCredentials: r.HeaderValue("Access-Control-Allow-Credentials"),
				})
			}
		default: // refused by the contact policy
			return nil, nil
		}
	}
	if len(accepted) == 0 {
		return nil, nil
	}
	return []run.Observation{kinds.CORSCheck.Obs(ws.Key, kinds.CORSCheckAttrs{Host: ws.Svc.Host, Accepted: accepted})}, nil
}

// originAccepted reports whether a response lets the origin sent read it with credentials: it
// has exactly one Access-Control-Allow-Origin value, equal to that origin, and exactly one
// Access-Control-Allow-Credentials value, equal to "true". Any origin (*) is not accepted, as a
// browser sends no credentials with it.
func originAccepted(r egress.Response, origin string) bool {
	allow, credentials := r.Header["Access-Control-Allow-Origin"], r.Header["Access-Control-Allow-Credentials"]
	return len(allow) == 1 && allow[0] == origin && len(credentials) == 1 && credentials[0] == "true"
}
