// Package eolcves asks the NVD which CVEs affect the product versions that the end-of-life
// findings name, and stores them for those findings to list.
package eolcves

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// Procedure searches the NVD once for each CPE name of a product version an end-of-life finding
// names. It stores a record for each CVE the NVD lists, and completes a job that has none with
// nothing. Requests are paced to the NVD's published limits, which keys.nvd raises.
type Procedure struct{}

// New returns the eol-cves procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string         { return "eol-cves" }
func (*Procedure) Contact() run.Contact { return run.ThirdParty }
func (*Procedure) Sources() []string    { return []string{cve.Host} }

func (*Procedure) Configured(run.Env) (bool, string) { return true, "" }

func (*Procedure) Describe() run.Description {
	return run.Description{
		Does:        "CVEs the NVD lists for each product version that is past, or close to, the end of security support",
		Key:         "nvd",
		KeyOptional: true,
	}
}

// search is what a job asks the NVD: a CPE name, and whether keys.nvd is set.
type search struct {
	cpe   string
	keyed bool
}

// Jobs yields a job for each CPE name of the end-of-life findings' product versions, as the
// findings derive them now, keyed by the CPE name.
func (*Procedure) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	key, _ := v.Settings().Key("nvd")
	in := findings.Input{Scope: v.Scope(), Inv: v.Inventory(), Vis: v.Visibility(), Settings: v.Settings(), Today: v.Today(),
		Records: v.Records}
	var jobs []run.Job
	for _, c := range findings.EOLCPEs(in) {
		jobs = append(jobs, run.Job{Key: c, Input: search{cpe: c, keyed: !key.Blank()}})
	}
	return run.JobsOf(jobs, func(j run.Job) run.Job { return j })
}

// clientKey keys the run's NVD client, which paces every job's requests in one window.
type clientKey struct{}

// Run asks the NVD for the CVEs that affect the job's CPE name. A refused key or a rate limit
// that outlasts the client's retries aborts the procedure; any other failure fails the job.
func (*Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	s := c.Input.(search)
	client := run.PerRun(ctx, clientKey{}, func() *cve.Client {
		return cve.NewClient(cve.Config{HTTP: e.ThirdParty, Keyed: s.keyed})
	})
	ids, err := client.Affecting(ctx, s.cpe)
	if f := (*cve.Failure)(nil); errors.As(err, &f) {
		if f.Err.Code == clierr.AuthFailed {
			return nil, fmt.Errorf("NVD search for %s: %s: %w", s.cpe, f.Err.Message, run.ErrKeyRejected)
		}
		if f.Err.Code == clierr.RateLimited {
			return nil, fmt.Errorf("NVD search for %s: %s: %w", s.cpe, f.Err.Message, run.ErrAbortProcedure)
		}
		return nil, fmt.Errorf("NVD search for %s: %s", s.cpe, f.Err.Message)
	}
	if err != nil {
		return nil, fmt.Errorf("NVD search for %s: %w", s.cpe, err)
	}
	obs := make([]run.Observation, 0, len(ids))
	for _, id := range ids {
		obs = append(obs, kinds.SoftwareCVE.Obs(kinds.SoftwareCVEAttrs{CPE: s.cpe, CVE: id}))
	}
	return obs, nil
}
