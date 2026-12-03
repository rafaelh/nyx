package clitest

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Src provides editable observations per job under a real source name.
type Src struct {
	*testkit.Procedure
	Finds map[string][]run.Observation
}

func NewSrc(name string, finds map[string][]run.Observation) *Src {
	s := &Src{Finds: finds}
	s.Procedure = &testkit.Procedure{ProcedureName: name, Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job {
			var out []run.Job
			for _, k := range slices.Sorted(maps.Keys(s.Finds)) {
				out = append(out, run.Job{Key: k})
			}
			return out
		},
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			return s.Finds[c.Key], nil
		}}
	return s
}

// RealFamilies are the families the real procedures name for their sources.
var RealFamilies = run.CandidateFamilies(cli.DefaultDeps().Procedures)

// CandidateSources gives fake procedures the same evidence families as their real counterparts.
func (*Src) CandidateSources() map[string]string {
	m := map[string]string{}
	for _, s := range RealFamilies.Sources() {
		m[s] = RealFamilies.Of(s)
	}
	return m
}

func Finds(keyAndObs ...any) map[string][]run.Observation {
	m := map[string][]run.Observation{}
	for i := 0; i+1 < len(keyAndObs); i += 2 {
		found, _ := keyAndObs[i+1].([]run.Observation) // nil: the job finds nothing
		m[keyAndObs[i].(string)] = found
	}
	return m
}

func List(o ...run.Observation) []run.Observation { return o }

func WantRow(t *testing.T, r map[string]string, sources, count, confidence string) {
	t.Helper()
	if r["sources"] != sources || r["evidence_count"] != count || r["confidence"] != confidence {
		t.Errorf("%s: sources=%q evidence_count=%q confidence=%q, want %q %q %q", r["value"], r["sources"], r["evidence_count"], r["confidence"], sources, count, confidence)
	}
}

// DefaultProcedureList is the production procedure registry.
func DefaultProcedureList() []run.Procedure { return cli.DefaultDeps().Procedures }
