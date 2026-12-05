package clitest

import (
	"context"
	"fmt"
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

// Finds pairs each job key with what the job finds: a []run.Observation, or nil when the job
// finds nothing. It panics on an unpaired key or a value of another type, so a slip in a
// fixture cannot quietly drop a job or its observations.
func Finds(keyAndObs ...any) map[string][]run.Observation {
	if len(keyAndObs)%2 != 0 {
		panic(fmt.Sprintf("Finds: %d arguments, want key and observations pairs", len(keyAndObs)))
	}
	m := map[string][]run.Observation{}
	for i := 0; i < len(keyAndObs); i += 2 {
		key, ok := keyAndObs[i].(string)
		if !ok {
			panic(fmt.Sprintf("Finds: key %d is %T, want string", i/2, keyAndObs[i]))
		}
		found, ok := keyAndObs[i+1].([]run.Observation)
		if !ok && keyAndObs[i+1] != nil {
			panic(fmt.Sprintf("Finds: %s's observations are %T, want []run.Observation or nil", key, keyAndObs[i+1]))
		}
		m[key] = found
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
