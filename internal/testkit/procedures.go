package testkit

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// Blocking combines context-blocked and immediately successful jobs without returning job
// errors.
func Blocking(name string, quick, blocked int) *Procedure {
	return &Procedure{ProcedureName: name, Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job {
			return append(Keys("q", quick), Keys("b", blocked)...)
		},
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if strings.HasPrefix(c.Key, "q") {
				return nil, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
}

func ResolutionObs(name, typ, value string) run.Observation {
	return kinds.Resolution.Obs(kinds.ResolutionAttrs{Name: name, Type: typ, Value: value})
}

func Noop() *Procedure {
	return &Procedure{ProcedureName: "noop", Kind: run.ThirdParty}
}

// Obs builds an observation whose attributes are the name/value pairs in kv. It panics on an odd
// count, so a value left without its name is not silently dropped.
func Obs(kind, key string, kv ...any) run.Observation {
	if len(kv)%2 != 0 {
		panic(fmt.Sprintf("testkit.Obs: %d attribute arguments, want name/value pairs", len(kv)))
	}
	a := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i].(string)] = kv[i+1]
	}
	return run.Observation{Kind: kind, Key: key, Attrs: a}
}

// AckProcedure has two fixed jobs plus one per root, so adding a root creates new work.
func AckProcedure() *Procedure {
	return &Procedure{ProcedureName: "probe", Kind: run.Target, JobsFn: func(v run.View) []run.Job {
		cs := Keys("p", 2)
		for _, r := range v.Inputs().Roots {
			cs = append(cs, run.Job{Key: "r:" + r})
		}
		return cs
	}}
}

// Finder is a procedure that records the observations once.
func Finder(name string, observations ...run.Observation) *Procedure {
	return &Procedure{ProcedureName: name, Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return Keys("c", 1) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return observations, nil
		}}
}

// FailingJob is a procedure with three jobs, the second of which fails.
func FailingJob(msg string) *Procedure {
	return &Procedure{ProcedureName: "mixed", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return Keys("m", 3) },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "m001" {
				return nil, errors.New(msg)
			}
			return []run.Observation{Obs("hostname", c.Key+".a.com")}, nil
		}}
}

// Erring is a procedure whose jobs fail with err (n jobs, keys f000...).
func Erring(name string, n int, err error) *Procedure {
	return &Procedure{ProcedureName: name, Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return Keys("f", n) },
		RunFn:  func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) { return nil, err }}
}
