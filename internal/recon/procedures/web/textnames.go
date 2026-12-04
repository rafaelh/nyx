package web

import (
	"context"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// TextNames takes the hostnames below a root added later from the names the web procedures kept
// from their responses (text_names records). It reads stored records and sends nothing, so a root
// added after a page was read gets the names in it without the page being requested again. The
// names count against the same cap as when they were read: the web service's, or the
// origin-check answer's own.
type TextNames struct{}

// NewTextNames returns the text-names procedure.
func NewTextNames() *TextNames { return &TextNames{} }

func (*TextNames) Name() string         { return "text-names" }
func (*TextNames) Contact() run.Contact { return run.None }
func (*TextNames) Sources() []string    { return nil }

func (*TextNames) Describe() run.Description {
	return run.Description{Does: "Reads the hostnames below each root added later in the names the web procedures kept from their responses"}
}

func (*TextNames) Configured(run.Env) (bool, string) { return true, "" }

// RetiresUnlistedJobs: a job's names stop being current once the job that kept them is redone and
// keeps other names, or its root is no longer an input.
func (*TextNames) RetiresUnlistedJobs() {}

// laterInput is the Job.Input of text-names: the names below one root, in the order they were
// read, and the cap they count against.
type laterInput struct {
	names []string
	unit  textUnit
}

// Jobs yields one job for each text_names record and root that one of its names is now below,
// keyed by the record, the root and a digest of those names. A new root therefore adds jobs for
// it alone, and a record kept again with other names replaces its jobs. The scope is read here:
// Run only takes what a job carries.
func (*TextNames) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		sc, taken := v.Scope(), v.TextHostnames()
		for _, rec := range v.Records(kinds.TextNames) {
			if ctx.Err() != nil {
				return
			}
			a := kinds.TextNames.Attrs(rec)
			byRoot := map[string][]string{}
			for _, n := range a.Names {
				if r := sc.RootOf(n); r != "" && r != n {
					byRoot[r] = append(byRoot[r], n)
				}
			}
			unit := textUnit{name: a.Unit, per: perResponse}
			if a.Service {
				unit = serviceUnit(a.Unit, taken)
			}
			for _, root := range slices.Sorted(maps.Keys(byRoot)) {
				names := byRoot[root]
				sum := digest.Short([]byte(strings.Join(names, " ")), 4)
				if !yield(run.Job{Key: rec.Key + "|" + root + "|" + sum, Input: laterInput{names, unit}}, nil) {
					return
				}
			}
		}
	}
}

// Run takes its job's names within their cap, as the job that read them would have.
func (*TextNames) Run(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
	in := c.Input.(laterInput)
	var names textNames
	for _, n := range in.names {
		names.add(n)
	}
	return commitText(ctx, &names, in.unit), nil
}
