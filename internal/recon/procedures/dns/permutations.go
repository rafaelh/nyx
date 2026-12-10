package dns

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// wellKnownLabels adds common mail, voice and device-management names to root jobs even
// without wordlist entries. Seed permutations do not query them separately.
var wellKnownLabels = []string{"autodiscover", "lyncdiscover", "enterpriseenrollment", "enterpriseregistration", "mta-sts"}

// wellKnownToken identifies wellKnownLabels in the root key, so a changed list
// repeats the root jobs.
var wellKnownToken = config.ListHash(wellKnownLabels)

// Permutations generates names from roots and other procedures' discoveries, emitting names that
// exist for resolve to query. inventory.Seeds prevents feedback from its own output.
type Permutations struct{ base }

// NewPermutations returns the permutations procedure.
func NewPermutations() *Permutations { return &Permutations{base{"permutations"}} }

func (*Permutations) Describe() run.Description {
	return run.Description{Does: "Variations of found labels and the wordlist that exist in DNS", Unit: "names"}
}

// Configured is false when permutations are turned off.
func (*Permutations) Configured(e run.Env) (bool, string) {
	if !e.Settings.Permutations.Enabled {
		return false, "disabled"
	}
	return true, ""
}

// Budget is the most names the procedure generates in one run.
func (*Permutations) Budget(s config.Settings) int { return s.Permutations.MaxNames }

// Jobs lists root jobs before seed jobs so the budget reaches each root first. Cost
// equals queried names. Keys include the wordlist hash; seed keys also include the cap, and
// root keys version the well-known labels. Changing these inputs reruns only affected jobs.
// Known wildcard zones and generated names directly beneath them are omitted because arbitrary
// names already resolve there. A seed waits until resolve has asked it, and a root or seed whose
// zone's wildcard check is still pending waits for that.
func (p *Permutations) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		s := v.Settings()
		wl := wordlistOf(ctx, s)
		hash, words, valid := wl.hash, wl.lower, wl.valid
		zones := wildcardZones(v)
		for _, root := range slices.Sorted(slices.Values(v.Inputs().Roots)) {
			if z := dnsname.Normalise(root); v.WildcardZone(z) || wildcardPending(v, zones, z) {
				continue
			}
			c := run.Job{Key: fmt.Sprintf("root|%s|wl=%s|wk=%s", root, hash, wellKnownToken)}
			if !v.Done(c.Key) { // the runner skips a done job before reading its names
				names := rootNames(root, valid)
				c.Input, c.Cost = permInput{names, s.Concurrency}, len(names)
			}
			if !yield(c, nil) {
				return
			}
		}
		// Seeds are never directly under a wildcard zone: Inventory.Seeds leaves them out. A seed
		// waits until resolve has asked it: only a resolved name puts its zone among those the
		// wildcard procedure checks, so before then nothing shows whether the zone answers every
		// name.
		resolve, wild := NewResolve().Name(), wildcardsOf(v)
		for _, seed := range v.Inventory().Seeds(v.Scope(), p.Name()) {
			if !v.DoneBy(resolve, seed) && !parentDone(v, wild, seed) {
				continue
			}
			if _, zone, _ := strings.Cut(seed, "."); wildcardPending(v, zones, zone) {
				continue
			}
			c := run.Job{Key: fmt.Sprintf("seed|%s|wl=%s|max=%d", seed, hash, s.Permutations.MaxPerSeed)}
			if !v.Done(c.Key) {
				names := slices.DeleteFunc(seedNames(seed, words, s.Permutations.MaxPerSeed), func(n string) bool {
					_, parent, _ := strings.Cut(n, ".")
					return v.WildcardZone(parent)
				})
				c.Input, c.Cost = permInput{names, s.Concurrency}, len(names)
			}
			if !yield(c, nil) {
				return
			}
		}
	}
}

// wordlist is the run's wordlist, prepared once per run as the settings do not change within one:
// its hash, its words in lower case, and the labels a root job tries (rootWords), as a list and as
// a set. Treat it as read-only.
type wordlist struct {
	hash     string
	lower    []string
	valid    []string
	validSet map[string]bool
}

type wordlistKey struct{}

func wordlistOf(ctx context.Context, s config.Settings) *wordlist {
	return run.PerRun(ctx, wordlistKey{}, func() *wordlist {
		words := s.Words()
		wl := &wordlist{hash: config.ListHash(words), lower: make([]string, len(words))}
		for i, w := range words {
			wl.lower[i] = strings.ToLower(w)
		}
		wl.valid = rootWords(wl.lower)
		wl.validSet = make(map[string]bool, len(wl.valid))
		for _, w := range wl.valid {
			wl.validSet[w] = true
		}
		return wl
	})
}

// rootWords are the labels a root job tries directly under each root: the valid words of the
// lower-cased wordlist (a word that is not a valid label gives no name) and the well-known labels,
// each once, so a word listed twice or in two cases is neither asked nor charged twice.
func rootWords(words []string) []string {
	var valid []string
	seen := map[string]bool{}
	for _, w := range slices.Concat(words, wellKnownLabels) {
		if !seen[w] && dnsname.ValidLabel(w) {
			seen[w] = true
			valid = append(valid, w)
		}
	}
	return valid
}

// permInput is a job's generated names and how many of them are looked up at once.
type permInput struct {
	names   []string
	workers int
}

// Run queries A once per generated name, up to the concurrency setting at once: a root job is
// thousands of lookups, and one at a time each would wait out a round trip under the DNS rate.
// A name exists by guessExists's rule, and each name asked counts towards the procedure's progress.
// A timeout stops the remaining lookups and
// fails the whole job for retry next run. Names are recorded in generated order.
func (p *Permutations) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(permInput)
	exists := make([]bool, len(in.names))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(in.workers, 1))
	for i, n := range in.names {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() (err error) {
			defer run.RecoverInto(&err)
			res, err := lookup(gctx, e, n, egress.TypeA)
			if err != nil {
				return err
			}
			exists[i] = guessExists(res)
			run.Progress(gctx, 1)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil { // cancelled before every name was sent
		return nil, err
	}
	var obs []run.Observation
	for i, n := range in.names {
		if exists[i] {
			obs = append(obs, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
		}
	}
	return obs, nil
}

// rootNames are the names a root job queries: each word directly under the root.
func rootNames(root string, words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w + "." + root
	}
	return out
}

// seedNames is shared by cost calculation and execution so the budget matches the exact query
// count.
func seedNames(seed string, words []string, max int) []string {
	label, parent, _ := strings.Cut(seed, ".")
	var out []string
	for _, v := range dnsname.Permute(label, words, max) {
		out = append(out, v+"."+parent)
	}
	return out
}
