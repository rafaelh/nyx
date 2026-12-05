package run

import (
	"cmp"
	"slices"

	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// publisher owns the output lifecycle for one run: the starting baseline, the changes from it at
// the last render, the writer and the last successfully published snapshot. Runner decides when
// to flush, derive and build a snapshot; publisher compares, writes the files and saves the rows
// shown, in that order.
//
// The starting baseline is fixed for the run, so every render reports changes since the run
// began. The saved baseline is what the next run reads; publish replaces it after each render.
type publisher struct {
	st      *store.Store
	out     *output.Writer // skips unchanged files
	files   []output.File
	passive bool
	target  map[string]bool // the procedures that make contact with the target

	base    *baseline       // starting baseline; nil for a first run
	changes []output.Change // changes from the starting baseline at the last render

	// sig identifies the inputs of snap, the last snapshot both written and saved.
	sig  string
	snap output.Snapshot
}

func newPublisher(cfg Config) *publisher {
	return &publisher{
		st: cfg.Engagement.Store(), out: output.NewWriter(cfg.Engagement.Dir(), !cfg.NoFsync),
		files: cfg.Files, passive: cfg.Passive, target: targetProcedures(cfg.Procedures),
	}
}

// start sets the baseline this run compares against. A nil baseline marks a first run.
func (p *publisher) start(base *baseline) { p.base = base }

// firstRun reports whether there was no earlier output to compare with.
func (p *publisher) firstRun() bool { return p.base == nil }

// cached returns the last published snapshot if it was made from the inputs identified by sig.
// Check it before building a snapshot so an unchanged pass skips that work.
func (p *publisher) cached(sig string) (output.Snapshot, bool) {
	if sig == "" || sig != p.sig {
		return output.Snapshot{}, false
	}
	return p.snap, true
}

// publish adds the changes since the starting baseline to snap, writes the files and then saves
// the rows shown as the next run's baseline. Writing first means a crash can repeat a change
// report but cannot lose one. It caches snap under sig only after both steps succeed, so a retry
// with the same inputs publishes again.
func (p *publisher) publish(sig string, snap output.Snapshot) (output.Snapshot, error) {
	entries := entriesOf(snap)
	var carried []store.ShownRow
	snap.Changes, carried = p.base.compare(entries, p.passive, p.target)
	p.changes = snap.Changes
	if err := p.out.Render(p.files, snap); err != nil {
		return output.Snapshot{}, err
	}
	if err := p.saveShown(entries, carried); err != nil {
		return output.Snapshot{}, err
	}
	p.sig, p.snap = sig, snap
	return snap, nil
}

// saveShown saves the rendered rows and any rows carried through a passive run. Unchanged
// baselines need no write (the store skips one).
func (p *publisher) saveShown(entries []entry, carried []store.ShownRow) error {
	rows := shownRows(entries)
	if len(carried) > 0 {
		rows = append(rows, carried...)
		slices.SortFunc(rows, func(a, b store.ShownRow) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key)) })
	}
	return p.st.SaveShown(rows)
}

func targetProcedures(procedures []Procedure) map[string]bool {
	m := map[string]bool{}
	for _, s := range procedures {
		if s.Contact() == Target {
			m[s.Name()] = true
		}
	}
	return m
}
