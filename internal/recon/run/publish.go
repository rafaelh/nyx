package run

import (
	"cmp"
	"slices"
	"time"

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
	run     store.LoggedRun // the run in the store's change log
	clock   func() time.Time

	// formatSaved is whether this run has recorded that its baseline holds certificates.
	formatSaved bool

	// sig identifies the inputs of snap, the last snapshot both written and saved.
	sig  string
	snap output.Snapshot
}

func newPublisher(cfg Config) *publisher {
	return &publisher{
		st: cfg.Engagement.Store(), out: output.NewWriter(cfg.Engagement.Dir(), !cfg.NoFsync),
		files: cfg.Files, passive: cfg.Passive, target: targetProcedures(cfg.Procedures), clock: cfg.Clock,
	}
}

// start sets the baseline this run compares against and the run in the change log. A nil
// baseline marks a first run.
func (p *publisher) start(base *baseline, run store.LoggedRun) { p.base, p.run = base, run }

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

// publish adds the changes since the starting baseline to snap, writes the files and the run file
// that names this run, then saves the rows shown as the next run's baseline and records that this
// run wrote the files. Writing first means a crash can repeat a change report but cannot lose
// one. It caches snap under sig only after every step succeeds, so a retry with the same inputs
// publishes again.
func (p *publisher) publish(sig string, snap output.Snapshot) (output.Snapshot, error) {
	entries := entriesOf(snap)
	var carried []store.ShownRow
	snap.Changes, carried = p.base.compare(entries, p.passive, p.target)
	p.changes = snap.Changes
	if err := p.out.Render(p.files, snap); err != nil {
		return output.Snapshot{}, err
	}
	var stamp *store.OutputStamp // nil when no run is logged
	if p.run.ID != 0 {
		stamp = &store.OutputStamp{Run: p.run.ID, Started: p.run.Started, Written: p.clock().UTC().Format(time.RFC3339)}
		if err := p.out.Stamp(stamp.Run, stamp.Started, stamp.Written); err != nil {
			return output.Snapshot{}, err
		}
	}
	if err := p.saveShown(entries, carried, snap.Changes); err != nil {
		return output.Snapshot{}, err
	}
	if stamp != nil {
		if err := p.st.StampOutput(*stamp); err != nil {
			return output.Snapshot{}, err
		}
	}
	p.sig, p.snap = sig, snap
	return snap, nil
}

// saveShown saves the rendered rows and any rows carried through a passive run, and logs the
// run's changes with them. Unchanged baselines and logs need no write (the store skips one).
func (p *publisher) saveShown(entries []entry, carried []store.ShownRow, changes []output.Change) error {
	rows := shownRows(entries)
	if len(carried) > 0 {
		rows = append(rows, carried...)
		sortRows(rows)
	}
	log := store.RunLog{Run: p.run.ID}
	for _, c := range changes {
		log.Changes = append(log.Changes, store.LoggedChange{Change: c.Change, Kind: c.Kind, Key: c.Key, Scope: c.Scope, Severity: c.Severity})
	}
	slices.SortFunc(log.Changes, func(a, b store.LoggedChange) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key)) })
	if err := p.st.SaveShownLogging(rows, log); err != nil {
		return err
	}
	if p.formatSaved {
		return nil
	}
	// Recorded after the baseline: should this write fail, the next run seeds certificates that
	// the baseline already holds, which changes nothing.
	if err := p.st.SetMeta(shownFormat, certificatesFormat); err != nil {
		return err
	}
	p.formatSaved = true
	return nil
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
