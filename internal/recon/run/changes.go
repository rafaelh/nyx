package run

import (
	"cmp"
	"slices"

	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// Changes compare the output at the start of a run with the output now. Each entry represents
// one output row, even if several records contribute to it. Entries can be absent, stored but
// hidden, or shown. Transitions into or out of shown become new, returned or gone changes. The
// saved starting state is the baseline.

// entry represents an output row and whether it is currently visible.
type entry struct {
	label, key, scope, severity string
	producers                   []string // sorted producers of the visible records
	shown                       bool
	first, last                 string // earliest first_seen and latest last_seen across contributing records
	// retired and others tell whether the entry is made only of records of a superseded kind that
	// are no longer current: retired is set by such a record, others by any other.
	retired, others bool
}

// silent reports whether the entry is made only of records of a superseded kind that are no longer
// current. It leaves without a gone change and stays out of the baseline.
func (e *entry) silent() bool { return e.retired && !e.others }

type entryKey struct{ label, key string }

// entriesOf groups records into output rows: a current record is shown when the files list it
// (output.Snapshot.Listed). Candidates and exclusions are counted once per value; evidence and
// internal records are omitted. Results are sorted by label and key.
func entriesOf(snap output.Snapshot) []entry {
	vis := snap.Vis
	byKey := map[entryKey]*entry{}
	for _, k := range kinds.All() {
		recs := snap.Records[k.Name]
		if len(recs) == 0 || !k.Entity() && k.Change == "" {
			continue
		}
		named, _ := kinds.Lookup(k.Name)
		listed := snap.Listed(named)
		for _, r := range recs {
			label, place := vis.ChangeLabel(named, r)
			if label == "" {
				continue
			}
			shown := r.Current && listed(r)
			// All records grouped under this label and key have the same scope.
			e := byKey[entryKey{label, r.Key}]
			if e == nil {
				e = &entry{label: label, key: r.Key, scope: place}
				byKey[entryKey{label, r.Key}] = e
			}
			if k.SupersededBy != "" && !r.Current {
				e.retired = true
			} else {
				e.others = true
			}
			e.add(r, shown)
			if k.Name == kinds.WebService.Name() {
				addCertificate(byKey, r, place, shown)
			}
		}
	}
	out := make([]entry, 0, len(byKey))
	for _, e := range byKey {
		slices.Sort(e.producers)
		e.producers = slices.Compact(e.producers)
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b entry) int { return cmp.Or(cmp.Compare(a.label, b.label), cmp.Compare(a.key, b.key)) })
	return out
}

// addCertificate adds the certificate the web service r presented as an entry of its own, shown
// when the service is, so that a new, renewed or replaced certificate is a change.
func addCertificate(byKey map[entryKey]*entry, r store.Record, place string, shown bool) {
	key := kinds.CertificateKey(r.Key, kinds.WebService.Attrs(r))
	if key == "" {
		return
	}
	k := entryKey{kinds.LabelCertificate, key}
	e := byKey[k]
	if e == nil {
		e = &entry{label: kinds.LabelCertificate, key: key, scope: place, others: true}
		byKey[k] = e
	}
	e.add(r, shown)
}

// add includes every record in the date range, but only visible records in producers and severity.
func (e *entry) add(r store.Record, shown bool) {
	if r.FirstSeen != "" && (e.first == "" || r.FirstSeen < e.first) {
		e.first = r.FirstSeen
	}
	e.last = max(e.last, r.LastSeen)
	if !shown {
		return
	}
	e.shown = true
	e.producers = append(e.producers, r.Producers...)
	if e.label == kinds.LabelFinding {
		e.severity = r.Str("severity")
	}
}

// shownRows builds the baseline rows for the next comparison.
func shownRows(entries []entry) []store.ShownRow {
	var rows []store.ShownRow
	for _, e := range entries {
		if e.shown {
			rows = append(rows, store.ShownRow{Kind: e.label, Key: e.key, Producers: e.producers, Scope: e.scope, Severity: e.severity})
		}
	}
	return rows
}

// baseline preserves what the last render showed and which hidden entries existed when this run
// started. Recomputing visibility would hide changes caused by a new date, settings or scope,
// such as a certificate expiring overnight. A nil baseline means there is no earlier run to
// compare with.
type baseline struct {
	rows    []store.ShownRow
	byKey   map[entryKey]store.ShownRow
	started map[entryKey]bool
}

// compare returns changes in changes.csv order. Gone rows retain their previous scope and
// severity. During a passive run, missing entries observed only by target-contacting procedures are
// carried forward: those procedures have not checked them again. Derived records can still be
// reported gone. Carried rows remain in the next baseline so a later active run can report
// their removal.
func (b *baseline) compare(cur []entry, passive bool, target map[string]bool) (changes []output.Change, carried []store.ShownRow) {
	if b == nil {
		return nil, nil
	}
	now := make(map[entryKey]*entry, len(cur))
	var out []output.Change
	for i := range cur {
		e := &cur[i]
		k := entryKey{e.label, e.key}
		now[k] = e
		if !e.shown {
			continue
		}
		if _, was := b.byKey[k]; was {
			continue
		}
		change := output.ChangeNew
		if b.started[k] {
			change = output.ChangeReturned
		}
		out = append(out, output.Change{Change: change, Kind: e.label, Key: e.key, Scope: e.scope, Severity: e.severity,
			Current: true, FirstSeen: e.first, LastSeen: e.last})
	}
	for _, r := range b.rows {
		e := now[entryKey{r.Kind, r.Key}]
		if e != nil && (e.shown || e.silent()) {
			continue
		}
		if passive && len(r.Producers) > 0 && slices.IndexFunc(r.Producers, func(s string) bool { return !target[s] }) < 0 {
			carried = append(carried, r)
			continue
		}
		c := output.Change{Change: output.ChangeGone, Kind: r.Kind, Key: r.Key, Scope: r.Scope, Severity: r.Severity}
		if e != nil {
			c.FirstSeen, c.LastSeen = e.first, e.last
		}
		out = append(out, c)
	}
	slices.SortFunc(out, output.CompareChanges)
	return out, carried
}

// loadBaseline reads the previous output before derivation changes any records. A store with no
// records has no baseline. For older engagements without a saved baseline, it reconstructs one
// from the stored records and the inputs as they were before this run added any.
func (r *Runner) loadBaseline() (*baseline, error) {
	has, err := r.st.HasRecords()
	if err != nil || !has {
		return nil, err
	}
	rows, saved, err := r.st.Shown()
	if err != nil {
		return nil, err
	}
	sig := r.kindSig(scopeKinds)
	built, err := BuildScope(r.inputs, r.cfg.Procedures, runnerSource{r})
	if err != nil {
		return nil, err
	}
	r.baseBuilt, r.baseSig = built, sig
	snap, err := r.snapshot(built)
	if err != nil {
		return nil, err
	}
	entries := entriesOf(snap)
	if !saved {
		if rows, err = r.reconstructRows(entries); err != nil {
			return nil, err
		}
	} else if rows, err = r.seedCertificates(rows, entries); err != nil {
		return nil, err
	}
	// An entry newly visible because the inputs changed counts as new. Only entries that
	// were already stored and hidden at the start can count as returned.
	started := make(map[entryKey]bool, len(entries))
	for _, e := range entries {
		if !e.shown && !e.silent() {
			started[entryKey{e.label, e.key}] = true
		}
	}
	return newBaseline(rows, started), nil
}

// reconstructRows rebuilds the baseline of an engagement that saved none: the rows its stored
// records showed under the inputs it had before this run added any, so that an entry shown only
// because of a new input is reported new. entries are those shown under the current inputs, which
// serve when this run added no input.
func (r *Runner) reconstructRows(entries []entry) ([]store.ShownRow, error) {
	prior := r.cfg.PriorInputs
	if prior == nil {
		return shownRows(entries), nil
	}
	built, err := BuildScope(engagement.ParseInputs(prior), r.cfg.Procedures, runnerSource{r})
	if err != nil {
		return nil, err
	}
	snap, err := r.snapshotWith(built, prior)
	if err != nil {
		return nil, err
	}
	return shownRows(entriesOf(snap)), nil
}

// shownFormat is the metadata key that records which entries the saved baseline holds. Its value
// is certificatesFormat once a baseline that holds certificates is saved; a baseline saved before
// nyx compared certificates has none.
const (
	shownFormat        = "shown_format"
	certificatesFormat = "certificates"
)

// seedCertificates adds the certificates shown at the start to a baseline saved before nyx
// compared certificates, so the first run to compare them doesn't report every one new.
func (r *Runner) seedCertificates(rows []store.ShownRow, entries []entry) ([]store.ShownRow, error) {
	format, _, err := r.st.Meta(shownFormat)
	if err != nil || format == certificatesFormat {
		return rows, err
	}
	have := make(map[entryKey]bool, len(rows))
	for _, row := range rows {
		have[entryKey{row.Kind, row.Key}] = true
	}
	var certs []entry
	for _, e := range entries {
		if e.label == kinds.LabelCertificate && !have[entryKey{e.label, e.key}] {
			certs = append(certs, e)
		}
	}
	if len(certs) == 0 {
		return rows, nil
	}
	rows = append(slices.Clone(rows), shownRows(certs)...)
	sortRows(rows)
	return rows, nil
}

// sortRows sorts baseline rows by kind and key, as the store keeps them.
func sortRows(rows []store.ShownRow) {
	slices.SortFunc(rows, func(a, b store.ShownRow) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key)) })
}

func newBaseline(rows []store.ShownRow, started map[entryKey]bool) *baseline {
	byKey := make(map[entryKey]store.ShownRow, len(rows))
	for _, r := range rows {
		byKey[entryKey{r.Kind, r.Key}] = r
	}
	return &baseline{rows: rows, byKey: byKey, started: started}
}
