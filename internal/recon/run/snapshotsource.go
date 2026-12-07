package run

import (
	"slices"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// SnapshotSource is a ScopeSource over one snapshot of the store, as export and the engagement
// queries read it: records merged in the order given, each kind read once.
type SnapshotSource struct {
	r     store.Reader
	order []string
	all   map[string][]store.Record // every record of the kinds read so far
}

var _ ScopeSource = (*SnapshotSource)(nil)

// NewSnapshotSource reads r, merging attributes in order: the procedure registry's names.
func NewSnapshotSource(r store.Reader, order []string) *SnapshotSource {
	return &SnapshotSource{r: r, order: order, all: map[string][]store.Record{}}
}

// Records are every record of the kind, current or not.
func (s *SnapshotSource) Records(kind string) ([]store.Record, error) {
	if recs, ok := s.all[kind]; ok {
		return recs, nil
	}
	recs, err := s.r.Records(kind, s.order)
	if err != nil {
		return nil, err
	}
	s.all[kind] = recs
	return recs, nil
}

// Forget drops the kind's records once nothing will read them again.
func (s *SnapshotSource) Forget(kind string) { delete(s.all, kind) }

// CurrentRecords are the kind's current records, a copy of the cached slice.
func (s *SnapshotSource) CurrentRecords(k kinds.Named) ([]store.Record, error) {
	recs, err := s.Records(k.Name())
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(recs), func(r store.Record) bool { return !r.Current }), nil
}

// Observations lists the observations of a kind made by a procedure.
func (s *SnapshotSource) Observations(k kinds.Named, procedure string) ([]store.ObsRow, error) {
	return s.r.Observations(k.Name(), procedure)
}

// Meta reads a value from the engagement's meta table.
func (s *SnapshotSource) Meta(key string) (string, bool, error) { return s.r.Meta(key) }
