package run

import (
	"errors"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// readsSource records the kinds a scope build reads, and holds no records.
type readsSource struct{ read []string }

func (s *readsSource) CurrentRecords(k kinds.Named) ([]store.Record, error) {
	s.read = append(s.read, k.Name())
	return nil, nil
}

func (s *readsSource) Observations(k kinds.Named, _ string) ([]store.ObsRow, error) {
	s.read = append(s.read, k.Name())
	return nil, nil
}

func (s *readsSource) Meta(string) (string, bool, error) { return "", false, nil }

// metaFailSource stores no records and fails to read one meta key.
type metaFailSource struct {
	readsSource
	failKey string
	err     error
}

func (s *metaFailSource) Meta(key string) (string, bool, error) {
	if key == s.failKey {
		return "", false, s.err
	}
	return "", false, nil
}

// asnExpander is the least an ASNExpander needs to be for a scope build.
type asnExpander struct{ Procedure }

func (asnExpander) Name() string      { return "asn" }
func (asnExpander) ExpandsInputASNs() {}

// TestScopeKindsAreWhatBuildScopeReads checks that a build, with every optional read turned on,
// reads each kind of scopeKinds and no other, so the runner rebuilds scope whenever its inputs
// change.
func TestScopeKindsAreWhatBuildScopeReads(t *testing.T) {
	t.Parallel()
	src := &readsSource{}
	if _, err := BuildScope(input.Parsed{Roots: []string{"example.com"}}, []Procedure{asnExpander{}}, src); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, k := range scopeKinds {
		want = append(want, k.Name())
	}
	slices.Sort(want)
	got := slices.Clone(src.read)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("BuildScope read %v, scopeKinds lists %v", got, want)
	}
}

// TestBuildScopeReturnsMetaReadErrors checks that a failed read of each scope setting stops the
// build, rather than classifying records with the default that applies to a missing key.
func TestBuildScopeReturnsMetaReadErrors(t *testing.T) {
	t.Parallel()
	for _, key := range []string{metaMaxNamesPerAddress, metaInNetblockEnabled} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			cause := errors.New("database is locked")
			src := &metaFailSource{failKey: key, err: cause}
			if _, err := BuildScope(input.Parsed{Roots: []string{"example.com"}}, nil, src); !errors.Is(err, cause) {
				t.Errorf("BuildScope error = %v, want %v", err, cause)
			}
		})
	}
}
