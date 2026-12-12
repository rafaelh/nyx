package store_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// Two analyses observing one record each store evidence; the record's evidence is the union of
// both, sorted and unique.
func TestEvidence_MergesAnalysesObservingOneRecord(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	a := store.Ref{Kind: "open_port", Key: "192.0.2.1:22"}
	b := store.Ref{Kind: "web_service", Key: "https://a.example.com/"}
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f", Evidence: []store.Ref{b, a}}})
	s.Put("other", "", []store.Obs{{Kind: "finding", Key: "f", Evidence: []store.Ref{b}}})
	mustFlush(t, s)

	if got := evidenceOf(t, p, "finding")["f"]; !slices.Equal(got, []store.Ref{a, b}) {
		t.Errorf("evidence = %v, want %v", got, []store.Ref{a, b})
	}
}

// A procedure's observation stays a referenced piece of evidence after its jobs are cleared for a
// redo, even though no job row names it any more.
func TestReferences_ProcedureObservationAfterRedo(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	r1 := request("r1", 1)
	x := store.Ref{Kind: "x", Key: "a"}
	s.Complete("st", "j", []store.Obs{{Kind: x.Kind, Key: x.Key}}, r1)
	s.Put("findings", "", []store.Obs{{Kind: x.Kind, Key: x.Key}})
	mustFlush(t, s)
	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}

	reqs, unref := references(t, p, x)
	wantRequests(t, "a procedure's observation after a redo", reqs, r1)
	if unref {
		t.Error("a procedure's observation with an attempt is reported unreferenced after a redo")
	}
}

// A migrated observation of a procedure being redone stays unreferenced although neither a job
// of its producer nor an observation with an attempt names the producer as a procedure.
func TestReferences_MigratedObservationOfAProcedureBeingRedone(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p) // crawl is marked for a redo and has no job
	reopen(t, newClock(), p)

	reqs, unref := references(t, p, store.Ref{Kind: "url", Key: "https://a.example.com/old"})
	if len(reqs) != 0 || !unref {
		t.Errorf("a migrated observation being redone: requests %v, unreferenced %v; want none, and unreferenced",
			requestIDs(reqs), unref)
	}
}
