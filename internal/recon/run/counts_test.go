package run

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// countEvents are the count events emitted for category, in order.
func (e *events) countEvents(category string) []report.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []report.Event
	for _, ev := range e.got {
		if ev.Type == "count" && ev.Fields["category"] == category {
			out = append(out, ev)
		}
	}
	return out
}

// A category that drops out of the totals, as candidates does when its last candidate goes, is
// emitted once as zero so the live count does not stay at its last non-zero value.
func TestEmitCounts_CategoryDroppingOutEmitsZero(t *testing.T) {
	t.Parallel()
	inv := inventory.New(inventory.Data{}, provider.Default())
	vis := kinds.NewVisibility(fixture.Scope(t, "example.com").Inventory(inv).Build(), inv)
	ev := &events{}
	r := &Runner{cfg: Config{Emitter: ev}, counts: map[string]int{}}

	candidate := map[string][]store.Record{"hostname": {{Key: "www.other.org", Current: true}}}
	r.emitCounts(output.Snapshot{Records: candidate, Vis: vis})
	if got := r.lastTot[kinds.Candidates]; got != 1 {
		t.Fatalf("candidates total = %d, want 1 from the fixture", got)
	}
	r.emitCounts(output.Snapshot{Vis: vis})
	if _, ok := r.lastTot[kinds.Candidates]; ok {
		t.Fatal("candidates is in the totals with no candidates; the fixture no longer exercises a dropped category")
	}
	r.emitCounts(output.Snapshot{Vis: vis})

	got := ev.countEvents(kinds.Candidates)
	if len(got) != 2 {
		t.Fatalf("%d candidates count events, want 2: %v", len(got), got)
	}
	for i, want := range []int{1, 0} {
		if n := got[i].Fields["n"]; n != want {
			t.Errorf("count event %d: n = %v, want %d", i, n, want)
		}
	}
}
