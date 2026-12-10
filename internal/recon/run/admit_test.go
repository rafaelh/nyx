package run

import (
	"fmt"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// admitAll offers n budgeted jobs of cost one, keyed j0 to j<n-1>, and returns how many were
// admitted.
func admitAll(sr *procedureRun, n int) int {
	admitted := 0
	for i := range n {
		if sr.admit(Job{Key: fmt.Sprintf("j%d", i), Cost: 1}) {
			admitted++
		}
	}
	return admitted
}

// A backlog far over the budget is counted as deferred without its keys being kept: the pass
// holds only the jobs it sends.
func TestAdmit_DeferredKeysAreCountedNotKept(t *testing.T) {
	t.Parallel()
	r, _, _ := doneByRunner(t)
	sr := &procedureRun{r: r, name: "p", done: map[string]struct{}{}, all: map[string]struct{}{}, budget: 3}
	if n := admitAll(sr, 1000); n != 3 {
		t.Fatalf("%d jobs admitted, want 3", n)
	}
	if sr.deferredCost != 997 {
		t.Errorf("deferred cost = %d, want 997", sr.deferredCost)
	}
	if len(sr.all) != 3 {
		t.Errorf("%d keys kept, want only the 3 sent", len(sr.all))
	}
	// A sent key yielded again is still a duplicate, neither sent nor deferred.
	if sr.admit(Job{Key: "j0", Cost: 1}) || sr.deferredCost != 997 {
		t.Errorf("a sent key yielded again: deferred cost = %d, want 997", sr.deferredCost)
	}
}

// Under redo or retirement every deferred key is kept, so its evidence survives the sweep.
func TestAdmit_DeferredKeysKeptForSweep(t *testing.T) {
	t.Parallel()
	r, _, _ := doneByRunner(t)
	sr := &procedureRun{r: r, name: "p", done: map[string]struct{}{}, all: map[string]struct{}{}, budget: 3,
		keepAll: true}
	if n := admitAll(sr, 10); n != 3 {
		t.Fatalf("%d jobs admitted, want 3", n)
	}
	if sr.deferredCost != 7 || len(sr.all) != 10 {
		t.Errorf("deferred cost %d with %d keys kept, want 7 with all 10", sr.deferredCost, len(sr.all))
	}
}

// After an abort, the jobs within the budget fail with it and the backlog over the budget is
// deferred: it is neither counted as failed nor held.
func TestAdmit_AbortDefersBacklogOverBudget(t *testing.T) {
	t.Parallel()
	r, _, _ := doneByRunner(t)
	r.aborted = map[string]error{"p": egress.ErrQuota}
	r.failed, r.stats = map[string]map[string]bool{}, map[string]*procedureStats{}
	sr := &procedureRun{r: r, name: "p", done: map[string]struct{}{}, all: map[string]struct{}{}, budget: 3}
	if n := admitAll(sr, 1000); n != 0 {
		t.Fatalf("%d jobs admitted after the abort, want none", n)
	}
	if got := sr.aborted.Load(); got != 3 {
		t.Errorf("%d jobs failed with the abort, want the 3 within the budget", got)
	}
	if sr.deferredCost != 997 || len(sr.all) != 3 {
		t.Errorf("deferred cost %d with %d keys kept, want 997 with 3", sr.deferredCost, len(sr.all))
	}
}
