package run

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// A failed publication leaves the saved baseline and the cache alone, so a retry with the same
// inputs writes again and repeats the change report. A later call with those inputs reuses the
// published snapshot.
func TestPublisher_RetryAfterFailureThenReuse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	old := []store.ShownRow{{Kind: "hostname", Key: "gone.a.com", Producers: []string{"crtsh"}}}
	if err := st.SaveShownLogging(old, store.RunLog{}); err != nil {
		t.Fatal(err)
	}
	p := &publisher{st: st, out: output.NewWriter(dir, false), files: output.Default(), target: targets}
	p.start(newBaseline(old, nil), store.LoggedRun{})

	sc := scope.New(scope.Config{Roots: []string{"a.com"}})
	inv := inventory.New(inventory.Data{}, provider.Default())
	snap := snapshot(t, sc, inv, map[string][]store.Record{})
	const sig = "inputs"
	gone := []string{"gone hostname gone.a.com"}
	changed := func(cs []output.Change) []string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Change+" "+c.Kind+" "+c.Key)
		}
		return out
	}

	// The writer's temporary directory cannot be created while a file holds its name.
	block := filepath.Join(dir, ".nyx", "tmp")
	if err := os.MkdirAll(filepath.Dir(block), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(block, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.publish(sig, snap); err == nil {
		t.Fatal("publish succeeded with the output directory blocked")
	}
	if got := changed(p.changes); !slices.Equal(got, gone) {
		t.Errorf("changes after failure = %v, want %v", got, gone)
	}
	if _, ok := p.cached(sig); ok {
		t.Error("a failed publication was cached")
	}
	if rows, _, _ := st.Shown(); !slices.EqualFunc(rows, old, store.ShownRow.Equal) {
		t.Errorf("saved baseline after failure = %v, want %v", rows, old)
	}

	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	got, err := p.publish(sig, snap)
	if err != nil {
		t.Fatal(err)
	}
	if c := changed(got.Changes); !slices.Equal(c, gone) {
		t.Errorf("changes on retry = %v, want %v", c, gone)
	}
	if rows, saved, _ := st.Shown(); !saved || len(rows) != 0 {
		t.Errorf("saved baseline after retry = %v (saved %v), want no rows", rows, saved)
	}
	if _, err := os.Stat(filepath.Join(dir, "changes.csv")); err != nil {
		t.Errorf("changes.csv not written: %v", err)
	}

	again, ok := p.cached(sig)
	if !ok {
		t.Fatal("unchanged inputs did not reuse the published snapshot")
	}
	if c := changed(again.Changes); !slices.Equal(c, gone) {
		t.Errorf("cached changes = %v, want %v", c, gone)
	}
	if _, ok := p.cached("other"); ok {
		t.Error("changed inputs reused the published snapshot")
	}
}
