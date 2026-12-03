package results

import (
	"slices"
	"testing"
)

// A subdirectory that cannot be listed is skipped even when it has a state database, as its
// files could not be read.
func TestFind_AnUnlistableSubdirectoryWithAStateDatabaseIsSkipped(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	dir := t.TempDir()
	stateDB(t, mkdir(t, dir, "a.example.com"))
	stateDB(t, mkdir(t, dir, "b.example.com"))
	locked := mkdir(t, dir, "c.example.com")
	stateDB(t, locked)
	chmod(t, locked, 0o100) // searchable, so the state database can be stat-ed, but not listable
	f := mustFind(t, dir)
	if want := []string{"a.example.com", "b.example.com"}; !slices.Equal(f.Choices, want) {
		t.Errorf("choices %q, want %q", f.Choices, want)
	}
}
