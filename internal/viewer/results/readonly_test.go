package results

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

// The state database is never opened: with no permission to read it, it still marks a results
// directory, and the files beside it still read.
func TestFindAndRead_WorkWhenTheStateDatabaseCannotBeOpened(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	parent := t.TempDir()

	onlyDB := mkdir(t, parent, "only-db")
	chmod(t, stateDB(t, onlyDB), 0)
	assertOpensItself(t, onlyDB)
	r := mustRead(t, onlyDB)
	if len(r.Tabs) != 7 {
		t.Errorf("tabs = %q, want the first seven", tabNames(r))
	}
	for _, tab := range r.Tabs {
		if len(tab.Sections) != 0 {
			t.Errorf("%s has sections %q, want none", tab.Name, files(tab))
		}
	}

	withFiles := mkdir(t, parent, "with-files")
	chmod(t, stateDB(t, withFiles), 0)
	write(t, withFiles, "scope.csv", sampleCSV)
	write(t, withFiles, "subdomains.txt", "www.example.com\n")
	assertOpensItself(t, withFiles)
	r = mustRead(t, withFiles)
	if s := section(t, r, "scope.csv"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("scope.csv = %+v, want one row", s)
	}
	if s := section(t, r, "subdomains.txt"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line", s)
	}

	// Both subdirectories are choices of their parent.
	f := mustFind(t, parent)
	if want := []string{"only-db", "with-files"}; !slices.Equal(f.Choices, want) {
		t.Errorf("Choices = %q, want %q", f.Choices, want)
	}
}

// Find and Read create, change and delete nothing: a recursive listing with modes, sizes,
// modification times and contents is the same before and after.
func TestFindAndRead_ChangeNothing(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	acme := mkdir(t, parent, "acme")
	writeEveryOutputFile(t, acme)
	write(t, acme, "notes.csv", sampleCSV)
	write(t, acme, "readme.md", "# readme\n")
	write(t, acme, "._scope.csv", sampleCSV)
	stateDB(t, acme)
	mkdir(t, acme, filepath.Join(".nyx", "tmp"))
	write(t, parent, "beta/subdomains.txt", "www.example.com\n")
	stateDB(t, mkdir(t, parent, "gamma"))
	mkdir(t, parent, "empty")
	backdate(t, parent)
	before := listing(t, parent)

	if f := mustFind(t, parent); len(f.Choices) != 3 {
		t.Errorf("Choices = %q, want three", f.Choices)
	}
	for _, dir := range []string{acme, filepath.Join(parent, "beta"), filepath.Join(parent, "gamma")} {
		mustFind(t, dir)
		if _, err := Read(context.Background(), dir); err != nil {
			t.Errorf("Read(%q): %v", dir, err)
		}
	}
	_, _ = Find(filepath.Join(parent, "empty"))

	after := listing(t, parent)
	for path, b := range before {
		a, ok := after[path]
		switch {
		case !ok:
			t.Errorf("%s was removed", path)
		case a != b:
			t.Errorf("%s changed: before %+v, after %+v", path, b, a)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s was created", path)
		}
	}
}
