package results

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// assertOpensItself checks that Find opens dir itself, with no chooser.
func assertOpensItself(t *testing.T, dir string) {
	t.Helper()
	f := mustFind(t, dir)
	if f.Dir != dir || f.Parent != dir || f.Choices != nil {
		t.Errorf("Find(%q) = %+v, want Dir and Parent %q and no choices", dir, f, dir)
	}
}

// assertNotFound checks that Find gives a *NotFoundError naming dir, and returns it.
func assertNotFound(t *testing.T, dir string) *NotFoundError {
	t.Helper()
	_, err := Find(dir)
	var nf *NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("Find(%q) error = %v (%T), want a *NotFoundError", dir, err, err)
	}
	if nf.Dir != dir {
		t.Errorf("NotFoundError.Dir = %q, want %q", nf.Dir, dir)
	}
	return nf
}

// assertNoResults checks the error for a directory that was read and holds no results.
func assertNoResults(t *testing.T, dir string) {
	t.Helper()
	nf := assertNotFound(t, dir)
	if nf.Err != nil {
		t.Errorf("NotFoundError.Err = %v, want nil for a readable directory with no results", nf.Err)
	}
	if want := "no nyx recon results in " + dir; nf.Error() != want {
		t.Errorf("Error() = %q, want %q", nf.Error(), want)
	}
}

// assertCannotRead checks the error for a path that could not be read as a directory.
func assertCannotRead(t *testing.T, dir string) {
	t.Helper()
	nf := assertNotFound(t, dir)
	if nf.Err == nil {
		t.Errorf("NotFoundError.Err = nil, want the reason %q could not be read", dir)
	}
	prefix := "cannot read " + dir + ": "
	if msg := nf.Error(); !strings.HasPrefix(msg, prefix) || len(msg) == len(prefix) {
		t.Errorf("Error() = %q, want %q followed by the reason", msg, prefix)
	}
}

func TestFind_ADirectoryWithOnlyScopeCSVIsResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	assertOpensItself(t, dir)
}

func TestFind_ADirectoryWithOnlySubdomainsTXTIsResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	assertOpensItself(t, dir)
}

func TestFind_ADirectoryWithOnlyTheStateDatabaseIsResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDB(t, dir)
	assertOpensItself(t, dir)
}

// A state database that is a directory, not a regular file, does not make a results directory.
func TestFind_AStateDatabaseThatIsADirectoryIsNotResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mkdir(t, mkdir(t, dir, ".nyx"), "state.db")
	assertNoResults(t, dir)
}

// Every file nyx recon writes makes a results directory on its own.
func TestFind_EachOutputFileAloneMakesAResultsDirectory(t *testing.T) {
	t.Parallel()
	for _, f := range schema.Files() {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, f.Name, "x\n")
			assertOpensItself(t, dir)
		})
	}
}

func TestFind_AKnownNameThatIsADirectoryIsNotResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mkdir(t, dir, "scope.csv")
	assertNoResults(t, dir)
}

func TestFind_AKnownNameThatIsAFIFOIsNotResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "scope.csv"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertNoResults(t, dir)
}

func TestFind_ASymlinkToAKnownFileIsResults(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := write(t, root, "elsewhere/real.csv", sampleCSV)
	dir := mkdir(t, root, "results")
	if err := os.Symlink(target, filepath.Join(dir, "scope.csv")); err != nil {
		t.Fatal(err)
	}
	assertOpensItself(t, dir)
}

func TestFind_ADanglingSymlinkWithAKnownNameIsNotResults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "gone.csv"), filepath.Join(dir, "scope.csv")); err != nil {
		t.Fatal(err)
	}
	assertNoResults(t, dir)
}

// Only the names nyx recon writes count: an unknown risk file, any other file and a dot-named
// copy of a known file do not make a results directory.
func TestFind_OnlyKnownNamesCount(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "risk-other.csv", sampleCSV)
	write(t, dir, "notes.csv", sampleCSV)
	write(t, dir, "hosts.txt", "www.example.com\n")
	write(t, dir, "._scope.csv", sampleCSV)
	write(t, dir, ".subdomains.txt", "www.example.com\n")
	write(t, dir, "scope.json", "{}")
	assertNoResults(t, dir)
}

func TestFind_AResultsDirectoryOpensOnItselfWhateverItsSubdirectoriesHold(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "a/scope.csv", sampleCSV)
	write(t, dir, "b/subdomains.txt", "www.example.com\n")
	assertOpensItself(t, dir)
}

func TestFind_OneResultsSubdirectoryOpensDirectly(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	write(t, parent, "acme/scope.csv", sampleCSV)
	write(t, parent, "notes/readme.md", "notes\n")
	mkdir(t, parent, "empty")
	write(t, parent, "loose.txt", "not a known name\n")
	f := mustFind(t, parent)
	if want := filepath.Join(parent, "acme"); f.Dir != want || f.Parent != parent || f.Choices != nil {
		t.Errorf("Find = %+v, want Dir %q, Parent %q and no choices", f, want, parent)
	}
}

// Several results subdirectories give the choices in byte order of name, including one that has
// only the state database and one whose name starts with a dot.
func TestFind_SeveralResultsSubdirectoriesGiveChoicesInByteOrder(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	write(t, parent, "beta/scope.csv", sampleCSV)
	write(t, parent, "alpha/subdomains.txt", "www.example.com\n")
	stateDB(t, mkdir(t, parent, "gamma"))
	write(t, parent, "Zulu/changes.csv", sampleCSV)
	write(t, parent, ".hidden/urls.csv", sampleCSV)
	mkdir(t, parent, "empty")
	write(t, parent, "other/notes.csv", sampleCSV)
	f := mustFind(t, parent)
	want := []string{".hidden", "Zulu", "alpha", "beta", "gamma"}
	if !slices.Equal(f.Choices, want) {
		t.Errorf("Choices = %q, want %q", f.Choices, want)
	}
	if f.Dir != "" {
		t.Errorf("Dir = %q, want empty with several choices", f.Dir)
	}
	if f.Parent != parent {
		t.Errorf("Parent = %q, want %q", f.Parent, parent)
	}
}

func TestFind_AnUnreadableSubdirectoryIsSkipped(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	parent := t.TempDir()
	write(t, parent, "alpha/scope.csv", sampleCSV)
	write(t, parent, "beta/scope.csv", sampleCSV)
	locked := mkdir(t, parent, "locked")
	write(t, locked, "scope.csv", sampleCSV)
	stateDB(t, locked)
	chmod(t, locked, 0)
	f := mustFind(t, parent)
	if want := []string{"alpha", "beta"}; !slices.Equal(f.Choices, want) {
		t.Errorf("Choices = %q, want %q (the unreadable subdirectory skipped)", f.Choices, want)
	}

	// With the unreadable one skipped, a single readable results subdirectory opens directly.
	single := t.TempDir()
	write(t, single, "alpha/scope.csv", sampleCSV)
	locked2 := mkdir(t, single, "locked")
	write(t, locked2, "scope.csv", sampleCSV)
	chmod(t, locked2, 0)
	f = mustFind(t, single)
	if want := filepath.Join(single, "alpha"); f.Dir != want || f.Choices != nil {
		t.Errorf("Find = %+v, want Dir %q", f, want)
	}
}

func TestFind_ASymlinkedSubdirectoryIsFollowed(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := mkdir(t, root, "elsewhere/acme")
	write(t, target, "scope.csv", sampleCSV)
	parent := mkdir(t, root, "parent")
	if err := os.Symlink(target, filepath.Join(parent, "linked")); err != nil {
		t.Fatal(err)
	}
	f := mustFind(t, parent)
	if want := filepath.Join(parent, "linked"); f.Dir != want || f.Parent != parent || f.Choices != nil {
		t.Errorf("Find = %+v, want Dir %q through the symlink", f, want)
	}
}

func TestFind_AMissingPathCannotBeRead(t *testing.T) {
	t.Parallel()
	assertCannotRead(t, filepath.Join(t.TempDir(), "missing"))
}

func TestFind_ARegularFileCannotBeRead(t *testing.T) {
	t.Parallel()
	path := write(t, t.TempDir(), "scope.csv", sampleCSV)
	assertCannotRead(t, path)
}

func TestFind_AnUnreadableDirectoryCannotBeRead(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	dir := mkdir(t, t.TempDir(), "locked")
	write(t, dir, "scope.csv", sampleCSV)
	stateDB(t, dir)
	chmod(t, dir, 0)
	assertCannotRead(t, dir)
}

func TestFind_AnEmptyDirectoryHoldsNoResults(t *testing.T) {
	t.Parallel()
	assertNoResults(t, t.TempDir())
}

func TestFind_SubdirectoriesWithoutResultsHoldNoResults(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	write(t, parent, "notes/readme.md", "notes\n")
	mkdir(t, parent, "empty")
	mkdir(t, parent, "deeper/acme") // results two levels down are not looked for
	write(t, parent, "deeper/acme/scope.csv", sampleCSV)
	assertNoResults(t, parent)
}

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
