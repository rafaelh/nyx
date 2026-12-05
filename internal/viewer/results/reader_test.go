package results

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// readWith reads dir with r and fails the test on an error.
func readWith(t *testing.T, r *Reader, dir string) Results {
	t.Helper()
	res, err := r.Read(context.Background(), dir)
	if err != nil {
		t.Fatalf("Reader.Read(%q): %v, want no error", dir, err)
	}
	return res
}

// rewrite replaces dir/name with content and gives it the modification time mod.
func rewrite(t *testing.T, dir, name, content string, mod time.Time) {
	t.Helper()
	path := write(t, dir, name, content)
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// versions are each tab's Version by name.
func versions(r Results) map[string]uint64 {
	out := map[string]uint64{}
	for _, tab := range r.Tabs {
		out[tab.Name] = tab.Version
	}
	return out
}

// A re-read gives a tab whose files have not changed the same Version and sections, and a tab
// with a changed file a new Version and the file as it now is.
func TestReader_KeepsTheTabsWhoseFilesHaveNotChanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, dir, "scope.csv", sampleCSV, at)
	rewrite(t, dir, "subdomains.txt", "a.example.com\n", at)
	var r Reader
	first := readWith(t, &r, dir)
	for _, tab := range first.Tabs {
		if tab.Version == 0 {
			t.Errorf("%s: Version 0, want a Version", tab.Name)
		}
	}

	rewrite(t, dir, "subdomains.txt", "a.example.com\nb.example.com\n", at.Add(time.Second))
	again := readWith(t, &r, dir)
	before, after := versions(first), versions(again)
	if after["Scope"] != before["Scope"] {
		t.Errorf("Scope: Version %d, want %d as its file has not changed", after["Scope"], before["Scope"])
	}
	if after["Hosts"] == before["Hosts"] {
		t.Errorf("Hosts: Version %d again, want a new one as subdomains.txt changed", after["Hosts"])
	}
	if !reflect.DeepEqual(section(t, again, "scope.csv"), section(t, first, "scope.csv")) {
		t.Errorf("scope.csv read again differs from the first read")
	}
	if got := rowTexts(section(t, again, "subdomains.txt").Rows); len(got) != 2 {
		t.Errorf("subdomains.txt rows = %q, want both lines", got)
	}
}

// A file whose size and modification time are as they were is not read again.
func TestReader_DoesNotReadAFileWhoseSizeAndTimeAreUnchanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, dir, "subdomains.txt", "a.example.com\n", at)
	var r Reader
	readWith(t, &r, dir)
	rewrite(t, dir, "subdomains.txt", "b.example.com\n", at)
	if got := rowTexts(section(t, readWith(t, &r, dir), "subdomains.txt").Rows); got[0][0] != "a.example.com" {
		t.Errorf("subdomains.txt = %q, want the line as first read", got)
	}
	if got := rowTexts(section(t, mustRead(t, dir), "subdomains.txt").Rows); got[0][0] != "b.example.com" {
		t.Errorf("a new Reader read subdomains.txt as %q, want the line as it now is", got)
	}
}

// A file that could not be read is read again on the next read.
func TestReader_ReadsAgainAFileThatCouldNotBeRead(t *testing.T) {
	t.Parallel()
	skipIfRoot(t)
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, dir, "subdomains.txt", "a.example.com\n", at)
	path := filepath.Join(dir, "subdomains.txt")
	chmod(t, path, 0)
	var r Reader
	if p := section(t, readWith(t, &r, dir), "subdomains.txt").Problem; p == "" {
		t.Fatalf("an unreadable subdomains.txt has no problem")
	}
	chmod(t, path, 0o644)
	if s := section(t, readWith(t, &r, dir), "subdomains.txt"); s.Problem != "" || len(s.Rows) != 1 {
		t.Errorf("subdomains.txt once readable: problem %q, rows %q; want its line", s.Problem, rowTexts(s.Rows))
	}
}

// Folding variants into a page's row leaves the parses a Reader keeps as they were: when only
// unfetched-urls.csv changes, it folds into urls.csv's kept parse as a fresh read does.
func TestReader_FoldsVariantsAgainFromTheFilesAsParsed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, dir, "urls.csv", csvFile(urlsHeader,
		"https://a.example.com/day.php,a.example.com,200,Calendar,,crawl,,true,2026-12-01,2026-12-05",
	), at)
	rewrite(t, dir, "unfetched-urls.csv", csvFile(unfetchedHeader,
		"https://a.example.com/day.php?date=1,a.example.com,wayback,true,2026-12-01,2026-12-05",
	), at)
	var r Reader
	readWith(t, &r, dir)
	rewrite(t, dir, "unfetched-urls.csv", csvFile(unfetchedHeader,
		"https://a.example.com/day.php?date=2,a.example.com,wayback,true,2026-12-01,2026-12-05",
	), at.Add(time.Second))
	got, want := readWith(t, &r, dir), mustRead(t, dir)
	for _, file := range []string{"urls.csv", "unfetched-urls.csv"} {
		if g, w := section(t, got, file), section(t, want, file); !reflect.DeepEqual(g, w) {
			t.Errorf("%s read again:\n%q\nwant as a fresh read gives:\n%q", file, rowTexts(g.Rows), rowTexts(w.Rows))
		}
	}
}

// Reading another directory forgets the first one's files.
func TestReader_AnotherDirectoryIsReadAfresh(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, a, "subdomains.txt", "a.example.com\n", at)
	rewrite(t, b, "subdomains.txt", "b.example.com\n", at)
	var r Reader
	first := readWith(t, &r, a)
	second := readWith(t, &r, b)
	if got := rowTexts(section(t, second, "subdomains.txt").Rows); got[0][0] != "b.example.com" {
		t.Errorf("subdomains.txt of the second directory = %q, want its own line", got)
	}
	if versions(first)["Hosts"] == versions(second)["Hosts"] {
		t.Errorf("two directories' Hosts tabs share a Version")
	}
}

// A file modified only just now is read again on the next read even at the same size and time,
// as it may have been written again within its file system's timestamp granularity.
func TestReader_ReadsAgainAFileModifiedJustNow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now()
	rewrite(t, dir, "subdomains.txt", "a.example.com\n", now)
	var r Reader
	readWith(t, &r, dir)
	rewrite(t, dir, "subdomains.txt", "b.example.com\n", now)
	if got := rowTexts(section(t, readWith(t, &r, dir), "subdomains.txt").Rows); got[0][0] != "b.example.com" {
		t.Errorf("subdomains.txt = %q, want the line as it now is", got)
	}
}
