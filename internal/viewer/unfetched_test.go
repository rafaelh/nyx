package viewer

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func unfetchedURLs(urls ...string) results.Section {
	var rows [][]string
	for _, u := range urls {
		rows = append(rows, current(u, "a.example.com", "wayback"))
	}
	return results.NewCSV("unfetched-urls.csv", dated("url", "host", "found_by"), rows...)
}

func fetchedURLs() results.Section {
	return results.NewCSV("urls.csv", dated("url", "host", "status", "found_by"), current("https://a.example.com/", "a.example.com", "200", "crawl"))
}

// unfetched-urls.csv opens folded at the end of the Web tab, and enter unfolds it.
func TestUnfetched_StartsFoldedAtTheEnd(t *testing.T) {
	t.Parallel()
	h, _ := rrOpen(t, build(tabs{"Web": {fetchedURLs(), unfetchedURLs("https://a.example.com/?sid=1", "https://a.example.com/?sid=2")}}), atSize(120, 30))
	h.toTab("Web")
	want := []string{"▾ urls.csv  1 row", "▾ a.example.com  1 row", "▸ unfetched-urls.csv  2 rows"}
	if got := grpHeadings(h); !slices.Equal(got, want) {
		t.Fatalf("headings = %q, want %q", got, want)
	}
	screentest.MustNotHave(t, h.bodyText(), "sid=1")

	grpSelect(t, h, "unfetched-urls.csv")
	h.press("enter")
	screentest.MustHave(t, h.bodyText(), "▾ unfetched-urls.csv  2 rows", "sid=1", "sid=2")
}

// A reread keeps unfetched-urls.csv unfolded once it was unfolded, and folded while it was left
// folded.
func TestUnfetched_RereadKeepsWhatWasChosen(t *testing.T) {
	t.Parallel()
	first := build(tabs{"Web": {fetchedURLs(), unfetchedURLs("https://a.example.com/?sid=1")}})
	again := build(tabs{"Web": {fetchedURLs(), unfetchedURLs("https://a.example.com/?sid=1", "https://a.example.com/?sid=2")}})

	h, src := rrOpen(t, first, atSize(120, 30))
	h.toTab("Web")
	src.set(again, nil)
	rrReread(h)
	if got, want := slHeading(h, "unfetched-urls.csv"), "▸ unfetched-urls.csv  2 rows"; got != want {
		t.Errorf("left folded, after r the heading = %q, want %q", got, want)
	}

	h, src = rrOpen(t, first, atSize(120, 30))
	h.toTab("Web")
	grpSelect(t, h, "unfetched-urls.csv")
	h.press("enter")
	src.set(again, nil)
	rrReread(h)
	if got, want := slHeading(h, "unfetched-urls.csv"), "▾ unfetched-urls.csv  2 rows"; got != want {
		t.Errorf("unfolded, after r the heading = %q, want %q", got, want)
	}
	screentest.MustHave(t, h.bodyText(), "sid=2")
}
