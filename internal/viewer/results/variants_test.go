package results

import (
	"slices"
	"strings"
	"testing"
)

const (
	urlsHeader      = "url,host,status,title,challenge,found_by,technologies,current,first_seen,last_seen"
	unfetchedHeader = "url,host,found_by,current,first_seen,last_seen"
)

// A page's archived variants show under its row of urls.csv when nyx fetched it, as their
// queries, or in full when their scheme differs, and leave unfetched-urls.csv. The variants of a
// page nyx did not fetch show as one row of the page, which lists every source and spans their
// dates. A page with only its own URL, and a row no longer current, stay as they are.
func TestRead_FoldsURLVariantsByPage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "urls.csv", csvFile(urlsHeader,
		"https://a.example.com/day.php,a.example.com,200,Calendar,,archived-pages,,true,2026-12-05,2026-12-05",
		"https://a.example.com/,a.example.com,200,Home,,crawl,,true,2026-12-01,2026-12-05",
	))
	write(t, dir, "unfetched-urls.csv", csvFile(unfetchedHeader,
		"http://a.example.com/day.php?date=20080404,a.example.com,wayback,true,2026-12-01,2026-12-05",
		"https://a.example.com/day.php?date=20080405,a.example.com,commoncrawl,true,2026-12-02,2026-12-05",
		"http://a.example.com/forum.php?t=1,a.example.com,wayback,true,2026-12-03,2026-12-04",
		"http://a.example.com/forum.php?t=2,a.example.com,commoncrawl,true,2026-12-01,2026-12-05",
		"http://a.example.com/only,a.example.com,wayback,true,2026-12-01,2026-12-05",
		"http://a.example.com/old?x=1,a.example.com,wayback,false,2026-11-01,2026-11-02",
		"http://a.example.com/old?x=2,a.example.com,wayback,false,2026-11-01,2026-11-02",
	))
	r := mustRead(t, dir)

	urls := section(t, r, "urls.csv")
	if got := texts(urls.Header); got[len(got)-1] != "variants" {
		t.Fatalf("urls.csv header = %q, want the variants column last", got)
	}
	vi := ColumnIndex(urls.Header, "variants")
	want := map[string]string{
		"https://a.example.com/day.php": "http://a.example.com/day.php?date=20080404 ?date=20080405",
		"https://a.example.com/":        "",
	}
	for _, row := range urls.Rows {
		if got := CellAt(row, vi).Text; got != want[row[0].Text] {
			t.Errorf("%s variants = %q, want %q", row[0].Text, got, want[row[0].Text])
		}
	}

	unfetched := section(t, r, "unfetched-urls.csv")
	got := rowTexts(unfetched.Rows)
	wantRows := [][]string{
		{"http://a.example.com/forum.php", "a.example.com", "wayback,commoncrawl", "true", "2026-12-01", "2026-12-05", "?t=1 ?t=2"},
		{"http://a.example.com/only", "a.example.com", "wayback", "true", "2026-12-01", "2026-12-05", ""},
		{"http://a.example.com/old?x=1", "a.example.com", "wayback", "false", "2026-11-01", "2026-11-02", ""},
		{"http://a.example.com/old?x=2", "a.example.com", "wayback", "false", "2026-11-01", "2026-11-02", ""},
	}
	if !slices.EqualFunc(got, wantRows, slices.Equal) {
		t.Errorf("unfetched-urls.csv rows =\n%q\nwant\n%q", got, wantRows)
	}
	if len(unfetched.Haystack) != len(unfetched.Rows) || !slices.ContainsFunc(unfetched.Haystack, func(h string) bool { return h != "" && strings.Contains(h, "?t=2") }) {
		t.Errorf("the filter does not match a page's variants: %q", unfetched.Haystack)
	}
}

// A page archived only with queries, one of them empty, shows as its own URL, which nyx never
// saw by itself.
func TestRead_PageOfOnlyVariantsIsItsOwnURL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "unfetched-urls.csv", csvFile(unfetchedHeader,
		"http://webcal.example.com/day.php?,webcal.example.com,wayback,true,2026-12-01,2026-12-05",
		"http://webcal.example.com/day.php?date=20080404,webcal.example.com,wayback,true,2026-12-01,2026-12-05",
	))
	rows := rowTexts(section(t, mustRead(t, dir), "unfetched-urls.csv").Rows)
	want := [][]string{{"http://webcal.example.com/day.php", "webcal.example.com", "wayback", "true", "2026-12-01", "2026-12-05", "? ?date=20080404"}}
	if !slices.EqualFunc(rows, want, slices.Equal) {
		t.Errorf("rows = %q, want %q", rows, want)
	}
}
