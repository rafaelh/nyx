package output_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// A URL nyx has a response from goes in urls.csv, and one it has none from, whoever found it,
// goes in unfetched-urls.csv, with no status, title or technologies.
func TestURLFiles_SplitByWhetherFetched(t *testing.T) {
	t.Parallel()
	dir := newDir(t)
	by := func(r store.Record, p ...string) store.Record { r.Producers = p; return r }
	snap := snapshot(map[string][]store.Record{
		"url": {
			by(srec("url", "https://www.example.com/", true, "host", "www.example.com", "status", 200.0, "title", "Home",
				"technologies", "Nginx"), "crawl", "wayback"),
			by(srec("url", "https://www.example.com/gone", true, "host", "www.example.com", "status", 404.0), "crawl"),
			by(srec("url", "https://www.example.com/login", true, "host", "www.example.com", "status", 202.0, "challenge", "SiteGround"), "crawl"),
			by(srec("url", "https://www.example.com/?sid=1", true, "host", "www.example.com"), "wayback"),
			by(srec("url", "https://www.example.com/next", true, "host", "www.example.com"), "crawl"),
			by(srec("url", "https://old.example.com/", false, "host", "old.example.com"), "commoncrawl", "wayback"),
		},
	})
	files := []output.File{file(t, "urls.csv"), file(t, "unfetched-urls.csv")}
	if err := output.Render(dir, files, snap, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{
		"urls.csv": {
			"url,host,status,title,challenge,found_by,technologies,current,first_seen,last_seen",
			"https://www.example.com/,www.example.com,200,Home,,\"crawl,wayback\",Nginx,true,2026-10-01,2026-11-01",
			"https://www.example.com/gone,www.example.com,404,,,crawl,,true,2026-10-01,2026-11-01",
			"https://www.example.com/login,www.example.com,202,,SiteGround,crawl,,true,2026-10-01,2026-11-01",
		},
		"unfetched-urls.csv": {
			"url,host,found_by,current,first_seen,last_seen",
			"https://old.example.com/,old.example.com,\"commoncrawl,wayback\",false,2026-10-01,2026-11-01",
			"https://www.example.com/?sid=1,www.example.com,wayback,true,2026-10-01,2026-11-01",
			"https://www.example.com/next,www.example.com,crawl,true,2026-10-01,2026-11-01",
		},
	} {
		if got := read(t, dir, name); got != strings.Join(want, "\n")+"\n" {
			t.Errorf("%s =\n%s\nwant\n%s", name, got, strings.Join(want, "\n"))
		}
	}
}
