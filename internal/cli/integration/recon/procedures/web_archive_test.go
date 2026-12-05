package procedures_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// passive runs only third-party procedures.
func (x *web) passive(args ...string) int {
	x.t.Helper()
	x.fill()
	full := append([]string{"--passive", "--no-permutations"}, args...)
	return x.world.run(append(full, "example.com")...)
}

func (x *web) mustPassive(args ...string) {
	x.t.Helper()
	if code := x.passive(args...); code != 0 {
		x.t.Fatalf("exit %d\n%s", code, x.h.Stdout.String())
	}
}

// partialPassive verifies partial output and returns the failed-job error.
func (x *web) partialPassive(args ...string) clitest.Failure {
	x.t.Helper()
	return x.h.Partial(x.passive(args...), true)
}

// Archive URL handling

func TestArchive_ArchivedURLsUnderPassive(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.host("a.example.com", "203.0.113.5")
	a80 := x.plain("203.0.113.5", 80, page("live"))
	a443 := x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "a.example.com"}), page("live"))
	x.waybackURLs(
		"http://a.example.com/p?x=1#frag",
		"https://A.EXAMPLE.COM:443/Q",
		"http://a.example.com/logo.png",
		"http://a.example.com/site.css",
		"http://b.example.com/doc.pdf",
		"http://b.example.com/page",
		"http://off.example.net/x",
	)
	x.commonCrawl("CC-1", "https://a.example.com/Q", "http://c.example.com/z", "http://c.example.com/font.woff2")
	x.mustPassive()

	want := []string{"http://a.example.com/p?x=1", "http://b.example.com/page", "http://c.example.com/z", "https://a.example.com/Q"}
	if got := x.urlSet(); !slices.Equal(got, want) {
		t.Fatalf("urls.csv = %v, want %v (normalised, assets and other roots dropped)", got, want)
	}
	rows := x.urls()
	for url, by := range map[string]string{
		"http://a.example.com/p?x=1": "wayback", "https://a.example.com/Q": "commoncrawl,wayback", "http://c.example.com/z": "commoncrawl",
	} {
		r := clitest.Find(rows, "url", url)
		if r["found_by"] != by || r["status"] != "" || r["host"] != strings.Split(strings.SplitN(url, "//", 2)[1], "/")[0] {
			t.Errorf("%s = %v, want found_by %q and no status", url, r, by)
		}
	}
	if a80.hits()+a443.hits() != 0 {
		t.Errorf("an archived URL was requested (%d+%d)", a80.hits(), a443.hits())
	}
	for _, st := range []string{"httpprobe", "crawl"} {
		if s, reason := stateOf(x.world, st); s != "not-configured" || reason != "passive-only" {
			t.Errorf("%s = %s (%s), want not-configured (passive-only)", st, s, reason)
		}
	}
	for _, st := range []string{"wayback", "commoncrawl"} {
		if s, _ := stateOf(x.world, st); s != "done" {
			t.Errorf("%s = %s, want done", st, s)
		}
	}
	if got := x.h.Total("urls"); got != len(want) {
		t.Errorf("summary urls = %d, want %d", got, len(want))
	}
}

func archiveWorld(t *testing.T) *web {
	t.Helper()
	x := newWeb(t)
	var urls []string
	for _, h := range []string{"a", "b"} {
		for i := 1; i <= map[string]int{"a": 4, "b": 2}[h]; i++ {
			urls = append(urls, fmt.Sprintf("http://%s.example.com/%d", h, i))
		}
	}
	x.waybackURLs(urls...)
	x.names("a.example.com")
	return x
}

// Scheme-less archive entries must retain their URLs as well as hostnames.
func TestArchive_ArchivedURLsWithoutASchemeAreKept(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.waybackURLs("www.example.com/admin/login.php")
	x.commonCrawl("CC-1", "cc.example.com/z")
	x.mustPassive()

	want := []string{"http://cc.example.com/z", "http://www.example.com/admin/login.php"}
	if got := x.urlSet(); !slices.Equal(got, want) {
		t.Errorf("urls.csv = %v, want %v", got, want)
	}
	if hosts := x.lines(clitest.Engagement, "subdomains.txt"); !slices.Contains(hosts, "www.example.com") || !slices.Contains(hosts, "cc.example.com") {
		t.Errorf("subdomains.txt = %v", hosts)
	}
}

// An archived URL is kept only when its host is a hostname as recorded, so every URL row's
// host matches a hostname row.
func TestArchive_URLsWhoseHostIsNotACleanHostnameAreDropped(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.waybackURLs("http://bücher.example.com/login", "http://foo!.example.com/x", "http://ok.example.com/y")
	x.mustPassive()

	if got, want := x.urlSet(), []string{"http://ok.example.com/y"}; !slices.Equal(got, want) {
		t.Errorf("urls.csv = %v, want %v", got, want)
	}
	hosts := x.lines(clitest.Engagement, "subdomains.txt")
	if !slices.Contains(hosts, "xn--bcher-kva.example.com") || slices.Contains(hosts, "bücher.example.com") {
		t.Errorf("subdomains.txt = %v, want the punycode name only", hosts)
	}
	for _, r := range x.urls() {
		if !slices.Contains(hosts, r["host"]) {
			t.Errorf("url %s has host %q, which is not in subdomains.txt %v", r["url"], r["host"], hosts)
		}
	}
}

func TestArchive_CapIsRoundRobinDeterministicAndPartOfTheJobKey(t *testing.T) {
	t.Parallel()
	x := archiveWorld(t)
	x.mustPassive("--archive-max-urls", "4")
	capped := []string{"http://a.example.com/1", "http://a.example.com/2", "http://b.example.com/1", "http://b.example.com/2"}
	if got := x.urlSet(); !slices.Equal(got, capped) {
		t.Fatalf("cap 4 kept %v, want %v (one per host in turn, so early hosts cannot take the cap)", got, capped)
	}
	if got := x.completedKeys("wayback"); !slices.Equal(got, []string{"example.com|urls=4"}) {
		t.Errorf("wayback keys = %v", got)
	}
	crtsh := x.completedKeys("crtsh")

	y := archiveWorld(t)
	y.mustPassive("--resume", "--archive-max-urls", "4")
	for _, f := range []string{"urls.csv", "unfetched-urls.csv"} {
		if a, b := x.file(clitest.Engagement, f), y.file(clitest.Engagement, f); a != b {
			t.Errorf("the capped selection is not deterministic in %s:\n%s\n--\n%s", f, a, b)
		}
	}

	x.mustPassive("--resume", "--archive-max-urls", "6")
	if got := x.urlSet(); len(got) != 6 {
		t.Errorf("raising the cap kept %v", got)
	}
	if got := x.completedKeys("wayback"); !slices.Equal(got, []string{"example.com|urls=4", "example.com|urls=6"}) {
		t.Errorf("changing the cap must create a new job: %v", got)
	}
	if got := x.completedKeys("crtsh"); !slices.Equal(got, crtsh) || !slices.Equal(got, []string{"example.com"}) {
		t.Errorf("crtsh keys changed: %v (was %v)", got, crtsh)
	}
}

func TestArchive_CapSettingIsValidatedAndDocumented(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"0", "-1", "many"} {
		x := archiveWorld(t)
		if code := x.passive("--archive-max-urls", bad); code != 2 {
			t.Errorf("--archive-max-urls %s: exit %d, want 2", bad, code)
		}
	}
	x := archiveWorld(t)
	x.h.Set("archive.max_urls", 4)
	x.mustPassive()
	if got := x.completedKeys("wayback"); !slices.Equal(got, []string{"example.com|urls=4"}) {
		t.Errorf("archive.max_urls in the config file ignored: %v", got)
	}

	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"--archive-max-urls", "20000"} {
		if !strings.Contains(h.Stdout.String(), want) {
			t.Errorf("help missing %q", want)
		}
	}
	topic := h.ProceduresHelp()
	for _, s := range []string{"httpprobe", "crawl"} {
		if clitest.ProcedureRow(topic, s) == "" {
			t.Errorf("help procedures does not list %s", s)
		}
	}
}

func TestArchive_AnExclusionAddedLaterHidesArchivedURLs(t *testing.T) {
	t.Parallel()
	x := archiveWorld(t)
	x.mustPassive()
	if n := len(x.urlSet()); n != 6 {
		t.Fatalf("urls = %v", x.urlSet())
	}
	x.mustPassive("-x", "b.example.com")
	for _, r := range x.urls() {
		if r["host"] == "b.example.com" {
			t.Errorf("urls.csv still lists an excluded host: %v", r)
		}
	}
	cur := len(current(x.urls()))
	if cur != 4 {
		t.Errorf("current urls = %d, want the 4 under a.example.com", cur)
	}
	if got := x.h.Total("urls"); got != cur {
		t.Errorf("summary urls = %d but the URL files have %d current rows: both must use the same filter", got, cur)
	}
}

// An archived URL the crawl fetched goes in urls.csv with its status; one nyx never fetched goes
// in unfetched-urls.csv, which has no status, title or technologies.
func TestArchive_UnfetchedURLsHaveTheirOwnFile(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.host("a.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":       page(`<html><body><a href="/linked">l</a></body></html>`),
		"/linked": page(`<html><head><title>Linked</title></head><body>linked</body></html>`),
	}))
	x.waybackURLs("http://a.example.com/linked", "http://a.example.com/old.php?sid=1")
	x.mustRun()

	fetched := x.table(clitest.Engagement, "urls.csv")
	if r := clitest.Find(fetched, "url", "http://a.example.com/linked"); r == nil || r["status"] != "200" || r["found_by"] != "crawl,wayback" {
		t.Errorf("urls.csv row for /linked = %v, want status 200 found by crawl,wayback", r)
	}
	if r := clitest.Find(fetched, "url", "http://a.example.com/old.php?sid=1"); r != nil {
		t.Errorf("urls.csv lists an unfetched URL: %v", r)
	}
	if hdr, _, _ := strings.Cut(x.file(clitest.Engagement, "unfetched-urls.csv"), "\n"); hdr != "url,host,found_by,current,first_seen,last_seen" {
		t.Errorf("unfetched-urls.csv header = %q", hdr)
	}
	unfetched := x.table(clitest.Engagement, "unfetched-urls.csv")
	if got := col(unfetched, "url"); !slices.Equal(got, []string{"http://a.example.com/old.php?sid=1"}) {
		t.Errorf("unfetched-urls.csv urls = %v", got)
	}
	if r := clitest.Find(unfetched, "url", "http://a.example.com/old.php?sid=1"); r == nil || r["host"] != "a.example.com" || r["found_by"] != "wayback" {
		t.Errorf("unfetched-urls.csv row = %v", r)
	}
}
