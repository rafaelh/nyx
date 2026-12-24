package procedures_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// The debug error pages the fake sites serve, in testdata/debugpages: each is a real framework's
// own answer, byte for byte. Django 6.1.4's is its technical 404 and Werkzeug 3.1.9's its
// traceback page, which was served with status 500.
const (
	debugPageDjango   = "django-404.html"
	debugPageWerkzeug = "werkzeug-500.html"
)

// debugPageAnswer serves a debug error page with the status, and then each of the extra texts
// after the end of its HTML.
func debugPageAnswer(t *testing.T, name string, code int, extra ...string) http.HandlerFunc {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "debugpages", name))
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, strings.Join(extra, "")...)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(body)
	}
}

// debugPageOr serves the paths of m, and other for anything else.
func debugPageOr(other http.HandlerFunc, m map[string]http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h, ok := m[r.URL.Path]; ok {
			h(w, r)
			return
		}
		other(w, r)
	}
}

// debugPageFix is a switch that takes the debug pages off a site.
type debugPageFix struct{ fixed atomic.Bool }

// until serves h until the site is fixed, and then an ordinary 404 page.
func (f *debugPageFix) until(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if f.fixed.Load() {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<title>Not found</title>"))
			return
		}
		h(w, r)
	}
}

// debugPagePaths is a sensitive_paths file with two paths: the signature of /matched is in the
// Django page, and that of /unmatched is in no page.
const debugPagePaths = `
- path: /matched
  signature: 'You.re seeing this error because'
- path: /unmatched
  signature: 'in no page at all'
`

// debugPageHosts serves each name over plain HTTP on an address of its own, and lists them all as
// names of example.com.
func (x *risk) debugPageHosts(hosts map[string]http.HandlerFunc) map[string]*site {
	x.t.Helper()
	sites := map[string]*site{}
	var names []string
	for name, h := range hosts {
		ip := fmt.Sprintf("203.0.113.%d", 5+len(names))
		names = append(names, name)
		x.host(name, ip)
		sites[name] = x.plain(ip, 80, h)
	}
	slices.Sort(names)
	x.names(names...)
	return sites
}

// debugPageDetail is the detail of the finding on service, which shows the frameworks, joined with
// ";", and one URL for each.
func debugPageDetail(service, frameworks string, urls ...string) string {
	return fmt.Sprintf("%s serves framework debug error pages (%s): %s", service, strings.Join(urls, ", "), frameworks)
}

// wantDebugPages checks that the current debug-page findings are one medium finding for each
// service of want, with its detail, and reports whether they are.
func (x *risk) wantDebugPages(when string, want map[string]string) bool {
	x.t.Helper()
	got, ok := map[string]string{}, true
	for _, r := range current(x.postureRows()) {
		if r["type"] != "debug-page" {
			continue
		}
		if _, dup := got[r["url"]]; dup {
			x.t.Errorf("%s: %s has more than one debug-page finding", when, r["url"])
			ok = false
		}
		got[r["url"]] = r["detail"]
		if r["severity"] != "medium" {
			x.t.Errorf("%s: the debug-page finding on %s is %q, want medium", when, r["url"], r["severity"])
			ok = false
		}
	}
	for service, detail := range want {
		if d, found := got[service]; !found {
			x.t.Errorf("%s: no debug-page finding on %s", when, service)
			ok = false
		} else if d != detail {
			x.t.Errorf("%s: debug-page finding on %s: detail %q, want %q", when, service, d, detail)
			ok = false
		}
	}
	for service, detail := range got {
		if _, wanted := want[service]; !wanted {
			x.t.Errorf("%s: debug-page finding on %s (%s), want none", when, service, detail)
			ok = false
		}
	}
	return ok
}

// A debug error page is found in every kind of response the probe, archived-pages and
// sensitive-paths receive, whatever its status and whether or not it matches a sensitive path's
// signature.
func TestDebugPage_FoundByEachSourceButTheCrawl(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	home := page("<title>Home</title>")
	django, werkzeug := debugPageAnswer(t, debugPageDjango, 404), debugPageAnswer(t, debugPageWerkzeug, 500)
	sites := x.debugPageHosts(map[string]http.HandlerFunc{
		"root.example.com":  routes(map[string]http.HandlerFunc{"/": werkzeug}),
		"chain.example.com": routes(map[string]http.HandlerFunc{"/": redirectTo(302, "/app"), "/app": django}),
		"hop.example.com": routes(map[string]http.HandlerFunc{"/home": home, "/": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/home")
			debugPageAnswer(t, debugPageDjango, 302)(w, r)
		}}),
		"icon.example.com":      routes(map[string]http.HandlerFunc{"/": home, "/favicon.ico": django}),
		"archive.example.com":   routes(map[string]http.HandlerFunc{"/": home, "/old": django}),
		"matched.example.com":   routes(map[string]http.HandlerFunc{"/": home, "/matched": debugPageAnswer(t, debugPageDjango, 200)}),
		"unmatched.example.com": routes(map[string]http.HandlerFunc{"/": home, "/unmatched": django}),
		"clean.example.com":     routes(map[string]http.HandlerFunc{"/": home}),
	})
	x.waybackURLs("http://archive.example.com/old")
	x.mustRun("--crawl-pages", "0", "--sensitive-paths", x.pathsFile(debugPagePaths))

	want := map[string]string{}
	for host, w := range map[string]struct{ path, framework string }{
		"root":      {"/", "Werkzeug"},
		"chain":     {"/app", "Django"},
		"hop":       {"/", "Django"},
		"icon":      {"/favicon.ico", "Django"},
		"archive":   {"/old", "Django"},
		"matched":   {"/matched", "Django"},
		"unmatched": {"/unmatched", "Django"},
	} {
		service := "http://" + host + ".example.com"
		want[service] = debugPageDetail(service, w.framework, service+w.path)
		if sites[host+".example.com"].count(w.path) == 0 {
			t.Errorf("precondition: %s%s was not requested", service, w.path)
		}
	}
	x.wantDebugPages("first run", want)
	if got := col(current(x.rows("risk-sensitive-paths.csv")), "url"); !slices.Equal(got, []string{"http://matched.example.com/matched"}) {
		t.Errorf("sensitive-path findings = %v, want only the path whose signature matched", got)
	}
	// A medium finding is a headline.
	if got := x.summaryTargets(); !slices.Contains(got, "http://root.example.com=medium") {
		t.Errorf("summary = %v, want the debug page of http://root.example.com", got)
	}
}

// A debug error page is found in the pages the crawl fetches, and in the answers to its requests
// for robots.txt and the sitemap.
func TestDebugPage_FoundByTheCrawl(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.debugPageHosts(map[string]http.HandlerFunc{
		"linked.example.com": routes(map[string]http.HandlerFunc{
			"/": page(`<title>Home</title><a href="/broken">broken</a>`), "/broken": debugPageAnswer(t, debugPageWerkzeug, 500)}),
		"robots.example.com": routes(map[string]http.HandlerFunc{
			"/": page("<title>Home</title>"), "/robots.txt": debugPageAnswer(t, debugPageDjango, 404)}),
	})
	x.mustRun()

	const linked, robots = "http://linked.example.com", "http://robots.example.com"
	x.wantDebugPages("first run", map[string]string{
		linked: debugPageDetail(linked, "Werkzeug", linked+"/broken"),
		robots: debugPageDetail(robots, "Django", robots+"/robots.txt"),
	})
}

// A service that shows two frameworks has one finding, which names both and the first URL of each
// in the frameworks' order, and cites every debug page seen on the service.
func TestDebugPage_OneFindingNamesTwoFrameworks(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	django, werkzeug := debugPageAnswer(t, debugPageDjango, 404), debugPageAnswer(t, debugPageWerkzeug, 500)
	x.debugPageHosts(map[string]http.HandlerFunc{"www.example.com": routes(map[string]http.HandlerFunc{
		"/":   page(`<title>Home</title><a href="/z2">2</a><a href="/z1">1</a><a href="/b">b</a><a href="/a">a</a>`),
		"/z1": django,
		"/z2": django,
		"/a":  werkzeug,
		"/b":  werkzeug,
	})})
	x.mustRun()

	const www = "http://www.example.com"
	if !x.wantDebugPages("first run", map[string]string{www: debugPageDetail(www, "Django;Werkzeug", www+"/z1", www+"/a")}) {
		return
	}

	if code := x.h.Run("recon", "findings", "--output-dir", x.h.OutputDir, "-e", clitest.Engagement,
		"--type", "debug-page", "--format", "record", "--ungrouped"); code != 0 {
		t.Fatalf("findings: exit %d\n%s", code, x.h.Stderr.String())
	}
	out := x.h.Stdout.String()
	if want := "VulnType: INFODISC\nSeverity: Medium\nCWE: CWE-489\nLocation: " + www + "\n"; !strings.Contains(out, want) {
		t.Errorf("the finding record lacks %q:\n%s", want, out)
	}
	_, line, _ := strings.Cut(out, "- Derived from: ")
	line, _, _ = strings.Cut(line, "\n")
	cited := strings.Split(line, "; ")
	slices.Sort(cited)
	if want := []string{
		"debug_page " + www + "|Django|" + www + "/z1", "debug_page " + www + "|Django|" + www + "/z2",
		"debug_page " + www + "|Werkzeug|" + www + "/a", "debug_page " + www + "|Werkzeug|" + www + "/b",
	}; !slices.Equal(cited, want) {
		t.Errorf("the finding cites %q, want every debug page of the service %q", cited, want)
	}
}

// A service reached by IP address is reported, and a SaaS-served host, which answers with the
// same page, is not.
func TestDebugPage_IPServiceIsReportedAndSaaSServedHostIsNot(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.names("help.example.com")
	x.dns.CNAME("help.example.com", "acme.zendesk.com")
	x.host("acme.zendesk.com", "203.0.113.20")
	saas := x.plain("203.0.113.20", 80, debugPageAnswer(t, debugPageWerkzeug, 500))
	x.open("198.51.100.7:8080", "")
	x.plain("198.51.100.7", 8080, debugPageAnswer(t, debugPageWerkzeug, 500))
	x.mustRun("--crawl-pages", "0", "--cidr", "198.51.100.0/24")

	if saas.count("/") == 0 || clitest.Find(current(x.services()), "url", "http://help.example.com") == nil {
		t.Errorf("precondition: the SaaS-served host was not probed: services %v", x.serviceURLs())
	}
	const ip = "http://198.51.100.7:8080"
	x.wantDebugPages("first run", map[string]string{ip: debugPageDetail(ip, "Werkzeug", ip+"/")})
}

// A debug page the probe reaches by a redirect belongs to the service that sent it, not to the
// one that redirected there, and is not reported when nyx lists no web service at its origin.
func TestDebugPage_RedirectedPageBelongsToItsOwnOrigin(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	django := debugPageAnswer(t, debugPageDjango, 404)
	x.names("from.example.com", "to.example.com", "away.example.com")
	x.host("from.example.com", "203.0.113.5")
	x.host("to.example.com", "203.0.113.6")
	x.host("away.example.com", "203.0.113.7")
	x.plain("203.0.113.5", 80, redirectTo(302, "http://to.example.com/app"))
	x.plain("203.0.113.6", 80, routes(map[string]http.HandlerFunc{"/": page("<title>Home</title>"), "/app": django}))
	x.plain("203.0.113.7", 80, redirectTo(302, "http://to.example.com:8081/app"))
	unlisted := x.plain("203.0.113.6", 8081, django) // answers, but no procedure finds a service there
	x.mustRun("--crawl-pages", "0")

	if unlisted.count("/app") == 0 || slices.Contains(x.serviceURLs(), "http://to.example.com:8081") {
		t.Errorf("precondition: port 8081 was asked for /app %d times, want it asked and not listed in %v", unlisted.count("/app"), x.serviceURLs())
	}
	const to = "http://to.example.com"
	x.wantDebugPages("first run", map[string]string{to: debugPageDetail(to, "Django", to+"/app")})
}

// A bot challenge is never read as a debug page, even with a debug page's body, whichever request
// it answers.
func TestDebugPage_BotChallengeIsNotMatched(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	challenged := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		debugPageAnswer(t, debugPageDjango, 403)(w, r)
	}
	home := page("<title>Home</title>")
	asked := map[string]string{
		"root.example.com": "/", "chain.example.com": "/app", "icon.example.com": "/favicon.ico",
		"linked.example.com": "/broken", "archive.example.com": "/old", "path.example.com": "/matched",
	}
	sites := x.debugPageHosts(map[string]http.HandlerFunc{
		"root.example.com":    challenged,
		"chain.example.com":   routes(map[string]http.HandlerFunc{"/": redirectTo(302, "/app"), "/app": challenged}),
		"icon.example.com":    routes(map[string]http.HandlerFunc{"/": home, "/favicon.ico": challenged}),
		"linked.example.com":  routes(map[string]http.HandlerFunc{"/": page(`<a href="/broken">broken</a>`), "/broken": challenged}),
		"archive.example.com": routes(map[string]http.HandlerFunc{"/": home, "/old": challenged}),
		"path.example.com":    routes(map[string]http.HandlerFunc{"/": home, "/matched": challenged}),
		// The same page without the challenge's header is a debug page.
		"control.example.com": routes(map[string]http.HandlerFunc{"/": debugPageAnswer(t, debugPageDjango, 403)}),
	})
	x.waybackURLs("http://archive.example.com/old")
	x.mustRun("--sensitive-paths", x.pathsFile(debugPagePaths))

	for host, path := range asked {
		if sites[host].count(path) == 0 {
			t.Errorf("precondition: http://%s%s was not requested", host, path)
		}
	}
	const control = "http://control.example.com"
	x.wantDebugPages("first run", map[string]string{control: debugPageDetail(control, "Django", control+"/")})
}

// The check sends no request of its own: a site that answers with debug pages receives exactly
// the requests it receives when it answers with ordinary pages of the same status.
func TestDebugPage_SendsNoRequestOfItsOwn(t *testing.T) {
	t.Parallel()
	const www = "http://www.example.com"
	requests := func(answer http.HandlerFunc, want map[string]string) []string {
		x := newRisk(t, "sensitive-paths")
		s := x.debugPageHosts(map[string]http.HandlerFunc{"www.example.com": debugPageOr(answer, map[string]http.HandlerFunc{
			"/": page(`<title>Home</title><a href="/broken">broken</a>`)})})["www.example.com"]
		x.waybackURLs(www + "/old")
		x.mustRun("--sensitive-paths", x.pathsFile(debugPagePaths))
		x.wantDebugPages("the run", want)
		var out []string
		for _, r := range s.requests() {
			out = append(out, fmt.Sprintf("%s %s %s", r.Method, r.Host, r.URI))
		}
		slices.Sort(out)
		return out
	}
	ordinary := requests(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<title>Not found</title>"))
	}, nil)
	debug := requests(debugPageAnswer(t, debugPageDjango, 404), map[string]string{www: debugPageDetail(www, "Django", www+"/broken")})
	if !slices.Equal(debug, ordinary) {
		t.Errorf("a site with debug pages was sent\n%s\nwant the requests an ordinary site is sent\n%s", strings.Join(debug, "\n"), strings.Join(ordinary, "\n"))
	}
}

// A --passive run sends the target nothing, and the finding of an earlier run stands.
func TestDebugPage_PassiveKeepsAnEarlierFinding(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	s := x.debugPageHosts(map[string]http.HandlerFunc{"www.example.com": debugPageOr(debugPageAnswer(t, debugPageDjango, 404),
		map[string]http.HandlerFunc{"/": page("<title>Home</title>")})})["www.example.com"]
	x.h.Set("sensitive_paths", x.pathsFile(debugPagePaths))
	x.mustRun("--crawl-pages", "0")
	const www = "http://www.example.com"
	want := map[string]string{www: debugPageDetail(www, "Django", www+"/favicon.ico")}
	x.wantDebugPages("first run", want)

	before := s.hits()
	x.mustPassive()
	if got := s.hits() - before; got != 0 {
		t.Errorf("--passive sent the target %d requests", got)
	}
	x.wantDebugPages("after --passive", want)
}

// Once the site is fixed, a plain run clears a finding seen by the probe, the crawl or
// sensitive-paths. One seen only by archived-pages, whose results a plain run keeps, stays until
// --redo archived-pages.
func TestDebugPage_RerunAfterTheSiteIsFixed(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	x.h.Set("sensitive_paths", x.pathsFile(debugPagePaths))
	var fix debugPageFix
	home := page("<title>Home</title>")
	django := fix.until(debugPageAnswer(t, debugPageDjango, 404))
	sites := x.debugPageHosts(map[string]http.HandlerFunc{
		"probe.example.com":   routes(map[string]http.HandlerFunc{"/": home, "/favicon.ico": django}),
		"crawl.example.com":   routes(map[string]http.HandlerFunc{"/": page(`<a href="/broken">broken</a>`), "/broken": django}),
		"path.example.com":    routes(map[string]http.HandlerFunc{"/": home, "/unmatched": django}),
		"archive.example.com": routes(map[string]http.HandlerFunc{"/": home, "/old": django}),
	})
	x.waybackURLs("http://archive.example.com/old")
	x.mustRun()
	want := map[string]string{}
	for host, path := range map[string]string{"probe": "/favicon.ico", "crawl": "/broken", "path": "/unmatched", "archive": "/old"} {
		service := "http://" + host + ".example.com"
		want[service] = debugPageDetail(service, "Django", service+path)
	}
	x.wantDebugPages("first run", want)

	fix.fixed.Store(true)
	x.mustRun()
	const archive = "http://archive.example.com"
	x.wantDebugPages("a plain run after the fix", map[string]string{archive: want[archive]})
	if got := sites["archive.example.com"].count("/old"); got != 1 {
		t.Errorf("after a plain run the archived page was requested %d times, want 1", got)
	}

	x.mustRun("--redo", "archived-pages")
	x.wantDebugPages("after --redo archived-pages", nil)
	if got := sites["archive.example.com"].count("/old"); got != 2 {
		t.Errorf("after --redo archived-pages the archived page was requested %d times, want 2", got)
	}
}

// An engagement made before nyx looked for debug pages does not gain the finding with --resume,
// which performs no finished job again; a plain run finds the page, but one that only
// archived-pages requests needs --redo archived-pages.
func TestDebugPage_ExistingEngagementGainsTheFindingWhenJobsRunAgain(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	django := debugPageAnswer(t, debugPageDjango, 404)
	sites := x.debugPageHosts(map[string]http.HandlerFunc{
		"probe.example.com":   routes(map[string]http.HandlerFunc{"/": page("<title>Home</title>"), "/favicon.ico": django}),
		"archive.example.com": routes(map[string]http.HandlerFunc{"/": page("<title>Home</title>"), "/old": django}),
	})
	x.waybackURLs("http://archive.example.com/old")
	x.mustRun()
	hits := func() int { return sites["probe.example.com"].hits() + sites["archive.example.com"].hits() }

	// Make the engagement look as it did before debug pages were recorded.
	db := x.h.OpenDB(clitest.Engagement)
	for _, q := range []string{"DELETE FROM observations WHERE kind IN ('debug_page','finding')", "DELETE FROM records WHERE kind IN ('debug_page','finding')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	before := hits()
	x.mustRun("--resume")
	if got := hits() - before; got != 0 {
		t.Errorf("--resume sent %d requests to services already checked", got)
	}
	x.wantDebugPages("--resume", nil)

	const probe, archive = "http://probe.example.com", "http://archive.example.com"
	want := map[string]string{probe: debugPageDetail(probe, "Django", probe+"/favicon.ico")}
	x.mustRun()
	x.wantDebugPages("a plain run", want)
	want[archive] = debugPageDetail(archive, "Django", archive+"/old")
	x.mustRun("--redo", "archived-pages")
	x.wantDebugPages("--redo archived-pages", want)
}

// debugPageDjangoSite is a site whose every path but its home page answers with Django's debug
// 404, as a Django service with DEBUG on does, with pages the crawl and archives name.
func debugPageDjangoSite(answer http.HandlerFunc) http.HandlerFunc {
	return debugPageOr(answer, map[string]http.HandlerFunc{
		"/": page(`<title>Home</title><a href="/b1">1</a><a href="/b2">2</a><a href="/b3">3</a><a href="/b4">4</a>`),
	})
}

// After a service with many debug pages, seen by every procedure that looks for them, is fixed,
// one verify performs all their jobs again and reports the finding gone.
func TestDebugPage_VerifyAfterTheFixReportsItGone(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	// verify reads its settings from the config file, so the run does too.
	x.h.Set("sensitive_paths", x.pathsFile(debugPagePaths))
	x.h.Set("rate.per_host", 1000)
	var fix debugPageFix
	x.debugPageHosts(map[string]http.HandlerFunc{
		"www.example.com": debugPageDjangoSite(fix.until(debugPageAnswer(t, debugPageDjango, 404))),
	})
	const www = "http://www.example.com"
	x.waybackURLs(www+"/old1", www+"/old2", www+"/old3")
	x.mustRun()
	if !x.wantDebugPages("first run", map[string]string{www: debugPageDetail(www, "Django", www+"/b1")}) {
		return
	}

	fix.fixed.Store(true)
	x.h.ResetOutput()
	if code := x.h.Run("recon", "verify", "--output-dir", x.h.OutputDir, "-e", clitest.Engagement, "--json", "web-posture "+www); code != 0 {
		t.Fatalf("verify: exit %d\nstdout %s\nstderr %s", code, x.h.Stdout.String(), x.h.Stderr.String())
	}
	var env struct {
		Data struct {
			Findings []struct {
				Status string `json:"status"`
				Type   string `json:"type"`
				Jobs   []struct {
					Procedure string `json:"procedure"`
					Key       string `json:"key"`
					Outcome   string `json:"outcome"`
				} `json:"jobs"`
			} `json:"findings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(x.h.Stdout.Bytes(), &env); err != nil {
		t.Fatalf("decode %s: %v", x.h.Stdout.String(), err)
	}
	if len(env.Data.Findings) != 1 || env.Data.Findings[0].Type != "debug-page" {
		t.Fatalf("verify reports %+v, want the one debug-page finding", env.Data.Findings)
	}
	f := env.Data.Findings[0]
	if f.Status != "gone" {
		t.Errorf("verify reports the finding %q, want gone", f.Status)
	}
	jobs := map[string]int{}
	for _, j := range f.Jobs {
		jobs[j.Procedure]++
		if j.Outcome != "rechecked" {
			t.Errorf("%s %s: %s, want rechecked", j.Procedure, j.Key, j.Outcome)
		}
	}
	for procedure, n := range map[string]int{"httpprobe": 1, "crawl": 1, "archived-pages": 3, "sensitive-paths": 2} {
		if jobs[procedure] != n {
			t.Errorf("verify performed %d %s jobs again, want %d", jobs[procedure], procedure, n)
		}
	}
	x.wantDebugPages("after verify", nil)
}

// No part of a debug page's body reaches the engagement directory, its state database included,
// or the output.
func TestDebugPage_NoResponseBodyIsStored(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	x.h.Set("sensitive_paths", x.pathsFile(debugPagePaths))
	// A comment after the page's own HTML leaves it a real debug page. It repeats the canary, so
	// that a stored body has a whole one wherever the database splits it.
	const canary = "debugpage-canary-5d1c7f"
	s := x.debugPageHosts(map[string]http.HandlerFunc{
		"www.example.com": debugPageDjangoSite(debugPageAnswer(t, debugPageDjango, 404, "<!-- ", strings.Repeat(canary+" ", 20), "-->\n")),
	})["www.example.com"]
	const www = "http://www.example.com"
	x.waybackURLs(www + "/old")
	x.mustRun()

	for _, path := range []string{"/favicon.ico", "/b1", "/robots.txt", "/old", "/matched", "/unmatched"} {
		if s.count(path) == 0 {
			t.Errorf("precondition: %s was not requested", path)
		}
	}
	x.wantDebugPages("first run", map[string]string{www: debugPageDetail(www, "Django", www+"/b1")})
	// The second text is from the page itself, before the canary.
	for _, text := range []string{canary, "Using the URLconf defined in"} {
		if hits := x.anywhere(clitest.Engagement, text); len(hits) != 0 {
			t.Errorf("part of a response body (%q) is in %v", text, hits)
		}
	}
}
