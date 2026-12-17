package procedures_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

func stateOf(w *world, procedure string) (string, string) {
	s := clitest.LastState(w.h.Events(), procedure)
	if s == nil {
		return "", ""
	}
	return s.StringValue("state"), s.StringValue("reason")
}

// assertUnlisted checks that a paid procedure without its key is left out of the run's output: it
// has no procedure state and no not_configured entry in the envelope.
func assertUnlisted(t *testing.T, w *world, procedure string) {
	t.Helper()
	if se := clitest.ProcedureEvents(w.h.Events(), procedure); len(se) != 0 {
		t.Errorf("%s has procedure states %v, want none without its key", procedure, se)
	}
	for _, nc := range w.h.Envelope().Data.NotConfigured {
		if nc.Procedure == procedure {
			t.Errorf("%s is listed as not configured (%s), want it left out", procedure, nc.Reason)
		}
	}
}

// --- Sources ---

func TestSources_KeylessSources(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"a.example.com\n*.example.com", "b.example.com", "off.example.org"}}, nil)
	w.waybackURLs("http://c.example.com/x", "https://c.example.com/y", "http://e.example.com/z")
	w.commonCrawl("CC-MAIN-2026-01", "http://d.example.com/p")
	for _, h := range []string{"a", "b", "c", "d", "e"} {
		w.dns.A(h+".example.com", "203.0.113.5")
	}
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := w.lines(clitest.Engagement, "subdomains.txt")
	for _, want := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("subdomains.txt missing %s: %v", want, got)
		}
	}
	if slices.Contains(got, "off.example.org") || slices.Contains(got, "*.example.com") {
		t.Errorf("out-of-root and wildcard names must not be recorded as subdomains: %v", got)
	}
	if got := w.lines(clitest.Engagement, "wildcard-excluded.txt"); len(got) != 0 {
		t.Errorf("no wildcard expected: %v", got)
	}
	crt := w.requests("crt.sh")
	if len(crt) == 0 || !strings.Contains(crt[0].URI, "exclude=expired") || !strings.Contains(crt[0].URI, "deduplicate=Y") {
		t.Errorf("crt.sh request: %+v", crt)
	}
	if len(w.requests("web.archive.org")) < 3 {
		t.Errorf("wayback should be paged (count + 2 pages): %d requests", len(w.requests("web.archive.org")))
	}
	// Look at Common Crawl's own observation, not whichever procedure's attributes a
	// name-keyed map happens to keep.
	ccAttrs := clitest.QueryStrings(t, w.h.OpenDB(clitest.Engagement), "SELECT attrs FROM observations WHERE kind='hostname' AND key='d.example.com' AND producer='commoncrawl'")
	if len(ccAttrs) != 1 || !strings.Contains(ccAttrs[0], "CC-MAIN-2026-01") {
		t.Errorf("Common Crawl index id missing from d.example.com attrs %v", ccAttrs)
	}
	for _, s := range []string{"crtsh", "wayback", "commoncrawl"} {
		if st, _ := stateOf(w, s); st != "done" {
			t.Errorf("%s state = %s", s, st)
		}
	}
	// A source with a free plan says it needs a key; a paid-only one is left out.
	for _, s := range []string{"virustotal", "securitytrails", "shodan-host"} {
		if st, reason := stateOf(w, s); st != "not-configured" || reason != "no key" {
			t.Errorf("%s = %s (%s), want not-configured (no key)", s, st, reason)
		}
	}
	for _, s := range []string{"shodan", "whoisxml"} {
		assertUnlisted(t, w, s)
	}
}

func TestSources_InternationalNamesAreStoredAsPunycode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{
		"example.com":         {"Bücher.Example.com.", "xn--bcher-kva.example.com"},
		"xn--caf-dma.example": {"zq7.café.example"},
	}, nil)
	w.dns.A("xn--bcher-kva.example.com", "203.0.113.5")
	w.dns.A("zq7.xn--caf-dma.example", "203.0.113.6")
	if code := w.run("--passive", "-e", clitest.Engagement, "example.com", "café.example"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := w.lines(clitest.Engagement, "subdomains.txt")
	for _, want := range []string{"xn--bcher-kva.example.com", "zq7.xn--caf-dma.example"} {
		if !slices.Contains(got, want) {
			t.Errorf("subdomains.txt missing %s: %v", want, got)
		}
	}
	for k := range w.obsAttrs(clitest.Engagement, "hostname") {
		if strings.ContainsAny(k, "üé") {
			t.Errorf("hostname stored in Unicode form: %q", k)
		}
	}
}

func TestSources_KeyedSources(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	keys := map[string]string{"virustotal": "vt-SECRET-1", "securitytrails": "st-SECRET-2", "shodan": "sh-SECRET-3", "whoisxml": "wx-SECRET-4"}
	for k, v := range keys {
		w.h.SetKey(k, v)
	}
	w.handle("www.virustotal.com", func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "vt-SECRET-1" {
			http.Error(rw, "bad key", http.StatusUnauthorized)
			return
		}
		_, _ = rw.Write([]byte(`{"data":[{"id":"vt.example.com"}],"meta":{}}`))
	})
	w.handle("api.securitytrails.com", func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("APIKEY") != "st-SECRET-2" {
			http.Error(rw, "bad key", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/domains/list") { // reverseip's search by address
			_, _ = rw.Write([]byte(`{"records":[],"record_count":0}`))
			return
		}
		_, _ = rw.Write([]byte(`{"subdomains":["st","mail"]}`))
	})
	w.handle("api.shodan.io", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "sh-SECRET-3" {
			http.Error(rw, "bad key", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/dns/domain/") { // shodan-dns
			_, _ = rw.Write([]byte(`{"domain":"example.com","subdomains":[],"data":[],"more":false}`))
			return
		}
		_, _ = rw.Write([]byte(`{"matches":[],"total":0}`))
	})
	// The sources this test does not exercise answer with nothing, so no job fails.
	w.handle("api.hackertarget.com", func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("No records found")) })
	w.handle("stat.ripe.net", jsonBody(`{"status":"ok","data":{"categories":[],"prefixes":[]}}`))
	w.handle("reverse-whois.whoisxmlapi.com", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"domainsCount":0,"domainsList":[]}`))
	})
	for _, n := range []string{"vt", "st", "mail"} {
		w.dns.A(n+".example.com", "203.0.113.5")
	}
	if code := w.run("--passive", "example.com", "--cidr", "198.51.100.0/30", "--org", "Acme Corp"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
	}
	got := w.lines(clitest.Engagement, "subdomains.txt")
	for _, want := range []string{"vt.example.com", "st.example.com", "mail.example.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("subdomains.txt missing %s: %v", want, got)
		}
	}
	for _, s := range []string{"virustotal", "securitytrails", "shodan", "whoisxml"} {
		if st, _ := stateOf(w, s); st != "done" {
			t.Errorf("%s = %s, want done", s, st)
		}
	}
	wx := w.requests("reverse-whois.whoisxmlapi.com")
	if len(wx) == 0 || !strings.Contains(wx[0].Body, "wx-SECRET-4") || !strings.Contains(wx[0].Body, "purchase") || wx[0].Method != http.MethodPost {
		t.Errorf("whoisxml request must carry the key in the body: %+v", wx)
	}
	for _, v := range keys {
		if hits := w.anywhere(clitest.Engagement, v); len(hits) > 0 {
			t.Errorf("key %q leaked into %v", v, hits)
		}
	}
}

// A rejected or exhausted key fails the procedure, records nothing, and is retried.
func TestSources_KeyFailuresAbortAndRetry(t *testing.T) {
	t.Parallel()
	for _, code := range []int{401, 403, 429} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.h.SetKey("virustotal", "vt-key")
			w.handle("www.virustotal.com", status(code))
			f := w.h.Partial(w.run("--concurrency", "1", "--passive", "example.com", "example.org"), true)
			if want := code == 429; f.Transient != want || !strings.Contains(f.Message, "virustotal") {
				t.Errorf("transient = %v, want %v: %+v", f.Transient, want, f)
			}
			if st, _ := stateOf(w, "virustotal"); st != "failed" {
				t.Errorf("state = %s, want failed", st)
			}
			if done := w.h.Completed(clitest.Engagement, "virustotal"); len(done) != 0 {
				t.Errorf("a rejected key must not be recorded as done: %v", done)
			}
			if n := len(w.requests("www.virustotal.com")); n != 1 {
				t.Errorf("the procedure should abort after the first rejection, saw %d requests", n)
			}
			// Fix the key: the same jobs run and complete.
			w.handle("www.virustotal.com", jsonBody(`{"data":[{"id":"fixed.example.com"}],"meta":{}}`))
			w.h.SetKey("virustotal", "vt-key-fixed")
			if c := w.run("--passive", "example.com"); c != 0 {
				t.Fatalf("exit %d", c)
			}
			if done := w.h.Completed(clitest.Engagement, "virustotal"); len(done) != 2 {
				t.Errorf("fixing the key should complete both roots: %v", done)
			}
			if !slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "fixed.example.com") {
				t.Errorf("subdomains.txt = %v", w.lines(clitest.Engagement, "subdomains.txt"))
			}
		})
	}
}

// Source-specific no-data 404s complete jobs rather than retrying indefinitely.
func TestSources_NotFoundIsNoData(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.SetKey("virustotal", "vt-key")
	w.handle("www.virustotal.com", status(404))
	w.handle("index.commoncrawl.org", func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "collinfo.json"):
			_, _ = rw.Write([]byte(`[{"id":"CC-MAIN-2026-01"}]`))
		case q.Get("page") == "0":
			http.Error(rw, "No Captures found for: *.example.com", http.StatusNotFound)
		case q.Get("page") == "1":
			_, _ = rw.Write([]byte(`{"url":"https://cc.example.com/"}` + "\n"))
		default:
			ccPastLastPage(rw, r, 1)
		}
	})
	w.dns.A("cc.example.com", "203.0.113.5")
	if c := w.run("--passive", "example.com"); c != 0 {
		t.Fatalf("exit %d", c)
	}
	for _, s := range []string{"virustotal", "commoncrawl"} {
		if st, _ := stateOf(w, s); st != "done" {
			t.Errorf("%s = %s, want done", s, st)
		}
		if done := w.h.Completed(clitest.Engagement, s); len(done) != 1 {
			t.Errorf("%s completed = %v, want the root's job", s, done)
		}
	}
	if !slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "cc.example.com") {
		t.Errorf("subdomains.txt = %v, want the name from the page after the empty one", w.lines(clitest.Engagement, "subdomains.txt"))
	}
}

func TestSources_TruncatedBodyIsAnError(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.handle("crt.sh", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`[{"name_value":"a.example.com"}`))
		_, _ = rw.Write([]byte(strings.Repeat(" ", 10<<20+1000)))
		_, _ = rw.Write([]byte(`]`))
	})
	w.run("--passive", "example.com")
	if st, _ := stateOf(w, "crtsh"); st != "failed" {
		t.Errorf("crtsh = %s, want failed", st)
	}
	if done := w.h.Completed(clitest.Engagement, "crtsh"); len(done) != 0 {
		t.Errorf("a truncated body must not be recorded as complete: %v", done)
	}
	w.crtsh(map[string][]string{"example.com": {"a.example.com"}}, nil)
	w.run("--passive", "example.com")
	if done := w.h.Completed(clitest.Engagement, "crtsh"); len(done) != 1 {
		t.Errorf("retry should complete: %v", done)
	}
}

// An unreadable shodan-dns answer fails the job with the cause, and an empty one fails it too.
func TestSources_UnreadableShodanDNSAnswerGivesTheCause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ body, want string }{
		{"<html>Service Unavailable</html>", "invalid character"},
		{"{}", "unreadable response"},
	} {
		w := newWorld(t)
		w.h.SetKey("shodan", "sh-key")
		w.handle("api.shodan.io", func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/dns/domain/") {
				_, _ = rw.Write([]byte(tc.body))
				return
			}
			http.NotFound(rw, r)
		})
		w.h.Partial(w.run("--passive", "example.com"), true)
		f := w.h.FailedJobs("shodan-dns")
		if len(f) != 1 || !strings.Contains(f[0].Err, "unreadable response") || !strings.Contains(f[0].Err, tc.want) {
			t.Errorf("body %q: failures = %q, want one naming %q", tc.body, f, tc.want)
		}
		if done := w.h.Completed(clitest.Engagement, "shodan-dns"); len(done) != 0 {
			t.Errorf("body %q: an unreadable answer was recorded as complete: %v", tc.body, done)
		}
	}
}

// An unreadable Wayback page count is a failure, not "zero pages, complete".
func TestSources_UnreadableWaybackPageCountIsAnError(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.handle("web.archive.org", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("<html>Service Unavailable</html>"))
	})
	w.run("--passive", "example.com")
	if st, _ := stateOf(w, "wayback"); st != "failed" {
		t.Errorf("wayback = %s, want failed", st)
	}
	if done := w.h.Completed(clitest.Engagement, "wayback"); len(done) != 0 {
		t.Errorf("an unreadable page count must not be recorded as complete: %v", done)
	}
}

// crt.sh and the Wayback Machine's CDX API are often slow, so they wait longer than the default
// HTTP timeout; other sources do not.
func TestSources_CrtshAndWaybackHaveALongerTimeout(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.Egress.HTTPTimeout = 150 * time.Millisecond
	slow := func(body func(r *http.Request) string) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			time.Sleep(450 * time.Millisecond)
			_, _ = rw.Write([]byte(body(r)))
		}
	}
	w.handle("crt.sh", slow(func(*http.Request) string { return `[{"name_value":"slow.example.com"}]` }))
	w.handle("web.archive.org", slow(func(r *http.Request) string {
		if r.URL.Query().Get("showNumPages") != "" {
			return "1\n"
		}
		return `[["original"],["https://archived.example.com/a"]]`
	}))
	w.handle("api.hackertarget.com", slow(func(*http.Request) string { return "fast.example.com,203.0.113.6\n" }))
	w.dns.A("slow.example.com", "203.0.113.5")
	w.run("--passive", "example.com")
	if st, _ := stateOf(w, "crtsh"); st != "done" {
		t.Errorf("crtsh should outlast the default timeout, got %s", st)
	}
	if st, _ := stateOf(w, "wayback"); st != "done" {
		t.Errorf("wayback should outlast the default timeout, got %s", st)
	}
	if st, _ := stateOf(w, "hackertarget"); st != "failed" {
		t.Errorf("hackertarget uses the default timeout and should fail, got %s", st)
	}
}

// --- Permutations ---

func permWorld(t *testing.T, words string) (*world, string) {
	t.Helper()
	w := newWorld(t)
	wl := clitest.WriteFile(t, t.TempDir(), "words.txt", words)
	w.crtsh(map[string][]string{"example.com": {"api.example.com", "api-both.example.com"}}, nil)
	w.dns.A("api.example.com", "203.0.113.5")
	w.dns.A("api-dev.example.com", "203.0.113.6") // a permutation that exists
	w.dns.A("dev.example.com", "203.0.113.7")     // a root-level permutation that exists
	w.dns.A("api-both.example.com", "203.0.113.8")
	return w, wl
}

func queriedPrefix(w *world, prefix string) []string {
	var out []string
	for _, n := range w.dns.Queried("A") {
		if strings.HasPrefix(n, prefix) {
			out = append(out, n)
		}
	}
	return out
}

func TestPermutations_PermutationsAreNeverSeeds(t *testing.T) {
	t.Parallel()
	w, wl := permWorld(t, "dev\nboth\n")
	if code := w.run("--passive", "--wordlist", wl, "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if st, _ := stateOf(w, "permutations"); st != "done" {
		t.Errorf("permutations must run under --passive, state %s", st)
	}
	hosts := w.lines(clitest.Engagement, "subdomains.txt")
	for _, want := range []string{"api-dev.example.com", "dev.example.com"} {
		if !slices.Contains(hosts, want) {
			t.Errorf("existing permutation %s not recorded: %v", want, hosts)
		}
	}
	if bad := queriedPrefix(w, "api-dev-"); len(bad) > 0 {
		t.Errorf("a permutation was used as a seed: %v", bad)
	}
	if bad := append(queriedPrefix(w, "devdev"), queriedPrefix(w, "dev1.")...); len(bad) > 0 {
		t.Errorf("a root-level permutation was used as a seed: %v", bad)
	}
	// api-both was found by crt.sh as well as generated, so it is a seed.
	if len(queriedPrefix(w, "api-both-")) == 0 {
		t.Error("a name also found by a real source must be a seed")
	}
	if len(queriedPrefix(w, "api-")) == 0 {
		t.Error("api must be permuted")
	}
}

// Seeding the apex would split it into the label "example" under "com" and
// query other registrants' domains.
func TestPermutations_ApexIsNotSeed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	wl := clitest.WriteFile(t, t.TempDir(), "words.txt", "dev\nmail\n")
	w.crtsh(map[string][]string{"example.com": {"example.com", "api.example.com"}}, nil)
	w.dns.A("api.example.com", "203.0.113.5")
	w.dns.A("example1.com", "203.0.113.99")
	w.run("--passive", "--wordlist", wl, "example.com")
	for _, n := range w.dns.Queried("A") {
		if n != "example.com" && !strings.HasSuffix(n, ".example.com") {
			t.Errorf("queried %s, which is not under the root", n)
		}
	}
	for _, r := range w.table(clitest.Engagement, "candidates.csv") {
		if r["type"] == "hostname" {
			t.Errorf("permutations produced a candidate: %v", r)
		}
	}
	if len(queriedPrefix(w, "api-")) == 0 {
		t.Error("api must still be permuted")
	}
}

func TestPermutations_Disabled(t *testing.T) {
	t.Parallel()
	w, wl := permWorld(t, "dev\n")
	w.run("--passive", "--wordlist", wl, "--no-permutations", "example.com")
	if st, reason := stateOf(w, "permutations"); st != "not-configured" || reason != "disabled" {
		t.Errorf("permutations = %s (%s)", st, reason)
	}
	if got := w.dns.Count("api-dev.example.com", "A") + w.dns.Count("dev.example.com", "A"); got != 0 {
		t.Errorf("no permutation names may be queried when disabled, got %d", got)
	}
}

// slowRootWorld is a world with no other source, so the only permutations job is the root's,
// whose twelve wordlist names all answer slowly; w03 exists.
func slowRootWorld(t *testing.T) (*world, string) {
	t.Helper()
	w := newWorld(t)
	var words, names []string
	for i := range 12 {
		words = append(words, fmt.Sprintf("w%02d", i))
		names = append(names, fmt.Sprintf("w%02d.example.com", i))
	}
	wl := clitest.WriteFile(t, t.TempDir(), "words.txt", strings.Join(words, "\n")+"\n")
	w.dns.A("w03.example.com", "203.0.113.6")
	w.dns.Slow(50*time.Millisecond, names...)
	return w, wl
}

// One job's names are looked up up to --concurrency at once rather than one after another.
func TestPermutations_OneJobsNamesAreLookedUpConcurrently(t *testing.T) {
	t.Parallel()
	w, wl := slowRootWorld(t)
	if code := w.run("--passive", "--concurrency", "4", "--wordlist", wl, "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
	}
	if got := w.dns.MaxSlowInFlight(); got < 2 || got > 4 {
		t.Errorf("at most %d of the root job's names were asked at once, want 2 to 4 (--concurrency 4)", got)
	}
	if hosts := w.lines(clitest.Engagement, "subdomains.txt"); !slices.Contains(hosts, "w03.example.com") {
		t.Errorf("the permutation that exists was not recorded: %v", hosts)
	}
}

// A timeout on one name fails the whole job, so none of its names is recorded and the next run
// asks them all again.
func TestPermutations_ATimeoutFailsTheWholeJob(t *testing.T) {
	t.Parallel()
	w, wl := slowRootWorld(t)
	w.dns.Drop("w07.example.com")
	args := []string{"--passive", "--concurrency", "4", "--wordlist", wl, "example.com"}
	w.run(args...)
	if done := w.h.Completed(clitest.Engagement, "permutations"); len(done) != 0 {
		t.Errorf("a timed-out lookup must not complete the job: %v", done)
	}
	if hosts := w.lines(clitest.Engagement, "subdomains.txt"); slices.Contains(hosts, "w03.example.com") {
		t.Errorf("a failed job recorded a name: %v", hosts)
	}
	w.dns.Undrop("w07.example.com")
	if code := w.run(args...); code != 0 {
		t.Fatalf("second run exit %d\n%s", code, w.h.Stderr.String())
	}
	if done := w.h.Completed(clitest.Engagement, "permutations"); len(done) != 1 {
		t.Errorf("the failed job must be retried and complete on the next run: %v", done)
	}
	if hosts := w.lines(clitest.Engagement, "subdomains.txt"); !slices.Contains(hosts, "w03.example.com") {
		t.Errorf("the retried job did not record the permutation that exists: %v", hosts)
	}
}

func TestPermutations_InvalidCapExits2(t *testing.T) {
	t.Parallel()
	w, _ := permWorld(t, "dev\n")
	if code := w.run("--passive", "--permutations-max", "0", "example.com"); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if w.dns.Total() != 0 {
		t.Error("nothing may be queried after a validation error")
	}
}

func TestPermutations_CapAndSettingsChangeJobs(t *testing.T) {
	t.Parallel()
	w, wl := permWorld(t, "dev\nboth\nstaging\ntest\nbeta\nold\nnew\nqa\n")
	w.run("--passive", "--wordlist", wl, "--permutations-max", "5", "example.com")
	var fromApi int
	for _, n := range w.dns.Queried("A") {
		label, _, _ := strings.Cut(n, ".")
		if strings.Contains(label, "api") && label != "api" && !strings.HasPrefix(label, "api-both-") {
			fromApi++
		}
	}
	if fromApi > 5+5 { // api and api-both are seeds; each is capped at 5
		t.Errorf("per-seed cap exceeded: %d names derived from api seeds", fromApi)
	}
	before := w.h.Completed(clitest.Engagement, "permutations")
	if len(before) == 0 {
		t.Fatal("no permutation jobs recorded")
	}
	w.run("--resume", "--passive", "--wordlist", wl, "--permutations-max", "6", "example.com")
	afterCap := w.h.Completed(clitest.Engagement, "permutations")
	if len(afterCap) <= len(before) {
		t.Errorf("changing the cap must create new seed jobs: %d -> %d", len(before), len(afterCap))
	}
	if err := os.WriteFile(wl, []byte("dev\nboth\nstaging\nextra\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.run("--resume", "--passive", "--wordlist", wl, "--permutations-max", "6", "example.com")
	afterWL := w.h.Completed(clitest.Engagement, "permutations")
	if len(afterWL) <= len(afterCap) {
		t.Errorf("changing the wordlist must create new jobs: %d -> %d", len(afterCap), len(afterWL))
	}
}

// --- Resolution ---

func TestResolution_UnresolvedAndCNAME(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"nx.example.com", "nodata.example.com", "fail.example.com", "www.example.com", "bad.example.com"}}, nil)
	w.dns.TXT("nodata.example.com", "just text") // exists, no A/AAAA
	w.dns.Rcode("fail.example.com", int(mdns.RcodeServerFailure))
	w.dns.CNAME("www.example.com", "lb.example.net")
	w.dns.A("lb.example.net", "203.0.113.10")
	w.owner("203.0.113.10", 64500, "ACME-NET")
	w.dns.CNAME("bad.example.com", "lb2.example.net")
	w.dns.A("lb2.example.net", "192.0.2.50")
	w.owner("192.0.2.50", 64500, "ACME-NET")
	if code := w.run("--passive", "-x", "192.0.2.0/24", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	attrs := w.obsAttrs(clitest.Engagement, "unresolved")
	for name, rcode := range map[string]string{"nx.example.com": "NXDOMAIN", "nodata.example.com": "NODATA", "fail.example.com": "SERVFAIL"} {
		if !strings.Contains(attrs[name], `"rcode":"`+rcode+`"`) {
			t.Errorf("%s unresolved attrs = %q, want rcode %s", name, attrs[name], rcode)
		}
	}
	if got := w.lines(clitest.Engagement, "unresolved.txt"); !slices.Equal(got, []string{"fail.example.com", "nodata.example.com", "nx.example.com"}) {
		t.Errorf("unresolved.txt = %v", got)
	}
	res := w.table(clitest.Engagement, "resolutions.csv")
	if clitest.Find(res, "name", "www.example.com") == nil {
		t.Fatalf("resolutions.csv = %v", res)
	}
	var wwwA, lbA, wwwCNAME bool
	for _, r := range res {
		wwwA = wwwA || (r["name"] == "www.example.com" && r["type"] == "A" && r["value"] == "203.0.113.10")
		lbA = lbA || (r["name"] == "lb.example.net" && r["type"] == "A")
		wwwCNAME = wwwCNAME || (r["name"] == "www.example.com" && r["type"] == "CNAME" && r["value"] == "lb.example.net")
	}
	if !wwwA || lbA || !wwwCNAME {
		t.Errorf("A record must be keyed to the queried name and the CNAME recorded as a link: wwwA=%v lbA=%v cname=%v", wwwA, lbA, wwwCNAME)
	}
	if ip := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", "203.0.113.10"); ip == nil || ip["port_eligible"] != "true" || !strings.Contains(ip["hostnames"], "www.example.com") {
		t.Errorf("host behind a CNAME must be port-eligible: %v", ip)
	}
	if ex := clitest.Find(w.table(clitest.Engagement, "excluded.csv"), "value", "bad.example.com"); ex == nil {
		t.Errorf("a host whose A record is in an excluded CIDR must be excluded: %s", w.file(clitest.Engagement, "excluded.csv"))
	}
}

func TestResolution_TimeoutIsTransient(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"slow.example.com"}}, nil)
	w.dns.A("slow.example.com", "203.0.113.5")
	w.dns.Drop("slow.example.com")
	w.run("--passive", "example.com")
	if slices.Contains(w.h.Completed(clitest.Engagement, "resolve"), "slow.example.com") {
		t.Error("a DNS timeout must not complete the job")
	}
	if len(w.obsAttrs(clitest.Engagement, "unresolved")) != 0 {
		t.Error("a timeout is not an unresolved name (and not a takeover signal)")
	}
	w.dns.Undrop("slow.example.com")
	w.run("--passive", "example.com")
	if !slices.Contains(w.h.Completed(clitest.Engagement, "resolve"), "slow.example.com") {
		t.Error("the failed job must be retried on the next run")
	}
	if clitest.Find(w.table(clitest.Engagement, "resolutions.csv"), "name", "slow.example.com") == nil {
		t.Error("the retry should record the resolution")
	}
}

// --- Wildcards ---

func TestWildcards(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"junk1.example.com", "junk2.example.com", "real.example.com"}}, nil)
	w.dns.Wildcard("example.com", "203.0.113.1", "203.0.113.2")
	w.dns.A("real.example.com", "203.0.113.50")
	w.owner("203.0.113.1", 64500, "ACME-NET")
	w.owner("203.0.113.2", 64500, "ACME-NET")
	w.owner("203.0.113.50", 64500, "ACME-NET")
	w.run("--passive", "--no-permutations", "example.com") // permutations would add many wildcard-only names

	if got := w.lines(clitest.Engagement, "wildcard-excluded.txt"); !slices.Equal(got, []string{"junk1.example.com", "junk2.example.com"}) {
		t.Errorf("wildcard-excluded.txt = %v", got)
	}
	if hosts := w.lines(clitest.Engagement, "subdomains.txt"); slices.Contains(hosts, "junk1.example.com") || !slices.Contains(hosts, "real.example.com") {
		t.Errorf("subdomains.txt = %v", hosts)
	}
	// resolutions.csv keeps a wildcard-only name's answers but marks them, so they are not read
	// as a real host's.
	want := map[string]string{"junk1.example.com": "yes", "junk2.example.com": "yes", "real.example.com": "no", "example.com": "no"}
	seen := map[string]bool{}
	for _, r := range w.table(clitest.Engagement, "resolutions.csv") {
		if m, ok := want[r["name"]]; ok {
			seen[r["name"]] = true
			if r["wildcard_match"] != m {
				t.Errorf("resolutions.csv row %v: wildcard_match = %q, want %q", r, r["wildcard_match"], m)
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("resolutions.csv has no row for %s", name)
		}
	}
	if got := w.probed(); !slices.Equal(got, []string{"example.com", "junk1.example.com", "real.example.com"}) {
		t.Errorf("ProbeHostnames = %v: want real plus one representative", got)
	}
	re := regexp.MustCompile(`^[a-z0-9]{16}\.example\.com$`)
	var random int
	for _, n := range w.dns.Queried("A") {
		if re.MatchString(n) {
			random++
		}
	}
	if random != 2 {
		t.Errorf("wildcard detection should query two random 16-char labels, saw %d", random)
	}
	for _, a := range []string{"203.0.113.1", "203.0.113.2"} {
		if ip := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", a); ip != nil && ip["port_eligible"] == "true" {
			t.Errorf("a wildcard-only name must not make %s eligible", a)
		}
	}
	if ip := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", "203.0.113.50"); ip == nil || ip["port_eligible"] != "true" {
		t.Errorf("real host should be eligible: %v", ip)
	}

	// A name discovered after the zone's job is still caught.
	w.crtsh(map[string][]string{"example.com": {"junk1.example.com", "junk2.example.com", "real.example.com", "junk3.example.com"}}, nil)
	w.h.Recon("--json", "--redo", "crtsh", "--rate-per-source", "1000", "--rate-dns", "100000", "--passive", "--no-permutations", "example.com")
	if got := w.lines(clitest.Engagement, "wildcard-excluded.txt"); !slices.Contains(got, "junk3.example.com") {
		t.Errorf("late name not excluded: %v", got)
	}
}

// Skip name generation beneath known wildcards while continuing to probe real hosts and roots.
func TestWildcards_WildcardWithDefaultPermutations(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"real.example.com"}}, nil)
	w.dns.Wildcard("example.com", "203.0.113.1", "203.0.113.2")
	w.dns.A("real.example.com", "203.0.113.50")
	w.run("--passive", "example.com")
	if excluded := w.lines(clitest.Engagement, "wildcard-excluded.txt"); len(excluded) != 0 {
		t.Fatalf("no names should have been generated under the wildcard, got %d wildcard-only: %v", len(excluded), excluded)
	}
	probed := w.probed()
	if len(probed) != 2 || !slices.Contains(probed, "example.com") || !slices.Contains(probed, "real.example.com") {
		t.Fatalf("probed = %v", probed)
	}
	if n := len(w.dns.Queried("A")); n > 20 {
		t.Errorf("%d names were queried; the wildcard zone should not have been permuted", n)
	}
}

// A wildcard-only name that another source found still gets exactly one
// representative probe: the smallest wildcard-only name.
func TestWildcards_WildcardOnlyNamesFromSourcesGetOneRepresentative(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"real.example.com", "b-fake.example.com", "a-fake.example.com", "c-fake.example.com"}}, nil)
	w.dns.Wildcard("example.com", "203.0.113.1", "203.0.113.2")
	w.dns.A("real.example.com", "203.0.113.50")
	w.run("--passive", "example.com")
	probed := w.probed()
	if len(probed) != 3 || !slices.Contains(probed, "example.com") || !slices.Contains(probed, "real.example.com") || !slices.Contains(probed, "a-fake.example.com") {
		t.Fatalf("probed = %v, want the root, the real host and a-fake as the representative", probed)
	}
}

// A sub-root's parents are not ours to probe.
func TestWildcards_SubRootDoesNotProbeItsParent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"corp.example.com": {"a.corp.example.com"}}, nil)
	w.dns.A("a.corp.example.com", "203.0.113.5")
	w.run("--passive", "--no-permutations", "corp.example.com")
	for _, n := range w.dns.Queried("A") {
		if n != "corp.example.com" && !strings.HasSuffix(n, ".corp.example.com") {
			t.Errorf("queried %s, outside the root corp.example.com", n)
		}
	}
}

func TestWildcards_WildcardByCNAME(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"x.example.com", "y.example.com", "z.example.com"}}, nil)
	w.dns.WildcardCNAME("example.com", "lb.example.net")
	w.dns.A("lb.example.net", "203.0.113.9")
	w.dns.CNAME("z.example.com", "other.example.net")
	w.dns.A("other.example.net", "203.0.113.77")
	w.run("--passive", "--no-permutations", "example.com")
	if got := w.lines(clitest.Engagement, "wildcard-excluded.txt"); !slices.Equal(got, []string{"x.example.com", "y.example.com"}) {
		t.Errorf("wildcard-excluded.txt = %v", got)
	}
}

// --- Providers and eligibility ---

func TestProviderHosts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"cdn.example.com", "dang.example.com", "plain.example.com"}}, nil)
	w.dns.CNAME("cdn.example.com", "d1.cloudfront.net")
	w.dns.A("d1.cloudfront.net", "203.0.113.20")
	w.dns.CNAME("dang.example.com", "gone.azurewebsites.net")
	w.dns.CNAME("plain.example.com", "mail.example.net")
	w.dns.A("mail.example.net", "203.0.113.21")
	w.owner("203.0.113.20", 64500, "ACME-NET")
	w.owner("203.0.113.21", 64500, "ACME-NET")
	w.run("--passive", "example.com")
	rows := w.table(clitest.Engagement, "provider-hosts.csv")
	if r := clitest.Find(rows, "hostname", "cdn.example.com"); r == nil || r["provider"] != "aws" || r["service"] != "CloudFront" ||
		r["evidence"] != "cname" || r["cname"] != "d1.cloudfront.net" || r["resolves"] != "true" {
		t.Errorf("cdn row = %v", r)
	}
	if r := clitest.Find(rows, "hostname", "dang.example.com"); r == nil || r["provider"] != "azure" || r["resolves"] != "false" {
		t.Errorf("dangling chain row = %v", r)
	}
	// An alias that leaves the root for a domain no entry lists is a third party's, named by
	// that domain.
	if r := clitest.Find(rows, "hostname", "plain.example.com"); r == nil || r["provider"] != "example.net" || r["service"] != "" ||
		r["evidence"] != "cname" || r["cname"] != "mail.example.net" || r["resolves"] != "true" {
		t.Errorf("unlisted third party row = %v", r)
	}
	ips := w.table(clitest.Engagement, "ips.csv")
	if r := clitest.Find(ips, "ip", "203.0.113.20"); r == nil || r["port_eligible"] != "false" || r["provider"] != "aws" || r["service"] != "CloudFront" {
		t.Errorf("an address behind a provider CNAME is shared even if its ASN is ordinary: %v", r)
	}
	if r := clitest.Find(ips, "ip", "203.0.113.21"); r == nil || r["port_eligible"] != "true" {
		t.Errorf("an unlisted third party's CNAME leaves the address eligible: %v", r)
	}
	if rows := w.table(clitest.Engagement, "provider-hosts.csv"); len(rows) != 3 {
		t.Errorf("one row per CNAME match, no duplicates from the address: %v", rows)
	}
	if got := w.providerHosts(); !slices.Contains(got, "cdn.example.com|aws") || !slices.Contains(got, "dang.example.com|azure") {
		t.Errorf("View.ProviderHosts = %v", got)
	}
}

func TestProviderLabelsAndSharedInfrastructure(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hosts := map[string]struct {
		addr   string
		asn    int
		holder string
	}{
		"ec2":    {"203.0.113.5", 16509, "AMAZON-02"},
		"cf":     {"192.0.2.5", 16509, "AMAZON-02"},
		"gcp":    {"100.64.1.1", 15169, "GOOGLE"},
		"azure":  {"20.1.1.1", 8075, "MICROSOFT-CORP"},
		"cdn":    {"104.16.0.5", 13335, "CLOUDFLARENET"},
		"aws2":   {"54.1.1.1", 16509, "AMAZON-02"},
		"plain":  {"100.65.0.1", 64500, "ACME-NET"},
		"nobody": {"100.66.0.1", 0, ""},
	}
	var names []string
	for h, v := range hosts {
		n := h + ".example.com"
		names = append(names, n)
		w.dns.A(n, v.addr)
		if v.asn != 0 {
			w.owner(v.addr, v.asn, v.holder)
		}
	}
	// Heroku runs on EC2-only ranges: only the CNAME shows the address is shared.
	names = append(names, "hk.example.com")
	w.dns.CNAME("hk.example.com", "x.herokudns.com")
	w.dns.A("x.herokudns.com", "203.0.113.9")
	w.owner("203.0.113.9", 16509, "AMAZON-02")
	w.crtsh(map[string][]string{"example.com": names}, nil)
	w.handle("ip-ranges.amazonaws.com", jsonBody(`{"prefixes":[
		{"ip_prefix":"203.0.113.0/24","region":"eu-west-1","service":"AMAZON"},
		{"ip_prefix":"203.0.113.0/24","region":"eu-west-1","service":"EC2"},
		{"ip_prefix":"192.0.2.0/24","region":"GLOBAL","service":"AMAZON"},
		{"ip_prefix":"192.0.2.0/24","region":"GLOBAL","service":"CLOUDFRONT"}],"ipv6_prefixes":[]}`))
	w.handle("www.gstatic.com", jsonBody(`{"prefixes":[{"ipv4Prefix":"100.64.0.0/16","service":"Google Cloud","scope":"europe-west1"}]}`))
	w.run("--passive", "example.com")
	ips := w.table(clitest.Engagement, "ips.csv")
	for _, c := range []struct{ ip, provider, service, eligible string }{
		{"203.0.113.5", "aws", "EC2", "true"},
		{"192.0.2.5", "aws", "CLOUDFRONT", "false"},
		{"100.64.1.1", "gcp", "europe-west1", "false"}, // no service is published: the region shows instead
		{"20.1.1.1", "azure", "", "false"},
		{"104.16.0.5", "cloudflare", "", "false"},
		{"54.1.1.1", "aws", "", "false"},
		{"100.65.0.1", "", "", "true"},
		{"203.0.113.9", "heroku", "Heroku", "false"},
	} {
		r := clitest.Find(ips, "ip", c.ip)
		if r == nil || r["provider"] != c.provider || r["service"] != c.service || r["port_eligible"] != c.eligible {
			t.Errorf("%s: %v, want provider=%q service=%q eligible=%s", c.ip, r, c.provider, c.service, c.eligible)
		}
	}
	if r := clitest.Find(ips, "ip", "100.66.0.1"); r == nil || r["owner"] != "unknown" || r["port_eligible"] != "false" {
		t.Errorf("unknown owner: %v", r)
	}
	ph := w.table(clitest.Engagement, "provider-hosts.csv")
	if r := clitest.Find(ph, "hostname", "cf.example.com"); r == nil || r["evidence"] != "range" || r["cname"] != "" {
		t.Errorf("an AWS apex ALIAS (A record, no CNAME) must be recognised by range: %v", r)
	}
	if clitest.Find(ph, "hostname", "ec2.example.com") != nil {
		t.Error("EC2-only is not shared infrastructure")
	}
}

func TestOwnerLookupFailureFailsClosed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"cdn.example.com"}}, nil)
	w.dns.A("cdn.example.com", "104.16.0.5")
	w.dns.RcodeSuffix("asn.cymru.com", int(mdns.RcodeServerFailure))
	// Remove the usual range evidence so only the failing owner source could identify this
	// address.
	w.handle("www.cloudflare.com", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ips-v4" {
			_, _ = rw.Write([]byte("100.70.0.0/24\n"))
			return
		}
		_, _ = rw.Write([]byte(cloudflareV6))
	})
	if f := w.h.Partial(w.run("--passive", "example.com"), true); !f.Transient || !strings.Contains(f.Message, "ipowner") {
		t.Errorf("a failed owner lookup is transient: %+v", f)
	}
	if st, _ := stateOf(w, "ipowner"); st != "failed" {
		t.Errorf("ipowner = %s, want failed", st)
	}
	r := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", "104.16.0.5")
	if r == nil || r["owner"] != "unknown" || r["port_eligible"] != "false" {
		t.Errorf("a CDN edge IP must not become a port-check target when the owner source fails: %v", r)
	}
}

// --- Organisation pivots ---

func TestOrganisationPivots(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.SetKey("whoisxml", "wx-key")
	w.crtsh(nil, map[string][]string{"Acme Corp": {"www.acme-global.com", "*.acme-global.net", "someone@acme-global.org"}})
	w.handle("reverse-whois.whoisxmlapi.com", jsonBody(`{"domainsCount":1,"domainsList":["acme-brands.com"]}`))
	var cats []string
	cats = append(cats, `{"value":"AS64500","description":"ACME-NET - Acme Corp"}`, `{"value":"AS64999","description":"UNRELATED - Other Co"}`)
	for i := range 12 {
		cats = append(cats, fmt.Sprintf(`{"value":"AS%d","description":"ACME-X%d - Acme Corp Ltd"}`, 65000+i, i))
	}
	w.handle("stat.ripe.net", func(rw http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "searchcomplete") {
			fmt.Fprintf(rw, `{"status":"ok","data":{"categories":[{"category":"ASNs","suggestions":[%s]}]}}`, strings.Join(cats, ","))
			return
		}
		res := strings.TrimPrefix(r.URL.Query().Get("resource"), "AS")
		fmt.Fprintf(rw, `{"status":"ok","data":{"prefixes":[{"prefix":"100.%d.%d.0/24"}]}}`, len(res)%200, len(res))
	})
	w.dns.A("www.example.com", "203.0.113.5")
	w.run("--passive", "--org", "Acme Corp", "example.com")
	cand := w.table(clitest.Engagement, "candidates.csv")
	for _, root := range []string{"acme-global.com", "acme-global.net", "acme-brands.com"} {
		if r := clitest.Find(cand, "value", root); r == nil || r["type"] != "root" {
			t.Errorf("root %s should be a candidate: %v", root, r)
		}
	}
	var nets int
	for _, r := range cand {
		if r["type"] == "netblock" {
			nets++
		}
	}
	if nets == 0 {
		t.Error("org-asn should record netblock candidates")
	}
	var prefixCalls int
	for _, rq := range w.requests("stat.ripe.net") {
		if strings.Contains(rq.URI, "announced-prefixes") {
			prefixCalls++
			if strings.Contains(rq.URI, "AS64999") {
				t.Error("an ASN whose holder does not match the organisation must be ignored")
			}
		}
	}
	if prefixCalls != 10 {
		t.Errorf("org-asn must cap at 10 ASNs, made %d announced-prefixes requests", prefixCalls)
	}
	for _, r := range w.table(clitest.Engagement, "scope.csv") {
		if r["type"] == "netblock" {
			t.Errorf("org-derived netblocks are candidates, never in scope: %v", r)
		}
	}
	for _, typ := range []string{"A", "AAAA", "PTR"} {
		for _, n := range w.dns.Queried(typ) {
			if strings.Contains(n, "acme-") || strings.HasSuffix(n, "in-addr.arpa") && strings.Contains(n, ".100.") {
				t.Errorf("candidates must not be enumerated, but %s %s was queried", typ, n)
			}
		}
	}
}

// --- Netblocks and reverse DNS ---

func TestReverseDNSAndShodan(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.SetKey("shodan", "sh-key")
	w.dns.PTR("198.51.100.1", "host1.example.com")
	w.dns.PTR("198.51.100.2", "ptr.other.org")
	w.dns.A("host1.example.com", "198.51.100.1")
	w.dns.A("elsewhere.example.com", "203.0.113.99")
	w.crtsh(map[string][]string{"example.com": {"elsewhere.example.com"}}, nil)
	w.owner("203.0.113.99", 64500, "ACME-NET")
	w.handle("api.shodan.io", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dns/domain/") { // shodan-dns, which this test is not about
			_, _ = rw.Write([]byte(`{"domain":"example.com","subdomains":[],"data":[],"more":false}`))
			return
		}
		if r.URL.Query().Get("page") != "" && r.URL.Query().Get("page") != "1" {
			_, _ = rw.Write([]byte(`{"matches":[],"total":1}`))
			return
		}
		_, _ = rw.Write([]byte(`{"matches":[{"ip_str":"198.51.100.3","hostnames":["shodan.other.org"]}],"total":1}`))
	})
	if code := w.run("--passive", "--cidr", "198.51.100.0/30", "example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
	}
	ptrs := w.dns.Queried("PTR")
	if len(ptrs) != 4 {
		t.Errorf("a /30 must be PTR-swept in full, queried %v", ptrs)
	}
	for _, p := range ptrs {
		if !strings.HasSuffix(p, ".100.51.198.in-addr.arpa") {
			t.Errorf("rdns must not run for non-scope IPs: %s", p)
		}
	}
	if !slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "host1.example.com") {
		t.Errorf("subdomains.txt = %v", w.lines(clitest.Engagement, "subdomains.txt"))
	}
	cand := w.table(clitest.Engagement, "candidates.csv")
	if clitest.Find(cand, "value", "ptr.other.org") == nil || clitest.Find(cand, "value", "shodan.other.org") == nil {
		t.Errorf("out-of-scope names should be candidates: %s", w.file(clitest.Engagement, "candidates.csv"))
	}
	ips := w.table(clitest.Engagement, "ips.csv")
	if r := clitest.Find(ips, "ip", "198.51.100.2"); r == nil || !strings.Contains(r["hostnames"], "ptr.other.org") {
		t.Errorf("PTR name must be recorded against the IP: %v", r)
	}
	if r := clitest.Find(ips, "ip", "198.51.100.3"); r == nil || !strings.Contains(r["hostnames"], "shodan.other.org") {
		t.Errorf("Shodan hostnames must be recorded against the IP: %v", r)
	}
	sh := w.requests("api.shodan.io")
	if len(sh) == 0 || !strings.Contains(sh[0].URI, "net%3A198.51.100.0%2F30") {
		t.Errorf("shodan query: %+v", sh)
	}
}

func TestReverseDNS_IPv6OnlyChecksFoundAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"v6.example.com"}}, nil)
	w.dns.A("v6.example.com", "2001:db8:1::5")
	w.dns.PTR("2001:db8:1::5", "v6ptr.example.com")
	w.dns.A("v6ptr.example.com", "2001:db8:1::5")
	if code := w.run("--passive", "--cidr", "2001:db8:1::/64", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if ptrs := w.dns.Queried("PTR"); len(ptrs) != 1 || !strings.HasPrefix(ptrs[0], "5.0.0.0.") {
		t.Errorf("only addresses found by other procedures are checked for IPv6: %v", ptrs)
	}
	if !slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "v6ptr.example.com") {
		t.Errorf("subdomains.txt = %v", w.lines(clitest.Engagement, "subdomains.txt"))
	}
}

// --- Plumbing ---

func TestPlumbing_FilesAndCounts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"b.example.com", "a.example.com", "nx.example.com"}}, nil)
	w.dns.A("a.example.com", "203.0.113.5")
	w.dns.A("b.example.com", "203.0.113.6")
	w.owner("203.0.113.5", 64500, "ACME-NET")
	w.owner("203.0.113.6", 64500, "ACME-NET")
	w.run("--passive", "example.com")
	evs := w.h.Events()
	counts := map[string]int{}
	for _, e := range clitest.OfType(evs, "count") {
		counts[e.StringValue("category")] = e.Num("n")
	}
	if counts["ips"] != 3 || counts["unresolved names"] != 1 {
		t.Errorf("counts = %v", counts)
	}
	snapshot := map[string]string{}
	for _, f := range []string{"subdomains.txt", "resolutions.csv", "unresolved.txt", "wildcard-excluded.txt", "ips.csv", "provider-hosts.csv"} {
		snapshot[f] = w.file(clitest.Engagement, f)
	}
	if !strings.HasPrefix(snapshot["subdomains.txt"], "a.example.com\nb.example.com\n") {
		t.Errorf("subdomains.txt must be sorted: %q", snapshot["subdomains.txt"])
	}
	hdr, _, _ := strings.Cut(snapshot["ips.csv"], "\n")
	if hdr != "ip,asn,owner,provider,service,in_scope,port_eligible,hostnames,registrant,registrant_netblock,registry,srv_ports,geo_country,geo_city,internetdb_tags,internetdb_cpes,internetdb_vulns,current,first_seen,last_seen" {
		t.Errorf("ips.csv header = %q", hdr)
	}
	if snapshot["provider-hosts.csv"] != "" || snapshot["wildcard-excluded.txt"] != "" {
		t.Errorf("files with no rows were written: %q %q", snapshot["provider-hosts.csv"], snapshot["wildcard-excluded.txt"])
	}
	if hdr, _, _ := strings.Cut(snapshot["resolutions.csv"], "\n"); hdr != "name,type,value,source,self_hosted,wildcard_match,historical_first_seen,historical_last_seen,current,first_seen,last_seen" {
		t.Errorf("resolutions.csv header = %q", hdr)
	}
	if r := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", "203.0.113.5"); r == nil || r["first_seen"] != "2026-11-01" || r["asn"] != "AS64500" {
		t.Errorf("ips row: %v", r)
	}
	// A resumed run changes nothing.
	w.run("--passive", "example.com")
	for f, before := range snapshot {
		if after := w.file(clitest.Engagement, f); after != before {
			t.Errorf("%s changed on an idle re-run", f)
		}
	}
	for _, f := range []string{"subdomains.txt", "ips.csv"} {
		if _, err := os.Stat(filepath.Join(w.h.Engagement(clitest.Engagement), f)); err != nil {
			t.Error(err)
		}
	}
}
