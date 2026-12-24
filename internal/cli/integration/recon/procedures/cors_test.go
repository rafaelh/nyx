package procedures_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
)

// The two Origin values the CORS check sends.
const (
	corsSite = "https://origin-check.example"
	corsNull = "null"
)

// corsReq is one request a corsFake received, with its headers.
type corsReq struct {
	Method, URI string
	Header      http.Header
}

// corsFake is a web service that keeps every request it receives. It answers a request that has
// an Origin header as answer says, and any other with an ordinary page.
type corsFake struct {
	mu     sync.Mutex
	reqs   []corsReq
	answer http.HandlerFunc
}

func (f *corsFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, corsReq{Method: r.Method, URI: r.URL.RequestURI(), Header: r.Header.Clone()})
	h := f.answer
	f.mu.Unlock()
	if len(r.Header.Values("Origin")) == 0 {
		h = page("<title>Home</title>")
	}
	h(w, r)
}

// set changes how the service answers a request that has an Origin header.
func (f *corsFake) set(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = h
}

func (f *corsFake) requests() []corsReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// checks are the requests that carried an Origin header, in the order they came.
func (f *corsFake) checks() []corsReq {
	return slices.DeleteFunc(f.requests(), func(r corsReq) bool { return len(r.Header.Values("Origin")) == 0 })
}

// corsOrigins are the Origin values of the requests, sorted.
func corsOrigins(reqs []corsReq) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, r.Header.Values("Origin")...)
	}
	slices.Sort(out)
	return out
}

// corsBoth is corsOrigins of one full check of a service.
var corsBoth = []string{corsSite, corsNull}

// corsAccept lets each of the origins read its answer with credentials, and sends any other
// origin neither header.
func corsAccept(origins ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); slices.Contains(origins, o) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		page("<title>Home</title>")(w, r)
	}
}

// corsWorld is a web world that runs the CORS check, and any other risk procedure named, against
// the names tests add with corsHost.
func corsWorld(t *testing.T, procedures ...string) *risk {
	t.Helper()
	return newRisk(t, append([]string{"cors"}, procedures...)...)
}

// corsHost serves name over plain HTTP on ip.
func (x *risk) corsHost(name, ip string, answer http.HandlerFunc) *corsFake {
	x.t.Helper()
	f := &corsFake{answer: answer}
	x.host(name, ip)
	x.plain(ip, 80, f.serve)
	return f
}

// corsOne is a world with one service, http://www.example.com.
func corsOne(t *testing.T, answer http.HandlerFunc) (*risk, *corsFake) {
	t.Helper()
	x := corsWorld(t)
	x.names("www.example.com")
	return x, x.corsHost("www.example.com", "203.0.113.5", answer)
}

// corsFindings are the current cors-credentials rows of risk-web-posture.csv.
func (x *risk) corsFindings() []map[string]string {
	return slices.DeleteFunc(current(x.postureRows()), func(r map[string]string) bool { return r["type"] != "cors-credentials" })
}

// wantCORS checks that the current cors-credentials findings are one medium finding per service
// of want, each saying the origins it accepted.
func (x *risk) wantCORS(when string, want map[string]string) {
	x.t.Helper()
	rows := x.corsFindings()
	if got, urls := col(rows, "url"), slices.Sorted(maps.Keys(want)); !slices.Equal(got, urls) {
		x.t.Errorf("%s: cors-credentials findings on %v, want %v", when, got, urls)
		return
	}
	for _, r := range rows {
		detail := r["url"] + " lets another site read responses with the user's credentials; origins accepted: " + want[r["url"]]
		if r["severity"] != "medium" || r["detail"] != detail {
			x.t.Errorf("%s: finding severity %q detail %q, want medium %q", when, r["severity"], r["detail"], detail)
		}
	}
}

// corsEvidence are the exported cors_check records by service.
func (x *risk) corsEvidence() map[string]clitest.ExLine {
	x.t.Helper()
	e := clitest.Export(x.h, "-e", clitest.Engagement)
	if e.Code != 0 {
		x.t.Fatalf("export: exit %d\n%s", e.Code, e.Stderr)
	}
	out := map[string]clitest.ExLine{}
	for _, l := range e.Lines(x.t) {
		if l.StringValue("kind") == "cors_check" {
			out[l.StringValue("key")] = l
		}
	}
	return out
}

// Each service that repeats a sent origin and allows credentials has one medium finding naming the
// origins it accepted, the made-up site first. Any origin (*), and an origin without credentials,
// are no finding.
func TestCORS_FindingNamesTheAcceptedOrigins(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	fakes := map[string]*corsFake{}
	var names []string
	for i, s := range []struct {
		name   string
		answer http.HandlerFunc
	}{
		{"both", corsAccept(corsSite, corsNull)},
		{"site", corsAccept(corsSite)},
		{"null", corsAccept(corsNull)},
		{"none", corsAccept()},
		{"any", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			page("<title>Home</title>")(w, r)
		}},
		{"anonymous", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			page("<title>Home</title>")(w, r)
		}},
	} {
		name := s.name + ".example.com"
		names = append(names, name)
		fakes[name] = x.corsHost(name, fmt.Sprintf("203.0.113.%d", i+5), s.answer)
	}
	x.names(names...)
	x.mustRun("--crawl-pages", "0")

	x.wantCORS("first run", map[string]string{
		"http://both.example.com": corsSite + ";" + corsNull,
		"http://site.example.com": corsSite,
		"http://null.example.com": corsNull,
	})
	for name, f := range fakes {
		if got := corsOrigins(f.checks()); !slices.Equal(got, corsBoth) {
			t.Errorf("%s was sent the origins %v, want %v", name, got, corsBoth)
		}
	}
}

// The evidence behind a finding holds each accepted origin, the response status and the two
// response headers, the finding cites it, and a service that accepts no origin has none. The
// finding's report record gives its class.
func TestCORS_EvidenceAndReportClass(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("both.example.com", "site.example.com", "none.example.com")
	x.corsHost("both.example.com", "203.0.113.5", corsAccept(corsSite, corsNull))
	x.corsHost("site.example.com", "203.0.113.6", corsAccept(corsSite))
	x.corsHost("none.example.com", "203.0.113.7", corsAccept())
	x.mustRun("--crawl-pages", "0")

	evidence := x.corsEvidence()
	if got, want := slices.Sorted(maps.Keys(evidence)), []string{"http://both.example.com", "http://site.example.com"}; !slices.Equal(got, want) {
		t.Errorf("evidence for %v, want %v", got, want)
	}
	for service, accepted := range map[string]int{"http://both.example.com": 2, "http://site.example.com": 1} {
		b, err := json.Marshal(evidence[service].Attrs())
		if err != nil {
			t.Fatal(err)
		}
		attrs := string(b)
		// The site is the origin sent and the Access-Control-Allow-Origin value; "true" is the
		// Access-Control-Allow-Credentials value of each accepted origin.
		if strings.Count(attrs, corsSite) < 2 || strings.Count(attrs, "true") < accepted || strings.Count(attrs, "200") < accepted {
			t.Errorf("%s: evidence = %s, want the origin, the status and both header values for %d accepted origins", service, attrs, accepted)
		}
		if has := strings.Count(attrs, corsNull) >= 2; has != (accepted == 2) {
			t.Errorf("%s: evidence = %s, null in it = %v, want %v", service, attrs, has, accepted == 2)
		}
	}

	if code := x.h.Run("recon", "findings", "--output-dir", x.h.OutputDir, "-e", clitest.Engagement,
		"--type", "cors-credentials", "--format", "record", "--ungrouped"); code != 0 {
		t.Fatalf("findings: exit %d\n%s", code, x.h.Stderr.String())
	}
	out := x.h.Stdout.String()
	for _, want := range []string{
		"VulnType: CONFIG\nSeverity: Medium\nCWE: CWE-942\nLocation: http://both.example.com\n",
		"VulnType: CONFIG\nSeverity: Medium\nCWE: CWE-942\nLocation: http://site.example.com\n",
		"cors_check http://both.example.com\n", "cors_check http://site.example.com\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the finding records lack %q:\n%s", want, out)
		}
	}
}

// A service gets exactly two requests from the check, GETs of / that differ from the probe's only
// in their Origin header: one naming the made-up site and one null.
func TestCORS_SendsTwoGETsOfTheRoot(t *testing.T) {
	t.Parallel()
	x, f := corsOne(t, corsAccept(corsSite, corsNull))
	x.mustRun("--crawl-pages", "0")

	var probe []corsReq
	for _, r := range f.requests() {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			t.Errorf("the service received %s %s, want only GET or HEAD", r.Method, r.URI)
		}
		if r.URI == "/" && len(r.Header.Values("Origin")) == 0 {
			probe = append(probe, r)
		}
	}
	if len(probe) != 1 {
		t.Fatalf("the service received %d requests for / with no Origin, want the probe's one", len(probe))
	}
	checks := f.checks()
	if got := corsOrigins(checks); !slices.Equal(got, corsBoth) {
		t.Errorf("Origin values sent = %v, want %v, each once", got, corsBoth)
	}
	for _, r := range checks {
		if r.Method != http.MethodGet || r.URI != "/" {
			t.Errorf("the check sent %s %s, want GET /", r.Method, r.URI)
		}
		h := r.Header.Clone()
		h.Del("Origin")
		if !maps.EqualFunc(h, probe[0].Header, slices.Equal[[]string]) {
			t.Errorf("the check's other headers = %v, want the probe's, %v", h, probe[0].Header)
		}
	}
}

// A redirect is judged by its own headers and never followed.
func TestCORS_RedirectIsJudgedAndNotFollowed(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("hop.example.com", "landing.example.com")
	// redirecting answers / with a redirect whose headers are first's, and /landing as next does.
	redirecting := func(first, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				next(w, r)
				return
			}
			first(w, r)
		}
	}
	hop := x.corsHost("hop.example.com", "203.0.113.5", redirecting(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		redirectTo(302, "/landing")(w, r)
	}, corsAccept()))
	landing := x.corsHost("landing.example.com", "203.0.113.6", redirecting(redirectTo(302, "/landing"), corsAccept(corsSite, corsNull)))
	x.mustRun("--crawl-pages", "0")

	x.wantCORS("a redirect", map[string]string{"http://hop.example.com": corsSite + ";" + corsNull})
	for name, f := range map[string]*corsFake{"hop": hop, "landing": landing} {
		if got := corsOrigins(f.checks()); !slices.Equal(got, corsBoth) {
			t.Errorf("%s was sent the origins %v, want %v", name, got, corsBoth)
		}
		for _, r := range f.requests() {
			if r.URI == "/landing" {
				t.Errorf("%s: the redirect was followed with Origin %q", name, r.Header.Get("Origin"))
			}
		}
	}
}

// corsFailFor answers a request for origin with fail, and any other with no CORS headers.
func corsFailFor(origin string, fail http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == origin {
			fail(w, r)
			return
		}
		corsAccept()(w, r)
	}
}

// corsHang never answers.
func corsHang(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// corsCut sends headers that accept the origin, then drops the connection within the body.
func corsCut(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Content-Length", "100")
	_, _ = w.Write([]byte("<title>"))
	w.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}

// A service that does not answer either request fails the check: the failure is reported, the
// earlier finding stands, and the next run asks again.
func TestCORS_NoAnswerFailsTheCheck(t *testing.T) {
	t.Parallel()
	const service = "https://www.example.com"
	at := hostPort("203.0.113.5", 443)
	for name, c := range map[string]struct {
		answer http.HandlerFunc // how the service answers the check, if it can be reached
		dial   func(t *testing.T) string
		errHas string
	}{
		"a timeout for the made-up site":  {answer: corsFailFor(corsSite, corsHang), errHas: egress.ErrHTTPTimeout.Error()},
		"a timeout for null":              {answer: corsFailFor(corsNull, corsHang), errHas: egress.ErrHTTPTimeout.Error()},
		"a body cut for the made-up site": {answer: corsFailFor(corsSite, corsCut)},
		"a body cut for null":             {answer: corsFailFor(corsNull, corsCut)},
		"a refused connection":            {dial: func(*testing.T) string { return refusedAddr }},
		"a failed TLS handshake": {dial: func(t *testing.T) string {
			t.Helper()
			// A plain HTTP server on the HTTPS port.
			srv := httptest.NewServer(page("<title>Home</title>"))
			t.Cleanup(srv.Close)
			return srv.Listener.Addr().String()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := corsWorld(t)
			x.names("www.example.com")
			x.host("www.example.com", "203.0.113.5")
			f := &corsFake{answer: corsAccept(corsSite, corsNull)}
			x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "www.example.com", dns: []string{"www.example.com"}}), f.serve)
			accepted := map[string]string{service: corsSite + ";" + corsNull}
			x.mustRun("--crawl-pages", "0")
			x.wantCORS("before the failure", accepted)

			// The probe is left out of the re-runs, so only the check meets the failure.
			f.set(corsAccept())
			served, timeout := x.h.Egress.DialMap[at], x.h.Egress.HTTPTimeout
			if c.answer != nil {
				f.set(c.answer)
				x.h.Egress.HTTPTimeout = 500 * time.Millisecond
			}
			if c.dial != nil {
				x.h.Egress.DialMap[at] = c.dial(t)
			}
			x.partialRun("cors", 1, "--crawl-pages", "0", "--skip", "httpprobe")
			if st := x.state("cors"); st.Num("failed") != 1 {
				t.Errorf("state = %v, want 1 failed job", st)
			}
			if failed := x.h.FailedJobs("cors"); len(failed) != 1 || !strings.Contains(failed[0].Key, service) || !strings.Contains(failed[0].Err, c.errHas) {
				t.Errorf("failed jobs = %+v, want one for %s with %q", failed, service, c.errHas)
			}
			x.wantCORS("after the failure", accepted)

			f.set(corsAccept())
			x.h.Egress.DialMap[at], x.h.Egress.HTTPTimeout = served, timeout
			before := len(f.checks())
			x.mustRun("--resume", "--crawl-pages", "0", "--skip", "httpprobe")
			if got := corsOrigins(f.checks()[before:]); !slices.Equal(got, corsBoth) {
				t.Errorf("the next run sent the origins %v, want %v", got, corsBoth)
			}
			x.wantCORS("once the service accepts no origin", nil)
		})
	}
}

// One service that does not answer does not stop the check of the others: their findings are
// made, the failure is reported, and the next run asks only the one that failed.
func TestCORS_OneFailureLeavesTheOthers(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("a.example.com", "b.example.com", "c.example.com")
	a := x.corsHost("a.example.com", "203.0.113.5", corsAccept(corsSite, corsNull))
	b := x.corsHost("b.example.com", "203.0.113.6", corsCut)
	c := x.corsHost("c.example.com", "203.0.113.7", corsAccept(corsNull))
	x.partialRun("cors", 1, "--crawl-pages", "0")

	want := map[string]string{"http://a.example.com": corsSite + ";" + corsNull, "http://c.example.com": corsNull}
	x.wantCORS("while b does not answer", want)
	if failed := x.h.FailedJobs("cors"); len(failed) != 1 || !strings.Contains(failed[0].Key, "http://b.example.com") {
		t.Errorf("failed jobs = %+v, want one for http://b.example.com", failed)
	}

	b.set(corsAccept(corsSite))
	before := len(b.checks())
	x.mustRun("--resume", "--crawl-pages", "0")
	want["http://b.example.com"] = corsSite
	x.wantCORS("once b answers", want)
	if got := corsOrigins(b.checks()[before:]); !slices.Equal(got, corsBoth) {
		t.Errorf("the next run sent b the origins %v, want %v", got, corsBoth)
	}
	if na, nc := len(a.checks()), len(c.checks()); na != 2 || nc != 2 {
		t.Errorf("a and c were sent %d and %d requests, want 2 each, all in the first run", na, nc)
	}
}

// A bot challenge to either request adds no finding, leaves an earlier one, and is the last
// request the service gets in that run. The next plain re-run asks again.
func TestCORS_Challenge(t *testing.T) {
	t.Parallel()
	for name, nth := range map[string]int{"on the first request": 1, "on the second request": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x, f := corsOne(t, nil)
			// challengeAfter accepts the origin of nth-1 checks and answers the rest with a challenge.
			challengeAfter := func() http.HandlerFunc {
				var mu sync.Mutex
				n := 0
				return func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					n++
					ok := n < nth
					mu.Unlock()
					if ok {
						corsAccept(corsSite, corsNull)(w, r)
						return
					}
					sgChallenge(w, r)
				}
			}
			// challenged runs nyx against the challenge and checks what the service was sent.
			challenged := func(when string) {
				t.Helper()
				before := len(f.checks())
				f.set(challengeAfter())
				x.mustRun("--crawl-pages", "0")
				if got := len(f.checks()) - before; got != nth {
					t.Errorf("%s: the check sent %d requests, want %d, none after the challenge", when, got, nth)
				}
				if reqs := f.requests(); len(reqs[len(reqs)-1].Header.Values("Origin")) == 0 {
					t.Errorf("%s: %s was requested after the challenge", when, reqs[len(reqs)-1].URI)
				}
				if w := x.warnings(); !strings.Contains(w, "cors: 1 job got a SiteGround bot challenge") {
					t.Errorf("%s: warnings = %q, want one saying the check met a challenge", when, w)
				}
			}
			answered := func(answer http.HandlerFunc) {
				t.Helper()
				before := len(f.checks())
				f.set(answer)
				x.mustRun("--crawl-pages", "0")
				if got := corsOrigins(f.checks()[before:]); !slices.Equal(got, corsBoth) {
					t.Errorf("the re-run after a challenge sent the origins %v, want %v", got, corsBoth)
				}
			}

			challenged("first run")
			x.wantCORS("a challenge", nil)
			answered(corsAccept(corsSite, corsNull))
			accepted := map[string]string{"http://www.example.com": corsSite + ";" + corsNull}
			x.wantCORS("the challenge lifted", accepted)
			challenged("re-run")
			x.wantCORS("a challenge after a finding", accepted)
			answered(corsAccept())
			x.wantCORS("the challenge lifted and no origin accepted", nil)
		})
	}
}

// A service that answered this run's probe with a bot challenge is not sent the check's requests.
func TestCORS_NotSentToAServiceAlreadyChallenged(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	s := x.plain("203.0.113.5", 80, sgChallenge)
	x.mustRun("--crawl-pages", "0")
	if n := s.hits(); n != 1 {
		t.Errorf("the service received %d requests, want only the probe's", n)
	}
	if w := x.warnings(); !strings.Contains(w, "cors: 1 job got a SiteGround bot challenge") {
		t.Errorf("warnings = %q, want one saying the check met a challenge", w)
	}
}

// --resume asks no checked service again, whether or not it accepted an origin. A plain re-run
// asks again, and gives the same finding.
func TestCORS_ResumeAndRerun(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("open.example.com", "shut.example.com")
	fakes := []*corsFake{
		x.corsHost("open.example.com", "203.0.113.5", corsAccept(corsSite, corsNull)),
		x.corsHost("shut.example.com", "203.0.113.6", corsAccept()),
	}
	want := map[string]string{"http://open.example.com": corsSite + ";" + corsNull}
	for _, run := range []struct {
		name string
		args []string
		sent int // to each service, in all runs so far
	}{
		{"first run", nil, 2},
		{"--resume", []string{"--resume"}, 2},
		{"re-run", nil, 4},
	} {
		x.mustRun(append(run.args, "--crawl-pages", "0")...)
		x.wantCORS(run.name, want)
		for i, f := range fakes {
			if n := len(f.checks()); n != run.sent {
				t.Errorf("%s: service %d has been sent %d requests, want %d", run.name, i, n, run.sent)
			}
		}
	}
	if rows := x.postureRows(); len(rows) != 1 {
		t.Errorf("rows after the re-run = %v, want the one finding", rows)
	}
}

// The check asks the services the sensitive-path check does: not one a SaaS platform serves, nor
// an HTTP one that only redirects to its HTTPS one. A service reached by IP address is asked and
// reported.
func TestCORS_WhichServicesAreAsked(t *testing.T) {
	t.Parallel()
	x := corsWorld(t)
	x.names("help.example.com", "www.example.com")
	x.dns.CNAME("help.example.com", "acme.zendesk.com")
	accept := corsAccept(corsSite, corsNull)
	saas := x.corsHost("acme.zendesk.com", "203.0.113.13", accept)
	x.host("www.example.com", "203.0.113.5")
	secure := &corsFake{answer: accept}
	x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "www.example.com", dns: []string{"www.example.com"}}), secure.serve)
	var upgraded corsFake
	x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) {
		upgraded.set(accept)
		upgraded.serve(httptest.NewRecorder(), r) // only keeps the request
		redirectTo(301, "https://www.example.com/")(w, r)
	})
	byIP := &corsFake{answer: accept}
	x.plain("198.51.100.7", 8080, byIP.serve)
	x.open("198.51.100.7:8080", "")
	x.mustRun("--crawl-pages", "0", "--cidr", "198.51.100.0/24")

	if got := x.serviceURLs(); !slices.Equal(got, []string{"http://198.51.100.7:8080", "http://help.example.com", "http://www.example.com", "https://www.example.com"}) {
		t.Fatalf("setup: services = %v", got)
	}
	for name, c := range map[string]struct {
		f    *corsFake
		want []string
	}{"SaaS-served": {saas, nil}, "upgraded": {&upgraded, nil}, "HTTPS": {secure, corsBoth}, "by IP address": {byIP, corsBoth}} {
		if got := corsOrigins(c.f.checks()); !slices.Equal(got, c.want) {
			t.Errorf("the %s service was sent the origins %v, want %v", name, got, c.want)
		}
	}
	x.wantCORS("first run", map[string]string{
		"https://www.example.com":  corsSite + ";" + corsNull,
		"http://198.51.100.7:8080": corsSite + ";" + corsNull,
	})
}

// A service that a SaaS platform has come to serve is asked no more, and its evidence and finding
// stop being current, even in a run that does not refresh the check.
func TestCORS_ServiceBecomesSaaSServed(t *testing.T) {
	t.Parallel()
	x, f := corsOne(t, corsAccept(corsSite, corsNull))
	x.mustRun("--crawl-pages", "0")
	const service = "http://www.example.com"
	x.wantCORS("first run", map[string]string{service: corsSite + ";" + corsNull})
	if l := x.corsEvidence()[service]; l["current"] != true {
		t.Errorf("evidence = %v, want it current", l)
	}

	x.dns.CNAME("www.example.com", "acme.zendesk.com")
	x.host("acme.zendesk.com", "203.0.113.5")
	x.mustRun("--crawl-pages", "0", "--redo", "resolve")
	if n := len(f.checks()); n != 2 {
		t.Errorf("the service has been sent %d requests, want the first run's 2", n)
	}
	x.wantCORS("once SaaS-served", nil)
	if l, ok := x.corsEvidence()[service]; !ok || l["current"] != false {
		t.Errorf("evidence once SaaS-served = %v, want it not current", l)
	}
}

// --passive and --skip cors run no CORS check: nothing is sent, and an earlier finding stands.
func TestCORS_PassiveAndSkip(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		args   []string
		reason string
	}{
		"passive": {[]string{"--passive"}, "passive-only"},
		"skip":    {[]string{"--skip", "cors"}, "skipped"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x, f := corsOne(t, corsAccept(corsSite, corsNull))
			args := append([]string{"--crawl-pages", "0"}, c.args...)
			for _, when := range []string{"new engagement", "after a finding"} {
				before, done := len(f.checks()), x.corsCompleted()
				x.mustRun(args...)
				if st := x.state("cors"); st.StringValue("state") != "not-configured" || st.StringValue("reason") != c.reason {
					t.Errorf("%s: state = %v, want not-configured (%s)", when, st, c.reason)
				}
				if n := len(f.checks()) - before; n != 0 {
					t.Errorf("%s: the service was sent %d requests with an Origin", when, n)
				}
				if got := x.corsCompleted(); !slices.Equal(got, done) {
					t.Errorf("%s: completed cors jobs = %v, want %v", when, got, done)
				}
				if when == "after a finding" {
					break
				}
				x.wantCORS(when, nil)
				x.mustRun("--crawl-pages", "0")
			}
			x.wantCORS("after "+name, map[string]string{"http://www.example.com": corsSite + ";" + corsNull})
		})
	}
}

// corsCompleted are the keys of the CORS check's completed jobs, none before the first run.
func (x *risk) corsCompleted() []string {
	x.t.Helper()
	if len(x.h.Lines(clitest.Engagement, "scope.csv")) == 0 {
		return nil
	}
	return x.completedKeys("cors")
}
