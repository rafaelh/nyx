package procedures_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Every third-party host pattern the discovery and storage procedures declare.
var sourcePatterns = []string{
	"crt.sh", "web.archive.org", "index.commoncrawl.org", "www.virustotal.com", "api.securitytrails.com",
	"api.shodan.io", "internetdb.shodan.io", "reverse-whois.whoisxmlapi.com", "stat.ripe.net", "ip-ranges.amazonaws.com", "www.gstatic.com",
	"api.hackertarget.com", "urlscan.io", "api.certspotter.com",
	"api.platform.censys.io", "dns.projectdiscovery.io", "api.github.com",
	// The rdap procedure's: IANA's bootstrap file and the five registries.
	"data.iana.org", "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net",
	// The range publishers after AWS and GCP.
	"www.cloudflare.com", "api.fastly.com", "www.digitalocean.com", "docs.oracle.com", "geoip.linode.com",
	// The storage procedure's; their default answer is "no such bucket".
	"s3.amazonaws.com", "s3.*.amazonaws.com", "storage.googleapis.com", "*.blob.core.windows.net",
	// The firebase procedure's; their default answer is 404, "no such database".
	"*.firebaseio.com", "*.firebasedatabase.app",
	// The eol-cves procedure's; its default answer lists no CVE.
	nvdHost,
}

// Worlds omit risk procedures by default to avoid unrelated sensitive-path, CORS and Firebase
// traffic.
var riskProcedures = []string{"email", "storage", "firebase", "takeover", "sensitive-paths", "cors"}

const noSuchBucketXML = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>`

const containerNotFoundXML = `<?xml version="1.0" encoding="utf-8"?><Error><Code>ContainerNotFound</Code><Message>The specified container does not exist.</Message></Error>`

func missingStorage(pattern string) http.HandlerFunc {
	body := noSuchBucketXML
	if strings.Contains(pattern, "blob.core.windows.net") {
		body = containerNotFoundXML
	}
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/xml")
		rw.WriteHeader(http.StatusNotFound)
		if r.Method != http.MethodHead {
			_, _ = rw.Write([]byte(body))
		}
	}
}

type loggedReq struct {
	Method, URI, Body string
	Header            http.Header
}

type source struct {
	mu   sync.Mutex
	h    http.HandlerFunc
	reqs []loggedReq
}

// world is a fake internet: a DNS server and one HTTP server per third-party source.
type world struct {
	t   *testing.T
	h   *clitest.Harness
	dns *egresstest.DNS
	src map[string]*source

	probeMu    sync.Mutex
	probeNames []string
	provHosts  []string
	probe      *testkit.Procedure
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t)
}

// newWorldWith is newWorld with the named risk procedures kept in the procedure list.
func newWorldWith(t *testing.T, keep ...string) *world {
	t.Helper()
	w := &world{t: t, src: map[string]*source{}}
	w.probe = &testkit.Procedure{ProcedureName: "probe", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job {
		w.probeMu.Lock()
		defer w.probeMu.Unlock()
		w.probeNames = v.ProbeHostnames()
		w.provHosts = nil
		for _, p := range v.Inventory().ProviderHosts(v.Scope()) {
			w.provHosts = append(w.provHosts, p.Hostname+"|"+p.Provider)
		}
		return nil
	}}
	// Only port tests install all sweep destinations, so other worlds omit the real sweep.
	procedures := slices.DeleteFunc(cli.DefaultDeps().Procedures, func(s run.Procedure) bool {
		return s.Name() == "ports" || slices.Contains(riskProcedures, s.Name()) && !slices.Contains(keep, s.Name())
	})
	w.h = clitest.New(t, append(procedures, w.probe)...)
	// Use a small permutation list for unrelated tests; explicit wordlists and
	// built-in-list tests override it.
	words, err := filepath.Abs(filepath.Join("testdata", "words-default.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w.h.Set("wordlist", words)
	w.dns = egresstest.NewDNS(t)
	// The input root is resolved too, like any in-scope name; give it an address.
	w.dns.A("example.com", "203.0.113.250")
	w.owner("203.0.113.250", 64500, "ACME-NET")
	w.h.Egress.ResolverAddrs = []string{w.dns.Addr}
	w.h.Egress.SourceBaseURLs = map[string]string{}
	for _, p := range sourcePatterns {
		var h http.HandlerFunc = http.NotFound
		switch {
		case strings.Contains(p, "amazonaws.com") && !strings.HasPrefix(p, "ip-ranges") || strings.Contains(p, "googleapis.com") || strings.Contains(p, "blob.core.windows.net"):
			h = missingStorage(p)
		case p == nvdHost:
			h = jsonBody(`{"totalResults":0,"vulnerabilities":[]}`)
		case p == "data.iana.org":
			// No registry is listed, so an address has nowhere to be looked up.
			h = jsonBody(`{"version":"1.0","services":[]}`)
		}
		w.serve(p, h)
	}
	// Default source fakes return successful empty results so unrelated 404 failures cannot
	// make focused tests partial.
	w.crtsh(nil, nil)
	w.waybackURLs()
	w.commonCrawl("CC-MAIN-2026-01")
	serveAllRanges(w)
	return w
}

// serve installs a source handler and records complete requests, including bodies.
func (w *world) serve(host string, h http.HandlerFunc) *source {
	s := &source{h: h}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, loggedReq{Method: r.Method, URI: r.URL.RequestURI(), Body: string(body), Header: r.Header.Clone()})
		h := s.h
		s.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		h(rw, r)
	}))
	srv.Listener = resetOnClose{srv.Listener}
	srv.Start()
	w.t.Cleanup(srv.Close)
	w.src[host] = s
	w.h.Egress.SourceBaseURLs[host] = srv.URL
	return s
}

func (s *source) requestLog() []loggedReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]loggedReq(nil), s.reqs...)
}

// path is the request's path, without the query.
func (r loggedReq) path() string {
	p, _, _ := strings.Cut(r.URI, "?")
	return p
}

// query is the request's raw query, without the "?".
func (r loggedReq) query() string {
	_, q, _ := strings.Cut(r.URI, "?")
	return q
}

// count is the number of requests with the method and request path (no query).
func (s *source) count(method, path string) int {
	n := 0
	for _, r := range s.requestLog() {
		if r.Method == method && r.path() == path {
			n++
		}
	}
	return n
}

// handle sets the handler of a source.
func (w *world) handle(pattern string, h http.HandlerFunc) {
	s := w.src[pattern]
	s.mu.Lock()
	s.h = h
	s.mu.Unlock()
}

// requests returns the requests a source received.
func (w *world) requests(pattern string) []loggedReq { return w.src[pattern].requestLog() }

// warnings are the messages of the last run's warning events, joined (the world
// runs with --json).
func (w *world) warnings() string { return strings.Join(w.h.Messages("warning", ""), "\n") }

// run executes nyx in JSON mode with rates high enough for tests.
func (w *world) run(args ...string) int {
	w.t.Helper()
	full := append([]string{"--json", "--rate-per-source", "1000", "--rate-dns", "100000"}, args...)
	return w.h.Recon(full...)
}

func (w *world) probed() []string {
	w.probeMu.Lock()
	defer w.probeMu.Unlock()
	return append([]string(nil), w.probeNames...)
}

func (w *world) providerHosts() []string {
	w.probeMu.Lock()
	defer w.probeMu.Unlock()
	return append([]string(nil), w.provHosts...)
}

// owner scripts Team Cymru's answers for an address.
func (w *world) owner(addr string, asn int, holder string) {
	w.dns.TXT(dnsname.CymruOrigin(mustAddr(addr)), fmt.Sprintf("%d | 203.0.0.0/8 | US | arin | 2000-01-01", asn))
	w.dns.TXT(fmt.Sprintf("as%d.asn.cymru.com", asn), fmt.Sprintf("%d | US | arin | 2000-01-01 | %s, US", asn, holder))
}

func jsonBody(s string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write([]byte(s)) }
}

func status(code int) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) { http.Error(rw, "no", code) }
}

// crtsh serves certificate-transparency name lists by root and by organisation.
func (w *world) crtsh(byRoot, byOrg map[string][]string) {
	w.handle("crt.sh", func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var names []string
		if org := q.Get("O"); org != "" {
			names = byOrg[org]
		} else {
			names = byRoot[strings.TrimPrefix(q.Get("q"), "%.")]
		}
		type row struct {
			CommonName string `json:"common_name"`
			NameValue  string `json:"name_value"`
		}
		var rows []row
		for _, n := range names {
			if org := q.Get("O"); org != "" {
				// Live crt.sh answers an O= search with the organisation in name_value and the names in common_name.
				rows = append(rows, row{CommonName: n, NameValue: org})
			} else {
				rows = append(rows, row{NameValue: n})
			}
		}
		_ = json.NewEncoder(rw).Encode(rows)
	})
}

// waybackURLs serves Wayback CDX results, two URLs per page.
func (w *world) waybackURLs(urls ...string) {
	w.handle("web.archive.org", func(rw http.ResponseWriter, r *http.Request) {
		pages := (len(urls) + 1) / 2
		q := r.URL.Query()
		if q.Get("showNumPages") == "true" {
			fmt.Fprintf(rw, "%d\n", pages)
			return
		}
		var p int
		_, _ = fmt.Sscan(q.Get("page"), &p)
		out := [][]string{{"original"}}
		for i := p * 2; i < len(urls) && i < p*2+2; i++ {
			out = append(out, []string{urls[i]})
		}
		_ = json.NewEncoder(rw).Encode(out)
	})
}

// commonCrawl serves one index (id) with the given URLs on a single page.
func (w *world) commonCrawl(id string, urls ...string) {
	w.handle("index.commoncrawl.org", func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "collinfo.json"):
			fmt.Fprintf(rw, `[{"id":%q,"cdx-api":"https://index.commoncrawl.org/%s-index"}]`, id, id)
		case r.URL.Query().Get("page") != "0":
			ccPastLastPage(rw, r, 0)
		default:
			for _, u := range urls {
				fmt.Fprintf(rw, "{\"url\":%q}\n", u)
			}
		}
	})
}

// ccPastLastPage is the Common Crawl index's answer to a page beyond last.
func ccPastLastPage(rw http.ResponseWriter, r *http.Request, last int) {
	rw.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(rw, `{"message": "Page %s invalid: First Page is 0, Last Page is %d"}`, r.URL.Query().Get("page"), last)
}

// --- reading results ---

func (w *world) file(eng, name string) string { return w.h.ReadOut(eng, name) }

func (w *world) lines(eng, name string) []string { return w.h.Lines(eng, name) }

// table parses a CSV file into rows keyed by column name.
func (w *world) table(eng, name string) []map[string]string {
	w.t.Helper()
	return w.h.Table(eng, name)
}

// obsAttrs returns key -> attrs JSON for the observations of a kind.
func (w *world) obsAttrs(eng, kind string) map[string]string {
	w.t.Helper()
	db := w.h.OpenDB(eng)
	rows, err := db.Query("SELECT key, attrs FROM observations WHERE kind=?", kind)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, a string
		if err := rows.Scan(&k, &a); err != nil {
			w.t.Fatal(err)
		}
		out[k] = a
	}
	return out
}

// anywhere reports every file under the engagement and the captured output that contains s.
func (w *world) anywhere(eng, s string) []string {
	var hits []string
	_ = filepath.WalkDir(w.h.Engagement(eng), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), s) {
				hits = append(hits, p)
			}
		}
		return nil
	})
	if strings.Contains(w.h.Stdout.String(), s) {
		hits = append(hits, "stdout")
	}
	if strings.Contains(w.h.Stderr.String(), s) {
		hits = append(hits, "stderr")
	}
	return hits
}

// resetOnClose avoids retaining fixture ports in TIME-WAIT, matching httptest's reset-on-close
// cleanup.
type resetOnClose struct{ net.Listener }

func (l resetOnClose) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	return c, err
}
