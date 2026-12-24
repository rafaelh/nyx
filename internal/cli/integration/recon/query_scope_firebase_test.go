package recon_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A Firebase database that only a page's reference names is recorded, and a candidate: it is not
// under an input root. Its verdict names the third-party service it is contacted as, apart from
// target contact, which the candidate rule refuses. A database no page references has no such role.
func TestScopeQuery_FirebaseDatabaseHostIsARecordedCandidate(t *testing.T) {
	t.Parallel()
	const (
		page       = "www.a.com"
		pageIP     = "198.51.100.5"
		database   = "acme-app.firebaseio.com"
		regional   = "acme-eu.europe-west1.firebasedatabase.app"
		unrecorded = "acme-other.firebaseio.com"
	)
	disc := testkit.Finder("disc",
		testkit.Obs("hostname", page), testkit.ResolutionObs(page, "A", pageIP), testkit.Obs("ip", pageIP))
	procedures := []run.Procedure{disc}
	for _, p := range clitest.DefaultProcedureList() {
		if slices.Contains([]string{"httpprobe", "crawl", "firebase"}, p.Name()) {
			procedures = append(procedures, p)
		}
	}
	h := clitest.New(t, procedures...)
	dns := egresstest.NewDNS(t)
	dns.A(page, pageIP)
	h.Egress.ResolverAddrs = []string{dns.Addr}

	var pageHits, databaseHits atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pageHits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><script>const a = "https://` + database + `", b = "https://` + regional + `";</script></html>`))
	}))
	t.Cleanup(site.Close)
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		databaseHits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error" : "Permission denied"}`))
	}))
	t.Cleanup(google.Close)
	h.Egress.DialMap = map[string]string{pageIP + ":80": site.Listener.Addr().String(), pageIP + ":443": "127.0.0.1:1"}
	h.Egress.SourceBaseURLs = map[string]string{"*.firebaseio.com": google.URL, "*.firebasedatabase.app": google.URL}

	if code := h.Recon(scopeQEng); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	if pageHits.Load() == 0 {
		t.Fatal("precondition: the page that names the databases was not requested")
	}
	pages, databases := pageHits.Load(), databaseHits.Load()

	if code := scopeQRun(h, true, "-e", scopeQEng, database, regional, unrecorded); code != 0 {
		t.Fatalf("exit %d, want 0\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	env := scopeQEnvelope(t, h)
	for _, host := range []string{database, regional} {
		e := scopeQEntry(t, env, host)
		if got := scopeQStr(e, scopeQType); got != scopeQTypeHostname {
			t.Errorf("%s: type %q, want %q", host, got, scopeQTypeHostname)
		}
		if e[scopeQRecorded] != true {
			t.Errorf("%s: recorded = %v, want true: a page names it", host, e[scopeQRecorded])
		}
		if got := scopeQStr(e, scopeQClass); got != scopeQCandClass {
			t.Errorf("%s: class %q (reason %q), want %q", host, got, scopeQStr(e, scopeQReason), scopeQCandClass)
		}
		if scopeQStr(scopeQObj(e, scopeQVerdict), "third_party") == "" {
			t.Errorf("%s: the verdict names no third-party service: %v", host, e[scopeQVerdict])
		}
		scopeQWantRefused(t, host+" http", scopeQHTTP(e), "candidate")
		scopeQNoPortAllowed(t, host, e)
	}
	e := scopeQEntry(t, env, unrecorded)
	if got := scopeQStr(scopeQObj(e, scopeQVerdict), "third_party"); got != "" || e[scopeQRecorded] != false {
		t.Errorf("%s: recorded = %v, third_party %q, want neither: no page names it", unrecorded, e[scopeQRecorded], got)
	}
	if pageHits.Load() != pages || databaseHits.Load() != databases {
		t.Error("the scope check sent a request")
	}
}
