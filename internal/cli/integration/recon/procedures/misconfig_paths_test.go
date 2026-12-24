package procedures_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// misconfigPathsSample is the real answer the config package tests a built-in entry with.
func misconfigPathsSample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "testdata", "sensitive", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// misconfigPathsAnswers serves a body per request URI, query included, and a 404 for the rest.
func misconfigPathsAnswers(bodies map[string][]byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}
}

// A built-in product entry is asked only of the service whose page shows the product, while the
// other misconfiguration entries are asked of every service, query and all. Each matching answer
// is a finding with its entry's severity.
func TestMisconfigPaths_BuiltinEntries(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	x.names("prom.example.com", "www.example.com")
	x.host("prom.example.com", "203.0.113.5")
	x.host("www.example.com", "203.0.113.6")
	targets := misconfigPathsSample(t, "api__v1__targets")
	prom := x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":               redirectTo(http.StatusFound, "/query"), // as Prometheus 3 answers
		"/query":          page("<html><head><title>Prometheus Time Series Collection and Processing Server</title></head></html>"),
		"/api/v1/targets": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(targets) },
	}))
	www := x.plain("203.0.113.6", 80, misconfigPathsAnswers(map[string][]byte{
		"/":                     []byte("<html><head><title>Welcome</title></head></html>"),
		"/?pp=env":              misconfigPathsSample(t, "_q_pp=env"),
		"/_vti_pvt/service.pwd": misconfigPathsSample(t, "_vti_pvt__service.pwd"),
		"/api/v1/targets":       targets, // would match if asked
	}))
	x.mustRun("--crawl-pages", "0")

	if prom.count("/api/v1/targets") != 1 || www.count("/api/v1/targets") != 0 {
		t.Errorf("/api/v1/targets asked %d times of Prometheus and %d of an ordinary site, want 1 and 0",
			prom.count("/api/v1/targets"), www.count("/api/v1/targets"))
	}
	for _, p := range []string{"/actuator/gateway/routes", "/status?full", "/?pp=env", "/_vti_pvt/service.pwd"} {
		if prom.count(p) != 1 || www.count(p) != 1 {
			t.Errorf("%s asked %d and %d times, want once of each service", p, prom.count(p), www.count(p))
		}
	}
	if !prom.onlyGET() || !www.onlyGET() {
		t.Error("non-GET request")
	}
	var got []string
	for _, r := range current(x.rows("risk-sensitive-paths.csv")) {
		got = append(got, r["url"]+"="+r["severity"])
	}
	slices.Sort(got)
	want := []string{
		"http://prom.example.com/api/v1/targets=medium",
		"http://www.example.com/?pp=env=medium",
		"http://www.example.com/_vti_pvt/service.pwd=high",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %v\nwant       %v", got, want)
	}
	if got := x.summaryTargets(); !slices.Equal(got, want) {
		t.Errorf("summary = %v\nwant      %v", got, want)
	}
}

// A run that sets no ports checks the six management ports on every address the port check
// covers: the addresses names resolve to and those of a netblock. A web service found on one is
// probed and asked for sensitive paths as on any other port.
func TestMisconfigPaths_DefaultRunChecksManagementPorts(t *testing.T) {
	t.Parallel()
	p := newPorts(t)
	i := slices.IndexFunc(clitest.DefaultProcedureList(), func(s run.Procedure) bool { return s.Name() == "sensitive-paths" })
	if i < 0 {
		t.Fatal("the sensitive-paths procedure is not in the default registry")
	}
	p.h.Procedures = append(p.h.Procedures, clitest.DefaultProcedureList()[i])
	management := []int{4444, 4646, 5984, 9090, 9093, 9901}
	// Every port a default run may dial needs a local answer or refusal.
	ports := append(config.DefaultPorts(), management...)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	for _, port := range ports {
		p.ports[port] = true
	}
	p.names("app.example.com")
	p.host("app.example.com", "203.0.113.5")
	p.owner("203.0.113.5", 64500, "ACME-NET")
	p.addrs("198.51.100.0", "198.51.100.1")
	exposed := misconfigPathsAnswers(map[string][]byte{
		"/":            []byte("<html><head><title>Welcome</title></head></html>"),
		"/.git/config": []byte("[core]\n\trepositoryformatversion = 0\n"),
	})
	named := p.plain("203.0.113.5", 9090, exposed)
	block := p.plain("198.51.100.1", 9901, exposed)
	p.mustRun("--crawl-pages", "0", "--cidr", "198.51.100.0/31")

	addrs := []string{"198.51.100.0", "198.51.100.1", "203.0.113.5", "203.0.113.250"}
	checked := p.checked()
	var missing []string
	for _, key := range portKeys(addrs, management) {
		if !slices.Contains(checked, key) {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		t.Errorf("not checked: %s", strings.Join(missing, " "))
	}
	if want := portKeys(addrs, ports); len(missing) == 0 && !slices.Equal(checked, want) {
		t.Errorf("checked %d address and port pairs, want the %d of the default list", len(checked), len(want))
	}
	p.wantServices("http://198.51.100.1:9901", "http://app.example.com:9090")
	if named.count("/.git/config") != 1 || block.count("/.git/config") != 1 {
		t.Errorf("/.git/config asked %d times on port 9090 and %d on port 9901, want once each",
			named.count("/.git/config"), block.count("/.git/config"))
	}
	if got, want := col(current(p.table(clitest.Engagement, "risk-sensitive-paths.csv")), "url"),
		[]string{"http://198.51.100.1:9901/.git/config", "http://app.example.com:9090/.git/config"}; !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
}
