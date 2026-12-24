package procedures_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A risky open port is medium; an exclusion added later makes it not-current
// in risk-ports.csv and removes it from the summary.
func TestRiskyPorts(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.names()
	x.open("198.51.100.5:3389", "")
	x.open("198.51.100.5:8080", "")
	x.open("198.51.100.6:445", "")
	x.mustRun("--cidr", "198.51.100.0/24")

	rows := current(x.rows("risk-ports.csv"))
	if got := col(rows, "port"); !slices.Equal(got, []string{"3389", "445"}) {
		t.Fatalf("risk-ports.csv:\n%s", x.file(clitest.Engagement, "risk-ports.csv"))
	}
	for _, r := range rows {
		if r["severity"] != "medium" || r["banner"] != "" {
			t.Errorf("row = %v", r)
		}
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"198.51.100.5:3389=medium", "198.51.100.6:445=medium"}) {
		t.Errorf("summary = %v", got)
	}

	x.mustRun("--cidr", "198.51.100.0/24", "-x", "198.51.100.5")
	all := x.rows("risk-ports.csv")
	r := clitest.Find(all, "ip", "198.51.100.5")
	if len(all) != 2 || r == nil || r["current"] != "false" || r["first_seen"] != "2026-11-01" {
		t.Errorf("after the exclusion:\n%s", x.file(clitest.Engagement, "risk-ports.csv"))
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"198.51.100.6:445=medium"}) {
		t.Errorf("summary after the exclusion = %v", got)
	}
}

// A custom --risky-ports list replaces the default.
func TestRiskyPortsConfigurable(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.names()
	x.open("198.51.100.5:3389", "")
	x.open("198.51.100.5:8080", "")
	x.mustRun("--cidr", "198.51.100.0/24", "--risky-ports", "8080")
	if got := col(current(x.rows("risk-ports.csv")), "port"); !slices.Equal(got, []string{"8080"}) {
		t.Errorf("risky ports flagged = %v", got)
	}
}

// Expired, expiring and self-signed certificates; the clock moves the findings with no new requests.
func TestCertificateFindings(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.names("old.example.com", "soon.example.com", "self.example.com", "fine.example.com")
	ca := newCA(t, "Test CA")
	sites := map[string]*site{}
	for name, spec := range map[string]struct {
		ip     string
		expiry time.Time
		self   bool
	}{
		"old":  {"203.0.113.21", time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC), false},
		"soon": {"203.0.113.22", time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), false},
		"self": {"203.0.113.23", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), true},
		"fine": {"203.0.113.24", farFuture, false},
	} {
		host := name + ".example.com"
		x.host(host, spec.ip)
		ls := leafSpec{cn: host, dns: []string{host}, notAfter: spec.expiry}
		cert := ca.issue(t, ls)
		if spec.self {
			cert = selfSigned(t, ls)
		}
		sites[name] = x.secure(spec.ip, 443, cert, page("hello"))
	}
	x.mustRun("--crawl-pages", "0")

	by := map[string]map[string]string{}
	for _, r := range current(x.rows("risk-certificates.csv")) {
		by[r["url"]] = r
	}
	if r := by["https://old.example.com"]; r == nil || r["type"] != "expired" || r["severity"] != "medium" || r["tls_expiry"] != "2026-10-15" || !strings.Contains(r["tls_issuer"], "Test CA") {
		t.Errorf("old = %v", r)
	}
	if r := by["https://soon.example.com"]; r == nil || r["type"] != "expiring" || r["severity"] != "low" {
		t.Errorf("soon = %v", r)
	}
	if r := by["https://self.example.com"]; r == nil || r["type"] != "self-signed" || r["severity"] != "low" {
		t.Errorf("self = %v", r)
	}
	if len(by) != 3 {
		t.Errorf("certificate findings = %v", col(current(x.rows("risk-certificates.csv")), "url"))
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"https://old.example.com=medium"}) {
		t.Errorf("summary = %v (only medium and high are listed)", got)
	}
	hits := func() int {
		n := 0
		for _, s := range sites {
			n += s.hits()
		}
		return n
	}
	before := hits()

	// Thirty days on, with nothing new requested, the expiring certificate has expired.
	x.h.Now = x.h.Now.AddDate(0, 0, 30)
	x.mustRun("--resume", "--crawl-pages", "0")
	if hits() != before {
		t.Errorf("advancing the clock sent %d requests", hits()-before)
	}
	by = map[string]map[string]string{}
	for _, r := range current(x.rows("risk-certificates.csv")) {
		by[r["url"]] = r
	}
	if r := by["https://soon.example.com"]; r == nil || r["type"] != "expired" || r["severity"] != "medium" {
		t.Errorf("soon after the clock moved = %v", r)
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"https://old.example.com=medium", "https://soon.example.com=medium"}) {
		t.Errorf("summary = %v", got)
	}

	// --cert-expiry-days changes the window.
	x.h.Now = x.h.Now.AddDate(0, 0, -30)
	x.mustRun("--resume", "--crawl-pages", "0", "--cert-expiry-days", "5")
	by = map[string]map[string]string{}
	for _, r := range current(x.rows("risk-certificates.csv")) {
		by[r["url"]] = r
	}
	if _, ok := by["https://soon.example.com"]; ok {
		t.Error("a 5-day window must not flag a certificate that expires in 19 days")
	}
	if hits() != before {
		t.Error("changing the window sent requests")
	}
}

// The crawl records every storage URL in any link or asset, off-scope hosts included.
func TestCrawlRecordsStorageRefs(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, page(`<html><head>
<link rel="stylesheet" href="https://b-css.s3.amazonaws.com/s.css">
<script src="https://acctjs.blob.core.windows.net/media/app.js"></script></head><body>
<a href="https://s3.amazonaws.com/b-link/doc.pdf">doc</a>
<map><area href="https://storage.googleapis.com/b-area/x"></map>
<img src="https://b-img.s3.us-west-2.amazonaws.com/p.png">
<iframe src="https://storage.cloud.google.com/b-frame/f.html"></iframe>
<video><source src="https://b-src.storage.googleapis.com/v.mp4"></video>
<form action="https://s3.amazonaws.com/b-form/post" method="post"></form>
<a href="http://off.example.net/not-storage">off</a>
<a href="https://example.com/s3.amazonaws.com/nope">not storage</a>
</body></html>`))
	x.mustRun()
	want := map[string]string{
		"b-css": "asset", "acctjs": "asset", "b-link": "link", "b-area": "link", "b-img": "asset", "b-frame": "asset", "b-src": "asset", "b-form": "asset",
	}
	got := map[string]string{}
	for key, blob := range x.obsAttrs(clitest.Engagement, "storage_ref") {
		var a map[string]any
		if err := json.Unmarshal([]byte(blob), &a); err != nil {
			t.Fatal(err)
		}
		name, _ := a["name"].(string)
		got[name], _ = a["via"].(string)
		if a["page_host"] != "www.example.com" || a["page"] != "http://www.example.com/" || a["provider"] == "" {
			t.Errorf("%s = %v", key, a)
		}
	}
	if len(got) != len(want) {
		t.Errorf("references = %v, want %v", got, want)
	}
	for name, via := range want {
		if got[name] != via {
			t.Errorf("%s via %q, want %q", name, got[name], via)
		}
	}
	if len(x.obsAttrs(clitest.Engagement, "storage_ref")) != len(want) {
		t.Errorf("storage_ref observations = %d", len(x.obsAttrs(clitest.Engagement, "storage_ref")))
	}
}

// A reference counts only while its page host is in scope.
func TestStorageRefFollowsPageScope(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "storage")
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, page(`<script src="https://s3.amazonaws.com/lost-a/x.js"></script>`))
	x.mustRun("--storage-max-names", "1")
	if got := col(x.takeovers(), "target"); !slices.Equal(got, []string{"s3:lost-a"}) {
		t.Fatalf("setup: %v", got)
	}
	x.mustRun("--storage-max-names", "1", "-x", "www.example.com")
	if got := col(x.takeovers(), "target"); len(got) != 0 {
		t.Errorf("the page host is excluded but the reference still counts: %v", got)
	}
	if got := x.summaryTargets(); len(got) != 0 {
		t.Errorf("summary = %v", got)
	}
}

// Plumbing: a file with no rows is not written; a spreadsheet formula in a cell is
// neutralised; rows are sorted.
func TestRiskPlumbing_FilesWrittenSortedAndSafe(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "sensitive-paths")
	x.names("a.example.com", "b.example.com")
	x.host("a.example.com", "203.0.113.5")
	x.host("b.example.com", "203.0.113.6")
	x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("=SECRET")) })
	x.plain("203.0.113.6", 80, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("=SECRET")) })
	x.plain("203.0.113.250", 80, page("<html>root</html>")) // so the root is no dangling address
	file := x.pathsFile("- path: /z\n  signature: '=SECRET'\n- path: /a\n  signature: '=SECRET'\n")
	x.mustRun("--crawl-pages", "0", "--sensitive-paths", file)
	for _, f := range []string{"storage-unattributed.csv", "risk-takeover.csv", "risk-storage.csv", "risk-ports.csv", "risk-certificates.csv"} {
		if _, err := os.Stat(filepath.Join(x.h.Engagement(clitest.Engagement), f)); !os.IsNotExist(err) {
			t.Errorf("%s has no rows but was written (err %v)", f, err)
		}
	}
	if !strings.HasPrefix(x.file(clitest.Engagement, "risk-sensitive-paths.csv"), "severity,url,path,status,size,signature,current,first_seen,last_seen\n") {
		t.Errorf("risk-sensitive-paths.csv = %q", x.file(clitest.Engagement, "risk-sensitive-paths.csv"))
	}
	rows := x.rows("risk-sensitive-paths.csv")
	if len(rows) != 4 {
		t.Fatalf("rows = %v", rows)
	}
	var urls []string
	for _, r := range rows {
		urls = append(urls, r["url"])
		if r["signature"] != "'=SECRET" {
			t.Errorf("a formula was not neutralised: %q", r["signature"])
		}
		if r["first_seen"] != "2026-11-01" || r["last_seen"] != "2026-11-01" {
			t.Errorf("not dated: %v", r)
		}
	}
	if !slices.IsSorted(urls) {
		t.Errorf("rows are not sorted: %v", urls)
	}
}

// The registry order and each procedure's contact.
func TestRiskProcedureRegistry(t *testing.T) {
	t.Parallel()
	var names []string
	contact := map[string]run.Contact{}
	for _, s := range cli.DefaultDeps().Procedures {
		names = append(names, s.Name())
		contact[s.Name()] = s.Contact()
	}
	tail := names[slices.Index(names, "ipowner"):]
	if want := []string{"ipowner", "netblockowner", "dnsroot", "rdap", "shodan-host", "reverseip", "geolocation", "internetdb", "dnshistory", "email", "nsreverse", "httpprobe", "crawl", "archived-pages", "jsparse", "identifier-pivot", "storage", "firebase", "takeover", "sensitive-paths", "cors", "origincheck", "text-names", "ports", "banner-names", "eol-cves", "threatfox"}; !slices.Equal(tail, want) {
		t.Errorf("procedure order tail = %v, want %v", tail, want)
	}
	for name, want := range map[string]run.Contact{"jsparse": run.Target, "email": run.ThirdParty, "storage": run.ThirdParty, "firebase": run.ThirdParty, "takeover": run.Target, "sensitive-paths": run.Target, "cors": run.Target,
		"dnshistory": run.ThirdParty, "origincheck": run.Target, "netblockowner": run.ThirdParty, "text-names": run.None, "banner-names": run.None, "eol-cves": run.ThirdParty, "threatfox": run.ThirdParty} {
		if contact[name] != want {
			t.Errorf("%s contact = %v", name, contact[name])
		}
	}
	// A pseudo-procedure for findings is not a procedure: --redo does not accept it.
	if slices.Contains(names, "findings") {
		t.Error("findings must not be a registered procedure")
	}
}

// Plumbing: help shows the new settings and lists the findings topic, which
// holds the severity table.
func TestRiskPlumbing_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	help := h.Stdout.String()
	if code := h.Run("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	help += h.Stdout.String()
	for _, w := range []string{"--storage-max-names", "50", "--cert-expiry-days", "30", "nyx help findings"} {
		if !strings.Contains(help, w) {
			t.Errorf("help lacks %q", w)
		}
	}
	if strings.Contains(help, "dns-nxdomain") {
		t.Error("the severity table is in --help; it belongs to nyx help findings")
	}
	// The table is the findings help topic, however it is asked for.
	for _, args := range [][]string{{"help", "findings"}, {"findings"}, {"findings", "--help"}} {
		h := clitest.New(t, testkit.Noop())
		if code := h.Run(args...); code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, code, h.Stderr.String())
		}
		for line := range strings.SplitSeq(strings.TrimSpace(findings.HelpTable()), "\n") {
			if !strings.Contains(h.Stdout.String(), strings.TrimSpace(line)) {
				t.Errorf("%v lacks the severity table line %q", args, line)
			}
		}
	}
}

// Announce findings once per engagement, including interrupt-derived findings, without
// repeating them on resume.
func TestRiskPlumbing_FoundOncePerEngagementAcrossInterrupt(t *testing.T) {
	t.Parallel()
	var cancel context.CancelFunc
	var armed atomic.Bool
	armed.Store(true)
	seed := &testkit.Procedure{ProcedureName: "seed", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "c1"}, {Key: "c2"}} },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			if c.Key == "c1" {
				return []run.Observation{testkit.Obs("open_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389, "banner", "")}, nil
			}
			if armed.CompareAndSwap(true, false) {
				cancel() // the interrupt arrives after c1 completed and before findings were derived
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, nil
		}}
	h := clitest.New(t, seed)
	ctx, c := context.WithCancel(context.Background())
	cancel = c
	defer c()
	code := h.ReconContext(ctx, "--json", "--concurrency", "1", "-e", "risk", "--cidr", "198.51.100.0/24")
	if code != 130 {
		t.Fatalf("exit %d\n%s", code, h.Stdout.String())
	}
	foundFindings := func() []clitest.Event {
		var out []clitest.Event
		for _, e := range clitest.OfType(h.Events(), "found") {
			if strings.HasPrefix(e.StringValue("category"), "finding") {
				out = append(out, e)
			}
		}
		return out
	}
	if got := foundFindings(); len(got) != 1 || got[0].StringValue("value") != "198.51.100.5:3389" || got[0].StringValue("severity") != "medium" {
		t.Errorf("found lines on the interrupted run = %v", got)
	}
	rows := clitest.CSVRows(t, h.ReadOut("risk", "risk-ports.csv"))
	if len(rows) != 2 {
		t.Errorf("risk-ports.csv was not written from the interrupt path: %v", rows)
	}

	if code := h.Recon("--json", "--concurrency", "1", "-e", "risk"); code != 0 {
		t.Fatalf("resume exit %d\n%s", code, h.Stdout.String())
	}
	if got := foundFindings(); len(got) != 0 {
		t.Errorf("the resumed run printed the finding again: %v", got)
	}
	if n := clitest.QueryStrings(t, h.OpenDB("risk"), "SELECT key FROM records WHERE kind='finding' AND current=1"); len(n) != 1 {
		t.Errorf("findings = %v", n)
	}
}

// Derive after each working procedure so a later long-running port sweep cannot delay findings.
func TestFindingsDerivedAfterEachProcedure(t *testing.T) {
	t.Parallel()
	seed := &testkit.Procedure{ProcedureName: "seed", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "c1"}} },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("open_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389, "banner", "")}, nil
		}}
	var seen atomic.Int32
	seen.Store(-1)
	later := &testkit.Procedure{ProcedureName: "later", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			if seen.Load() < 0 {
				seen.Store(int32(len(v.Records(kinds.Finding))))
			}
			return nil
		}}
	h := clitest.New(t, seed, later)
	if code := h.Recon("--json", "-e", "d1", "--cidr", "198.51.100.0/24"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stdout.String())
	}
	if n := seen.Load(); n != 1 {
		t.Errorf("findings visible to the next procedure in the same pass = %d, want 1", n)
	}
}

// Interrupted findings remain current in files while the findings analysis stays out of progress
// output.
func TestRiskPlumbing_FindingsPseudoProcedureHidden(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("--json", "-e", "pseudo", "--cidr", "198.51.100.0/24"); code != 0 {
		t.Fatal(code)
	}
	for _, e := range clitest.OfType(h.Events(), "procedure") {
		if e.StringValue("name") == "findings" {
			t.Errorf("findings appears as a procedure: %v", e)
		}
	}
	if code := h.Recon("--json", "-e", "pseudo", "--redo", "findings"); code != 2 {
		t.Errorf("--redo findings exit %d, want 2", code)
	}
}
