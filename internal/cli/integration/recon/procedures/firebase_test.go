package procedures_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- The firebase procedure ---

const (
	firebaseType    = "firebase-readable"
	firebaseNoData  = "no data present"
	firebaseRequest = "/.json?shallow=true"
	firebaseDenied  = `{"error" : "Permission denied"}`
	firebaseKeys    = `{"users":true,"orders":true}`
)

// firebaseAnswer is a database's answer to any request.
func firebaseAnswer(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// firebaseReset drops the connection without an answer.
func firebaseReset(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

// firebaseScript is a script that names each database as its configuration does.
func firebaseScript(databases ...string) string {
	var b strings.Builder
	for i, d := range databases {
		fmt.Fprintf(&b, "const app%d = initializeApp({databaseURL: %q});\n", i, "https://"+d)
	}
	return b.String()
}

// firebasePage is a page that names each database in an inline script.
func firebasePage(databases ...string) http.HandlerFunc {
	return page("<html><head><title>App</title><script>" + firebaseScript(databases...) + "</script></head><body>hello</body></html>")
}

// firebaseLinks is a page that names no database and links to each path.
func firebaseLinks(paths ...string) http.HandlerFunc {
	var b strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&b, `<a href="%s">page</a>`, p)
	}
	return page("<html><body>" + b.String() + "</body></html>")
}

// firebaseFindings are the current firebase-readable rows of risk-exposure.csv, by hostname.
func (x *risk) firebaseFindings() map[string]map[string]string {
	x.t.Helper()
	out := map[string]map[string]string{}
	for _, r := range current(x.rows("risk-exposure.csv")) {
		if r["type"] != firebaseType {
			continue
		}
		if out[r["hostname"]] != nil {
			x.t.Errorf("%s has more than one %s finding", r["hostname"], firebaseType)
		}
		out[r["hostname"]] = r
	}
	return out
}

// wantFirebaseFindings checks which hostnames have a firebase-readable finding, and returns them.
func (x *risk) wantFirebaseFindings(hosts ...string) map[string]map[string]string {
	x.t.Helper()
	got := x.firebaseFindings()
	var names []string
	for h := range got {
		names = append(names, h)
	}
	slices.Sort(names)
	slices.Sort(hosts)
	if !slices.Equal(names, hosts) {
		x.t.Errorf("hostnames with a %s finding = %v, want %v", firebaseType, names, hosts)
	}
	return got
}

// wantFirebaseAsked checks how many requests a database received.
func (x *risk) wantFirebaseAsked(database string, want int) {
	x.t.Helper()
	if n := len(x.requests(database)); n != want {
		x.t.Errorf("%s was asked %d times, want %d", database, n, want)
	}
}

// firebaseWarnings are the last run's warnings that name Firebase.
func (x *risk) firebaseWarnings() []string {
	return slices.DeleteFunc(x.h.Messages("warning", ""), func(m string) bool {
		return !strings.Contains(strings.ToLower(m), "firebase")
	})
}

// firebaseSite is a world whose www.example.com serves the routes.
func firebaseSite(t *testing.T, m map[string]http.HandlerFunc, procedures ...string) (*risk, *site) {
	t.Helper()
	x := newRisk(t, append([]string{"firebase"}, procedures...)...)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	return x, x.plain("203.0.113.5", 80, routes(m))
}

// A database that a page of an in-scope host names and that anyone can read is one high finding
// on that host. It is asked once, with an anonymous GET of its top-level keys, and nothing of its
// answer is kept.
func TestFirebase_ReadableDatabaseIsAHighFinding(t *testing.T) {
	t.Parallel()
	const database, canary = "acme-app.firebaseio.com", "zq7canarykey"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(database)})
	x.serve(database, firebaseAnswer(200, `{"`+canary+`":true,"users":true}`))
	x.mustRun()

	r := x.wantFirebaseFindings("www.example.com")["www.example.com"]
	if r["severity"] != "high" || r["provider"] != "gcp" || r["service"] != "Firebase Realtime Database" {
		t.Errorf("row = %v", r)
	}
	if d := r["detail"]; !strings.Contains(d, database) || !strings.Contains(d, "http://www.example.com/") || strings.Contains(d, firebaseNoData) {
		t.Errorf("detail = %q, want the database and the page that names it, and not %q", d, firebaseNoData)
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"www.example.com=high"}) {
		t.Errorf("summary = %v", got)
	}

	x.wantFirebaseAsked(database, 1)
	for _, q := range x.requests(database) {
		if q.Method != http.MethodGet || q.URI != firebaseRequest || q.Body != "" {
			t.Errorf("request = %s %s with body %q, want GET %s with none", q.Method, q.URI, q.Body, firebaseRequest)
		}
		for _, name := range []string{"Authorization", "Cookie"} {
			if v := q.Header.Get(name); v != "" {
				t.Errorf("the request carries %s: %q", name, v)
			}
		}
	}
	if hits := x.anywhere(clitest.Engagement, canary); len(hits) != 0 {
		t.Errorf("the database's answer is kept in %v", hits)
	}
}

// The finding's record gives its class and cites the pages that name the readable databases and
// those databases' answers, not a database that denied reading.
func TestFirebase_FindingCitesReferencesAndAnswers(t *testing.T) {
	t.Parallel()
	const open, denied = "acme-open.firebaseio.com", "acme-denied.firebaseio.com"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(open, denied)})
	x.serve(open, firebaseAnswer(200, firebaseKeys))
	x.serve(denied, firebaseAnswer(401, firebaseDenied))
	x.mustRun()
	if x.wantFirebaseFindings("www.example.com"); t.Failed() {
		return
	}

	if code := x.h.Run("recon", "findings", "--output-dir", x.h.OutputDir, "-e", clitest.Engagement,
		"--type", firebaseType, "--format", "record"); code != 0 {
		t.Fatalf("exit %d: %s", code, x.h.Stderr.String())
	}
	out := x.h.Stdout.String()
	for _, want := range []string{
		"VulnType: INFODISC\nSeverity: High\nCWE: CWE-306\nLocation: www.example.com\n",
		"- Listed in: risk-exposure.csv\n",
		"firebase_ref http://www.example.com/|" + open, "firebase_database " + open,
		"https://" + open + firebaseRequest,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the record lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, denied) {
		t.Errorf("the record names a database that denied reading:\n%s", out)
	}
}

// A readable database is a finding whether or not it holds data and however long its answer is.
// One that denies reading, does not exist or is disabled is not, and each of these answers is
// final: the check is recorded as done and --resume does not repeat it.
func TestFirebase_FinalAnswers(t *testing.T) {
	t.Parallel()
	long := `{"key0000":true`
	for i := 1; len(long) < 64<<10; i++ {
		long += fmt.Sprintf(`,"key%04d":true`, i)
	}
	long += "}"
	cases := []struct {
		name     string // of the page's host and of the database
		code     int
		body     string
		readable bool
	}{
		{"readable", 200, firebaseKeys, true},
		{"empty", 200, "null", true},
		{"long", 200, long, true},
		{"unauthorised", 401, firebaseDenied, false},
		{"forbidden", 403, `{"error" : "Forbidden"}`, false},
		{"missing", 404, `{"error" : "404 Not Found"}`, false},
		{"locked", 423, `{"error" : "Locked"}`, false},
		{"disabled", 400, `{"error" : "The Firebase database has been disabled by its owner."}`, false},
		{"deactivated", 400, `{"error" : "Firebase error. The database has been deactivated."}`, false},
	}
	x := newRisk(t, "firebase")
	var hosts, databases, readable []string
	for i, c := range cases {
		host, database, ip := c.name+".example.com", "acme-"+c.name+".firebaseio.com", fmt.Sprintf("203.0.113.%d", 10+i)
		hosts, databases = append(hosts, host), append(databases, database)
		if c.readable {
			readable = append(readable, host)
		}
		x.host(host, ip)
		x.plain(ip, 80, firebasePage(database))
		x.serve(database, firebaseAnswer(c.code, c.body))
	}
	x.names(hosts...)
	x.mustRun("--crawl-pages", "0")

	got := x.wantFirebaseFindings(readable...)
	for host, r := range got {
		if marked, want := strings.Contains(r["detail"], firebaseNoData), host == "empty.example.com"; marked != want {
			t.Errorf("%s: detail %q says %q: %v, want %v", host, r["detail"], firebaseNoData, marked, want)
		}
	}
	slices.Sort(databases)
	if keys := clitest.Sorted(x.completedKeys("firebase")); !slices.Equal(keys, databases) {
		t.Errorf("completed checks = %v, want every database", keys)
	}
	x.mustRun("--resume", "--crawl-pages", "0")
	for _, d := range databases {
		x.wantFirebaseAsked(d, 1)
	}
}

// Any other answer, or none, leaves that database's check unfinished without stopping the
// others: the run reports the failures, and the next run asks those databases again.
func TestFirebase_UnfinishedChecksAreReportedAndRetried(t *testing.T) {
	t.Parallel()
	const open, denied = "acme-open.firebaseio.com", "acme-denied.firebaseio.com"
	failing := map[string]http.HandlerFunc{
		"acme-broken.firebaseio.com":                         firebaseAnswer(500, `{"error" : "Internal server error"}`),
		"acme-reset.europe-west1.firebasedatabase.app":       firebaseReset,
		"acme-rejected.asia-southeast1.firebasedatabase.app": firebaseAnswer(400, `{"error" : "Invalid request"}`),
	}
	broken := []string{"acme-broken.firebaseio.com", "acme-rejected.asia-southeast1.firebasedatabase.app", "acme-reset.europe-west1.firebasedatabase.app"}
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(append([]string{open, denied}, broken...)...)})
	x.serve(open, firebaseAnswer(200, firebaseKeys))
	x.serve(denied, firebaseAnswer(401, firebaseDenied))
	for d, h := range failing {
		x.serve(d, h)
	}
	x.partialRun("firebase", len(broken))

	var failed []string
	for _, f := range x.h.FailedJobs("firebase") {
		failed = append(failed, f.Key)
	}
	slices.Sort(failed)
	if !slices.Equal(failed, broken) {
		t.Errorf("failed checks = %v, want %v", failed, broken)
	}
	if keys := clitest.Sorted(x.completedKeys("firebase")); !slices.Equal(keys, []string{denied, open}) {
		t.Errorf("completed checks = %v, want the two databases that gave a final answer", keys)
	}
	detail := x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]
	if !strings.Contains(detail, open) {
		t.Errorf("detail = %q, want the readable database", detail)
	}
	for _, d := range append([]string{denied}, broken...) {
		if strings.Contains(detail, d) {
			t.Errorf("detail = %q names %s, which nyx did not read", detail, d)
		}
	}

	for _, d := range broken {
		x.handle(d, firebaseAnswer(200, firebaseKeys))
	}
	x.mustRun("--resume")
	x.wantFirebaseAsked(open, 1)
	x.wantFirebaseAsked(denied, 1)
	detail = x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]
	for _, d := range broken {
		x.wantFirebaseAsked(d, 2)
		if !strings.Contains(detail, d) {
			t.Errorf("detail after the retry = %q, want %s", detail, d)
		}
	}
}

// A database is asked once however many pages and hosts name it. Each hostname that names a
// readable one has one finding, which lists all of its own and one page of that host for each. A
// page served by address has no hostname to report.
func TestFirebase_OneRequestPerDatabaseAndOneFindingPerHostname(t *testing.T) {
	t.Parallel()
	const shared, second, byAddress = "acme-shared.firebaseio.com", "acme-second.europe-west1.firebasedatabase.app", "acme-byaddress.firebaseio.com"
	x := newRisk(t, "firebase")
	x.names("www.example.com", "api.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.host("api.example.com", "203.0.113.6")
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/":       firebaseLinks("/page-a", "/page-b", "/page-c"),
		"/page-a": firebasePage(shared),
		"/page-b": firebasePage(shared),
		"/page-c": firebasePage(second),
	}))
	x.plain("203.0.113.6", 80, routes(map[string]http.HandlerFunc{"/": firebaseLinks("/page-d"), "/page-d": firebasePage(shared)}))
	x.open("198.51.100.7:8080", "")
	address := x.plain("198.51.100.7", 8080, firebasePage(shared, byAddress))
	for _, d := range []string{shared, second, byAddress} {
		x.serve(d, firebaseAnswer(200, firebaseKeys))
	}
	x.mustRun("--cidr", "198.51.100.0/24")

	if address.count("/") == 0 {
		t.Fatal("precondition: the page served by address was not requested")
	}
	x.wantFirebaseAsked(shared, 1)
	x.wantFirebaseAsked(second, 1)
	got := x.wantFirebaseFindings("www.example.com", "api.example.com")
	www, api := got["www.example.com"]["detail"], got["api.example.com"]["detail"]
	const wwwURL, apiURL = "http://www.example.com/page-", "http://api.example.com/page-"
	if !strings.Contains(www, shared) || !strings.Contains(www, second) {
		t.Errorf("www detail = %q, want both databases", www)
	}
	if a, b := strings.Contains(www, wwwURL+"a"), strings.Contains(www, wwwURL+"b"); a == b || !strings.Contains(www, wwwURL+"c") {
		t.Errorf("www detail = %q, want one of the two pages that name %s and the one that names %s", www, shared, second)
	}
	if !strings.Contains(api, shared) || !strings.Contains(api, apiURL+"d") || strings.Contains(api, second) {
		t.Errorf("api detail = %q, want only %s and its page", api, shared)
	}
	if strings.Contains(www, apiURL) || strings.Contains(api, wwwURL) {
		t.Errorf("a finding lists another hostname's page: www %q, api %q", www, api)
	}
	if strings.Contains(www+api, byAddress) {
		t.Errorf("a finding lists a database only the page served by address names: www %q, api %q", www, api)
	}
}

// A reference is read from the root page the probe receives, a page the crawl follows, an
// archived page and a script, and the finding gives the address of whichever names the database.
func TestFirebase_ReferencesReadFromEachSource(t *testing.T) {
	t.Parallel()
	const database = "acme-app.firebaseio.com"
	for name, tc := range map[string]struct {
		routes   map[string]http.HandlerFunc
		archived []string
		args     []string
		source   string
	}{
		"the probe": {
			routes: map[string]http.HandlerFunc{"/": firebasePage(database)},
			args:   []string{"--crawl-pages", "0"}, source: "http://www.example.com/",
		},
		"the crawl": {
			routes: map[string]http.HandlerFunc{"/": firebaseLinks("/app"), "/app": firebasePage(database)},
			source: "http://www.example.com/app",
		},
		"an archived page": {
			routes:   map[string]http.HandlerFunc{"/": page("hello"), "/old": firebasePage(database)},
			archived: []string{"http://www.example.com/old"}, source: "http://www.example.com/old",
		},
		"a script": {
			routes: map[string]http.HandlerFunc{"/": page(scriptPage("/app.js")), "/app.js": js(firebaseScript(database))},
			source: "http://www.example.com/app.js",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x, _ := firebaseSite(t, tc.routes)
			x.waybackURLs(tc.archived...)
			x.serve(database, firebaseAnswer(200, firebaseKeys))
			x.mustRun(tc.args...)
			x.wantFirebaseAsked(database, 1)
			if d := x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]; !strings.Contains(d, database) || !strings.Contains(d, tc.source) {
				t.Errorf("detail = %q, want %s and %s", d, database, tc.source)
			}
		})
	}
}

// An answer to a sensitive-path request is not a page or a script, so a database it names is not
// asked.
func TestFirebase_SensitivePathAnswersAreNotRead(t *testing.T) {
	t.Parallel()
	const named, leaked = "acme-named.firebaseio.com", "acme-leaked.firebaseio.com"
	x, s := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(named), "/.env": firebasePage(leaked)}, "sensitive-paths")
	x.serve(named, firebaseAnswer(200, firebaseKeys))
	x.serve(leaked, firebaseAnswer(200, firebaseKeys))
	x.mustRun("--sensitive-paths", x.pathsFile("- path: /.env\n  signature: 'databaseURL'\n"))
	if s.count("/.env") == 0 {
		t.Fatal("precondition: the sensitive path was not requested")
	}
	x.wantFirebaseAsked(named, 1)
	x.wantFirebaseAsked(leaked, 0)
}

// A script an older nyx read, before scripts were read for database references, is read again
// under --resume: its job key differs from the one that nyx recorded.
func TestFirebase_ScriptsReadByAnOlderVersionAreReadAgain(t *testing.T) {
	t.Parallel()
	const olderParser = "dd65afb2"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": page(scriptPage("/app.js")), "/app.js": js("1")})
	x.mustRun()
	keys := x.completedKeys("jsparse")
	if len(keys) != 1 || !strings.HasPrefix(keys[0], "http://www.example.com/app.js|p=") {
		t.Fatalf("jsparse jobs = %v, want the one script's", keys)
	}
	if strings.HasSuffix(keys[0], "|p="+olderParser) {
		t.Errorf("jsparse job %s has the key an older nyx gave it, so --resume would not read the script again", keys[0])
	}
}

// The check contacts Google and not the target, so a database known from an earlier run is asked
// again under --passive, which sends the target nothing.
func TestFirebase_KnownReferenceIsCheckedUnderPassive(t *testing.T) {
	t.Parallel()
	const database = "acme-app.firebaseio.com"
	x, s := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(database)})
	x.serve(database, firebaseAnswer(401, firebaseDenied))
	x.mustRun()
	x.wantFirebaseAsked(database, 1)
	x.wantFirebaseFindings()
	before := s.hits()

	x.handle(database, firebaseAnswer(200, firebaseKeys))
	x.mustPassive()
	x.wantFirebaseAsked(database, 2)
	x.wantFirebaseFindings("www.example.com")
	if n := s.hits() - before; n != 0 {
		t.Errorf("--passive sent the target %d requests", n)
	}
}

// Once the database's rules deny reading, the next plain run removes the finding.
func TestFirebase_FindingGoesWhenRulesAreFixed(t *testing.T) {
	t.Parallel()
	const database = "acme-app.firebaseio.com"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(database)})
	x.serve(database, firebaseAnswer(200, firebaseKeys))
	x.mustRun()
	x.wantFirebaseFindings("www.example.com")

	x.handle(database, firebaseAnswer(401, firebaseDenied))
	x.mustRun()
	x.wantFirebaseAsked(database, 2)
	x.wantFirebaseFindings()
	if r := clitest.Find(x.rows("risk-exposure.csv"), "hostname", "www.example.com"); r == nil || r["current"] != "false" {
		t.Errorf("the fixed finding's row = %v, want it kept as not current", r)
	}
	if got := x.summaryTargets(); len(got) != 0 {
		t.Errorf("summary = %v after the fix", got)
	}
}

// A database whose own host is in scope or excluded is never asked: nyx warns that it was
// skipped, and the run goes on to the others.
func TestFirebase_InScopeAndExcludedDatabasesAreSkipped(t *testing.T) {
	t.Parallel()
	const inScope, excluded, other = "acme-inscope.firebaseio.com", "acme-excluded.firebaseio.com", "acme-other.firebaseio.com"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(inScope, excluded, other)})
	for _, d := range []string{inScope, excluded, other} {
		x.serve(d, firebaseAnswer(200, firebaseKeys))
	}
	x.mustRun("-e", clitest.Engagement, inScope, "-x", excluded)

	for _, d := range []string{inScope, excluded} {
		x.wantFirebaseAsked(d, 0)
		if len(x.h.Messages("warning", d)) == 0 {
			t.Errorf("no warning says %s was skipped: %q", d, x.warnings())
		}
	}
	x.wantFirebaseAsked(other, 1)
	if d := x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]; !strings.Contains(d, other) || strings.Contains(d, inScope) || strings.Contains(d, excluded) {
		t.Errorf("detail = %q, want only %s", d, other)
	}
}

// A readable database that is later excluded is no longer asked, and its earlier answer is no
// longer reported, even under --resume, which keeps the finished check.
func TestFirebase_FindingGoesWhenTheDatabaseIsExcluded(t *testing.T) {
	t.Parallel()
	const kept, dropped = "acme-kept.firebaseio.com", "acme-dropped.firebaseio.com"
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebasePage(kept, dropped)})
	for _, d := range []string{kept, dropped} {
		x.serve(d, firebaseAnswer(200, firebaseKeys))
	}
	x.mustRun()
	if d := x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]; !strings.Contains(d, kept) || !strings.Contains(d, dropped) {
		t.Fatalf("detail = %q, want both databases", d)
	}

	x.mustRun("-e", clitest.Engagement, "--resume", "-x", dropped)
	x.wantFirebaseAsked(dropped, 1)
	if d := x.wantFirebaseFindings("www.example.com")["www.example.com"]["detail"]; !strings.Contains(d, kept) || strings.Contains(d, dropped) {
		t.Errorf("detail after excluding %s = %q, want only %s", dropped, d, kept)
	}
}

// One response gives at most five databases, with a warning when it names more.
func TestFirebase_FiveDatabasesPerResponse(t *testing.T) {
	t.Parallel()
	databases := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%s-%d.firebaseio.com", prefix, i)
		}
		return out
	}
	five, seven := databases("acme-five", 5), databases("acme-seven", 7)
	x, _ := firebaseSite(t, map[string]http.HandlerFunc{"/": firebaseLinks("/five"), "/five": firebasePage(five...)})
	x.mustRun()
	if got := clitest.Sorted(x.completedKeys("firebase")); !slices.Equal(got, five) {
		t.Errorf("databases asked = %v, want the five the page names", got)
	}
	if w := x.firebaseWarnings(); len(w) != 0 {
		t.Errorf("a page naming five databases is warned about: %q", w)
	}

	x, _ = firebaseSite(t, map[string]http.HandlerFunc{"/": firebaseLinks("/seven"), "/seven": firebasePage(seven...)})
	x.mustRun()
	got := x.completedKeys("firebase")
	if len(got) != 5 || len(x.requests("*.firebaseio.com")) != 5 {
		t.Errorf("databases asked = %v in %d requests, want five of the seven", got, len(x.requests("*.firebaseio.com")))
	}
	for _, d := range got {
		if !slices.Contains(seven, d) {
			t.Errorf("%s was asked, which the page does not name", d)
		}
	}
	if w := x.firebaseWarnings(); len(w) != 1 {
		t.Errorf("warnings about the cut = %q, want one", w)
	}
}

// One run asks at most 200 databases, the first in name order, with one warning when it leaves
// some out.
func TestFirebase_TwoHundredDatabasesPerRun(t *testing.T) {
	t.Parallel()
	const perPage, pages, limit = 5, 41, 200
	m := map[string]http.HandlerFunc{}
	var paths, databases []string
	for p := range pages {
		var named []string
		for i := range perPage {
			named = append(named, fmt.Sprintf("acme-%03d.firebaseio.com", p*perPage+i))
		}
		databases = append(databases, named...)
		paths = append(paths, fmt.Sprintf("/page-%d", p))
		m[paths[p]] = firebasePage(named...)
	}
	m["/"] = firebaseLinks(paths...)
	x, s := firebaseSite(t, m)
	x.mustRun()

	for _, p := range paths {
		if s.count(p) == 0 {
			t.Fatalf("precondition: %s was not requested", p)
		}
	}
	if n := len(x.requests("*.firebaseio.com")); n != limit {
		t.Errorf("%d databases were asked, want %d", n, limit)
	}
	if got := clitest.Sorted(x.completedKeys("firebase")); !slices.Equal(got, databases[:limit]) {
		t.Errorf("databases asked = %v, want the first %d in name order", got, limit)
	}
	if w := x.firebaseWarnings(); len(w) != 1 {
		t.Errorf("warnings about the cut = %q, want one", w)
	}
}

// The databases one run leaves over its limit are asked by the next, which asks none twice.
func TestFirebase_TheNextRunAsksTheDatabasesLeftOver(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{"a plain run": nil, "--resume": {"--resume"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const perPage, pages, limit = 5, 41, 200
			m := map[string]http.HandlerFunc{}
			var paths, databases []string
			for p := range pages {
				var named []string
				for i := range perPage {
					named = append(named, fmt.Sprintf("acme-%03d.firebaseio.com", p*perPage+i))
				}
				databases = append(databases, named...)
				paths = append(paths, fmt.Sprintf("/page-%d", p))
				m[paths[p]] = firebasePage(named...)
			}
			m["/"] = firebaseLinks(paths...)
			x, _ := firebaseSite(t, m)
			x.mustRun()
			if n := len(x.requests("*.firebaseio.com")); n != limit {
				t.Errorf("the first run asked %d databases, want %d", n, limit)
			}

			x.mustRun(args...)
			if n := len(x.requests("*.firebaseio.com")); n != len(databases) {
				t.Errorf("both runs sent %d requests, want one for each of the %d databases", n, len(databases))
			}
			if got := clitest.Sorted(x.completedKeys("firebase")); !slices.Equal(got, databases) {
				t.Errorf("databases asked = %d, want all %d", len(got), len(databases))
			}
		})
	}
}

// The console names an exposure by its type: only a managed database is a "public database", and
// a non-production host and a host that names a readable Firebase database are each worded apart.
func TestExposure_ConsoleTextByType(t *testing.T) {
	t.Parallel()
	const database = "acme-app.firebaseio.com"
	x := newRisk(t, "firebase")
	x.names("www.example.com", "uat.example.com", "db.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.host("uat.example.com", "203.0.113.6")
	x.dns.CNAME("db.example.com", "app-1.abc123.ap-southeast-2.rds.amazonaws.com")
	x.host("app-1.abc123.ap-southeast-2.rds.amazonaws.com", "203.0.113.10")
	x.plain("203.0.113.5", 80, firebasePage(database))
	x.plain("203.0.113.6", 80, page("<html><title>Portal</title></html>"))
	x.serve(database, firebaseAnswer(200, firebaseKeys))
	x.mustRun()

	text := map[string]string{} // target -> what the console says
	for _, e := range clitest.OfType(x.h.Events(), "found") {
		if e.StringValue("category") == "finding exposure" {
			text[e.StringValue("value")] = e.StringValue("text")
		}
	}
	if got, want := text["db.example.com"], "public RDS database db.example.com"; got != want {
		t.Errorf("public-database text = %q, want %q", got, want)
	}
	for target, service := range map[string]string{"uat.example.com": "", "www.example.com": "Firebase Realtime Database"} {
		got := text[target]
		if !strings.Contains(got, target) {
			t.Errorf("text for %s = %q, want it to name the host", target, got)
		}
		if old := "public " + service + " database " + target; got == old || strings.Contains(got, "public  database") {
			t.Errorf("text for %s = %q, which is worded as a public managed database", target, got)
		}
	}
	general := func(target string) string { return strings.ReplaceAll(text[target], target, "") }
	if general("uat.example.com") == general("www.example.com") {
		t.Errorf("a non-production host and a readable Firebase database are worded alike: %q", general("uat.example.com"))
	}
}
