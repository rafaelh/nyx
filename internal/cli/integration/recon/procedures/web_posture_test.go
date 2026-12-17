package procedures_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Posture uses already-probed responses without extra requests.

const listingPage = `<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre></pre></body></html>`

// posturePage serves a page after setting each header; a "Set-Cookie" value
// may repeat by separating the cookies with a newline.
func posturePage(body string, header map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range header {
			for line := range strings.SplitSeq(v, "\n") {
				w.Header().Add(k, line)
			}
		}
		page(body)(w, r)
	}
}

func (x *web) postureRows() []map[string]string {
	return x.table(clitest.Engagement, "risk-web-posture.csv")
}

// postureTypes are the "type=url" of the current posture findings, sorted.
func (x *web) postureTypes() []string { return typeURLs(x.postureRows()) }

func TestWebPosture_ColumnsAndFindingsFromLoopbackServices(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("bad.example.com", "plain.example.com", "good.example.com")
	x.host("bad.example.com", "203.0.113.5")
	x.host("plain.example.com", "203.0.113.6")
	x.host("good.example.com", "203.0.113.7")
	cert := func(h string) leafSpec { return leafSpec{cn: h, dns: []string{h}} }
	bad := x.secure("203.0.113.5", 443, selfSigned(t, cert("bad.example.com")), posturePage(listingPage, map[string]string{
		"Server":       "Apache/2.4.41 (Ubuntu)",
		"X-Powered-By": "PHP/8.2.1",
		"Set-Cookie":   "sid=TOPSECRET\ngood=1; Secure; HttpOnly\njsonly=2; Secure\nAWSALB=3",
	}))
	plain := x.plain("203.0.113.6", 80, posturePage("<title>Plain</title>", map[string]string{
		"Server": "nginx", "X-Powered-By": "ASP.NET",
		"Set-Cookie": "c=1\nd=2; HttpOnly",
	}))
	good := x.secure("203.0.113.7", 443, selfSigned(t, cert("good.example.com")), posturePage("<title>Good</title>", map[string]string{
		"Strict-Transport-Security": "max-age=31536000", "Server": "nginx",
		"Set-Cookie": "sid=1; Secure; HttpOnly",
	}))
	x.mustRun("--crawl-pages", "0")

	// web-services.csv gains the posture columns.
	b := x.service("https://bad.example.com")
	if b["hsts"] != "no" || b["directory_listing"] != "yes" || b["version_disclosure"] != "Apache/2.4.41 (Ubuntu);PHP/8.2.1" ||
		b["cookie_missing_flags"] != "AWSALB(secure)(httponly);jsonly(httponly);sid(secure)(httponly)" {
		t.Errorf("bad = %v", b)
	}
	if p := x.service("http://plain.example.com"); p["hsts"] != "" || p["directory_listing"] != "no" || p["version_disclosure"] != "" ||
		p["cookie_missing_flags"] != "c(httponly)" { // over HTTP only HttpOnly is judged
		t.Errorf("plain = %v", p)
	}
	if g := x.service("https://good.example.com"); g["hsts"] != "yes" || g["directory_listing"] != "no" || g["version_disclosure"] != "" || g["cookie_missing_flags"] != "" {
		t.Errorf("good = %v", g)
	}
	if strings.Contains(x.file(clitest.Engagement, "web-services.csv"), "TOPSECRET") {
		t.Error("a cookie value reached web-services.csv")
	}

	// risk-web-posture.csv: one row per service and condition.
	want := []string{
		"directory-listing=https://bad.example.com", "insecure-cookie=https://bad.example.com",
		"insecure-session=https://bad.example.com", "missing-hsts=https://bad.example.com",
		"version-disclosure=https://bad.example.com",
	}
	if got := x.postureTypes(); !slices.Equal(got, want) {
		t.Fatalf("posture findings = %v, want %v\n%s", got, want, x.file(clitest.Engagement, "risk-web-posture.csv"))
	}
	for _, r := range x.postureRows() {
		wantSeverity := "low"
		if r["type"] == "insecure-session" {
			wantSeverity = "medium"
		}
		if r["severity"] != wantSeverity || r["detail"] == "" || strings.Contains(r["detail"], "TOPSECRET") {
			t.Errorf("row = %v", r)
		}
		// The session cookie lacks both flags; the load balancer's cookie is reported apart, and
		// only for Secure. A cookie that lacks HttpOnly alone is not a session cookie.
		if d := r["detail"]; r["type"] == "insecure-session" && d != "session cookies set without protective flags: sid (missing Secure, HttpOnly, SameSite)" ||
			r["type"] == "insecure-cookie" && d != "cookies set over HTTPS without Secure: AWSALB" {
			t.Errorf("%s detail = %q", r["type"], d)
		}
	}
	// Only the session cookie is a headline.
	if got := clitest.OfType(x.h.Events(), "summary"); len(got) != 1 || len(got[0]["findings"].([]any)) != 1 {
		t.Errorf("summary = %v, want only the session-cookie finding", got)
	}

	// Nothing beyond the probe's own GET of / and of the favicon.
	for name, s := range map[string]*site{"bad": bad, "plain": plain, "good": good} {
		if !s.onlyGET() || !slices.Equal(s.uris(), []string{"/", "/favicon.ico"}) {
			t.Errorf("%s was sent %v, want only GET / and GET /favicon.ico", name, s.requests())
		}
	}
}

// Directory evidence belongs to the last same-origin page, not an external redirect
// destination.
func TestWebPosture_RedirectChainDecidesWhatIsRead(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("www.example.com", "files.example.com", "cookie.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.host("files.example.com", "203.0.113.6")
	x.host("cookie.example.com", "203.0.113.7")
	x.plain("203.0.113.5", 80, redirectTo(302, "http://files.example.com/"))
	x.plain("203.0.113.6", 80, posturePage(listingPage, nil))
	x.plain("203.0.113.7", 80, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Add("Set-Cookie", "hop=1")
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		w.Header().Add("Set-Cookie", "end=1; HttpOnly")
		_, _ = w.Write([]byte("<title>Home</title>"))
	})
	x.mustRun("--crawl-pages", "0")

	if w := x.service("http://www.example.com"); w["directory_listing"] != "no" {
		t.Errorf("www redirects to a listing on another host, and is not one itself: %v", w)
	}
	if f := x.service("http://files.example.com"); f["directory_listing"] != "yes" {
		t.Errorf("files = %v", f)
	}
	// The cookie set by the redirect response counts, though it is not on the final page.
	if c := x.service("http://cookie.example.com"); c["cookie_missing_flags"] != "hop(httponly)" {
		t.Errorf("cookie = %v, want hop(httponly): a cookie of a redirect response counts, one with HttpOnly does not", c)
	}
	// Every service is HTTP, so the cookies make no finding; only the listing does.
	if got := x.postureTypes(); !slices.Equal(got, []string{"directory-listing=http://files.example.com"}) {
		t.Errorf("posture findings = %v", got)
	}
}

// An IP-literal service and a SaaS-served service have the evidence but no finding.
func TestWebPosture_NoFindingForIPLiteralOrSaaS(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("help.example.com", "www.example.com")
	x.host("help.example.com", "203.0.113.20")
	x.dns.CNAME("help.example.com", "acme.zendesk.com")
	x.dns.A("acme.zendesk.com", "203.0.113.20")
	x.host("www.example.com", "203.0.113.21")
	conds := map[string]string{"Server": "Apache/2.4.41"}
	x.plain("203.0.113.20", 80, posturePage(listingPage, conds))
	x.plain("203.0.113.21", 80, posturePage(listingPage, conds))
	x.mustRun("--crawl-pages", "0")

	if s := x.service("http://help.example.com"); s["directory_listing"] != "yes" || s["version_disclosure"] != "Apache/2.4.41" {
		t.Errorf("a SaaS-served service keeps its evidence: %v", s)
	}
	for _, f := range x.postureRows() {
		if strings.Contains(f["url"], "help.example.com") {
			t.Errorf("a SaaS-served service has a posture finding: %v", f)
		}
	}
	if got := x.postureTypes(); !slices.Equal(got, []string{"directory-listing=http://www.example.com", "version-disclosure=http://www.example.com"}) {
		t.Errorf("posture findings = %v", got)
	}
}

// A switchable service: its headers and page change between runs.
type postureSite struct {
	bad atomic.Bool
}

func (p *postureSite) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if p.bad.Load() {
			w.Header().Set("Server", "Apache/2.4.41")
			w.Header().Add("Set-Cookie", "sid=1; HttpOnly")
			_, _ = w.Write([]byte(listingPage))
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=1")
		w.Header().Set("Server", "Apache")
		w.Header().Add("Set-Cookie", "sid=1; Secure; HttpOnly")
		_, _ = w.Write([]byte("<title>Home</title>"))
	}
}

func (x *web) switchable(t *testing.T) (*postureSite, *site) {
	t.Helper()
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	p := &postureSite{}
	s := x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "www.example.com", dns: []string{"www.example.com"}}), p.handler())
	return p, s
}

// Older engagements leave posture unknown until httpprobe is redone.
func TestWebPosture_ExistingEngagementGainsPostureOnlyAfterRedo(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	p, s := x.switchable(t)
	p.bad.Store(true)
	x.mustRun("--crawl-pages", "0")
	if len(x.postureTypes()) == 0 {
		t.Fatal("precondition: the first run records the posture")
	}

	// Make the engagement look as it did before posture was recorded.
	db := x.h.OpenDB(clitest.Engagement)
	for _, q := range []string{"DELETE FROM observations WHERE kind IN ('web_posture','finding')", "DELETE FROM records WHERE kind IN ('web_posture','finding')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	before := s.hits()
	x.mustRun("--resume", "--crawl-pages", "0")
	if s.hits() != before {
		t.Errorf("a plain re-run sent %d requests to a probed service", s.hits()-before)
	}
	if r := x.service("https://www.example.com"); r["hsts"] != "" || r["cookie_missing_flags"] != "" || r["directory_listing"] != "" || r["version_disclosure"] != "" {
		t.Errorf("posture columns without a redo = %v, want blank", r)
	}
	if got := x.postureTypes(); len(got) != 0 {
		t.Errorf("posture findings without a redo = %v", got)
	}

	x.mustRun("--crawl-pages", "0", "--redo", "httpprobe")
	if s.hits() == before {
		t.Fatal("--redo httpprobe did not probe again")
	}
	if r := x.service("https://www.example.com"); r["hsts"] != "no" || r["directory_listing"] != "yes" || r["version_disclosure"] != "Apache/2.4.41" ||
		r["cookie_missing_flags"] != "sid(secure)" { // the cookie has HttpOnly but not Secure
		t.Errorf("posture columns after the redo = %v", r)
	}
	want := []string{
		"directory-listing=https://www.example.com", "insecure-session=https://www.example.com",
		"missing-hsts=https://www.example.com", "version-disclosure=https://www.example.com",
	}
	if got := x.postureTypes(); !slices.Equal(got, want) {
		t.Errorf("posture findings after the redo = %v, want %v", got, want)
	}
}

// A condition that is gone after a redo leaves its finding on record, not current.
func TestWebPosture_FixedConditionGoesNotCurrentAfterRedo(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	p, _ := x.switchable(t)
	p.bad.Store(true)
	x.mustRun("--crawl-pages", "0")
	if got := len(x.postureTypes()); got != 4 {
		t.Fatalf("precondition: %d current findings, want 4\n%s", got, x.file(clitest.Engagement, "risk-web-posture.csv"))
	}

	// Without a redo the probe does not look again, so nothing changes.
	p.bad.Store(false)
	x.mustRun("--resume", "--crawl-pages", "0")
	if got := len(x.postureTypes()); got != 4 {
		t.Errorf("a plain re-run changed the findings: %d current", got)
	}

	x.mustRun("--crawl-pages", "0", "--redo", "httpprobe")
	if got := x.postureTypes(); len(got) != 0 {
		t.Errorf("fixed conditions are still current: %v", got)
	}
	rows := x.postureRows()
	if len(rows) != 4 {
		t.Fatalf("the findings stay on record:\n%s", x.file(clitest.Engagement, "risk-web-posture.csv"))
	}
	for _, r := range rows {
		// As for every category, a finding no longer derived keeps only what its key identifies.
		if r["current"] != "false" || r["url"] != "https://www.example.com" || r["first_seen"] == "" || r["type"] == "" {
			t.Errorf("row = %v", r)
		}
	}
	svc := x.service("https://www.example.com")
	if svc["hsts"] != "yes" || svc["directory_listing"] != "no" || svc["version_disclosure"] != "" || svc["cookie_missing_flags"] != "" {
		t.Errorf("columns after the fix = %v", svc)
	}

	// The conditions come back: their findings are current again.
	p.bad.Store(true)
	x.mustRun("--crawl-pages", "0", "--redo", "httpprobe")
	if got := len(x.postureTypes()); got != 4 {
		t.Errorf("after the conditions return: %d current, want 4", got)
	}
}

// A cookie with a random value set on a login page is reported as a session cookie whatever its
// name, with a missing SameSite in the detail; its value never reaches the output.
func TestWebPosture_LoginPageTokenCookieIsASessionCookie(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("app.example.com")
	x.host("app.example.com", "203.0.113.5")
	const token = "d41d8cd98f00b204e9800998ecf8427e"
	x.secure("203.0.113.5", 443, selfSigned(t, leafSpec{cn: "app.example.com", dns: []string{"app.example.com"}}),
		posturePage(`<title>Sign in</title><form method="post"><input name="user"><input type="password" name="pw"></form>`, map[string]string{
			"Strict-Transport-Security": "max-age=31536000",
			"Set-Cookie":                "appstate=" + token + "; Secure\nlang=en-AU-0123456789abcdef; Secure; HttpOnly; SameSite=Lax",
		}))
	x.mustRun("--crawl-pages", "0")

	want := []string{"insecure-session=https://app.example.com"}
	if got := x.postureTypes(); !slices.Equal(got, want) {
		t.Fatalf("posture findings = %v, want %v\n%s", got, want, x.file(clitest.Engagement, "risk-web-posture.csv"))
	}
	if d := x.postureRows()[0]["detail"]; d != "session cookies set without protective flags: appstate (missing HttpOnly, SameSite)" {
		t.Errorf("detail = %q", d)
	}
	for _, f := range []string{"web-services.csv", "risk-web-posture.csv"} {
		if strings.Contains(x.file(clitest.Engagement, f), token) {
			t.Errorf("a cookie value reached %s", f)
		}
	}
}

// A name whose every service is Cloudflare's error for an unreachable origin is one low
// origin-down finding. A 502 from the site's own server is not.
func TestWebPosture_OriginDown(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("cf.example.com", "bad.example.com")
	x.host("cf.example.com", "203.0.113.70")
	x.host("bad.example.com", "203.0.113.71")
	x.plain("203.0.113.70", 80, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.WriteHeader(521)
		_, _ = w.Write([]byte("<html><title>cf.example.com | 521: Web server is down</title></html>"))
	})
	x.plain("203.0.113.71", 80, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusBadGateway)
	})
	x.mustRun("--crawl-pages", "0")

	if got, want := x.postureTypes(), []string{"origin-down=http://cf.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("posture findings = %v, want %v", got, want)
	}
	r := clitest.Find(x.postureRows(), "url", "http://cf.example.com")
	if r["severity"] != "low" ||
		r["detail"] != "Cloudflare answers for cf.example.com but cannot reach the site behind it: http://cf.example.com answered 521" {
		t.Errorf("row = %v", r)
	}
}

// A host whose name has a non-production word and that answers HTTP 200 is one low
// non-production exposure, and web-services.csv tags each service's environment. A production
// name that answers, and a test name that only refuses, are not findings.
func TestExposure_NonProduction(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("uat.example.com", "www.example.com", "dev-admin.example.com")
	x.host("uat.example.com", "203.0.113.80")
	x.host("www.example.com", "203.0.113.81")
	x.host("dev-admin.example.com", "203.0.113.82")
	x.plain("203.0.113.80", 80, page("<html><title>Portal (UAT)</title></html>"))
	x.plain("203.0.113.81", 80, page("<html><title>Welcome</title></html>"))
	x.plain("203.0.113.82", 80, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	x.mustRun("--crawl-pages", "0")

	rows := current(x.table(clitest.Engagement, "risk-exposure.csv"))
	if len(rows) != 1 {
		t.Fatalf("risk-exposure.csv:\n%s", x.file(clitest.Engagement, "risk-exposure.csv"))
	}
	if r := rows[0]; r["hostname"] != "uat.example.com" || r["type"] != "non-production" || r["severity"] != "low" ||
		!strings.HasPrefix(r["detail"], `uat.example.com has the non-production word "uat" in its name and answers HTTP 200 from the internet at http://uat.example.com.`) {
		t.Errorf("row = %v", r)
	}
	svcs := current(x.table(clitest.Engagement, "web-services.csv"))
	for url, want := range map[string]string{
		"http://uat.example.com": "non-prod", "http://www.example.com": "prod", "http://dev-admin.example.com": "non-prod",
	} {
		if got := clitest.Find(svcs, "url", url)["environment"]; got != want {
			t.Errorf("%s environment = %q, want %q", url, got, want)
		}
	}
}

// nyx recon asset shows the security headers of each response the probe read, so a posture
// finding can be checked without asking the service again; cookie values are never kept.
func TestWebPosture_AssetShowsKeptSecurityHeaders(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		if r.URL.Path == "/" {
			w.Header().Add("Set-Cookie", "hop=TOPSECRET; Path=/")
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		_, _ = w.Write([]byte("<title>Home</title>"))
	})
	x.mustRun("--crawl-pages", "0")

	const url = "http://www.example.com"
	if code := x.h.Run("recon", "asset", "--output-dir", x.h.OutputDir, "--json", "-e", clitest.Engagement, url); code != 0 {
		t.Fatalf("nyx recon asset --json: exit %d\n%s", code, x.h.Stdout.String())
	}
	type response struct {
		URL     string   `json:"url"`
		Status  int      `json:"status"`
		Headers []string `json:"headers"`
	}
	var env struct {
		Data struct {
			WebServices []struct {
				File      string     `json:"file"`
				Responses []response `json:"responses"`
			} `json:"web_services"`
		} `json:"data"`
	}
	jsonOut := x.h.Stdout.String()
	if err := json.Unmarshal([]byte(jsonOut), &env); err != nil {
		t.Fatalf("nyx recon asset --json: %v\n%s", err, jsonOut)
	}
	want := []response{
		{URL: url + "/", Status: 302, Headers: []string{
			"Location: /home", "Server: nginx/1.25.3", "Set-Cookie: hop=[removed]; Path=/",
		}},
		{URL: url + "/home", Status: 200, Headers: []string{
			"Server: nginx/1.25.3", "Content-Security-Policy: default-src 'self'", "X-Frame-Options: SAMEORIGIN",
		}},
	}
	var got []response
	for _, e := range env.Data.WebServices {
		if e.File == "web-services.csv" {
			got = append(got, e.Responses...)
		} else if e.Responses != nil {
			t.Errorf("a row of %s has responses: %v", e.File, e.Responses)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("responses = %+v\nwant %+v", got, want)
	}

	if code := x.h.Run("recon", "asset", "--output-dir", x.h.OutputDir, "-e", clitest.Engagement, url); code != 0 {
		t.Fatalf("nyx recon asset: exit %d\n%s", code, x.h.Stdout.String())
	}
	out := x.h.Stdout.String()
	for _, line := range []string{
		"    response http://www.example.com/ (302):\n      Location: /home\n",
		"      Set-Cookie: hop=[removed]; Path=/\n",
		"    response http://www.example.com/home (200):\n",
		"      X-Frame-Options: SAMEORIGIN\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("nyx recon asset lacks %q:\n%s", line, out)
		}
	}
	if strings.Contains(out, "TOPSECRET") || strings.Contains(jsonOut, "TOPSECRET") {
		t.Error("nyx recon asset shows a cookie value")
	}
}
