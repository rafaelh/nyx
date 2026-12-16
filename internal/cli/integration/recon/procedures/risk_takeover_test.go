package procedures_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Dangling claimable CNAMEs produce high takeover findings using DNS evidence alone. An alias
// that dangles into a provider whose names cannot be claimed is a medium dangling alias.
func TestTakeover_DNSTakeoverPassive(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "storage", "takeover", "sensitive-paths")
	x.names("shop.example.com", "ok.example.com")
	x.dns.CNAME("shop.example.com", "gone.cloudapp.net") // the target does not exist: NXDOMAIN
	x.dns.CNAME("blog.example.com", "gone.cloudfront.net")
	x.names("shop.example.com", "ok.example.com", "blog.example.com")
	x.host("ok.example.com", "203.0.113.9")
	x.mustRun("--passive", "--storage-max-names", "1")

	rows := x.takeovers()
	if len(rows) != 2 {
		t.Fatalf("risk-takeover.csv = %v", x.file(clitest.Engagement, "risk-takeover.csv"))
	}
	r := clitest.Find(rows, "target", "shop.example.com")
	if r == nil || r["type"] != "dns-nxdomain" || r["severity"] != "high" || r["cname"] != "gone.cloudapp.net" || r["service"] != "Cloud Services" {
		t.Errorf("row = %v", r)
	}
	stale := clitest.Find(rows, "target", "blog.example.com")
	if stale == nil || stale["type"] != "dangling-alias" || stale["severity"] != "medium" || stale["cname"] != "gone.cloudfront.net" ||
		stale["detail"] != "blog.example.com is an alias of gone.cloudfront.net, which leads to no address" {
		t.Errorf("row = %v", stale)
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"blog.example.com=medium", "shop.example.com=high"}) {
		t.Errorf("summary = %v (a CloudFront CNAME that dangles is a medium dangling alias, not a takeover)", got)
	}
	for _, name := range []string{"takeover", "sensitive-paths"} {
		st := x.state(name)
		if st.StringValue("state") != "not-configured" || st.StringValue("reason") != "passive-only" {
			t.Errorf("%s state = %v", name, st)
		}
	}
	if st := x.state("storage"); st.StringValue("state") == "not-configured" {
		t.Errorf("the storage procedure runs in passive-only mode: %v", st)
	}
}

// A resolving provider host whose body matches the fingerprint is a takeover; a different body is not.
func TestTakeover_HTTPTakeover(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "takeover")
	x.names("app.example.com", "ok.example.com")
	x.dns.CNAME("app.example.com", "acme.herokuapp.com")
	x.host("acme.herokuapp.com", "203.0.113.7")
	x.dns.CNAME("ok.example.com", "fine.herokuapp.com")
	x.host("fine.herokuapp.com", "203.0.113.8")
	unclaimed := x.plain("203.0.113.7", 80, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html><title>No such app</title></html>"))
	})
	claimed := x.plain("203.0.113.8", 80, page("<html>Welcome to our product</html>"))
	x.mustRun("--crawl-pages", "0")

	rows := x.takeovers()
	if len(rows) != 1 || rows[0]["target"] != "app.example.com" || rows[0]["type"] != "http-fingerprint" || rows[0]["severity"] != "high" {
		t.Fatalf("risk-takeover.csv:\n%s", x.file(clitest.Engagement, "risk-takeover.csv"))
	}
	if unclaimed.count("/") != 2 || claimed.count("/") != 2 { // the probe's request and the takeover job's
		t.Errorf("GET / counts: %d %d, want 2 and 2", unclaimed.count("/"), claimed.count("/"))
	}
	if !unclaimed.onlyGET() || len(unclaimed.pageURIs()) != 1 {
		t.Errorf("takeover requested %v", unclaimed.uris())
	}
	// Each job is keyed by service and the matched entry's fingerprint.
	keys := x.completedKeys("takeover")
	if len(keys) != 2 {
		t.Fatalf("takeover jobs = %v", keys)
	}
	for _, k := range keys {
		if !strings.Contains(k, "|fp=") || len(k[strings.Index(k, "|fp=")+4:]) != 8 {
			t.Errorf("job key %q lacks an 8-character fingerprint hash", k)
		}
	}
	// A second run asks nothing again.
	before := unclaimed.count("/")
	x.mustRun("--resume", "--crawl-pages", "0")
	if unclaimed.count("/") != before {
		t.Error("a completed takeover job was repeated")
	}
	// A service not on a provider with a fingerprint is never requested by the procedure.
	if st := x.state("takeover"); st.StringValue("state") == "failed" {
		t.Errorf("takeover state = %v", st)
	}
}

// A CNAME to a missing S3 bucket gives exactly one finding listing both kinds of evidence.
func TestTakeover_MissingS3BucketOneFinding(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "storage", "takeover")
	x.names("static.example.com")
	x.dns.CNAME("static.example.com", "lost-bucket.s3.amazonaws.com")
	x.host("lost-bucket.s3.amazonaws.com", "203.0.113.30")
	x.plain("203.0.113.30", 80, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(noSuchBucketXML))
	})
	x.mustRun("--crawl-pages", "0", "--storage-max-names", "1")

	rows := x.takeovers()
	if len(rows) != 1 || rows[0]["target"] != "static.example.com" || rows[0]["type"] != "http-fingerprint;storage-missing" || rows[0]["severity"] != "high" {
		t.Fatalf("risk-takeover.csv:\n%s", x.file(clitest.Engagement, "risk-takeover.csv"))
	}
	if got := x.summaryTargets(); len(got) != 1 {
		t.Errorf("summary = %v, want the one finding", got)
	}
	if st := current(x.rows("risk-storage.csv")); len(st) != 0 {
		t.Errorf("a missing bucket is a takeover, not a storage finding: %v", st)
	}
}

// A dangling Azure account CNAME is one finding: NXDOMAIN and a missing account.
func TestTakeover_DanglingAzureAccountOneFinding(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "storage", "takeover")
	x.names("files.example.com")
	x.dns.CNAME("files.example.com", "acctone.blob.core.windows.net")
	x.mustRun("--storage-max-names", "1")

	rows := x.takeovers()
	if len(rows) != 1 || rows[0]["target"] != "files.example.com" || rows[0]["type"] != "dns-nxdomain;storage-missing" || rows[0]["severity"] != "high" {
		t.Fatalf("risk-takeover.csv:\n%s", x.file(clitest.Engagement, "risk-takeover.csv"))
	}
}

// A missing bucket in <script src> is high; one referenced only by <a href> is low.
func TestTakeover_MissingBucketByKindOfReference(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "storage")
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.5")
	x.plain("203.0.113.5", 80, page(`<html><body>
<script src="https://s3.amazonaws.com/lost-a/x.js"></script>
<a href="https://s3.amazonaws.com/lost-b/doc.pdf">doc</a>
</body></html>`))
	x.mustRun("--storage-max-names", "1")

	byTarget := map[string]map[string]string{}
	for _, r := range x.takeovers() {
		byTarget[r["target"]] = r
	}
	if r := byTarget["s3:lost-a"]; r == nil || r["severity"] != "high" || r["type"] != "storage-missing" {
		t.Errorf("script reference = %v", r)
	}
	if r := byTarget["s3:lost-b"]; r == nil || r["severity"] != "low" || r["type"] != "storage-missing-link" {
		t.Errorf("link reference = %v", r)
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"s3:lost-a=high"}) {
		t.Errorf("summary = %v; the low link-only finding is not listed", got)
	}
}

// A finding that is no longer derived becomes not-current and keeps its first_seen.
func TestRiskDerivationKeepsFirstSeen(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "takeover")
	x.names("shop.example.com")
	x.dns.CNAME("shop.example.com", "gone.cloudapp.net")
	x.mustRun("--passive")
	first := clitest.Find(x.rows("risk-takeover.csv"), "target", "shop.example.com")
	if first == nil || first["current"] != "true" || first["first_seen"] != "2026-11-01" {
		t.Fatalf("first run: %v", first)
	}

	// The target is claimed: it resolves now. Re-resolve it.
	x.h.Now = x.h.Now.AddDate(0, 0, 3)
	x.host("gone.cloudapp.net", "203.0.113.40")
	x.mustRun("--passive", "--redo", "resolve")
	r := clitest.Find(x.rows("risk-takeover.csv"), "target", "shop.example.com")
	if r == nil || r["current"] != "false" || r["first_seen"] != "2026-11-01" {
		t.Errorf("fixed finding = %v", r)
	}
	if got := x.summaryTargets(); len(got) != 0 {
		t.Errorf("summary = %v after the fix", got)
	}
}

// An in-scope name whose alias chain runs through an RDS cluster endpoint to a public address is
// a high public-database finding, from DNS alone; one whose chain ends at a private address is
// none.
func TestExposure_PublicDatabasePassive(t *testing.T) {
	t.Parallel()
	x := newRisk(t, "takeover")
	x.names("db.example.com", "internal-db.example.com")
	x.dns.CNAME("db.example.com", "app.cluster-abc123.ap-southeast-2.rds.amazonaws.com")
	x.dns.CNAME("app.cluster-abc123.ap-southeast-2.rds.amazonaws.com", "app-1.abc123.ap-southeast-2.rds.amazonaws.com")
	x.dns.CNAME("app-1.abc123.ap-southeast-2.rds.amazonaws.com", "ec2-203-0-113-10.ap-southeast-2.compute.amazonaws.com")
	x.host("ec2-203-0-113-10.ap-southeast-2.compute.amazonaws.com", "203.0.113.10")
	x.dns.CNAME("internal-db.example.com", "reports.cluster-abc123.ap-southeast-2.rds.amazonaws.com")
	x.dns.CNAME("reports.cluster-abc123.ap-southeast-2.rds.amazonaws.com", "reports-1.abc123.ap-southeast-2.rds.amazonaws.com")
	x.host("reports-1.abc123.ap-southeast-2.rds.amazonaws.com", "10.0.1.20")
	x.mustRun("--passive")

	rows := current(x.rows("risk-exposure.csv"))
	if len(rows) != 1 {
		t.Fatalf("risk-exposure.csv = %v", x.file(clitest.Engagement, "risk-exposure.csv"))
	}
	r := rows[0]
	if r["hostname"] != "db.example.com" || r["type"] != "public-database" || r["severity"] != "high" || r["service"] != "RDS" ||
		r["provider"] != "aws" || r["cname"] != "app.cluster-abc123.ap-southeast-2.rds.amazonaws.com" || r["addresses"] != "203.0.113.10" {
		t.Errorf("row = %v", r)
	}
	if got := x.summaryTargets(); !slices.Equal(got, []string{"db.example.com=high"}) {
		t.Errorf("summary = %v", got)
	}
}

// An in-scope A record to a cloud machine's address where nothing answers is a low
// dangling-address takeover: the world's provider ranges put 203.0.113.0/24 in EC2. A name on
// such an address that answers is not, and a passive run, which does not probe, finds none.
func TestTakeover_DanglingAddress(t *testing.T) {
	t.Parallel()
	x := newRisk(t)
	x.names("old.example.com", "www.example.com")
	x.host("old.example.com", "203.0.113.60")
	x.host("www.example.com", "203.0.113.61")
	x.plain("203.0.113.61", 80, page("<html>Welcome</html>"))
	x.mustPassive()
	if rows := current(x.rows("risk-takeover.csv")); len(rows) != 0 {
		t.Fatalf("a passive run found %v", rows)
	}

	x.mustRun("--crawl-pages", "0")
	rows := current(x.rows("risk-takeover.csv"))
	if got := col(rows, "target"); !slices.Equal(got, []string{"example.com", "old.example.com"}) { // the root does not answer either
		t.Fatalf("risk-takeover.csv:\n%s", x.file(clitest.Engagement, "risk-takeover.csv"))
	}
	r := clitest.Find(rows, "target", "old.example.com")
	if r["type"] != "dangling-address" || r["severity"] != "low" || r["service"] != "aws EC2" ||
		r["detail"] != "old.example.com has an address record to 203.0.113.60 (aws EC2), where nothing answered HTTP on port 80 or HTTPS on 443 and no port is known to be open" {
		t.Errorf("row = %v", r)
	}
}
