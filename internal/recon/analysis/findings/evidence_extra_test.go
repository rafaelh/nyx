package findings_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// An origin exposure found only through a sibling that shares the fronted host's certificate
// names that sibling's web service, so the finding is never without evidence.
func TestEvidence_OriginExposureFoundThroughASibling(t *testing.T) {
	t.Parallel()
	const (
		host    = "www.example.com"
		sibling = "origin.example.com"
		addr    = "198.51.100.10"
	)
	f := newFixture()
	f.host(host, "203.0.113.1")
	f.cname(host, "d1.cloudfront.net")
	f.host(sibling, addr)
	f.add(rec("web_service", "https://"+host, "url", "https://"+host, "host", host, "scheme", "https", "port", 443.0, "status", 200.0, "title", "Acme Portal"))
	f.add(rec("web_service", "https://"+sibling, "url", "https://"+sibling, "host", sibling, "scheme", "https", "port", 443.0,
		"status", 200.0, "title", "Other", "tls_sans", host))
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	wantEvidence(t, findingAt(t, got, findings.OriginExposure, host+" -> "+addr),
		refTo(kinds.WebService, "https://"+sibling), refTo(kinds.WebService, "https://"+host))
}

// A sensitive-path finding keeps both hits as evidence when the more severe one arrives first,
// and keeps its severity.
func TestEvidence_SensitivePathsKeepBothHitsWhenTheSevereOneIsFirst(t *testing.T) {
	t.Parallel()
	low := config.SensitivePath{Path: "/.env", Signature: "A", Status: 200, Severity: "low"}
	high := config.SensitivePath{Path: "/.env", Signature: "B", Status: 200, Severity: "high"}
	f := newFixture()
	f.host("www.example.com")
	f.add(rec("web_service", "https://www.example.com", "host", "www.example.com", "scheme", "https"))
	f.set.SensitivePathEntries = []config.SensitivePath{low, high}
	var want []kinds.Ref
	for _, e := range []config.SensitivePath{high, low} {
		key := "https://www.example.com|/.env|" + e.Hash()
		f.add(rec("sensitive_hit", key, "service", "https://www.example.com", "host", "www.example.com",
			"url", "https://www.example.com/.env", "path", "/.env", "status", 200.0, "size", 10.0, "signature", e.Signature, "hash", e.Hash()))
		want = append(want, refTo(kinds.SensitiveHit, key))
	}
	x := findingAt(t, f.derive(t), findings.SensitivePaths, "https://www.example.com/.env")
	if x.Severity != "high" {
		t.Errorf("severity = %q, want high", x.Severity)
	}
	wantEvidence(t, x, want...)
}

// An end-of-life finding marked a distribution build only because the disclosed web_posture
// headers say so also names that web_posture record; a product the headers don't mark does not.
func TestEvidence_EOLSoftwareDistributionBuildFromPostureHeaders(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com", "203.0.113.5")
	f.eolService("www.example.com", "Nginx:1.18.0;PHP:5.6.40")
	f.posture("https://www.example.com", "www.example.com", "version_disclosure", "nginx/1.18.0 (Ubuntu)")
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	wantEvidence(t, eolProduct(t, got, "https://www.example.com", "Nginx"),
		refTo(kinds.WebPosture, "https://www.example.com"), refTo(kinds.WebService, "https://www.example.com"))
	wantEvidence(t, eolProduct(t, got, "https://www.example.com", "PHP"), refTo(kinds.WebService, "https://www.example.com"))
}

// eolProduct returns the end-of-life finding for the named product on target.
func eolProduct(t *testing.T, fs []findings.Finding, target, name string) findings.Finding {
	t.Helper()
	for _, x := range findingsAt(t, fs, findings.EOLSoftware, target) {
		if x.Attrs["product"] == name {
			return x
		}
	}
	t.Fatalf("no %s finding on %s among %v", name, target, summarise(fs))
	return findings.Finding{}
}
