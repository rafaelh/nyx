package recon_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// pivot simulates setting-bearing keys while Evidence separates stable source/item identity.
type pivot struct{ *clitest.Src }

func (pivot) Evidence(key string) (source, item string) {
	source, item, _ = strings.Cut(key, ":")
	item, _, _ = strings.Cut(item, "|")
	return source, item
}

func root(v string) run.Observation { return testkit.Obs("root", v) }

func host(v string) run.Observation { return testkit.Obs("hostname", v) }

func block(v string) run.Observation {
	return testkit.Obs("netblock", v)
}

func values(rows []map[string]string) string {
	var out []string
	for _, r := range rows {
		out = append(out, r["value"])
	}
	return strings.Join(out, " ")
}

func rowOf(t *testing.T, rows []map[string]string, value string) map[string]string {
	t.Helper()
	r := clitest.Find(rows, "value", value)
	if r == nil {
		t.Fatalf("no candidates.csv row for %s in %v", value, rows)
	}
	return r
}

// candidates.csv has sources, evidence_count and confidence in place of
// found_by, and is sorted high first, then by evidence, then by value.
func TestCandidates_ColumnsAndOrder(t *testing.T) {
	t.Parallel()
	h := clitest.New(t,
		clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("high.org"), root("med.org")))),
		clitest.NewSrc("certspotter", clitest.Finds("k1", clitest.List(root("high.org")))),
		clitest.NewSrc("wayback", clitest.Finds("k2", clitest.List(root("three.org")))),
		clitest.NewSrc("crtsh", clitest.Finds("k3", clitest.List(root("three.org")), "k5", clitest.List(root("low.org")), "k6", clitest.List(root("low.org")))),
		clitest.NewSrc("otx", clitest.Finds("k4", clitest.List(root("three.org")))),
	)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if hdr, _, _ := strings.Cut(h.ReadOut("a.com", "candidates.csv"), "\n"); hdr != "type,value,sources,evidence_count,confidence,current,first_seen,last_seen" {
		t.Errorf("header = %s", hdr)
	}
	rows := h.Table("a.com", "candidates.csv")
	if got := values(rows); got != "three.org high.org med.org low.org" {
		t.Errorf("order = %s", got)
	}
	clitest.WantRow(t, rowOf(t, rows, "three.org"), "crtsh;otx;wayback", "3", "high")   // three families
	clitest.WantRow(t, rowOf(t, rows, "high.org"), "certspotter;whoisxml", "2", "high") // registrant match plus another family
	clitest.WantRow(t, rowOf(t, rows, "med.org"), "whoisxml", "1", "medium")            // registrant match alone
	clitest.WantRow(t, rowOf(t, rows, "low.org"), "crtsh", "2", "low")                  // two items, one family
	if r := rowOf(t, rows, "three.org"); r["type"] != "root" || r["current"] != "true" || r["first_seen"] != "2026-11-01" {
		t.Errorf("row = %v", r)
	}
}

// A row that is not current is last, with the confidence it last had; it is
// not listed in the summary.
func TestCandidates_NotCurrentSortsLastWithLastConfidence(t *testing.T) {
	t.Parallel()
	pv := pivot{clitest.NewSrc("pivot", clitest.Finds("crtsh:a", clitest.List(root("x.org")), "wayback:b", clitest.List(root("x.org")), "otx:c", clitest.List(root("x.org"))))}
	h := clitest.New(t, pv, clitest.NewSrc("crtsh", clitest.Finds("k", clitest.List(root("y.org")))))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	rows := h.Table("a.com", "candidates.csv")
	if values(rows) != "x.org y.org" {
		t.Fatalf("first run order = %s", values(rows))
	}
	clitest.WantRow(t, rows[0], "crtsh;otx;wayback", "3", "high")

	pv.Finds = clitest.Finds("crtsh:a", nil, "wayback:b", nil, "otx:c", nil) // x.org is no longer found
	if code := h.Recon("-e", "a.com", "--redo", "pivot", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	rows = h.Table("a.com", "candidates.csv")
	if values(rows) != "y.org x.org" {
		t.Fatalf("a not-current row sorts last whatever it had: %s", values(rows))
	}
	if rows[0]["current"] != "true" || rows[1]["current"] != "false" {
		t.Errorf("current = %s, %s", rows[0]["current"], rows[1]["current"])
	}
	clitest.WantRow(t, rows[1], "crtsh;otx;wayback", "3", "high")
	for _, c := range h.Envelope().Data.Candidates {
		if c.Value == "x.org" {
			t.Errorf("a candidate that is not current is not listed: %+v", c)
		}
	}
}

// Preserve rank while redo support is temporarily absent, including when another procedure triggers
// derivation first.
func TestCandidates_NotCurrentAfterRedoKeepsTheRankItHadWhileSupported(t *testing.T) {
	t.Parallel()
	early := clitest.NewSrc("asn", clitest.Finds("k1", nil))
	who := clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org"))))
	h := clitest.New(t, early, who)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "whoisxml", "1", "medium")

	early.Finds = clitest.Finds("k1", nil, "k2", nil) // does work before whoisxml runs again
	who.Finds = clitest.Finds("Acme", nil)            // x.org is no longer found
	if code := h.Recon("-e", "a.com", "--redo", "whoisxml"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	r := rowOf(t, h.Table("a.com", "candidates.csv"), "x.org")
	if r["current"] != "false" {
		t.Fatalf("x.org should no longer be current: %v", r)
	}
	clitest.WantRow(t, r, "whoisxml", "1", "medium")
}

// Inherited hostname evidence does not replace a root's pending direct support during redo.
func TestCandidates_RootAwaitingRedoKeepsItsRankDespiteItsHostnames(t *testing.T) {
	t.Parallel()
	early := clitest.NewSrc("asn", clitest.Finds("k1", nil))
	who := clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org"))))
	h := clitest.New(t, early, who, clitest.NewSrc("httpprobe", clitest.Finds("a.com:443", clitest.List(host("www.x.org")))))
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "httpprobe;whoisxml", "2", "high")

	early.Finds = clitest.Finds("k1", nil, "k2", nil) // does work before whoisxml runs again
	who.Finds = clitest.Finds("Acme", nil)            // x.org is no longer found
	if code := h.Recon("-e", "a.com", "--redo", "whoisxml"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	r := rowOf(t, h.Table("a.com", "candidates.csv"), "x.org")
	if r["current"] != "false" {
		t.Fatalf("x.org should no longer be current: %v", r)
	}
	clitest.WantRow(t, r, "httpprobe;whoisxml", "2", "high")
}

// After a redo of a supporting procedure that no longer finds the candidate, the
// candidate drops a level.
func TestCandidates_RedoLowersALevel(t *testing.T) {
	t.Parallel()
	cs := clitest.NewSrc("certspotter", clitest.Finds("k", clitest.List(root("x.org"))))
	h := clitest.New(t, clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org")))), cs)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "certspotter;whoisxml", "2", "high")

	cs.Finds = clitest.Finds("k", nil)
	if code := h.Recon("-e", "a.com", "--redo", "certspotter"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "whoisxml", "1", "medium")
}

// Confidence follows the evidence of every run: a procedure that finds the
// candidate later raises it, with no redo.
func TestCandidates_RecomputedOnEveryRun(t *testing.T) {
	t.Parallel()
	cs := clitest.NewSrc("certspotter", clitest.Finds())
	h := clitest.New(t, clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org")))), cs)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "whoisxml", "1", "medium")

	cs.Finds = clitest.Finds("k", clitest.List(root("x.org")))
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "certspotter;whoisxml", "2", "high")
}

// Without --org, registrant evidence receives no organisation-match confidence boost.
func TestCandidates_NoOrgInput(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org")))))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "whoisxml", "1", "low")
}

// A candidate root also counts the evidence of the candidate hostnames under
// it; each hostname keeps its own rank.
func TestCandidates_HostnameEvidenceRaisesItsRoot(t *testing.T) {
	t.Parallel()
	h := clitest.New(t,
		clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("other.org")))),
		clitest.NewSrc("httpprobe", clitest.Finds("a.com:443", clitest.List(host("www.other.org")))),
	)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	rows := h.Table("a.com", "candidates.csv")
	clitest.WantRow(t, rowOf(t, rows, "other.org"), "httpprobe;whoisxml", "2", "high")
	clitest.WantRow(t, rowOf(t, rows, "www.other.org"), "httpprobe", "1", "low")
}

// Evidence removes settings from support identity so changed job settings cannot inflate
// confidence.
func TestCandidates_EvidencerSetsSourceAndItem(t *testing.T) {
	t.Parallel()
	probe := clitest.NewSrc("httpprobe", clitest.Finds("a.com:80", clitest.List(host("h1.other.org")), "a.com:443", clitest.List(host("h1.other.org"))))
	pv := pivot{clitest.NewSrc("pivot", clitest.Finds("crtsh:https://a.com|depth=2", clitest.List(host("h2.other.org")), "crtsh:https://a.com|depth=3", clitest.List(host("h2.other.org"))))}
	h := clitest.New(t, probe, pv)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	rows := h.Table("a.com", "candidates.csv")
	clitest.WantRow(t, rowOf(t, rows, "h1.other.org"), "httpprobe", "2", "low") // two keys, two pairs
	clitest.WantRow(t, rowOf(t, rows, "h2.other.org"), "crtsh", "1", "low")     // two keys, one item, source named by the procedure
}

// A change to an evidence kind alone still re-derives the findings, with the
// candidate ranks unchanged.
func TestCandidates_FindingsStillDerivedWhenOnlyEvidenceChanges(t *testing.T) {
	t.Parallel()
	spf := ""
	posture := &testkit.Procedure{ProcedureName: "posture", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("p", 1) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return []run.Observation{testkit.Obs("email_posture", "a.com", "mx", "mail.a.com", "spf", spf, "spf_records", 0,
				"dmarc", "v=DMARC1; p=reject", "dmarc_policy", "reject")}, nil
		}}
	h := clitest.New(t, clitest.NewSrc("whoisxml", clitest.Finds("Acme", clitest.List(root("x.org")))), posture)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	spfRows := func() []map[string]string {
		return slices.DeleteFunc(h.Table("a.com", "risk-email.csv"), func(r map[string]string) bool { return r["type"] != "spf-missing" })
	}
	if rows := spfRows(); len(rows) != 1 || rows[0]["current"] != "true" {
		t.Fatalf("first run: spf-missing rows = %v\n%s", rows, h.ReadOut("a.com", "risk-email.csv"))
	}
	spf = "v=spf1 -all"
	if code := h.Recon("-e", "a.com", "--redo", "posture"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if rows := spfRows(); len(rows) != 1 || rows[0]["current"] != "false" {
		t.Errorf("the finding is no longer derived once the evidence changes: %v", rows)
	}
	clitest.WantRow(t, rowOf(t, h.Table("a.com", "candidates.csv"), "x.org"), "whoisxml", "1", "medium")
}

// highSet is 23 high candidates (a netblock and 22 roots), one medium root and
// one low root.
func highSet() []*clitest.Src {
	roots := clitest.List()
	for i := range 22 {
		roots = append(roots, root(fmt.Sprintf("r%02d.org", i)))
	}
	return []*clitest.Src{
		clitest.NewSrc("whoisxml", clitest.Finds("Acme", append(clitest.List(root("mid.org")), roots...))),
		clitest.NewSrc("org-asn", clitest.Finds("Acme", clitest.List(block("198.51.100.0/24")))),
		clitest.NewSrc("certspotter", clitest.Finds("k", roots)),
		clitest.NewSrc("otx", clitest.Finds("k", clitest.List(block("198.51.100.0/24"), root("low.org")))),
	}
}

func highHarness(t *testing.T) *clitest.Harness {
	t.Helper()
	var procedures []run.Procedure
	for _, s := range highSet() {
		procedures = append(procedures, s)
	}
	return clitest.New(t, procedures...)
}

// The console caps high-confidence candidates at 20 and includes promotion inputs and an
// overflow count.
func TestCandidates_ConsoleSummary(t *testing.T) {
	t.Parallel()
	h := highHarness(t)
	if code := h.Recon("a.com", "--org", "Acme"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	out := h.Stdout.String()
	if !strings.Contains(out, "promote: --cidr 198.51.100.0/24") || !strings.Contains(out, "promote: r00.org") || !strings.Contains(out, "promote: r18.org") {
		t.Errorf("high candidates are listed with their promoting input:\n%s", out)
	}
	for _, v := range []string{"r19.org", "r20.org", "r21.org"} {
		if strings.Contains(out, v) {
			t.Errorf("%s is past the 20 listed:\n%s", v, out)
		}
	}
	if !strings.Contains(out, "and 3 more in candidates.csv") {
		t.Errorf("missing the overflow line:\n%s", out)
	}
	if strings.Contains(out, "mid.org") || strings.Contains(out, "low.org") {
		t.Errorf("medium and low candidates are not listed:\n%s", out)
	}
}

// JSON preserves ranked candidate order, source lists and total count while capping displayed
// entries.
func TestCandidates_JSONEnvelope(t *testing.T) {
	t.Parallel()
	h := highHarness(t)
	if code := h.Recon("a.com", "--org", "Acme", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	d := h.Envelope().Data
	if d.CandidatesTotal != 23 || len(d.Candidates) != 20 {
		t.Fatalf("%d candidates listed of %d, want 20 of 23", len(d.Candidates), d.CandidatesTotal)
	}
	var nb *report.CandidateRow
	for i, c := range d.Candidates {
		if c.Confidence != "high" {
			t.Errorf("only high candidates: %+v", c)
		}
		if c.Value == "198.51.100.0/24" {
			nb = &d.Candidates[i]
		}
	}
	if nb == nil || nb.Kind != "netblock" || nb.Promote != "--cidr 198.51.100.0/24" ||
		!slices.Equal(nb.Sources, []string{"org-asn", "otx"}) || nb.EvidenceCount != 2 {
		t.Errorf("netblock row = %+v", nb)
	}
	if got := len(clitest.OfType(h.Events(), "candidate")); got != 0 {
		t.Errorf("%d candidate events: the candidates are in the envelope", got)
	}
	// The rest are in candidates.csv: 23 high rows in all.
	high := 0
	for _, r := range h.Table("a.com", "candidates.csv") {
		if r["confidence"] == "high" {
			high++
		}
	}
	if high != 23 {
		t.Errorf("candidates.csv has %d high rows, want 23", high)
	}
}

// Procedure-declared and retired families remain grouped; undeclared sources stay independent.
func TestCandidates_FamiliesOfTheRealSources(t *testing.T) {
	t.Parallel()
	for source, want := range map[string]string{
		"crtsh": "certificate transparency", "certspotter": "certificate transparency", "censys": "certificate transparency",
		"ct-org": "certificate transparency", "wayback": "web archive", "commoncrawl": "web archive",
		"otx": "passive dns", "virustotal": "passive dns", "securitytrails": "passive dns", "shodan": "passive dns",
		"shodan-dns": "passive dns", "shodan-host": "passive dns",
		"chaos": "passive dns", "urlscan": "passive dns", "anubis": "passive dns", "hackertarget": "passive dns",
		"reverseip": "reverse ip",
		"rdap":      "registrant", "whoisxml": "registrant", "org-asn": "registrant",
		"shared-ns": "shared infrastructure", "shared-mx": "shared infrastructure",
		"identifier-pivot": "web identifier", "identifier-pivot:G-AAAAAA1": "web identifier",
		"httpprobe": "httpprobe", "rdns": "rdns", "crawl": "crawl", "jsparse": "jsparse",
		"spf": "spf",
	} {
		if got := clitest.RealFamilies.Of(source); got != want {
			t.Errorf("family of %q = %q, want %q", source, got, want)
		}
	}
}
