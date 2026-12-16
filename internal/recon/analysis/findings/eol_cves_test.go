package findings_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// CPE names of the product versions these tests use.
const (
	nginx118CPE = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
	php5640CPE  = "cpe:2.3:a:php:php:5.6.40:*:*:*:*:*:*:*"
)

// cves records the CVEs the eol-cves procedure found for a CPE name.
func (f *fixture) cves(cpe string, ids ...string) {
	for _, id := range ids {
		f.add(rec("software_cve", cpe+"|"+id, "cpe", cpe, "cve", id))
	}
}

// eolByProduct indexes end-of-life findings by product.
func eolByProduct(fs []findings.Finding) map[string]findings.Finding {
	out := map[string]findings.Finding{}
	for _, x := range fs {
		out[x.Attrs["product"].(string)] = x
	}
	return out
}

// CVEs the NVD lists for a version raise its finding one level and are listed, oldest first, in
// the finding and its detail, with the records that hold them as evidence. A version with none,
// and a CVE record that is no longer current, change nothing.
func TestEOL_CVEsRaiseTheSeverity(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com", "203.0.113.5")
	f.eolService("www.example.com", "Nginx:1.18.0;PHP:5.6.40")
	f.cves(nginx118CPE, "CVE-2021-23017", "CVE-2021-3618")
	gone := rec("software_cve", php5640CPE+"|CVE-2019-11043", "cpe", php5640CPE, "cve", "CVE-2019-11043")
	gone.Current = false
	f.add(gone)

	got := f.eol(t)
	wantSet(t, got, "eol-software/eol=high", "eol-software/eol=medium")
	byProduct := eolByProduct(got)
	n := byProduct["Nginx"]
	if ids, _ := n.Attrs["cves"].([]string); !slices.Equal(ids, []string{"CVE-2021-3618", "CVE-2021-23017"}) {
		t.Errorf("Nginx cves = %v", n.Attrs["cves"])
	}
	if !strings.Contains(n.Detail, "; the NVD lists 2 CVEs for the version: CVE-2021-3618, CVE-2021-23017") {
		t.Errorf("Nginx detail = %q", n.Detail)
	}
	for _, id := range []string{"CVE-2021-3618", "CVE-2021-23017"} {
		if ref := kinds.RefTo(kinds.SoftwareCVE, nginx118CPE+"|"+id); !slices.Contains(n.Evidence, ref) {
			t.Errorf("Nginx evidence %v lacks %v", n.Evidence, ref)
		}
	}
	p := byProduct["PHP"]
	if ids, _ := p.Attrs["cves"].([]string); len(ids) != 0 || strings.Contains(p.Detail, "CVE") {
		t.Errorf("PHP = %+v, want no CVE", p)
	}
}

// Every CVE is in the finding's cves, but the detail names only the first three.
func TestEOL_DetailNamesThreeCVEs(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com", "203.0.113.5")
	f.eolService("www.example.com", "Nginx:1.18.0")
	f.cves(nginx118CPE, "CVE-2021-23017", "CVE-2021-3618", "CVE-2022-41741", "CVE-2022-41742", "CVE-2023-44487")
	got := f.eol(t)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	if ids, _ := got[0].Attrs["cves"].([]string); len(ids) != 5 {
		t.Errorf("cves = %v, want all five", got[0].Attrs["cves"])
	}
	if want := "CVEs for the version: CVE-2021-3618, CVE-2021-23017, CVE-2022-41741 and 2 more"; !strings.Contains(got[0].Detail, want) {
		t.Errorf("detail = %q, want it to contain %q", got[0].Detail, want)
	}
}

// CVEs raise an approaching end, and a version only Shodan reports, which then steps down. A
// distribution build may carry the fixes, so its CVEs are listed but do not raise it.
func TestEOL_CVEsAndTheOtherSeverityRules(t *testing.T) {
	t.Parallel()
	t.Run("approaching", func(t *testing.T) {
		f := newFixture()
		f.today = date(t, nginx118End, -10)
		f.host("www.example.com", "203.0.113.5")
		f.eolService("www.example.com", "Nginx:1.18.0")
		f.cves(nginx118CPE, "CVE-2021-23017")
		wantSet(t, f.eol(t), "eol-software/eol-approaching=medium")
	})
	t.Run("reported by Shodan", func(t *testing.T) {
		f := newFixture()
		f.add(rec("reported_port", "198.51.100.5:21", "ip", "198.51.100.5", "port", 21.0, "banner", `220 ProFTPD 1.3.5e Server (ProFTPD)`))
		f.cves("cpe:2.3:a:proftpd:proftpd:1.3.5e:*:*:*:*:*:*:*", "CVE-2019-12815")
		wantSet(t, f.eol(t), "eol-software/eol=medium")
	})
	t.Run("distribution build", func(t *testing.T) {
		f := newFixture()
		f.host("www.example.com", "203.0.113.5")
		f.eolService("www.example.com", "PHP:7.4.3-4ubuntu2.19")
		f.cves("cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*", "CVE-2020-7068")
		got := f.eol(t)
		wantSet(t, got, "eol-software/eol=low")
		if len(got) == 1 {
			if ids, _ := got[0].Attrs["cves"].([]string); !slices.Equal(ids, []string{"CVE-2020-7068"}) {
				t.Errorf("cves = %v", got[0].Attrs["cves"])
			}
		}
	})
}

// The CPE names looked up are those of the versions the end-of-life findings name, each once,
// sorted; a version without a finding or a CPE name gives none.
func TestEOLCPEs(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com", "203.0.113.5")
	f.host("app.example.com", "203.0.113.6")
	f.eolService("www.example.com", "Nginx:1.18.0;PHP:5.6.40;Apache HTTP Server:2.4.58")
	f.eolService("app.example.com", "Nginx:1.18.0;Vue.js:2.5.0")
	got := findings.EOLCPEs(f.input(t))
	if want := []string{nginx118CPE, php5640CPE}; !slices.Equal(got, want) {
		t.Errorf("EOLCPEs = %q, want %q", got, want)
	}
}
