package findings_test

import (
	"regexp"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
)

// Every type of the severity table has a report class with a tag, a CWE that is empty or well
// formed, and a meaning.
func TestClassOf_EveryType(t *testing.T) {
	t.Parallel()
	cwe := regexp.MustCompile(`^CWE-[0-9]+$`)
	for _, r := range findings.SeverityTable() {
		c := findings.ClassOf(r.Category, r.Type)
		if c.VulnType == "" {
			t.Errorf("%s %s has no VulnType", r.Category, r.Type)
		}
		if c.CWE != "" && !cwe.MatchString(c.CWE) {
			t.Errorf("%s %s has CWE %q", r.Category, r.Type, c.CWE)
		}
		if findings.Meaning(r.Category, r.Type) != r.Meaning {
			t.Errorf("Meaning(%s, %s) is not the table's", r.Category, r.Type)
		}
	}
}

// A type joining several takes the class of the first with one of its own, a sensitive path takes
// its category's, and an unknown category is CONFIG with no CWE.
func TestClassOf_Fallbacks(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		category, typ string
		want          findings.Class
	}{
		{findings.WebPosture, "missing-hsts;insecure-cookie", findings.Class{VulnType: "CONFIG", CWE: "CWE-319"}},
		{findings.SensitivePaths, "/.git/config", findings.Class{VulnType: "INFODISC", CWE: "CWE-538"}},
		{"unknown", "thing", findings.Class{VulnType: "CONFIG"}},
	} {
		if got := findings.ClassOf(c.category, c.typ); got != c.want {
			t.Errorf("ClassOf(%s, %s) = %+v, want %+v", c.category, c.typ, got, c.want)
		}
	}
	if findings.Meaning(findings.SensitivePaths, "/.git/config") == "" {
		t.Error("a sensitive path has no meaning")
	}
	if got := findings.Meaning("unknown", "thing"); got != "" {
		t.Errorf("an unknown type means %q", got)
	}
}

// The debug-page, CORS and Firebase types have report classes of their own, and the exposure
// types that came before them keep their category's.
func TestClassOf_MisconfigurationTypes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		category, typ string
		want          findings.Class
	}{
		{findings.WebPosture, "debug-page", findings.Class{VulnType: "INFODISC", CWE: "CWE-489"}},
		{findings.WebPosture, "cors-credentials", findings.Class{VulnType: "CONFIG", CWE: "CWE-942"}},
		{findings.Exposure, "firebase-readable", findings.Class{VulnType: "INFODISC", CWE: "CWE-306"}},
		{findings.Exposure, "public-database", findings.Class{VulnType: "CONFIG", CWE: "CWE-668"}},
		{findings.Exposure, "non-production", findings.Class{VulnType: "CONFIG", CWE: "CWE-668"}},
	} {
		if got := findings.ClassOf(c.category, c.typ); got != c.want {
			t.Errorf("ClassOf(%s, %s) = %+v, want %+v", c.category, c.typ, got, c.want)
		}
	}
}
