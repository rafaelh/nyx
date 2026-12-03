package docs_test

import (
	"strings"
	"testing"
)

// --- the docs ---

// docs/candidates.md lists spf among the sources that are each a family of their own.
func TestSPFCandidates_DocsNameTheSourceAsItsOwnFamily(t *testing.T) {
	t.Parallel()
	unit := docUnit(docPage(t, "candidates.md"), "a family of their own")
	if unit == "" {
		t.Fatal("docs/candidates.md has no sentence of the sources that are each a family of their own")
	}
	if !strings.Contains(unit, "`spf`") {
		t.Errorf("the sources that are a family of their own do not include `spf`: %q", unit)
	}
}

// docs/candidates.md gives the name whose record named a range as an spf candidate's item, the
// terms that are candidates and those that give none, that nothing in one is contacted, and that a
// netblock candidate an in-scope netblock contains is not listed, whichever source found it.
func TestSPFCandidates_DocsDescribeTheRules(t *testing.T) {
	t.Parallel()
	checkUnits(t, "candidates.md", docPage(t, "candidates.md"), []relayCheck{
		{What: "that evidence_count counts, for spf, the name whose SPF record named the candidate",
			Match: relayWords("`spf`", "name whose spf record named it")},
		{What: "which ip4: and ip6: terms are netblock candidates, with the name whose record named it as the item",
			Match: relayWords("`ip4:`", "`ip6:`", "no qualifier", "`+`", "input root", "below one", "includes or redirects",
				"`netblock` candidate", "name whose record named it", "item")},
		{What: "that a term qualified -, ~ or ? gives none", Match: relayWords("qualified", "`-`", "`~`", "`?`")},
		{What: "that a term after all gives none", Match: relayWords("term after `all`", "never evaluated")},
		{What: "that a range wider than /16 or /32 gives none", Match: relayWords("wider than /16", "/32")},
		{What: "that a range that is not public gives none", Match: relayWords("range that is not public")},
		{What: "that a range whose first and last addresses are shared provider addresses gives none",
			Match: relayWords("first and last addresses", "shared provider")},
		{What: "that a name with more than one v=spf1 record gives none", Match: relayWords("more than one `v=spf1` record")},
		{What: "that an included record whose domain is outside scope is never asked",
			Match: relayWords("included record", "outside scope", "never asked")},
		{What: "that nothing in an spf candidate is contacted until it is given as --cidr",
			Match: relayWords("nothing in an `spf` candidate", "contacted", "`--cidr`")},
		{What: "that a netblock candidate an in-scope netblock contains is not listed or counted, whichever source found it",
			Match: relayWords("netblock candidate", "in-scope netblock contains", "not listed", "not counted", "whichever source")},
		{What: "that a wider --cidr makes the candidates inside it leave candidates.csv on the next run, without --redo",
			Match: relayWords("`--cidr`", "leave `candidates.csv`", "next run", "without `--redo`")},
	})
}
