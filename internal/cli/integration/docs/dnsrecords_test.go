package docs_test

import (
	"regexp"
	"strings"
	"testing"
)

// --- Documentation ---

// drDocRow is the row of the output files table for file.
func drDocRow(t *testing.T, page, file string) string {
	t.Helper()
	for line := range strings.SplitSeq(page, "\n") {
		if strings.HasPrefix(line, "| `"+file+"` |") {
			return line
		}
	}
	t.Fatalf("docs/output.md has no row for %s", file)
	return ""
}

// drBelowRoots matches wording that says names below the roots, not just the roots, are meant.
var drBelowRoots = regexp.MustCompile(`subdomain|below (a|an|the|its|each) (input )?root`)

// docs/output.md names MX among the types of resolutions.csv and says the records of the names
// below the roots are listed, there and in third-parties.csv.
func TestDNSRecords_OutputDocsDescribeTheRows(t *testing.T) {
	t.Parallel()
	page := docPage(t, "output.md")
	res := drDocRow(t, page, "resolutions.csv")
	if !regexp.MustCompile(`\bMX\b`).MatchString(res) {
		t.Errorf("the resolutions.csv row does not name MX among its types: %s", res)
	}
	if !drBelowRoots.MatchString(strings.ToLower(res)) {
		t.Errorf("the resolutions.csv row does not say the records of names below the roots are listed: %s", res)
	}
	if tp := drDocRow(t, page, "third-parties.csv"); !drBelowRoots.MatchString(strings.ToLower(tp)) {
		t.Errorf("the third-parties.csv row does not say a subdomain's dependencies are listed under its root: %s", tp)
	}
}

// The rest of what docs/output.md says of these rows: resolutions.csv has the TXT records of an
// included SPF domain, a delegated zone's SOA, CAA and SRV records, and self_hosted filled on a
// root's NS row only; third-parties.csv says what depth means for a subdomain's SPF domains.
func TestDNSRecords_OutputDocsDescribeTheRest(t *testing.T) {
	t.Parallel()
	page := docPage(t, "output.md")
	res := drDocRow(t, page, "resolutions.csv")
	checkUnits(t, "output.md resolutions.csv", res, []relayCheck{
		{What: "that an in-scope domain an SPF record includes or redirects to has TXT rows",
			Match: relayWords("txt", "spf record", "includes|redirects")},
		{What: "that a delegated zone has SOA and CAA rows", Match: relayWords("soa", "caa", "delegated zone")},
		{What: "that a delegated zone has SRV rows", Match: relayWords("srv", "delegated zone")},
		{What: "that self_hosted is filled on a root's NS row and blank otherwise",
			Match: relayWords("root's ns row", "blank otherwise|blank on every other")},
	})
	if !strings.Contains(res, "`self_hosted`") {
		t.Errorf("the resolutions.csv row does not name self_hosted: %s", res)
	}
	checkUnits(t, "output.md third-parties.csv", drDocRow(t, page, "third-parties.csv"), []relayCheck{
		{What: "that a subdomain's SPF domains are at depth 0, and 1 or more through an include or redirect",
			Match: relayWords("`spf`", "depth 0", "asked", "1 or more", "include", "redirect")},
	})
}

// docs/sources.md's section on the records of every name says which names are asked and which
// never are, what is asked of a name and of a delegated zone, that it runs under --passive, the
// cost, and --skip and --redo; and the parent-names sentence of Name guessing keeps a parent's own
// rows in resolutions.csv.
func TestDNSRecords_SourcesDocsDescribeTheProcedure(t *testing.T) {
	t.Parallel()
	checkUnits(t, "sources.md's Records of every name", dnsDocsSection(t, "sources.md", "Records of every name"), []relayCheck{
		{What: "that dnsrecords runs under --passive and needs no --authorised",
			Match: relayWords("`dnsrecords`", "`--passive`", "no `--authorised`")},
		{What: "which names are asked: in-scope hostnames below a root, not NXDOMAIN, not wildcard-only, not an alias",
			Match: relayWords("in-scope hostname below an input root", "nxdomain", "wildcard-only", "alias")},
		{What: "that a candidate, an excluded name and a name in scope by its address are never asked",
			Match: relayWords("candidate", "excluded", "by its address", "never asked")},
		{What: "that each name is asked for its NS, MX and TXT records", Match: relayWords("ns, mx and txt", "one lookup each")},
		{What: "that a delegated zone also gets the SOA, CAA and SRV lookups",
			Match: relayWords("delegated zone", "soa", "caa", "srv")},
		{What: "the cost: about 3 lookups a name and 16 more a delegated zone, once per engagement",
			Match: relayWords("about 3 lookups", "16 more", "delegated zone", "once per engagement")},
		{What: "that there is no cap", Match: relayWords("no cap")},
		{What: "that --skip dnsrecords leaves the roots' lookups and --redo dnsrecords asks again",
			Match: relayWords("`--skip dnsrecords`", "roots' lookups", "`--redo dnsrecords`")},
	})
	checkUnits(t, "sources.md's Name guessing", dnsDocsSection(t, "sources.md", "Name guessing"), []relayCheck{
		{What: "that a parent that does not resolve is listed in no file apart from rows of its own records in resolutions.csv",
			Match: relayWords("parent", "listed in no file", "apart from rows of its own records", "resolutions.csv")},
	})
}
