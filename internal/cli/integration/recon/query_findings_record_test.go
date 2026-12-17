package recon_test

import (
	"fmt"
	"strings"
	"testing"
)

// findingRecords splits --format record output into its records, each starting at its front
// matter.
func findingRecords(t *testing.T, out string) []string {
	t.Helper()
	if !strings.HasPrefix(out, "---\nVulnType: ") {
		t.Fatalf("the output does not start with a record's front matter:\n%s", out)
	}
	parts := strings.Split(out, "\n\n---\nVulnType: ")
	for i := 1; i < len(parts); i++ {
		parts[i] = "---\nVulnType: " + parts[i]
	}
	return parts
}

// --format record writes each finding as a Markdown vulnerability record, with no query header:
// front matter with the class, severity, CWE, location and the date nyx first recorded it, then
// the problem, steps that recheck it, and the requests behind its evidence.
func TestFindingsRecord_Ungrouped(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	w.mustRun()
	w.h.Stdout.Reset()
	w.h.Stderr.Reset()
	out := assetQText(t, w.h, "findings", "-e", refsRoot, "--format", "record", "--ungrouped")
	if strings.Contains(out, "Engagement:") {
		t.Errorf("the records carry the query header:\n%s", out)
	}
	records := findingRecords(t, out)
	if len(records) != 3 {
		t.Fatalf("%d records, want 3, one per finding:\n%s", len(records), out)
	}

	open := fmt.Sprintf("%s:%d", refsAddr, refsOpenPort)
	ports := records[0]
	for _, want := range []string{
		"---\nVulnType: CONFIG\nSeverity: Medium\nCWE: CWE-668\nLocation: " + open + "\nFound: 2026-11-01\n---\n",
		"# Vulnerability: ports risky-port port 3389 on " + open + "\n",
		"\n## Problem\n", "- `" + open + "` (" + refsHost + "): ",
		"\n## Reproduction Steps\n", "nyx recon verify -e " + refsRoot + ` "ports ` + open + `"`,
		"\n## Evidence\n", "- Listed in: risk-ports.csv\n",
		"- Derived from: open_port " + open + "; reported_port " + open + "\n",
		" tcp " + open + "\n", fmt.Sprintf(" tcp %s:%d: refused\n", refsAddr, refsClosedPort),
		" source https://" + refsSrcHost + refsSrcPath + "\n",
		"\n## Remediation\n",
	} {
		if !strings.Contains(ports, want) {
			t.Errorf("the risky-port record lacks %q:\n%s", want, ports)
		}
	}

	reported := records[1]
	for _, want := range []string{
		fmt.Sprintf("Severity: Low\nCWE: CWE-668\nLocation: %s:%d\n", refsAddr, refsReported),
		"Only a third party reports it: nyx has not confirmed it.",
		"(unconfirmed: only a third party reports it)",
	} {
		if !strings.Contains(reported, want) {
			t.Errorf("the unconfirmed record lacks %q:\n%s", want, reported)
		}
	}
	if strings.Contains(reported, " tcp ") {
		t.Errorf("the unconfirmed record lists a port check, though only the source reports it:\n%s", reported)
	}

	listing := records[2]
	for _, want := range []string{
		"VulnType: INFODISC\nSeverity: Low\nCWE: CWE-548\nLocation: https://" + refsHost + "\n",
		"The page shows an automatic directory listing",
		" http http://" + refsHost + "/ at " + refsAddr + "\n",
	} {
		if !strings.Contains(listing, want) {
			t.Errorf("the directory-listing record lacks %q:\n%s", want, listing)
		}
	}
}

// By default there is one record per group, listing each of its assets, and the guessed bucket's
// record comes last; the filters choose the findings as they do for the text view.
func TestFindingsRecord_Grouped(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	records := findingRecords(t, assetQText(t, h, "findings", "-e", assetQEng, "--format", "record"))
	if len(records) != 7 {
		t.Fatalf("%d records, want 7, one per group:\n%s", len(records), strings.Join(records, "\n"))
	}
	ports := records[2]
	for _, want := range []string{
		"Location: " + assetQAddr9 + ":3389\n",
		"# Vulnerability: ports risky-port port 3389 on " + assetQAddr9 + ":3389 and 2 more\n",
		"- `" + assetQAddr + ":3389`", "- `" + assetQAddr6 + ":3389`",
		"### " + assetQAddr6 + ":3389\n",
	} {
		if !strings.Contains(ports, want) {
			t.Errorf("the risky-port group's record lacks %q:\n%s", want, ports)
		}
	}
	if last := records[len(records)-1]; !strings.Contains(last, "Location: "+assetQBucket+"\n") {
		t.Errorf("the last record is not the guessed bucket's:\n%s", last)
	}

	h.Stdout.Reset()
	one := findingRecords(t, assetQText(t, h, "findings", "-e", assetQEng, "--format", "record", "--type", "dmarc-missing"))
	if len(one) != 1 || !strings.Contains(one[0], "CWE: CWE-290\nLocation: "+assetQEng+"\n") {
		t.Errorf("--type dmarc-missing gives\n%s", strings.Join(one, "\n"))
	}
}

// --format record cannot be combined with --json, and an unknown format is a usage error.
func TestFindingsRecord_Usage(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, c := range []struct {
		json bool
		args []string
		want string
	}{
		{true, []string{"--format", "record"}, "--format record writes Markdown"},
		{false, []string{"--format", "pdf"}, `unknown --format "pdf"`},
	} {
		args := append([]string{"-e", assetQEng}, c.args...)
		if c.json {
			args = append([]string{"--json"}, args...)
		}
		h.Stdout.Reset()
		h.Stderr.Reset()
		f := h.Failed(assetQRun(h, "findings", args...), 2, c.json)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.want) {
			t.Errorf("%q: %+v, want INVALID_INPUT with %q", args, f, c.want)
		}
	}
}
