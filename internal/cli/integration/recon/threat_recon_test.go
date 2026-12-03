package recon_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/testkit"
)

// nyx help findings lists the two DROP types with the other finding types and their severities.
func TestThreatHelp_FindingsListTheDropTypes(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, cli.DefaultDeps().Procedures...)
	if code := h.Run("help", "findings"); code != 0 {
		t.Fatalf("help findings: exit %d", code)
	}
	want := map[string]string{"drop-network": "high", "drop-asn": "medium", "network": "medium", "asn": "low"}
	got := map[string]string{}
	for line := range strings.SplitSeq(h.Stdout.String(), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "abusive-network" {
			got[f[1]] = f[2]
		}
	}
	for typ, sev := range want {
		if got[typ] != sev {
			t.Errorf("nyx help findings lists abusive-network %s as %q, want %s:\n%s", typ, got[typ], sev, h.Stdout.String())
		}
	}
}

// In the human layout, the warning is one line on stderr for each unreadable source, also under
// --quiet; recon export does not warn.
func TestThreatRecon_TheWarningIsPrintedOnceEvenUnderQuiet(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	threatfixture.WriteThreatFile(t, h, "spamhaus.jsonl", "this is not a bundle\n")
	threatfixture.WriteThreatFile(t, h, "ipapi.json", "{")
	for _, args := range [][]string{{"example.com"}, {"example.com", "--quiet"}} {
		if code := h.Recon(args...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, h.Stderr.String())
		}
		lines := threatfixture.UnreadableLines(h)
		if len(lines) != 2 {
			t.Errorf("%v: %d warning lines, want one for each source:\n%s", args, len(lines), h.Stderr.String())
			continue
		}
		var spam, ipapi int
		for _, m := range h.LogMsgs("WARN") {
			if threatfixture.IsUnreadableWarning(m, "spamhaus", threatfixture.ThreatDir(h)) {
				spam++
			}
			if threatfixture.IsUnreadableWarning(m, "ipapi.is", threatfixture.ThreatDir(h)) {
				ipapi++
			}
		}
		if spam != 1 || ipapi != 1 {
			t.Errorf("%v: %d Spamhaus and %d ipapi.is warnings, want one each:\n%s", args, spam, ipapi, h.Stderr.String())
		}
	}
	h.Run("recon", "export", "-e", "example.com", "--output-dir", h.OutputDir)
	if l := threatfixture.UnreadableLines(h); len(l) != 0 {
		t.Errorf("recon export warned: %q", l)
	}
}
