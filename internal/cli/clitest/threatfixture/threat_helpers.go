// Package threatfixture supplies datasets and on-disk state shared by CLI threat-data tests.
package threatfixture

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// ---- downloaded copies ----

// ThreatDir is the threat-data directory of the harness's runs: beside the default config file,
// found as nyx finds it. It fails the test when the environment gives nyx no such directory.
func ThreatDir(h *clitest.Harness) string {
	h.T.Helper()
	return filepath.Join(filepath.Dir(h.ConfigPath()), "threat-data")
}

// WriteThreatFile writes one file of the threat-data directory, creating the directory.
func WriteThreatFile(t *testing.T, h *clitest.Harness, name, body string) {
	t.Helper()
	dir := ThreatDir(h)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// WriteDownloadedDrop writes a downloaded copy of Spamhaus's three lists, all dated at, holding the
// entries after the filler entries, as dropListsAt does.
func WriteDownloadedDrop(t *testing.T, h *clitest.Harness, at time.Time, nets []spamhaus.NetworkEntry, asns []spamhaus.ASNEntry) {
	t.Helper()
	WriteThreatFile(t, h, "spamhaus.jsonl", tdt.DropBundleOf(at, at, at, nets, asns))
}

// Filler keeps downloaded lists nonempty without matching test addresses.
var (
	abFillerNet = abusive.NetworkEntry{Rank: 9999, Start: netip.MustParseAddr("198.18.0.0"), End: netip.MustParseAddr("198.19.255.255"),
		ScoreTag: "High", AbuseScore: 1, Org: "Filler Org", OrgType: "isp"}
	abFillerASN = abusive.ASNEntry{Rank: 9998, ASN: 4200000001, ScoreTag: "High", AbuseScore: 1, Org: "Filler AS", OrgType: "isp"}
)

// WriteDownloadedAbusive writes sorted fixture/filler entries with accurate counts in snapshot
// format.
func WriteDownloadedAbusive(t *testing.T, h *clitest.Harness, netsDate, asnsDate string, nets []abusive.NetworkEntry, asns []abusive.ASNEntry) {
	t.Helper()
	nets = append(slices.Clone(nets), abFillerNet)
	slices.SortFunc(nets, func(a, b abusive.NetworkEntry) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return a.End.Compare(b.End)
	})
	asns = append(slices.Clone(asns), abFillerASN)
	slices.SortFunc(asns, func(a, b abusive.ASNEntry) int { return a.ASN - b.ASN })
	WriteAbusiveSnapshot(t, h, abusive.Snapshot{
		Nets: abusive.List[abusive.NetworkEntry]{Updated: netsDate, Stated: len(nets), Entries: nets},
		ASNs: abusive.List[abusive.ASNEntry]{Updated: asnsDate, Stated: len(asns), Entries: asns},
	})
}

func WriteAbusiveSnapshot(t *testing.T, h *clitest.Harness, s abusive.Snapshot) {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	WriteThreatFile(t, h, "ipapi.json", string(b))
}

// ---- what a run says ----

// unreadableLines extracts download-fallback warnings from stderr.
func UnreadableLines(h *clitest.Harness) []string {
	var out []string
	for l := range strings.SplitSeq(h.Stderr.String(), "\n") {
		if strings.Contains(l, "is unreadable") {
			out = append(out, l)
		}
	}
	return out
}

// isUnreadableWarning recognises a source/path-specific fallback notice without depending on
// its variable failure reason.
func IsUnreadableWarning(msg, source, dir string) bool {
	head, rest, ok := strings.Cut(msg, " data in "+dir+" is unreadable (")
	if !ok || !strings.HasPrefix(head, "the downloaded ") || !strings.Contains(strings.ToLower(head), strings.ToLower(source)) {
		return false
	}
	reason, tail, ok := strings.Cut(rest, "), so nyx uses its built-in copy; run nyx setup --update-threat-data to replace it")
	return ok && reason != "" && strings.TrimSpace(tail) == ""
}

// StaleHintLines are the lines of stderr that say the threat data in use is old.
func StaleHintLines(h *clitest.Harness) []string {
	var out []string
	for l := range strings.SplitSeq(h.Stderr.String(), "\n") {
		if strings.Contains(l, "--update-threat-data") && !strings.Contains(l, "is unreadable") {
			out = append(out, l)
		}
	}
	return out
}
