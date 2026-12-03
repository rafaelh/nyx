package threatfixture

import (
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Source-specific date formatting agrees between IP records and recon files.
func ThreatDateFixture(t *testing.T) (*spamhaus.Lists, *abusive.Snapshot, map[string]string) {
	t.Helper()
	aest := time.FixedZone("AEST", 10*3600)
	drop := tdt.DropListsOn(t, time.Date(2026, 10, 20, 8, 30, 5, 0, aest), BuiltInAt, time.Date(2026, 10, 21, 23, 59, 59, 0, aest),
		[]spamhaus.NetworkEntry{tdt.DropNet("93.184.216.0/24", "SBL10", "ripencc")},
		[]spamhaus.ASNEntry{tdt.DropASN(64050, "BAD-AS", "RU", "bad.example", "ripencc")})
	snap := tdt.AbSnapshotOn("2026-10-18", "2026-10-17", []abusive.NetworkEntry{tdt.AbNet(1, "93.184.216.0", "93.184.216.255", "High", 80, "Org", "isp")},
		[]abusive.ASNEntry{tdt.AbASN(2, 64050, "High", 70, "Bad AS", "isp")})
	want := map[string]string{"drop_networks": "2026-10-19T22:30:05Z", "drop_asn": "2026-10-21T13:59:59Z",
		"abusive_networks": "2026-10-18", "abusive_asn": "2026-10-17"}

	return drop, snap, want
}
