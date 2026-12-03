package procedures_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
)

func TestThreatDates_TheRecordAndTheRiskFileAgree(t *testing.T) {
	t.Parallel()
	drop, snap, want := threatfixture.ThreatDateFixture(t)
	x := newAbWorld(t)
	x.h.Drop, x.h.Abusive = drop, snap
	x.names("app.example.com")
	x.host("app.example.com", threatfixture.IPAbusiveAddr)
	x.owner(threatfixture.IPAbusiveAddr, 64050, "BAD-AS")
	x.mustPassive()
	r := x.row(threatfixture.IPAbusiveAddr)
	for col, key := range map[string]string{"drop_networks_updated": "drop_networks", "drop_asn_updated": "drop_asn",
		"networks_updated": "abusive_networks", "asns_updated": "abusive_asn"} {
		if r[col] != want[key] {
			t.Errorf("risk file %s = %q, want %q (as nyx ip gives it)", col, r[col], want[key])
		}
	}
}
