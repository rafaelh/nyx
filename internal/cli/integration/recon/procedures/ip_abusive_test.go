package procedures_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
)

func TestAbusive_ReconAndIPAgree(t *testing.T) {
	t.Parallel()
	snap := threatfixture.IPAbusiveSnapshot()
	x := newAbWorld(t)
	x.h.Abusive = snap
	x.names("app.example.com")
	x.host("app.example.com", threatfixture.IPAbusiveAddr) // outside the netblocks: the AS is its ip_owner
	x.owner(threatfixture.IPAbusiveAddr, 64050, "BAD-AS")
	x.mustPassive()
	r := x.row(threatfixture.IPAbusiveAddr)
	if r == nil {
		t.Fatal("recon did not flag the address")
	}
	if got := threatfixture.AbusiveWantNetworks; r["networks"] != got {
		t.Errorf("recon networks %q, nyx ip %q", r["networks"], got)
	}
	if got := threatfixture.AbusiveWantASN; r["asn"] != got {
		t.Errorf("recon asn %q, nyx ip %q", r["asn"], got)
	}
}
