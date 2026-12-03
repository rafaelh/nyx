package procedures_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// Helpers of the dns.* harness tests for recon, recon export, nyx cve and the threat-data update.

// dnsReconProcs are the default procedures with the given names, in registry order.
func dnsReconProcs(t *testing.T, names ...string) []run.Procedure {
	t.Helper()
	var out []run.Procedure
	for _, p := range clitest.DefaultProcedureList() {
		for _, n := range names {
			if p.Name() == n {
				out = append(out, p)
			}
		}
	}
	if len(out) != len(names) {
		t.Fatalf("the default registry holds %d of the procedures %v", len(out), names)
	}
	return out
}
