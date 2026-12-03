package recon_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- Registry, help and docs ---

// The registry order is pinned by TestRiskProcedureRegistry.
func TestReverseIP_HelpAndSetting(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.Stdout.String(), "--reverseip-max-domains") {
		t.Error("help missing --reverseip-max-domains")
	}
	if clitest.ProcedureRow(h.ProceduresHelp(), "reverseip") == "" {
		t.Error("help procedures does not list reverseip")
	}
}
