package recon_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- help and docs ---

// The flags and procedures are documented, and the severity list names both finding types.
func TestOrigin_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"--dnshistory-max-hosts", "--origincheck-max-candidates"} {
		if !strings.Contains(h.Stdout.String(), want) {
			t.Errorf("help missing %s", want)
		}
	}
	topic := h.ProceduresHelp()
	if row := clitest.ProcedureRow(topic, "dnshistory"); !strings.Contains(row, "securitytrails") || !strings.Contains(row, "third party") {
		t.Errorf("help procedures row for dnshistory = %q", row)
	}
	if row := clitest.ProcedureRow(topic, "origincheck"); !strings.Contains(row, "target") {
		t.Errorf("help procedures row for origincheck = %q", row)
	}
	if code := h.Run("help", "findings"); code != 0 {
		t.Fatalf("help findings: exit %d", code)
	}
	for _, want := range []string{"origin-exposure", "confirmed", "possible"} {
		if !strings.Contains(h.Stdout.String(), want) {
			t.Errorf("help findings does not list %q", want)
		}
	}
}
