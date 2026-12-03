package recon_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- registry, help and docs ---

func TestKeyed_RegistryOrderAndHelp(t *testing.T) {
	t.Parallel()
	var names []string
	for _, s := range clitest.DefaultProcedureList() {
		names = append(names, s.Name())
	}
	idx := func(n string) int { return slices.Index(names, n) }
	inOrder := idx("certspotter") < idx("censys") && idx("censys") < idx("chaos") && idx("chaos") < idx("shodan") &&
		idx("shodan") < idx("shodan-dns") && idx("shodan-dns") < idx("resolve")
	if !inOrder || idx("censys") < 0 {
		t.Errorf("procedure order = %v", names)
	}
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := h.Stdout.String()
	for _, want := range []string{"--shodan-dns-max-pages", "--censys-max-pages", "--chaos-max-pages"} {
		if !strings.Contains(out, want) {
			t.Errorf("help missing %q", want)
		}
	}
	topic := h.ProceduresHelp()
	for _, s := range []string{"shodan-dns", "censys", "chaos"} {
		if clitest.ProcedureRow(topic, s) == "" {
			t.Errorf("help procedures does not list %s", s)
		}
	}
}
