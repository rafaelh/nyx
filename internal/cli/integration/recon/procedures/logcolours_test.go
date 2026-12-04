package procedures_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The otx and anubis procedures are gone; what they found stays.
func TestLog_OTXAndAnubisAreRemoved(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"otx", "anubis"} {
		for _, flag := range []string{"--redo", "--skip"} {
			h := clitest.New(t, cli.DefaultDeps().Procedures...)
			if code := h.Recon("--passive", flag, name, "example.com"); code != 2 || !strings.Contains(h.Stderr.String(), fmt.Sprintf("unknown procedure %q for %s", name, flag)) {
				t.Errorf("%s %s: exit %d, stderr %q", flag, name, code, h.Stderr.String())
			}
		}
	}
	h := clitest.New(t, cli.DefaultDeps().Procedures...)
	if topic := h.ProceduresHelp(); clitest.ProcedureRow(topic, "otx") != "" || clitest.ProcedureRow(topic, "anubis") != "" {
		t.Errorf("help procedures lists them:\n%s", topic)
	}

	w := newWorld(t)
	otx := w.serve("otx.alienvault.com", func(rw http.ResponseWriter, _ *http.Request) { http.NotFound(rw, nil) })
	anubis := w.serve("jldc.me", func(rw http.ResponseWriter, _ *http.Request) { http.NotFound(rw, nil) })
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := len(otx.requestLog()) + len(anubis.requestLog()); n != 0 {
		t.Errorf("%d requests to the removed sources", n)
	}

	// An engagement that holds their results keeps them.
	h = clitest.New(t, testkit.Finder("otx", testkit.Obs("hostname", "old.a.com")))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	h.Procedures = []run.Procedure{testkit.Noop()}
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := h.Lines("a.com", "subdomains.txt"); !slices.Contains(got, "old.a.com") {
		t.Errorf("subdomains.txt = %v", got)
	}
}
