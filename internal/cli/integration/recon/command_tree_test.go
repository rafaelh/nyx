package recon_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// reconWithFlags runs recon for a.com with the given arguments before and
// after the command, and returns its exit code.
func reconWithFlags(h *clitest.Harness, before, after []string) int {
	args := append(slices.Clone(before), "recon", "--output-dir", h.OutputDir, "a.com")
	return h.Run(append(args, after...)...)
}

// --json, --quiet and --debug are taken before and after the command, by
// every command.
func TestTree_SharedFlagsBeforeAndAfterTheCommand(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		flag  string
		check func(t *testing.T, h *clitest.Harness)
	}{
		{"--json", func(t *testing.T, h *clitest.Harness) {
			// The failed job makes the run partial: stdout is the one envelope, and stderr is the
			// error and nothing else.
			h.Envelope()
			if f := h.TheError(true); f.Code != "PARTIAL" || len(h.LogLines()) != 0 {
				t.Errorf("stderr is not the one error: %q", h.Stderr.String())
			}
		}},
		{"-J", func(t *testing.T, h *clitest.Harness) {
			h.Envelope()
		}},
		{"--quiet", func(t *testing.T, h *clitest.Harness) {
			if len(h.LogMsgs("INFO")) != 0 || !strings.HasPrefix(h.Stdout.String(), "Summary\n") {
				t.Errorf("INFO lines %q, stdout %q", h.LogMsgs("INFO"), h.Stdout.String())
			}
		}},
		{"-q", func(t *testing.T, h *clitest.Harness) {
			if len(h.LogMsgs("INFO")) != 0 {
				t.Errorf("INFO lines %q", h.LogMsgs("INFO"))
			}
		}},
		{"--debug", func(t *testing.T, h *clitest.Harness) {
			if len(h.DebugLines()) != 1 || len(h.LogMsgs("INFO")) == 0 {
				t.Errorf("DEBUG lines %q", h.DebugLines())
			}
		}},
	} {
		for _, before := range []bool{true, false} {
			h := clitest.New(t, testkit.FailingJob("boom"))
			var code int
			if before {
				code = reconWithFlags(h, []string{c.flag}, nil)
			} else {
				code = reconWithFlags(h, nil, []string{c.flag})
			}
			if code != 7 { // failingJob's failed job makes the run partial
				t.Fatalf("%s (before the command: %v): exit %d\n%s", c.flag, before, code, h.Stderr.String())
			}
			c.check(t, h)
		}
	}

	checkExportTakesSharedFlags(t)

	// --json with --debug is allowed: the DEBUG line is on stderr.
	h := clitest.New(t, testkit.FailingJob("boom"))
	if code := reconWithFlags(h, []string{"--json"}, []string{"--debug"}); code != 7 || len(h.DebugLines()) != 1 {
		t.Errorf("--json --debug: exit %d, DEBUG lines %q", code, h.DebugLines())
	}
}

// checkExportTakesSharedFlags checks that export takes the shared flags in
// both places too, and that they do not change what it writes.
func checkExportTakesSharedFlags(t *testing.T) {
	t.Helper()
	w := newExportWorld(t)
	plain := clitest.Export(w.h, "-e", "a.com")
	if plain.Code != 0 || plain.Stdout == "" {
		t.Fatalf("export: exit %d, stderr %q", plain.Code, plain.Stderr)
	}
	for _, flag := range []string{"--json", "-J", "--quiet", "-q", "--debug"} {
		for _, args := range [][]string{
			{flag, "recon", "export", "--output-dir", w.h.OutputDir, "-e", "a.com"},
			{"recon", "export", "--output-dir", w.h.OutputDir, "-e", "a.com", flag},
			{"recon", flag, "export", "--output-dir", w.h.OutputDir, "-e", "a.com"},
		} {
			if code := w.h.Run(args...); code != 0 || w.h.Stdout.String() != plain.Stdout || w.h.Stderr.Len() != 0 {
				t.Errorf("nyx %v: exit %d, stderr %q, same lines: %v", args, code, w.h.Stderr.String(), w.h.Stdout.String() == plain.Stdout)
			}
		}
	}
}
