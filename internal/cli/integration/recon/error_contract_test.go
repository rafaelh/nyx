package recon_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Netblock-limit errors preserve output and suggest a runnable command with approval added and
// redo removed.
func TestContract_NetblockLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		before, after []string
	}{
		{nil, []string{"--redo", "asn"}},
		{[]string{"--json"}, []string{"--redo=asn"}},
		{[]string{"-q"}, nil},
	} {
		prefix := "10.0.0.0/22" // 1024 addresses
		later := &testkit.Procedure{ProcedureName: "later", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("a", 1) }}
		h := clitest.New(t, newASN(), later)
		asnServer(t, h, &prefix)
		args := append(slices.Clone(c.before), "recon", "--output-dir", h.OutputDir, "--asn", "64500", "--netblock-limit", "1000")
		args = append(args, c.after...)
		jsonMode := slices.Contains(args, "--json")
		code := h.Run(args...)
		if code != 2 {
			t.Fatalf("%v: exit %d\n%s", args, code, h.Stderr.String())
		}
		if !jsonMode && h.Stdout.Len() != 0 {
			t.Errorf("%v: stdout %q", args, h.Stdout.String())
		}
		f := h.TheError(jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "1024") || !strings.Contains(f.Message, "1000") {
			t.Errorf("%v: %+v", args, f)
		}
		want := "nyx " + strings.Join(append(slices.Clone(c.before), "recon", "--allow-large-netblocks", "--output-dir", h.OutputDir, "--asn", "64500", "--netblock-limit", "1000"), " ")
		if f.Hint != want {
			t.Errorf("%v: hint\n got %q\nwant %q", args, f.Hint, want)
		}
		if _, err := os.Stat(filepath.Join(h.Engagement("as64500"), "scope.csv")); err != nil {
			t.Errorf("%v: the outputs were not rendered", args)
		}
		if len(later.Executed()) != 0 {
			t.Errorf("%v: a later procedure ran", args)
		}
		if code := h.Run(shellSplit(t, f.Hint)...); code != 0 || len(later.Executed()) != 1 {
			t.Errorf("%v: running the hint: exit %d, stderr %q", args, code, h.Stderr.String())
		}
	}
}

// A signal that arrives before export writes leaves stdout empty, and the
// error is INTERRUPTED with the signal's code.
func TestContract_SignalBeforeExportWrites(t *testing.T) {
	t.Parallel()
	for sig, want := range map[syscall.Signal]int{syscall.SIGINT: 130, syscall.SIGTERM: 143, syscall.SIGHUP: 129} {
		w := newExportWorld(t)
		w.h.Signals = make(chan os.Signal, 1)
		w.h.Signals <- sig
		f := w.h.Failed(w.h.ExportExec("-e", "a.com"), want, false)
		if f.Code != "INTERRUPTED" || f.Transient {
			t.Errorf("%s: %+v", sig, f)
		}
	}
}

// Shared shorthands read up to a command-specific one in a cluster select JSON errors, as the
// parser does; a flag's value that looks like --json does not.
func TestContract_JSONFromClusterAndNotFromValue(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if f := h.Failed(h.Recon("-Je", "nope"), 3, true); f.Code != "NOT_FOUND" {
		t.Errorf("-Je: %+v", f)
	}
	h.Untouched()
	if f := h.Failed(h.Recon("-x", "--json"), 2, false); f.Code != "INVALID_INPUT" {
		t.Errorf("-x --json: %+v", f)
	}
	h.Untouched()
}
