package cli_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The hint changes nothing but stderr: the exit code, stdout and the events are as they are when
// the file exists.
func TestNoSetupHint_ChangesNothingElse(t *testing.T) {
	t.Parallel()
	have := clitest.New(t, testkit.Noop())
	haveCode := have.Recon("example.com")
	haveOut, haveEvents := have.Stdout.String(), have.Events()

	absent := clitest.New(t, testkit.Noop())
	clitest.RemoveDefaultConfig(t, absent)
	absentCode := absent.Recon("example.com")
	if absentCode != haveCode {
		t.Errorf("exit %d with no file, %d with one", absentCode, haveCode)
	}
	if absent.Stdout.String() != haveOut {
		t.Errorf("stdout differs:\n%q\n%q", absent.Stdout.String(), haveOut)
	}
	if got := absent.Events(); len(got) != len(haveEvents) {
		t.Errorf("%d events with no file, %d with one", len(got), len(haveEvents))
	}
}

// recon export reads an engagement that already exists, so it never suggests setup.
func TestNoSetupHint_NotPrintedByExport(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("example.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	clitest.RemoveDefaultConfig(t, h)
	h.Run("recon", "export", "-e", "example.com", "--output-dir", h.OutputDir)
	clitest.WantNoHint(t, h)
}

// The default path is unknown when neither XDG_CONFIG_HOME nor HOME is set: there is nothing to
// suggest writing.
func TestNoSetupHint_NotPrintedWithoutADefaultPath(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.SetEnv("XDG_CONFIG_HOME", "")
	h.SetEnv("HOME", "")
	if code := h.Recon("example.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	clitest.WantNoHint(t, h)
}
