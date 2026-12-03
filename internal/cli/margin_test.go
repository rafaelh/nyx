package cli_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Output on a terminal has a blank line before and after it; off a terminal, or under --json, it
// is unchanged.
func TestMargin_OnlyOnATerminal(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = "1.2.3"
	if code := h.Run("--version"); code != 0 || h.Stdout.String() != "nyx 1.2.3\n" {
		t.Errorf("piped: exit %d, %q", code, h.Stdout.String())
	}
	h.StdoutTTY = true
	if code := h.Run("--version"); code != 0 || h.Stdout.String() != "\nnyx 1.2.3\n\n" {
		t.Errorf("terminal: exit %d, %q", code, h.Stdout.String())
	}
	h.StderrTTY = true
	if code := h.Recon("a.com", "--json"); code != 0 || strings.HasPrefix(h.Stdout.String(), "\n") || strings.HasSuffix(h.Stdout.String(), "\n\n") {
		t.Errorf("--json on a terminal: exit %d, %q", code, h.Stdout.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("--json on a terminal: stderr %q", h.Stderr.String())
	}
}

// Terminal streams share opening/closing margins on the first/last written stream; unused
// streams remain empty.
func TestMargin_SharedByBothStreams(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, someFindings())
	h.StdoutTTY, h.StderrTTY = true, true
	h.SetEnv("NO_COLOR", "1")
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	errOut, out := h.Stderr.String(), h.Stdout.String()
	if !strings.HasPrefix(errOut, "\n") || strings.HasSuffix(errOut, "\n\n") {
		t.Errorf("stderr, written first, should open the margin and not close it:\n%q", errOut)
	}
	if strings.HasPrefix(out, "\n") || !strings.HasSuffix(out, "\n\n") {
		t.Errorf("stdout, written last, should close the margin and not open it:\n%q", out)
	}
	// A failure writes only to stderr, which then has both lines; stdout stays empty.
	if code := h.Recon(); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if h.Stdout.Len() != 0 {
		t.Errorf("stdout %q, want it empty", h.Stdout.String())
	}
	if got := clitest.Unmargined(t, h.Stderr.String()); !strings.HasPrefix(got, "error: no inputs") {
		t.Errorf("stderr %q", got)
	}
}
