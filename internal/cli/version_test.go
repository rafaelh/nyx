package cli_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Version queries return immediately without starting recon.
func TestVersionFlag(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = "v0.0.0-20261106032157-7e34c1b8d74f"
	if code := h.Run("--version"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	if got, want := h.Stdout.String(), "nyx "+h.Version+"\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("stderr = %q", h.Stderr.String())
	}
	h.Untouched()
}

// Missing injected versions display devel.
func TestVersionFlagZeroDeps(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := cli.Execute(context.Background(), []string{"--version"}, cli.Deps{Stdout: &stdout, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if got := stdout.String(); got != "nyx devel\n" {
		t.Errorf("stdout = %q", got)
	}
}

// Reserve -v to avoid ambiguity with the familiar verbose shorthand.
func TestNoVersionShorthand(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Run("-v"); code != 2 {
		t.Errorf("-v: exit %d, want 2 (unknown shorthand)", code)
	}
}
