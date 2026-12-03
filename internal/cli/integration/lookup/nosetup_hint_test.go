package lookup_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

func wantHint(t *testing.T, h *clitest.Harness, path string) {
	t.Helper()
	want := "hint: no config file at " + path + "; run nyx setup to store API keys and settings"
	if got := clitest.HintLines(h); len(got) != 1 || got[0] != want {
		t.Errorf("hint lines %q, want exactly %q\nstderr:\n%s", got, want, h.Stderr.String())
	}
}

// Missing-default hints add one stderr line without changing recon/CVE results.
func TestNoSetupHint_PrintedWhenTheDefaultFileIsAbsent(t *testing.T) {
	t.Parallel()
	t.Run("recon", func(t *testing.T) {
		t.Parallel()
		with := clitest.New(t, testkit.Noop())
		if code := with.Recon("example.com", "--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, with.Stderr.String())
		}
		clitest.WantNoHint(t, with) // the file exists: nothing to suggest
		without := clitest.New(t, testkit.Noop())
		path := clitest.RemoveDefaultConfig(t, without)
		if code := without.Recon("example.com"); code != 0 {
			t.Fatalf("exit %d: %s", code, without.Stderr.String())
		}
		wantHint(t, without, path)
		if strings.Contains(without.Stderr.String(), "error:") {
			t.Errorf("the hint is not an error:\n%s", without.Stderr.String())
		}
	})
	t.Run("cve", func(t *testing.T) {
		t.Parallel()
		h := clitest.New(t)
		nvd := newNVD(t, h)
		id := nvd.fixture("rejected.json")
		path := clitest.RemoveDefaultConfig(t, h)
		if code := cveRun(h, false, id); code != 0 {
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		wantHint(t, h, path)
	})
}

// It is not printed under --json or --quiet, with --config, or on a usage error.
func TestNoSetupHint_NotPrinted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		run  func(h *clitest.Harness) int
	}{
		{"recon --json", func(h *clitest.Harness) int { return h.Recon("example.com", "--json") }},
		{"recon --quiet", func(h *clitest.Harness) int { return h.Recon("example.com", "--quiet") }},
		{"recon --config", func(h *clitest.Harness) int {
			return h.Recon("example.com", "--config", clitest.WriteFile(t, t.TempDir(), "c.yaml", ""))
		}},
		{"recon no inputs", func(h *clitest.Harness) int { return h.Recon() }},
		{"recon bad flag", func(h *clitest.Harness) int { return h.Recon("example.com", "--no-such-flag") }},
		{"recon bad value", func(h *clitest.Harness) int { return h.Recon("example.com", "--concurrency", "abc") }},
		{"cve --json", func(h *clitest.Harness) int { return cveRun(h, true, "CVE-2021-44228") }},
		{"cve --quiet", func(h *clitest.Harness) int { return cveRun(h, false, "CVE-2021-44228", "--quiet") }},
		{"cve --config", func(h *clitest.Harness) int {
			return cveRun(h, false, "CVE-2021-44228", "--config", clitest.WriteFile(t, t.TempDir(), "c.yaml", ""))
		}},
		{"cve bad id", func(h *clitest.Harness) int { return cveRun(h, false, "not-an-id") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.Noop())
			nvd := newNVD(t, h)
			nvd.entry("CVE-2021-44228")
			clitest.RemoveDefaultConfig(t, h)
			c.run(h)
			clitest.WantNoHint(t, h)
		})
	}
}
