package cli_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A run the deadline ended says so in the summary, with the failed jobs beside it.
func TestPlain_SummaryDeadline(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "summary-deadline", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := clitest.New(t, testkit.Erring("flaky", 1, errors.New("boom")), testkit.Blocking("permutations", 2, 3))
		tune(h)
		if code := h.Recon("a.com", "--timeout", "2s", "--concurrency", "5"); code != 7 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		out := h.Stdout.String()
		if !strings.Contains(out, "Stopped by the deadline: 3 jobs completed, 3 cancelled") {
			t.Errorf("the summary lacks the deadline line:\n%s", out)
		}
		return h, out
	})
}

// The palette sheet.
func TestPlain_PaletteSheet(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "palette-sheet", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := clitest.New(t)
		tune(h)
		if code := h.Run("recon", "--palette"); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		if h.Stderr.Len() != 0 {
			t.Errorf("stderr %q", h.Stderr.String())
		}
		return h, h.Stdout.String()
	})
}

// The error line, with its hint, for failures of both commands: nothing on stdout, and the error
// as the only thing on stderr.
func TestPlain_ErrorLines(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "error-lines", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := clitest.New(t, testkit.Noop())
		tune(h)
		var b strings.Builder
		for _, c := range []struct {
			want int
			args []string
		}{
			{2, []string{"recon", "--output-dir", h.OutputDir}},
			{2, []string{"recon", "--output-dir", h.OutputDir, "a.com", "--timeout", "abc", "--concurrency", "0"}},
			{2, []string{"cve", "--fields", "bogus", "CVE-2024-0001"}},
			{2, []string{"cve", "not-an-id"}},
		} {
			code := h.Run(c.args...)
			if code != c.want || h.Stdout.Len() != 0 {
				t.Fatalf("%v: exit %d, stdout %q, stderr %q", c.args, code, h.Stdout.String(), h.Stderr.String())
			}
			fmt.Fprintf(&b, "$ nyx %s\n%s", strings.Join(c.args, " "), h.Stderr.String())
		}
		return h, b.String()
	})
}
