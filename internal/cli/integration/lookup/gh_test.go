package lookup_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

func TestGHSignIn_OtherCommandsNeverAskGH(t *testing.T) {
	t.Parallel()
	t.Run("cve", func(t *testing.T) {
		t.Parallel()
		h := clitest.New(t)
		gh := h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		newNVD(t, h)
		cveRun(h, true, "CVE-2024-0001")
		if n := gh.Count(); n != 0 {
			t.Errorf("nyx cve asked gh %d times", n)
		}
	})
	t.Run("ip", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		gh := w.h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		w.seed("8.8.4.4")
		w.runJSON("8.8.4.4")
		if n := gh.Count(); n != 0 {
			t.Errorf("nyx ip asked gh %d times", n)
		}
	})
}
