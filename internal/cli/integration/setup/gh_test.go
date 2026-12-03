package setup_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

func TestGHSignIn_OtherCommandsNeverAskGH(t *testing.T) {
	t.Parallel()
	t.Run("threat-data update", func(t *testing.T) {
		t.Parallel()
		w := newThreatWorld(t)
		gh := w.h.UseGH(clitest.GHSignedIn(clitest.FakeGHToken))
		w.update("--json")
		if n := gh.Count(); n != 0 {
			t.Errorf("nyx setup --update-threat-data asked gh %d times", n)
		}
	})
}
