package threatfixture

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// Without XDG_CONFIG_HOME the threat-data directory is where nyx looks for it, under HOME, not a
// relative path in the test's working directory.
func TestThreatDirFollowsNyxWithoutXDG(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	h.SetEnv("XDG_CONFIG_HOME", "")
	want := filepath.Join(h.Env["HOME"], ".config", "nyx", "threat-data")
	if got := ThreatDir(h); got != want {
		t.Errorf("ThreatDir() = %q, want %q", got, want)
	}
	WriteThreatFile(t, h, "x", "y")
	if _, err := os.Stat(filepath.Join(want, "x")); err != nil {
		t.Errorf("WriteThreatFile did not write where nyx reads: %v", err)
	}
}

func TestStateFileRejectsAnUnknownSource(t *testing.T) {
	t.Parallel()
	if StateFile(threatdata.Spamhaus) == StateFile(threatdata.Ipapi) {
		t.Error("the two sources share a state file")
	}
	defer func() {
		if recover() == nil {
			t.Error("StateFile accepted an unknown source")
		}
	}()
	StateFile("ipapi")
}

func TestReadStateOfAMissingFileIsZero(t *testing.T) {
	t.Parallel()
	if s := ReadState(t, t.TempDir(), threatdata.Spamhaus); s.LastChecked != nil || s.LastResponse != nil {
		t.Errorf("ReadState = %+v, want the zero state", s)
	}
}
