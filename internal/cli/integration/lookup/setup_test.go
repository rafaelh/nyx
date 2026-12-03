package lookup_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Editing preserves unrelated config and makes saved NVD credentials available to later CVE
// calls.
func TestSetup_SavedNVDKeyIsUsedByCVE(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	nvd := newNVD(t, h)
	id := nvd.fixture("rejected.json")
	dir := filepath.Join(h.Env["XDG_CONFIG_HOME"], "nyx")
	clitest.WriteFile(t, dir, "config.yaml", "# my config\nconcurrency: 7 # workers\n")
	const key = `nvd: "key" #1 -0x10 yes é` // characters that are special in YAML
	if code := h.Setup(nil, append(clitest.TypedKey("nvd", key), clitest.KeyCtrlS, "q")...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	got := clitest.ReadFileOrEmpty(t, filepath.Join(dir, "config.yaml"))
	for _, want := range []string{"# my config", "concurrency: 7 # workers"} {
		if !strings.Contains(got, want) {
			t.Errorf("the save lost %q:\n%s", want, got)
		}
	}
	h.StdoutTTY, h.Stdin = false, nil
	if code := cveRun(h, true, id); code != 0 {
		t.Fatalf("cve exit %d: %s", code, h.Stderr.String())
	}
	if keys := nvd.apiKeys(); !slices.Equal(keys, []string{key}) {
		t.Errorf("the NVD received %q, want %q", keys, key)
	}
}
