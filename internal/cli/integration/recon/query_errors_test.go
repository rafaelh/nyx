package recon_test

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// listQEngagementQueries are the asset and findings calls on the engagement name.
func listQEngagementQueries(name string) [][]string {
	return [][]string{
		{"asset", "-e", name, "www.a.com"},
		{"findings", "-e", name},
	}
}

// listQSameFailure fails unless the query's error is export's: the same code, message and hint,
// and in JSON the same input.
func listQSameFailure(t *testing.T, what string, got, want clitest.Failure, jsonMode bool) {
	t.Helper()
	if got.Code != want.Code || got.Message != want.Message || got.Hint != want.Hint || got.Transient != want.Transient {
		t.Errorf("%s json=%v: error %+v, want export's %+v", what, jsonMode, got, want)
	}
	if jsonMode && !slices.Equal(got.InputOf("engagement"), want.InputOf("engagement")) {
		t.Errorf("%s: input %v, want export's %v", what, got.Input, want.Input)
	}
}

// An unknown engagement exits 3 with export's error and hint, in text and as one JSON line, with
// nothing on stdout and nothing created; the hint lists the engagements there are.
func TestQueryErrors_UnknownEngagement(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Finder("seed", testkit.Obs("hostname", "www.a.com")))
	for _, populated := range []bool{false, true} {
		if populated {
			if code := h.Recon("a.com"); code != 0 {
				t.Fatalf("run exit %d: %s", code, h.Stderr.String())
			}
		}
		before := clitest.SnapshotDir(t, h.OutputDir)
		for _, jsonMode := range []bool{false, true} {
			want := h.Failed(h.ExportExec(clitest.JSONArgs(jsonMode, "-e", "nope")...), 3, jsonMode)
			if want.Code != "NOT_FOUND" || want.Hint == "" || populated != strings.Contains(want.Hint, "a.com") {
				t.Fatalf("precondition: export's error is %+v", want)
			}
			for _, q := range listQEngagementQueries("nope") {
				what := strings.Join(q, " ")
				got := h.Failed(listQQuery(h, jsonMode, q[0], q[1:]...), 3, jsonMode)
				listQSameFailure(t, what, got, want, jsonMode)
			}
		}
		if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
			t.Errorf("populated=%v: the output directory changed: %v -> %v", populated,
				slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
		}
	}
	if h.Network() != 0 {
		t.Errorf("the queries made %d network requests", h.Network())
	}
}

// A .nyx with no state database exits 3 as export does, and a directory that is not an
// engagement fails as export's does; neither is changed.
func TestQueryErrors_NoDatabaseAndForeignDirectory(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if err := os.MkdirAll(filepath.Join(h.OutputDir, "hollow", ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(h.OutputDir, "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	clitest.WriteFile(t, filepath.Join(h.OutputDir, "other"), "notes.txt", "mine\n")
	before := clitest.SnapshotDir(t, h.OutputDir)

	for name, code := range map[string]int{"hollow": 3, "other": 2} {
		for _, jsonMode := range []bool{false, true} {
			want := h.Failed(h.ExportExec(clitest.JSONArgs(jsonMode, "-e", name)...), code, jsonMode)
			for _, q := range listQEngagementQueries(name) {
				what := strings.Join(q, " ")
				got := h.Failed(listQQuery(h, jsonMode, q[0], q[1:]...), code, jsonMode)
				listQSameFailure(t, what, got, want, jsonMode)
			}
		}
	}
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("the output directory changed: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
	if h.Network() != 0 {
		t.Errorf("the queries made %d network requests", h.Network())
	}
}

// A usage error of the list leaves stdout empty and is the one error on stderr, in text and JSON.
func TestQueryErrors_ListUsage(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	for _, jsonMode := range []bool{false, true} {
		f := h.Failed(h.Run(clitest.JSONArgs(jsonMode, "recon", "list", "--output-dir", h.OutputDir, "--no-such-flag")...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--no-such-flag") {
			t.Errorf("json=%v: %+v", jsonMode, f)
		}
	}
	h.Untouched()
}
