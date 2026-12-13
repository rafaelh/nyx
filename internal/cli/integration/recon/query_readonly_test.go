package recon_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// listQReadOnlyQueries are calls of every query, with each filter, over the engagement "done":
// the notes list among them, of the whole file and of one value.
func listQReadOnlyQueries(out string) [][]string {
	return [][]string{
		{"list", "--output-dir", out},
		{"scope", "--output-dir", out, "-e", listQDone, "www.a.com", "198.51.100.5", "https://www.a.com", "198.51.100.0/24", "AS64500",
			"--org", "Acme Corp"},
		{"asset", "--output-dir", out, "-e", listQDone, "www.a.com"},
		{"asset", "--output-dir", out, "-e", listQDone, "198.51.100.5"},
		{"asset", "--output-dir", out, "-e", listQDone, "https://www.a.com"},
		{"findings", "--output-dir", out, "-e", listQDone},
		{"findings", "--output-dir", out, "-e", listQDone, "--min-severity", "low", "--asset", "www.a.com", "--contactable"},
		{"notes", "list", "--output-dir", out, "-e", listQDone},
		{"notes", "list", "--output-dir", out, "-e", listQDone, "IP", "198.51.100.5"},
	}
}

// Each query, over an engagement with a notes.md, leaves the engagement byte-identical, creates no
// .nyx/running, -wal or -shm, and makes no network request; a run starts and completes after them.
func TestQuery_ReadOnly(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	out := h.OutputDir
	listQRecordDone(t, out, h.Now)
	notesQWrite(t, h, listQDone, notesQFile(
		notesQEntry{"hostname www.a.com", notesQChanged, "The web team owns this host."},
		notesQEntry{"IP 198.51.100.5", notesQChanged, "Shared load balancer.\nAsk before testing."},
		notesQEntry{"finding ports 198.51.100.5:3389", "", "Reported to the client."},
	))
	nyxDir := filepath.Join(out, listQDone, ".nyx")
	created := []string{filepath.Join(nyxDir, "running"), filepath.Join(nyxDir, "state.db-wal"), filepath.Join(nyxDir, "state.db-shm")}

	// First as the run left the engagement, then as one from before .nyx/running existed.
	for _, phase := range []string{"as the run left it", "without .nyx/running"} {
		if phase == "without .nyx/running" {
			if err := os.Remove(created[0]); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		absent := listQAbsent(created)
		if !slices.Contains(absent, created[1]) || !slices.Contains(absent, created[2]) {
			t.Fatalf("precondition %s: the engagement has a -wal or -shm before the queries", phase)
		}
		before := clitest.SnapshotDir(t, out)
		listQRunEach(t, h, listQReadOnlyQueries(out))
		if after := clitest.SnapshotDir(t, out); !maps.Equal(before, after) {
			t.Errorf("%s: the queries changed the output directory: %v -> %v", phase,
				slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
		}
		for _, p := range absent {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: a query created %s", phase, p)
			}
		}
	}
	if h.Network() != 0 {
		t.Errorf("the queries made %d network requests", h.Network())
	}

	// The queries leave nothing that stops the next run.
	hr := listQHarness(t, out, h.Now, testkit.Finder("seed", testkit.Obs("hostname", "www.a.com")))
	if code := hr.Recon("-e", listQDone); code != 0 {
		t.Errorf("a run after the queries: exit %d: %s", code, hr.Stderr.String())
	}
}

// listQAbsent lists the paths that do not exist.
func listQAbsent(paths []string) []string {
	var out []string
	for _, p := range paths {
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			out = append(out, p)
		}
	}
	return out
}

// listQRunEach runs each query in text and JSON, failing unless it exits 0 with a result.
func listQRunEach(t *testing.T, h *clitest.Harness, queries [][]string) {
	t.Helper()
	for _, q := range queries {
		for _, jsonMode := range []bool{false, true} {
			what := strings.Join(q, " ")
			if code := h.Run(clitest.JSONArgs(jsonMode, append([]string{"recon"}, q...)...)...); code != 0 {
				t.Errorf("%s json=%v: exit %d: %s", what, jsonMode, code, h.Stderr.String())
				continue
			}
			if jsonMode {
				listQEnvelopeOf(t, h.Stdout.String())
			} else {
				listQNonEmpty(t, what, h)
			}
		}
	}
}
