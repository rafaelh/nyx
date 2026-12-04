package recon_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/testkit"
)

const (
	lockedHint   = "another run holds this engagement; wait for it to finish, or use another -e"
	startOneTail = "give domains, --org, --asn or --cidr to start one"
)

func reversed(s []string) []string {
	s = slices.Clone(s)
	slices.Reverse(s)
	return s
}

// makeEngagements creates recognisable directory layouts without needing readable database
// contents.
func makeEngagements(t *testing.T, out string, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := os.MkdirAll(filepath.Join(out, n, ".nyx"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, n, ".nyx", "state.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// An active engagement lock is a retryable LOCKED error with actionable guidance.
func TestEngagementErrors_LockedEngagement(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	eng, err := engagement.Open(h.Engagement("a.com"), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	for _, jsonMode := range []bool{false, true} {
		args := []string{"-e", "a.com"}
		if jsonMode {
			args = append(args, "--json")
		}
		f := h.Failed(h.Recon(args...), 1, jsonMode)
		if f.Code != "LOCKED" || !f.Transient || f.Hint != lockedHint || !strings.Contains(f.Message, "a.com") {
			t.Errorf("json=%v: %+v", jsonMode, f)
		}
	}
	// With inputs too: the lock is met when the engagement opens.
	f := h.Failed(h.Recon("-e", "a.com", "b.com"), 1, false)
	if f.Code != "LOCKED" || !f.Transient || f.Hint != lockedHint {
		t.Errorf("with inputs: %+v", f)
	}
}

// Foreign directories are preserved and reported alongside other validation failures.
func TestEngagementErrors_ForeignDirectory(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	dir := h.Engagement("old")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.Engagement("plain-file"), []byte("not a directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := clitest.SnapshotDir(t, h.OutputDir)

	cases := []struct {
		name string
		args []string
	}{
		{"no inputs", []string{"-e", "old"}},
		{"with inputs", []string{"-e", "old", "a.com"}},
		{"with a bad flag value", []string{"-e", "old", "--concurrency", "abc"}},
		{"with inputs and a bad flag value", []string{"-e", "old", "a.com", "--concurrency", "abc"}},
	}
	for _, c := range cases {
		for _, jsonMode := range []bool{false, true} {
			args := c.args
			if jsonMode {
				args = append(slices.Clone(args), "--json")
			}
			f := h.Failed(h.Recon(args...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || f.Transient || !strings.Contains(f.Message, dir+" exists but is not a nyx engagement") ||
				!strings.Contains(f.Hint, "choose another engagement name with -e") || !strings.Contains(f.Hint, dir) {
				t.Errorf("%s json=%v: %+v", c.name, jsonMode, f)
			}
			// Only the JSON error carries the input.
			if jsonMode && !slices.Contains(f.InputOf("engagement"), "old") {
				t.Errorf("%s: input %v", c.name, f.Input)
			}
			if strings.Contains(strings.Join(c.args, " "), "abc") &&
				(!strings.Contains(f.Message, "concurrency") || jsonMode && !f.HasInput("concurrency")) {
				t.Errorf("%s json=%v: the bad flag is not reported with the directory: %+v", c.name, jsonMode, f)
			}
		}
	}
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("the output directory changed: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
	if h.Network() != 0 {
		t.Error("the call made network contact")
	}

	// A file where the engagement's directory should be is not an engagement either.
	f := h.Failed(h.Recon("-e", "plain-file", "a.com"), 2, false)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, h.Engagement("plain-file")) {
		t.Errorf("a file: %+v", f)
	}
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("the output directory changed: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
}

// Missing named engagements without scope inputs return NOT_FOUND without creating directories.
func TestEngagementErrors_NotFoundCreatesNothing(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	none := "no engagements in " + h.OutputDir + "; " + startOneTail

	for _, jsonMode := range []bool{false, true} {
		args := []string{"-e", "nope"}
		if jsonMode {
			args = append(args, "--json")
		}
		f := h.Failed(h.Recon(args...), 3, jsonMode)
		if f.Code != "NOT_FOUND" || f.Transient || f.Message != fmt.Sprintf("no engagement named %q in %s", "nope", h.OutputDir) || f.Hint != none {
			t.Errorf("json=%v: %+v", jsonMode, f)
		}
		if jsonMode && !slices.Equal(f.InputOf("engagement"), []string{"nope"}) {
			t.Errorf("input %v", f.Input)
		}
		h.Untouched()
	}
	if want := `"input":{"engagement":["nope"]},"transient":false}` + "\n"; !strings.HasSuffix(h.Stderr.String(), want) {
		t.Errorf("JSON error: %s", h.Stderr.String())
	}

	// A domains file with no entries gives no scope inputs either.
	empty := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(empty, []byte("# none yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f := h.Failed(h.Recon("-e", "nope", "-d", empty), 3, false); f.Code != "NOT_FOUND" {
		t.Errorf("empty domains file: %+v", f)
	}
	h.Untouched()
	if f := h.Failed(h.Recon("-d", empty), 2, false); f.Code != "INVALID_INPUT" || !strings.HasPrefix(f.Message, "no inputs") {
		t.Errorf("empty domains file without -e: %+v", f)
	}
	h.Untouched()

	// The output directory itself is absent.
	absent := filepath.Join(h.OutputDir, "not-yet", "out")
	if code := h.Run("recon", "--output-dir", absent, "-e", "nope"); code != 3 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if _, err := os.Stat(filepath.Join(h.OutputDir, "not-yet")); !os.IsNotExist(err) {
		t.Errorf("the output directory was created (%v)", err)
	}

	// The engagement's own directory is present and empty.
	if err := os.Mkdir(h.Engagement("nope"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := h.Failed(h.Recon("-e", "nope"), 3, false)
	if f.Code != "NOT_FOUND" {
		t.Errorf("empty directory: %+v", f)
	}
	if entries, _ := os.ReadDir(h.Engagement("nope")); len(entries) != 0 {
		t.Errorf("the call created %d entries in the empty engagement directory", len(entries))
	}

	// Errors preserve the typed -e value while messages use the derived engagement name.
	f = h.Failed(h.Recon("-e", "Nope Two", "--json"), 3, true)
	if !slices.Equal(f.InputOf("engagement"), []string{"Nope Two"}) || !strings.Contains(f.Message, `"nope-two"`) {
		t.Errorf("input %v, message %q", f.Input, f.Message)
	}
	f = h.Failed(h.ExportExec("-e", "Nope Two", "--json"), 3, true)
	if !slices.Equal(f.InputOf("engagement"), []string{"Nope Two"}) {
		t.Errorf("export: input %v", f.Input)
	}

	// Invalid input takes precedence over missing-engagement errors.
	f = h.Failed(h.Recon("-e", "nope", "--concurrency", "abc"), 2, false)
	if f.Code != "INVALID_INPUT" {
		t.Errorf("with a bad flag: %+v", f)
	}
}

// The hint lists the engagements there are: up to ten, sorted, and how many more.
func TestEngagementErrors_NotFoundHintListsEngagements(t *testing.T) {
	t.Parallel()
	names := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("eng%02d", i))
		}
		return out
	}
	cases := []struct {
		name   string
		count  int
		listed string // after "engagements in <dir>: ", before the tail
	}{
		{"three", 3, "eng00, eng01, eng02"},
		{"ten", 10, strings.Join(names(10), ", ")},
		{"twelve", 12, strings.Join(names(10), ", ") + " and 2 more"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.Noop())
			// Create fixtures in reverse order to verify hints sort names and
			// ignore non-engagement entries.
			makeEngagements(t, h.OutputDir, reversed(names(c.count))...)
			if err := os.MkdirAll(filepath.Join(h.OutputDir, "aaa-not-one"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(h.OutputDir, "aab-file"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			prefix := "engagements in " + h.OutputDir + ": " + c.listed
			f := h.Failed(h.Recon("-e", "nope"), 3, false)
			if want := prefix + "; or " + startOneTail; f.Hint != want {
				t.Errorf("recon hint:\n got %q\nwant %q", f.Hint, want)
			}

			// export names the same engagements and has no way to start one.
			f = h.Failed(h.ExportExec("-e", "nope"), 3, false)
			if f.Code != "NOT_FOUND" || f.Hint != prefix {
				t.Errorf("export hint:\n got %q\nwant %q", f.Hint, prefix)
			}
		})
	}
}

// Export distinguishes missing engagements, foreign directories and output-write failures
// without creating state.
func TestExport_EngagementErrors(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if err := os.Mkdir(h.Engagement("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.Engagement("old"), "notes.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := clitest.SnapshotDir(t, h.OutputDir)

	for _, jsonMode := range []bool{false, true} {
		flags := []string{}
		if jsonMode {
			flags = append(flags, "--json")
		}
		// Absent, with the output directory empty.
		f := h.Failed(h.ExportExec(append([]string{"-e", "nope"}, flags...)...), 3, jsonMode)
		if f.Code != "NOT_FOUND" || f.Transient || f.Hint != "no engagements in "+h.OutputDir ||
			f.Message != fmt.Sprintf("no engagement named %q in %s", "nope", h.OutputDir) {
			t.Errorf("absent json=%v: %+v", jsonMode, f)
		}
		if jsonMode && !slices.Equal(f.InputOf("engagement"), []string{"nope"}) {
			t.Errorf("absent: input %v", f.Input)
		}
		if strings.Contains(f.Hint, startOneTail) {
			t.Errorf("export's hint offers to start an engagement: %q", f.Hint)
		}

		// Foreign, alone and with another problem.
		f = h.Failed(h.ExportExec(append([]string{"-e", "old"}, flags...)...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, h.Engagement("old")+" exists but is not a nyx engagement") ||
			!strings.Contains(f.Hint, "choose another engagement name with -e") {
			t.Errorf("foreign json=%v: %+v", jsonMode, f)
		}
		if jsonMode && !slices.Equal(f.InputOf("engagement"), []string{"old"}) {
			t.Errorf("foreign: input %v", f.Input)
		}
		f = h.Failed(h.ExportExec(append([]string{"-e", "old", "--kind", "nope"}, flags...)...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "is not a nyx engagement") || !strings.Contains(f.Message, `unknown kind "nope"`) {
			t.Errorf("foreign with a bad kind json=%v: %+v", jsonMode, f)
		}
	}
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("export changed the output directory: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
	if h.Network() != 0 {
		t.Error("export made network contact")
	}

	// A .nyx with no state database is an engagement that was never finished: not found.
	if err := os.MkdirAll(filepath.Join(h.OutputDir, "hollow", ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if f := h.Failed(h.ExportExec("-e", "hollow"), 3, false); f.Code != "NOT_FOUND" {
		t.Errorf("hollow: %+v", f)
	}
}

// Export write failures leave engagement/output state unchanged and return UNEXPECTED_ERROR.
func TestExport_WriteFailureIsUnexpected(t *testing.T) {
	t.Parallel()
	w := newExportWorld(t)
	h := w.h
	dir := t.TempDir()
	asDir := filepath.Join(dir, "taken")
	if err := os.Mkdir(asDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, jsonMode := range []bool{false, true} {
		args := []string{"-e", "a.com", "--output", asDir}
		if jsonMode {
			args = append(args, "--json")
		}
		f := h.Failed(h.ExportExec(args...), 1, jsonMode)
		if f.Code != "UNEXPECTED_ERROR" || f.Transient {
			t.Errorf("json=%v: %+v", jsonMode, f)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a temporary file was left beside the target: %v", entries)
	}
}

// --json changes the format of export's errors and not one byte of its lines.
func TestExport_JSONLeavesLinesUnchanged(t *testing.T) {
	t.Parallel()
	w := newExportWorld(t)
	plain := clitest.Export(w.h, "-e", "a.com")
	asJSON := clitest.Export(w.h, "-e", "a.com", "--json")
	if plain.Code != 0 || asJSON.Code != 0 {
		t.Fatalf("exit %d and %d: %s %s", plain.Code, asJSON.Code, plain.Stderr, asJSON.Stderr)
	}
	if plain.Stdout == "" || plain.Stdout != asJSON.Stdout {
		t.Errorf("--json changed the lines:\n%s\nwant\n%s", asJSON.Stdout, plain.Stdout)
	}
	if plain.Stderr != "" || asJSON.Stderr != "" {
		t.Errorf("a successful export wrote to stderr: %q, %q", plain.Stderr, asJSON.Stderr)
	}

	// An error keeps stdout empty in both modes and differs only in its format.
	human := clitest.Export(w.h, "-e", "nope")
	jsonErr := clitest.Export(w.h, "-e", "nope", "--json")
	if human.Code != 3 || jsonErr.Code != 3 || human.Stdout != "" || jsonErr.Stdout != "" {
		t.Errorf("exit %d and %d, stdout %q and %q", human.Code, jsonErr.Code, human.Stdout, jsonErr.Stdout)
	}
	if !strings.HasPrefix(human.Stderr, "error: ") || !strings.HasPrefix(jsonErr.Stderr, `{"error":`) {
		t.Errorf("formats: %q and %q", human.Stderr, jsonErr.Stderr)
	}
}
