package clitest

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// Script key chunks use real terminal key sequences.
const (
	KeyDown  = "\x1b[B"
	KeyEnter = "\r"
	KeyCtrlS = "\x13"
	KeyCtrlC = "\x03"
	KeyEsc   = "\x1b"
	KeyTab   = "\t"
)

// SetupHarness provides a 100×30 terminal and scripted key input.
func SetupHarness(t *testing.T) *Harness {
	t.Helper()
	h := New(t)
	h.StdinTTY, h.StdoutTTY, h.Width, h.Height = true, true, 100, 30
	h.CWD = t.TempDir()
	return h
}

// Setup runs nyx setup with args, sending keys as the user's key presses.
func (h *Harness) Setup(args []string, keys ...string) int {
	h.T.Helper()
	h.Stdin = &Sequence{Chunks: keys}
	return h.ExecRootTimeout(append([]string{"setup"}, args...)...)
}

// ExecRootTimeout runs nyx with args and returns its exit code, failing the test if the run does
// not finish within 20 seconds, so a hung UI test stops rather than blocking the suite.
func (h *Harness) ExecRootTimeout(args ...string) int {
	h.T.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code := h.RunContext(ctx, args...)
	if ctx.Err() != nil {
		h.T.Fatalf("nyx %v did not finish; exit %d, stdout %q", args, code, h.Stdout.String())
	}
	return code
}

func ReadFileOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "<absent>"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TypedKey is the keys that edit source's key on the Keys tab to value. The row is looked up, as
// the tab's order follows each source's free plan and can change.
func TypedKey(source, value string) []string {
	row := slices.Index(keycheck.Sources(), source)
	if row < 0 {
		panic("typedKey: unknown source " + source)
	}
	keys := slices.Repeat([]string{KeyDown}, row)
	return append(keys, KeyEnter, value, KeyEnter)
}

// JSONArgs is args, with --json when jsonMode asks for it.
func JSONArgs(jsonMode bool, args ...string) []string {
	if jsonMode {
		return slices.Concat(args, []string{"--json"})
	}
	return args
}

// Sequence separates keypress chunks and runs hooks before each read to simulate external
// changes between frames.
type Sequence struct {
	Chunks []string
	Before map[int]func()
	next   int
	rest   string // what a short read left of the chunk before next
}

func (s *Sequence) Read(p []byte) (int, error) {
	if s.rest != "" {
		n := copy(p, s.rest)
		s.rest = s.rest[n:]
		return n, nil
	}
	if s.next >= len(s.Chunks) {
		return 0, io.EOF
	}
	// Pace chunks to separate Bubble Tea frames and allow lone Escape to resolve before the
	// next sequence.
	if s.next > 0 {
		pause := 40 * time.Millisecond
		if s.Chunks[s.next-1] == KeyEsc {
			pause = 300 * time.Millisecond
		}
		time.Sleep(pause)
	}
	if f := s.Before[s.next]; f != nil {
		f()
	}
	n := copy(p, s.Chunks[s.next])
	s.rest = s.Chunks[s.next][n:]
	s.next++
	return n, nil
}

// terminalSequence is any escape sequence a full-screen program writes: CSI (style, cursor
// movement, modes), OSC, DCS and the two-byte escapes.
var terminalSequence = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bP[^\x1b]*\x1b\\|\x1b[ -/]*[0-~]`)

// ScreenText is what a terminal stream writes as text, with every escape sequence removed. Text
// the renderer left in place between frames is not written again, so a frame's text is found in
// it only where the frame changed it.
func ScreenText(s string) string { return terminalSequence.ReplaceAllString(s, "") }

// WriteResults writes dir/name for each name, with body, creating directories as needed.
func WriteResults(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// ScopeCSV is a scope.csv with one in-scope hostname row for each host.
func ScopeCSV(hosts ...string) string {
	var b strings.Builder
	b.WriteString("type,value,source,current,first_seen,last_seen\n")
	for _, h := range hosts {
		b.WriteString("hostname," + h + ",input,true,2026-10-01,2026-10-31\n")
	}
	return b.String()
}

// ResultsDir is a new directory holding scope.csv with hosts.
func ResultsDir(t *testing.T, hosts ...string) string {
	t.Helper()
	dir := t.TempDir()
	WriteResults(t, dir, map[string]string{"scope.csv": ScopeCSV(hosts...)})
	return dir
}

// MaxCells is the widest line of s in terminal cells, once escapes are removed.
func MaxCells(s string) int { return Widest(strings.Split(s, "\n")) }

// assertNoKeyPieces detects keys and eight-character fragments even across wrapped/indented
// lines.
func AssertNoKeyPieces(t *testing.T, key, out string) {
	t.Helper()
	joined := regexp.MustCompile(`\n +`).ReplaceAllString(out, "")
	spaced := regexp.MustCompile(`\n +`).ReplaceAllString(out, " ")
	for i := 0; i+8 <= len(key); i++ {
		for name, text := range map[string]string{"raw": out, "joined": joined, "spaced": spaced} {
			if strings.Contains(text, key[i:i+8]) {
				t.Errorf("%s: the piece %q of the key reached the output:\n%s", name, key[i:i+8], out)
			}
		}
	}
}

// Widest is the widest of lines in terminal cells, once escapes are removed.
func Widest(lines []string) int { return layout.Widest(lines) }

// Unmargined verifies and removes the blank lines separating terminal output from prompts.
func Unmargined(t *testing.T, out string) string {
	t.Helper()
	if !strings.HasPrefix(out, "\n") || !strings.HasSuffix(out, "\n\n") {
		t.Fatalf("terminal output is not set apart by a blank line before and after:\n%q", out)
	}
	return out[1 : len(out)-1]
}

// ColourAt makes the terminal the given depth for the harness's streams.
func ColourAt(t *testing.T, h *Harness, d palette.Depth) {
	t.Helper()
	h.StdoutTTY, h.StderrTTY = true, true
	// Start from a plain 16-colour terminal, so an earlier setting cannot raise or lower the depth.
	h.SetEnv("COLORTERM", "")
	h.SetEnv("TERM", "xterm")
	h.SetEnv("NO_COLOR", "")
	switch d {
	case palette.TrueColor:
		h.SetEnv("COLORTERM", "truecolor")
	case palette.Color256:
		h.SetEnv("TERM", "xterm-256color")
	case palette.Color16:
		// A terminal with neither variable set gets 16 colours.
	case palette.None:
		h.SetEnv("NO_COLOR", "1")
	}
}
