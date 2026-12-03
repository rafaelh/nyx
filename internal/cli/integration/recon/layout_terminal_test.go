package recon_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// Procedure notes are cleaned/redacted before wrapping so controls or split keys cannot survive
// layout.
func TestLayout_SummaryNoteIsCleanedBeforeLayout(t *testing.T) {
	t.Parallel()
	const key = "sekret-key-4242"
	notes := []string{
		strings.Repeat("ab ", 22) + "\x1b[31mred\x1b[0m \x1b]0;title\x07 \u202eflip " + strings.Repeat("cd ", 10),
		strings.Repeat("n", 30) + " sekret-\x1b[2Jkey-4242 " + strings.Repeat("n", 30),
		strings.Repeat("h", 50) + key + strings.Repeat("j", 50),
		strings.Repeat("q", 40) + "sekret-\x07key-4242" + strings.Repeat("q", 40),
	}
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		for _, note := range notes {
			h := clitest.New(t, noteProcedure{&testkit.Procedure{ProcedureName: "noter", Kind: run.ThirdParty}, note})
			h.SetKey("fake", key)
			h.SetEnv("COLUMNS", "60")
			if d == palette.None {
				h.StdoutTTY = true
				h.SetEnv("NO_COLOR", "1")
			} else {
				clitest.ColourAt(t, h, d)
			}
			if code := h.Recon("a.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			out := h.Stdout.String()
			testkit.OnlyPaletteEscapes(t, d, out)
			if w := clitest.MaxCells(out); w > 60 {
				t.Errorf("depth %d: a line of %d cells at width 60:\n%s", d, w, fixture.StripSGR(out))
			}
			plain := fixture.StripSGR(out)
			clitest.AssertNoKeyPieces(t, key, plain)
			for _, bad := range []string{"title", "[2J", "[31m", "\u202e"} {
				if strings.Contains(plain, bad) {
					t.Errorf("depth %d: %q from the note is in the summary:\n%s", d, bad, plain)
				}
			}
		}
	}
}
