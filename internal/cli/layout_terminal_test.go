package cli_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// withoutErrorLines strips closing errors/hints, which bypass terminal layout, from log
// assertions.
func withoutErrorLines(s string) string {
	var out []string
	for l := range strings.SplitSeq(s, "\n") {
		if p := fixture.StripSGR(l); !strings.HasPrefix(p, "error:") && !strings.HasPrefix(p, "hint:") && !strings.HasPrefix(p, "retry:") && !strings.HasPrefix(p, "{") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// warnProcedure emits supplied warning messages.
func warnProcedure(msgs ...string) *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: "warner", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			for _, m := range msgs {
				v.Warn("%s", m)
			}
			return testkit.Keys("w", 1)
		}}
}

// ruleLength measures the first heading's underline in cells.
func ruleLength(t *testing.T, out string) int {
	t.Helper()
	lines := strings.Split(fixture.StripSGR(clitest.Unmargined(t, out)), "\n")
	if len(lines) < 2 || lines[0] != "Summary" {
		t.Fatalf("stdout does not start with the summary heading:\n%s", out)
	}
	return utf8.RuneCountInString(lines[1])
}

// Summary width follows positive COLUMNS, terminal width or 100, with a 60-cell floor.
func TestLayout_SummaryWidth(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		columns string
		term    int
		want    int
	}{
		{"the terminal's width", "", 70, 70},
		{"COLUMNS beats the terminal", "90", 70, 90},
		{"an unusable COLUMNS falls back to the terminal", "abc", 72, 72},
		{"no width at all", "", 0, 100},
		{"never less than 60", "", 40, 60},
		{"COLUMNS below 60", "30", 120, 60},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, someFindings())
			h.StdoutTTY = true
			h.SetEnv("NO_COLOR", "1")
			h.StdoutWidth = c.term
			if c.columns != "" {
				h.SetEnv("COLUMNS", c.columns)
			}
			if code := h.Recon("a.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if got := ruleLength(t, h.Stdout.String()); got != c.want {
				t.Errorf("the rule is %d cells wide, want %d", got, c.want)
			}
		})
	}
}

// stderr has its own width: nil or 0 from the terminal gives 100, and a line wraps at it.
func TestLayout_StderrWidth(t *testing.T) {
	t.Parallel()
	words := strings.TrimSpace(strings.Repeat("alpha beta gamma delta ", 12)) // 275 cells
	run1 := func(t *testing.T, width func() int, set bool) string {
		t.Helper()
		h := clitest.New(t, warnProcedure(words))
		h.StderrTTY = true
		h.SetEnv("NO_COLOR", "1")
		d := h.Deps()
		if set {
			d.StderrWidth = width
		}
		args := []string{"recon", "--output-dir", h.OutputDir, "a.com", "--quiet"}
		if code := cli.Execute(context.Background(), args, d); code != 0 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		return h.Stderr.String()
	}
	for name, out := range map[string]string{
		"nil":  run1(t, nil, false),
		"zero": run1(t, func() int { return 0 }, true),
	} {
		if w := clitest.MaxCells(out); w > 100 || w < 90 {
			t.Errorf("%s: widest line is %d cells, want a wrap at 100:\n%s", name, w, out)
		}
		if strings.Count(out, "\n") < 3 {
			t.Errorf("%s: not wrapped:\n%s", name, out)
		}
	}
	if out := run1(t, func() int { return 70 }, true); clitest.MaxCells(out) > 70 || clitest.MaxCells(out) < 60 {
		t.Errorf("a terminal of 70: widest line %d:\n%s", clitest.MaxCells(out), out)
	}
	// stdout's width does not move stderr's.
	h := clitest.New(t, warnProcedure(words))
	h.StderrTTY = true
	h.SetEnv("NO_COLOR", "1")
	h.StdoutWidth = 70
	h.Recon("a.com", "--quiet")
	if w := clitest.MaxCells(h.Stderr.String()); w > 100 || w < 90 {
		t.Errorf("stdout's width changed stderr's: widest line %d", w)
	}
}

// Terminal warning continuations align at 19/21 cells; plain streams preserve one line and
// logLines reconstructs the message.
func TestLayout_LongWarningWraps(t *testing.T) {
	t.Parallel()
	msg := strings.TrimSpace(strings.Repeat("the quick brown fox jumps over the lazy dog ", 8))
	for _, c := range []struct {
		name   string
		setup  func(*clitest.Harness)
		indent int // 0 means one line
	}{
		{"plain terminal", func(h *clitest.Harness) { h.StderrTTY = true; h.SetEnv("NO_COLOR", "1") }, 19},
		{"coloured terminal", func(h *clitest.Harness) { clitest.ColourAt(t, h, palette.TrueColor) }, 21},
		{"not a terminal", func(h *clitest.Harness) {}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, warnProcedure(msg))
			c.setup(h)
			h.SetEnv("COLUMNS", "80")
			if code := h.Recon("a.com", "--quiet"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			lines := strings.Split(strings.TrimSpace(h.Stderr.String()), "\n")
			checkWrapped(t, lines, c.indent)
			if c.name != "coloured terminal" { // logLines reads the plain layout
				if got := h.LogMsgs("WARN"); len(got) != 1 || got[0] != msg {
					t.Errorf("the folded message = %q, want %q", got, msg)
				}
			}
		})
	}
}

// checkWrapped validates single-line plain output or width-bounded, message-aligned
// continuations.
func checkWrapped(t *testing.T, lines []string, indent int) {
	t.Helper()
	if indent == 0 {
		if len(lines) != 1 {
			t.Errorf("a line off a terminal wrapped: %q", lines)
		}
		return
	}
	if len(lines) < 3 {
		t.Fatalf("not wrapped: %q", lines)
	}
	for _, l := range lines[1:] {
		if p := fixture.StripSGR(l); !strings.HasPrefix(p, strings.Repeat(" ", indent)) || p[indent] == ' ' {
			t.Errorf("continuation not at column %d: %q", indent, l)
		}
	}
	for _, l := range lines {
		if layout.Measure(l) > 80 {
			t.Errorf("%d cells in %q", layout.Measure(l), l)
		}
	}
}

// JSON debug stderr uses terminal layout without changing stdout's envelope.
func TestLayout_JSONDebugLinesWrap(t *testing.T) {
	t.Parallel()
	words := strings.TrimSpace(strings.Repeat("alpha beta gamma delta ", 12))
	failing := &testkit.Procedure{ProcedureName: "bad", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return nil, errors.New(words)
		}}
	var envelopes [2]string
	for i, tty := range []bool{false, true} {
		h := clitest.New(t, failing)
		h.StdoutTTY, h.StderrTTY = tty, tty
		h.SetEnv("COLUMNS", "80")
		h.SetEnv("NO_COLOR", "1")
		if code := h.Recon("a.com", "--json", "--debug"); code != 7 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		envelopes[i] = strings.ReplaceAll(h.Stdout.String(), h.OutputDir, "OUT")
		wrapped := clitest.MaxCells(withoutErrorLines(h.Stderr.String())) <= 80 && strings.Contains(h.Stderr.String(), "\n"+strings.Repeat(" ", 19))
		if wrapped != tty {
			t.Errorf("terminal=%v: wrapped debug line = %v:\n%s", tty, wrapped, h.Stderr.String())
		}
	}
	if envelopes[0] != envelopes[1] {
		t.Errorf("the envelope differs on a terminal:\n got %q\nwant %q", envelopes[1], envelopes[0])
	}
}

// All summary/log lines fit 80 cells when no protected token requires overflow.
func TestLayout_RunFitsEightyColumns(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.None, palette.TrueColor, palette.Color16} {
		h := clitest.New(t, someFindings(), testkit.FailingJob("boom"))
		if d == palette.None {
			h.StdoutTTY, h.StderrTTY = true, true
			h.SetEnv("NO_COLOR", "1")
		} else {
			clitest.ColourAt(t, h, d)
		}
		h.SetEnv("COLUMNS", "80")
		if code := h.Recon("a.com"); code != 7 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		for name, out := range map[string]string{"stdout": h.Stdout.String(), "stderr": withoutErrorLines(h.Stderr.String())} {
			if w := clitest.MaxCells(out); w > 80 {
				t.Errorf("depth %d %s: a line of %d cells:\n%s", d, name, w, fixture.StripSGR(out))
			}
		}
	}
}

// Every log/summary escape must be produced by the selected palette depth.
func TestLayout_RunWritesOnlyPaletteSequences(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.TrueColor, palette.Color256, palette.Color16} {
		h := clitest.New(t, someFindings(), testkit.FailingJob("boom"))
		clitest.ColourAt(t, h, d)
		h.SetEnv("COLUMNS", "80")
		if code := h.Recon("a.com", "--debug"); code != 7 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		testkit.OnlyPaletteEscapes(t, d, h.Stdout.String())
		testkit.OnlyPaletteEscapes(t, d, h.Stderr.String())
	}
}

// NO_COLOR and dumb terminals retain layout without escapes, including palette previews.
func TestLayout_UncolouredTerminalsHaveNoEscape(t *testing.T) {
	t.Parallel()
	for name, env := range map[string]map[string]string{"NO_COLOR": {"NO_COLOR": "1"}, "dumb": {"TERM": "dumb"}} {
		h := clitest.New(t, someFindings(), testkit.FailingJob("boom"))
		h.StdoutTTY, h.StderrTTY = true, true
		h.SetEnv("COLORTERM", "truecolor")
		for k, v := range env {
			h.SetEnv(k, v)
		}
		if code := h.Recon("a.com", "--debug"); code != 7 {
			t.Fatalf("%s: exit %d\n%s", name, code, h.Stderr.String())
		}
		if !strings.Contains(h.Stdout.String(), "SEVERITY  CATEGORY") || !strings.Contains(h.Stdout.String(), "----") {
			t.Errorf("%s: the layout does not apply:\n%s", name, h.Stdout.String())
		}
		h.Recon("--palette")
		if !strings.Contains(h.Stdout.String(), "layout") {
			t.Errorf("%s: no layout part in the sheet", name)
		}
		if strings.Contains(h.Stdout.String()+h.Stderr.String(), esc) {
			t.Errorf("%s: an escape byte:\n%q", name, h.Stdout.String())
		}
	}
}

// --palette on a terminal shows the layout part, coloured and not; under --json it is the sheet it
// is off a terminal.
func TestLayout_PaletteSheetOnATerminal(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.SetEnv("COLUMNS", "80")
	if code := h.Recon("--palette"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	plainSheet := h.Stdout.String()
	h.StdoutTTY = true
	h.SetEnv("NO_COLOR", "1")
	h.Recon("--palette")
	got := clitest.Unmargined(t, h.Stdout.String())
	for _, want := range []string{"\nlayout\n", "SEVERITY  CATEGORY", "[HIGH]", "[UNKNOWN]", "[NONE]", "running", "done-previously", "not-configured", "+ host: "} {
		if !strings.Contains(got, want) {
			t.Errorf("uncoloured terminal sheet lacks %q", want)
		}
	}
	entries, _, _ := strings.Cut(plainSheet, "log lines")
	if !strings.HasPrefix(got, entries) {
		t.Error("the sheet no longer starts with today's entries")
	}
	d := palette.TrueColor
	clitest.ColourAt(t, h, d)
	h.SetEnv("NO_COLOR", "")
	h.Recon("--palette")
	col := h.Stdout.String()
	if !strings.Contains(col, "\n"+d.BoldText(palette.Semantic, "info", "layout")+"\n") {
		t.Errorf("the layout heading is not in the heading style:\n%q", col)
	}
	testkit.OnlyPaletteEscapes(t, d, col)
	// Under --json, on a terminal, it is today's sheet, byte for byte.
	h.Recon("--palette", "--json")
	h2 := clitest.New(t, testkit.Noop())
	h2.SetEnv("COLUMNS", "80")
	h2.Recon("--palette", "--json")
	if h.Stdout.String() != h2.Stdout.String() {
		t.Errorf("the sheet under --json differs on a terminal")
	}
}
