package report_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

var clk = func() time.Time { return time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC) }

// plainStream models a pipe or file.
func plainStream() layout.Stream { return layout.Stream{} }

// termStream is a terminal of the given depth and width in cells.
func termStream(d palette.Depth, width int) layout.Stream {
	return layout.Stream{Terminal: true, Depth: d, Width: func() int { return width }}
}

var depths = []palette.Depth{palette.TrueColor, palette.Color256, palette.Color16}

// cells is the width of s in terminal cells.
func cells(s string) int { return layout.Measure(s) }

// Palette sheets include all entries and formatter examples while preserving plain output.
func TestSheet(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		var buf bytes.Buffer
		report.Sheet(&buf, layout.Stream{Depth: d}, clk().In(time.UTC))
		out := buf.String()
		plainOut := fixture.StripSGR(out)
		checkSheetEntries(t, d, plainOut)
		checkSheetLevels(t, d, plainOut)
		indent := map[palette.Depth]int{palette.None: 19, palette.TrueColor: 21}[d]
		if !strings.Contains(plainOut, "\n"+strings.Repeat(" ", indent)+"continued") {
			t.Errorf("depth %d: no continuation line indented %d:\n%s", d, indent, plainOut)
		}
		if (d == palette.None) == strings.Contains(out, "\x1b") {
			t.Errorf("depth %d: escapes = %v", d, strings.Contains(out, "\x1b"))
		}
		if strings.Contains(plainOut, "layout") {
			t.Errorf("depth %d: a sheet off a terminal has the added parts:\n%s", d, plainOut)
		}
	}
}

// checkSheetEntries checks that the sheet, without escapes, has every label of every category
// and every name of every group.
func checkSheetEntries(t *testing.T, d palette.Depth, plainOut string) {
	t.Helper()
	for _, c := range palette.Categories() {
		for _, l := range palette.Labels(c) {
			if !strings.Contains(plainOut, l) {
				t.Errorf("depth %d: sheet lacks %s %s", d, c, l)
			}
		}
	}
	for _, g := range palette.Groups() {
		for _, n := range palette.Names(g) {
			if !strings.Contains(plainOut, n) {
				t.Errorf("depth %d: sheet lacks %s %s", d, g, n)
			}
		}
	}
}

// checkSheetLevels checks that the sheet, without escapes, has a sample line for each level.
func checkSheetLevels(t *testing.T, d palette.Depth, plainOut string) {
	t.Helper()
	for _, l := range []string{"DEBUG", "INFO", "WARN", "ERROR", "CRIT"} {
		found := false
		for line := range strings.SplitSeq(plainOut, "\n") {
			if strings.HasPrefix(line, "12:00:00 ") && strings.Contains(line, l) {
				found = true
			}
		}
		if !found {
			t.Errorf("depth %d: no sample %s line", d, l)
		}
	}
}
