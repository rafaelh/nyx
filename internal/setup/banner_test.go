package setup

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// ruleRow is the plain rule row of frame: its third line, under the tabs.
func ruleRow(frame string) string {
	ls := strings.Split(fixture.StripSGR(frame), "\n")
	if len(ls) < 3 {
		return ""
	}
	return ls[2]
}

// A banner is drawn on the rule row after a short lead-in, and stays there as the screen is used
// and resized. Without one the rule row is the plain rule.
func TestBanner_IsDrawnOnTheRuleRowAndKept(t *testing.T) {
	t.Parallel()
	const text = "nyx v1.1.0 is installed: restart nyx to use it"
	h := newTH(t, newFake())
	if got, want := ruleRow(h.view()), strings.Repeat("─", 80); got != want {
		t.Fatalf("without a banner the rule row is %q, want the plain rule", got)
	}
	h.send(screen.BannerMsg{Banner: screen.Line{screen.Plain(text)}})
	check := func(when string, w int) {
		t.Helper()
		r := ruleRow(h.view())
		if !strings.HasPrefix(r, "── "+text+" ─") || strings.Trim(strings.TrimPrefix(r, "── "+text+" "), "─") != "" {
			t.Errorf("%s the rule row is %q, want the lead-in, the banner and the rule", when, r)
		}
		if n := layout.Measure(r); n != w {
			t.Errorf("%s the rule row is %d cells, want %d", when, n, w)
		}
	}
	check("with a banner", 80)
	h.press("tab", "down")
	check("after keys", 80)
	h.send(windowSize(100, 24))
	check("after a resize", 100)
}
