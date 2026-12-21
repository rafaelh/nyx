package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// A banner is drawn on the rule row after a short lead-in, with the position still at the far
// right, and stays there as the viewer is used and resized. Without one the rule row is as before.
func TestBanner_IsDrawnOnTheRuleRowBesideThePosition(t *testing.T) {
	t.Parallel()
	const text = "nyx v1.1.0 is installed: restart nyx to use it"
	// A heading, a header row and 9 rows draw 11 lines, more than the body holds, so the rule
	// shows the position.
	h := open(t, build(tabs{"Scope": {scopeRows(9)}}))
	if got, want := h.rule(), strings.Repeat("─", 75)+" 1/10"; got != want {
		t.Fatalf("without a banner the rule row is %q, want %q", got, want)
	}
	h.send(screen.BannerMsg{Banner: screen.Line{screen.Plain(text)}})
	check := func(when, pos string, w int) {
		t.Helper()
		r := h.rule()
		if !strings.HasPrefix(r, "── "+text+" ─") {
			t.Errorf("%s the rule row is %q, want the lead-in and the banner at its left", when, r)
		}
		if !strings.HasSuffix(r, "─ "+pos) {
			t.Errorf("%s the rule row is %q, want the position %s at its right", when, r, pos)
		}
		if n := layout.Measure(r); n != w {
			t.Errorf("%s the rule row is %d cells, want %d", when, n, w)
		}
	}
	check("with a banner", "1/10", 80)
	h.press("down")
	check("after a key", "2/10", 80)
	h.resize(100, 16)
	check("after a resize", "2/10", 100)
}
