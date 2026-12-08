package screen_test

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// tc is s in a setup role at 24-bit depth, as a frame draws it.
func tc(role, s string) string { return palette.TrueColor.Text(palette.Setup, role, s) }

// bold is s in a setup role and bold at 24-bit depth.
func bold(role, s string) string { return palette.TrueColor.BoldText(palette.Setup, role, s) }

// drawn is l whole, with its styles.
func drawn(l screen.Line) string { return screen.Fit(l, 1000) }

func TestSpans_PaintAndStrongStyleTheirTextInASetupRole(t *testing.T) {
	t.Parallel()
	if got := screen.Plain("abc"); got.Text != "abc" || got.Style != nil {
		t.Errorf("Plain(abc) = {%q, style %v}, want the text and no style", got.Text, got.Style != nil)
	}
	p := screen.Paint(palette.TrueColor, "key", "abc")
	if p.Text != "abc" || p.Style == nil || p.Style("abc") != tc("key", "abc") {
		t.Errorf("Paint(TrueColor, key, abc) is not abc in the key role: %q", drawn(screen.Line{p}))
	}
	s := screen.Strong(palette.TrueColor, "name", "abc")
	if s.Text != "abc" || s.Style == nil || s.Style("abc") != bold("name", "abc") {
		t.Errorf("Strong(TrueColor, name, abc) is not abc in the name role and bold: %q", drawn(screen.Line{s}))
	}
	if got := drawn(screen.Line{screen.Paint(palette.None, "key", "a"), screen.Strong(palette.None, "name", "b")}); got != "ab" {
		t.Errorf("at no colour, the spans draw %q, want %q", got, "ab")
	}
}

func TestLine_WidthIsTheCellsOfEverySpan(t *testing.T) {
	t.Parallel()
	l := screen.Line{screen.Plain("ab"), screen.Paint(palette.TrueColor, "key", "日本"), screen.Plain("")}
	if got := l.Width(); got != 6 {
		t.Errorf("Width = %d, want 6", got)
	}
	if got := (screen.Line{}).Width(); got != 0 {
		t.Errorf("an empty line's Width = %d, want 0", got)
	}
}

func TestFit_ALineThatFitsIsDrawnWhole(t *testing.T) {
	t.Parallel()
	for _, w := range []int{5, 6, 80} {
		if got := screen.Fit(screen.Line{screen.Plain("hel"), screen.Plain("lo")}, w); got != "hello" {
			t.Errorf("Fit(hello, %d) = %q, want %q", w, got, "hello")
		}
	}
}

func TestFit_ALongLineIsCutAtTheEndWithAnEllipsis(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		w    int
		want string
	}{
		{4, "hel…"},
		{2, "h…"},
		{1, "…"},
		{0, ""},
		{-3, ""},
	} {
		if got := screen.Fit(screen.Line{screen.Plain("hello")}, tt.w); got != tt.want {
			t.Errorf("Fit(hello, %d) = %q, want %q", tt.w, got, tt.want)
		}
	}
}

func TestFit_StylesAreAppliedAfterTheCut(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	l := screen.Line{screen.Paint(d, "key", "ab"), screen.Plain("cd"), screen.Paint(d, "help", "ef")}
	if got, want := screen.Fit(l, 6), tc("key", "ab")+"cd"+tc("help", "ef"); got != want {
		t.Errorf("Fit at 6 = %q, want %q", got, want)
	}
	// The cut falls inside the third span: nothing of it is left, so it draws no escape.
	if got, want := screen.Fit(l, 5), tc("key", "ab")+"cd"+"…"; got != want {
		t.Errorf("Fit at 5 = %q, want %q", got, want)
	}
	// The cut falls inside the first span: its style wraps only what is left.
	if got, want := screen.Fit(l, 2), tc("key", "a")+"…"; got != want {
		t.Errorf("Fit at 2 = %q, want %q", got, want)
	}
	s := screen.Line{screen.Strong(d, "name", "nyx setup"), screen.Plain("  tail")}
	if got, want := screen.Fit(s, 5), bold("name", "nyx ")+"…"; got != want {
		t.Errorf("Fit of a strong span at 5 = %q, want %q", got, want)
	}
	// An empty styled span draws nothing, not an empty pair of escapes.
	if got := screen.Fit(screen.Line{screen.Paint(d, "faint", ""), screen.Plain("x")}, 5); got != "x" {
		t.Errorf("Fit of an empty styled span and x = %q, want %q", got, "x")
	}
}

func TestFit_AWideCharacterIsNeverSplit(t *testing.T) {
	t.Parallel()
	l := screen.Line{screen.Plain("日本語")}
	for _, tt := range []struct {
		w    int
		want string
	}{
		{6, "日本語"},
		{5, "日本…"},
		{4, "日…"},
		{3, "日…"},
		{2, "…"},
	} {
		got := screen.Fit(l, tt.w)
		if got != tt.want {
			t.Errorf("Fit(日本語, %d) = %q, want %q", tt.w, got, tt.want)
		}
		if layout.Measure(got) > tt.w {
			t.Errorf("Fit(日本語, %d) takes %d cells", tt.w, layout.Measure(got))
		}
	}
}

func TestFitTail_KeepsTheEndOfALongPath(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		s    string
		w    int
		want string
	}{
		{"/home/tester/out", 16, "/home/tester/out"},
		{"/home/tester/out", 40, "/home/tester/out"},
		{"/home/tester/out", 8, "…ter/out"},
		{"/home/tester/out", 1, "…"},
		{"/home/tester/out", 0, ""},
		{"/home/tester/out", -1, ""},
		{"/日本/語", 8, "/日本/語"},
		{"/日本/語", 7, "…本/語"},
		{"/日本/語", 6, "…本/語"},
		{"/日本/語", 5, "…/語"},
		{"/日本/語", 4, "…/語"},
		{"/日本/語", 3, "…語"},
		{"/日本/語", 2, "…"},
		{"ab\u2764\ufe0f", 3, "…\u2764\ufe0f"},
		{"ab\u2764\ufe0f", 2, "…"},
		{"abe\u0301", 2, "…e\u0301"},
		{"ab\U0001f44d\U0001f3fd", 2, "…"},
	} {
		if got := screen.FitTail(tt.s, tt.w); got != tt.want {
			t.Errorf("FitTail(%q, %d) = %q, want %q", tt.s, tt.w, got, tt.want)
		}
	}
}

func TestHints_KeysAndTheirDescriptionsAreTwoSpacesApart(t *testing.T) {
	t.Parallel()
	hs := []screen.Hint{{Keys: "↑/↓", Does: "Move"}, {Keys: "ctrl+s", Does: "Save"}, {Keys: "/", Does: "Filter"}, {Keys: "?/esc", Does: "Close"}}
	if got, want := drawn(screen.Hints(palette.None, hs)), "↑/↓ Move  ctrl+s Save  / Filter  ?/esc Close"; got != want {
		t.Errorf("Hints at no colour = %q, want %q", got, want)
	}
	want := tc("key", "↑") + tc("help", "/") + tc("key", "↓") + " " + tc("help", "Move") + "  " +
		tc("key", "ctrl") + tc("help", "+") + tc("key", "s") + " " + tc("help", "Save") + "  " +
		tc("key", "/") + " " + tc("help", "Filter") + "  " +
		tc("key", "?") + tc("help", "/") + tc("key", "esc") + " " + tc("help", "Close")
	if got := drawn(screen.Hints(palette.TrueColor, hs)); got != want {
		t.Errorf("Hints at 24-bit colour =\n %q\nwant\n %q", got, want)
	}
	if got := screen.Hints(palette.None, hs).Width(); got != layout.Measure("↑/↓ Move  ctrl+s Save  / Filter  ?/esc Close") {
		t.Errorf("Hints' Width = %d", got)
	}
	if got := drawn(screen.Hints(palette.None, nil)); got != "" {
		t.Errorf("no hints draw %q", got)
	}
}

func TestRule_IsTheWidthInTheFaintRole(t *testing.T) {
	t.Parallel()
	if got := screen.Rule(palette.None, 5, ""); got != "─────" {
		t.Errorf("Rule(None, 5) = %q", got)
	}
	if got, want := screen.Rule(palette.TrueColor, 5, ""), tc("faint", "─────"); got != want {
		t.Errorf("Rule(TrueColor, 5) = %q, want %q", got, want)
	}
	if got := screen.Rule(palette.TrueColor, 0, ""); got != "" {
		t.Errorf("Rule at width 0 = %q, want nothing", got)
	}
}

func TestRule_AnEndSitsAtTheRightInTheHelpRole(t *testing.T) {
	t.Parallel()
	got := screen.Rule(palette.None, 20, "3/10")
	if layout.Measure(got) != 20 {
		t.Errorf("Rule(None, 20, 3/10) = %q, %d cells, want 20", got, layout.Measure(got))
	}
	if !strings.HasPrefix(got, "─") || !strings.HasSuffix(got, "3/10") {
		t.Errorf("Rule(None, 20, 3/10) = %q, want the rule with 3/10 at its right end", got)
	}
	if rest := strings.Trim(strings.TrimSuffix(got, "3/10"), "─ "); rest != "" {
		t.Errorf("Rule(None, 20, 3/10) = %q holds %q besides the rule and the end", got, rest)
	}
	colour := screen.Rule(palette.TrueColor, 20, "3/10")
	if !strings.HasSuffix(colour, tc("help", "3/10")) {
		t.Errorf("at 24-bit colour, the end is not in the help role at the right: %q", colour)
	}
	if faint, _, _ := strings.Cut(tc("faint", "─"), "─"); !strings.HasPrefix(colour, faint+"─") {
		t.Errorf("at 24-bit colour, the rule does not start in the faint role: %q", colour)
	}
	if strings.Contains(colour, tc("faint", "3/10")) || strings.Contains(colour, tc("help", "─")) {
		t.Errorf("at 24-bit colour, the rule and the end share a role: %q", colour)
	}
}

// setupTabs are setup's four tabs with Keys selected: Settings holds an unsaved change and Skip an
// invalid value.
func setupTabs(d palette.Depth) []screen.Tab {
	return []screen.Tab{
		{Label: screen.Line{screen.Strong(d, "name", "Keys")}},
		{Label: screen.Line{screen.Paint(d, "name-dim", "Settings"), screen.Paint(d, "caution", "*")}},
		{Label: screen.Line{screen.Paint(d, "name-dim", "Skip"), screen.Paint(d, "bad", "!")}},
		{Label: screen.Line{screen.Paint(d, "name-dim", "Threat data")}},
	}
}

func TestTabRow_IsSetupsTabRow(t *testing.T) {
	t.Parallel()
	if got, want := drawn(screen.TabRow(palette.None, setupTabs(palette.None), 0, setupMinWidth)), "[Keys]  Settings*   Skip!   Threat data "; got != want {
		t.Errorf("TabRow at no colour = %q, want %q", got, want)
	}
	want := tc("faint", "[") + bold("name", "Keys") + tc("faint", "]") +
		" " + tc("faint", " ") + tc("name-dim", "Settings") + tc("caution", "*") + tc("faint", " ") +
		" " + tc("faint", " ") + tc("name-dim", "Skip") + tc("bad", "!") + tc("faint", " ") +
		" " + tc("faint", " ") + tc("name-dim", "Threat data") + tc("faint", " ")
	if got := drawn(screen.TabRow(palette.TrueColor, setupTabs(palette.TrueColor), 0, setupMinWidth)); got != want {
		t.Errorf("TabRow at 24-bit colour =\n %q\nwant\n %q", got, want)
	}
	if got, want := drawn(screen.TabRow(palette.None, setupTabs(palette.None), 3, setupMinWidth)), " Keys   Settings*   Skip!  [Threat data]"; got != want {
		t.Errorf("TabRow with the last selected = %q, want %q", got, want)
	}
}

func TestTabRow_AMarkTakesTheClosingBlankOrFollowsTheBracket(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	mark := screen.Paint(d, "faint", "∅")
	tabs := []screen.Tab{
		{Label: screen.Line{screen.Plain("Scope")}},
		{Label: screen.Line{screen.Plain("Web")}, Mark: &mark},
	}
	if got, want := drawn(screen.TabRow(d, tabs, 0, 80)), tc("faint", "[")+"Scope"+tc("faint", "]")+" "+tc("faint", " ")+"Web"+tc("faint", "∅"); got != want {
		t.Errorf("a mark on a tab not selected =\n %q\nwant\n %q", got, want)
	}
	if got, want := drawn(screen.TabRow(d, tabs, 1, 80)), tc("faint", " ")+"Scope"+tc("faint", " ")+" "+tc("faint", "[")+"Web"+tc("faint", "]")+tc("faint", "∅"); got != want {
		t.Errorf("a mark on the selected tab =\n %q\nwant\n %q", got, want)
	}
	plainMark := screen.Plain("∅")
	tabs[1].Mark = &plainMark
	if got, want := drawn(screen.TabRow(palette.None, tabs, 0, 80)), "[Scope]  Web∅"; got != want {
		t.Errorf("at no colour, a mark on a tab not selected = %q, want %q", got, want)
	}
	if got, want := drawn(screen.TabRow(palette.None, tabs, 1, 80)), " Scope  [Web]∅"; got != want {
		t.Errorf("at no colour, a mark on the selected tab = %q, want %q", got, want)
	}
}

func TestTabRow_EightTabsWithSevenMarksFitEightyCells(t *testing.T) {
	t.Parallel()
	names := []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes", "Other"}
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		mark := screen.Paint(d, "faint", "∅")
		tabs := make([]screen.Tab, len(names))
		for i, n := range names {
			tabs[i] = screen.Tab{Label: screen.Line{screen.Paint(d, "name-dim", n)}}
			if n != "Other" {
				tabs[i].Mark = &mark
			}
		}
		for sel := range names {
			want := 77
			if names[sel] != "Other" {
				want = 78
			}
			l := screen.TabRow(d, tabs, sel, 80)
			if got := l.Width(); got != want {
				t.Errorf("depth %d, %s selected: the tab row takes %d cells, want %d", d, names[sel], got, want)
			}
			if got := layout.Measure(drawn(l)); got != want {
				t.Errorf("depth %d, %s selected: the drawn tab row takes %d cells, want %d", d, names[sel], got, want)
			}
		}
	}
}

func TestTooSmall_TheMessageIsWrappedToTheWidth(t *testing.T) {
	t.Parallel()
	const msg = "Make the terminal at least 80×16"
	for _, tt := range []struct {
		w    int
		want string
	}{
		{80, msg},
		{32, msg},
		{20, "Make the terminal at\nleast 80×16"},
		{0, ""},
		{-1, ""},
	} {
		if got := screen.TooSmall(msg, tt.w); got != tt.want {
			t.Errorf("TooSmall at %d = %q, want %q", tt.w, got, tt.want)
		}
	}
	got := screen.TooSmall(msg, 1)
	if lines := strings.Split(got, "\n"); len(lines) != len([]rune(strings.ReplaceAll(msg, " ", ""))) {
		t.Errorf("TooSmall at 1 = %q, want one character a line", got)
	}
}

func TestProfile_MapsEachDepthToTheProgramsProfile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		d    palette.Depth
		want colorprofile.Profile
	}{
		{palette.None, colorprofile.Ascii},
		{palette.Color16, colorprofile.ANSI},
		{palette.Color256, colorprofile.ANSI256},
		{palette.TrueColor, colorprofile.TrueColor},
	} {
		if got := screen.Profile(tt.d); got != tt.want {
			t.Errorf("Profile(%d) = %v, want %v", tt.d, got, tt.want)
		}
	}
}
