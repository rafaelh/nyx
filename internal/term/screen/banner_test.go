package screen

import (
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// styledRune is one rune of a drawn line and the SGR parameters in effect for it ("" for none).
type styledRune struct {
	r   rune
	sgr string
}

// cellsOf splits a line drawn with palette escapes into its runes, each with its style.
func cellsOf(s string) []styledRune {
	var out []styledRune
	cur := ""
	for len(s) > 0 {
		if strings.HasPrefix(s, "\x1b[") {
			end := strings.IndexByte(s, 'm')
			if end < 0 {
				break
			}
			if p := s[2:end]; p == "0" || p == "" {
				cur = ""
			} else {
				cur = p
			}
			s = s[end+1:]
			continue
		}
		r := []rune(s)[0]
		out = append(out, styledRune{r, cur})
		s = s[len(string(r)):]
	}
	return out
}

// sgrOf is the SGR parameters a setup role draws with at 24-bit colour.
func sgrOf(role string) string {
	c := cellsOf(palette.TrueColor.Text(palette.Setup, role, "x"))
	if len(c) != 1 {
		return ""
	}
	return c[0].sgr
}

// plainOf is the text of cells.
func plainOf(cs []styledRune) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteRune(c.r)
	}
	return b.String()
}

// A message sits after a "── " lead-in, with "─" filling the rest of the w cells and the end,
// when there is one, after a blank at the right.
func TestRule_AMessageFollowsALeadInAndTheFillTakesTheRest(t *testing.T) {
	t.Parallel()
	msg := Line{Plain("nyx v1.1.0 is installed")}
	for _, c := range []struct {
		w    int
		end  string
		want string
	}{
		{40, "", "── nyx v1.1.0 is installed " + strings.Repeat("─", 40-27)},
		{40, "3/10", "── nyx v1.1.0 is installed " + strings.Repeat("─", 40-27-5) + " 3/10"},
		{28, "", "── nyx v1.1.0 is installed ─"},
	} {
		got := Rule(palette.None, c.w, msg, c.end)
		if got != c.want {
			t.Errorf("Rule(None, %d, msg, %q) = %q, want %q", c.w, c.end, got, c.want)
		}
		if n := layout.Measure(got); n != c.w {
			t.Errorf("Rule(None, %d, msg, %q) is %d cells, want %d", c.w, c.end, n, c.w)
		}
	}
}

// A message too wide for the room is cut with "…", and the end keeps the right end; the row is
// always exactly w cells.
func TestRule_AMessageTooWideIsCutAndTheEndKeepsTheRight(t *testing.T) {
	t.Parallel()
	const text = "nyx v1.1.0 can't be installed (the download failed): https://github.com/rafaelh/nyx/releases/tag/v1.1.0"
	msg := Line{Plain(text)}
	for _, w := range []int{30, 50, 80} {
		got := Rule(palette.None, w, msg, "3/10")
		if n := layout.Measure(got); n != w {
			t.Errorf("Rule(None, %d) = %q, %d cells, want %d", w, got, n, w)
		}
		if !strings.HasPrefix(got, "── nyx v1.1.0") {
			t.Errorf("Rule(None, %d) = %q, want the lead-in and the message's start at the left", w, got)
		}
		if !strings.Contains(got, "…") || strings.Contains(got, text) {
			t.Errorf("Rule(None, %d) = %q, want the message cut with …", w, got)
		}
		if !strings.HasSuffix(got, " 3/10") {
			t.Errorf("Rule(None, %d) = %q, want the end at the right", w, got)
		}
	}
	got := Rule(palette.None, 50, msg, "")
	if n := layout.Measure(got); n != 50 || !strings.HasPrefix(got, "── nyx v1.1.0") || !strings.Contains(got, "…") {
		t.Errorf("Rule(None, 50) without an end = %q, %d cells, want the message cut with … in 50 cells", got, n)
	}
	for w := 1; w <= 40; w++ {
		for _, end := range []string{"", "3/10"} {
			if got := Rule(palette.None, w, msg, end); layout.Measure(got) != w {
				t.Errorf("Rule(None, %d, msg, %q) = %q, %d cells, want %d", w, end, got, layout.Measure(got), w)
			}
		}
	}
}

// At 24-bit colour, the lead-in and the fill are in the faint role, the message keeps its own
// spans' styles and the end is in the help role.
func TestRule_AMessageKeepsItsStylesBetweenTheFaintRule(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	msg := Line{Paint(d, RoleGood, "installed"), Plain(": "), Paint(d, RoleCaution, "restart")}
	got := Rule(d, 40, msg, "3/10")
	cells := cellsOf(got)
	if text := plainOf(cells); text != "── installed: restart "+strings.Repeat("─", 40-22-5)+" 3/10" {
		t.Fatalf("Rule(TrueColor, 40) reads %q", text)
	}
	faint, good, caution, help := sgrOf(RoleFaint), sgrOf(RoleGood), sgrOf(RoleCaution), sgrOf(RoleHelp)
	for i, c := range cells {
		var want, what string
		switch {
		case c.r == '─':
			want, what = faint, "the rule"
		case i >= 3 && i < 12:
			want, what = good, "installed"
		case i >= 14 && i < 21:
			want, what = caution, "restart"
		case i >= len(cells)-4:
			want, what = help, "the end"
		default:
			continue
		}
		if c.sgr != want {
			t.Errorf("cell %d %q of %s is styled %q, want %q: %q", i, c.r, what, c.sgr, want, got)
		}
	}
}

// Without a message the rule is as it was: all rule, or the rule, a blank and the end.
func TestRule_WithoutAMessageIsUnchanged(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		w    int
		end  string
		want string
	}{
		{10, "", strings.Repeat("─", 10)},
		{80, "", strings.Repeat("─", 80)},
		{10, "3/10", strings.Repeat("─", 5) + " 3/10"},
		{80, "12/345", strings.Repeat("─", 73) + " 12/345"},
	} {
		if got := Rule(palette.None, c.w, nil, c.end); got != c.want {
			t.Errorf("Rule(None, %d, nil, %q) = %q, want %q", c.w, c.end, got, c.want)
		}
	}
	d := palette.TrueColor
	if got, want := Rule(d, 10, nil, "3/10"), d.Text(palette.Setup, RoleFaint, "─────")+" "+d.Text(palette.Setup, RoleHelp, "3/10"); got != want {
		t.Errorf("Rule(TrueColor, 10, nil, 3/10) = %q, want %q", got, want)
	}
}

// msgsOf runs cmd, and each command of a batch, and returns their messages.
func msgsOf(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if b, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range b {
			out = append(out, msgsOf(c)...)
		}
		return out
	}
	if msg == nil {
		return nil
	}
	return []tea.Msg{msg}
}

// banners is the BannerMsgs among msgs.
func banners(msgs []tea.Msg) []BannerMsg {
	var out []BannerMsg
	for _, m := range msgs {
		if b, ok := m.(BannerMsg); ok {
			out = append(out, b)
		}
	}
	return out
}

// withoutFocus is msgs less each focus message.
func withoutFocus(msgs []tea.Msg) []tea.Msg {
	var out []tea.Msg
	for _, m := range msgs {
		if _, ok := m.(tea.FocusMsg); !ok {
			out = append(out, m)
		}
	}
	return out
}

type firstInitMsg struct{}

// Init starts the background command beside the first screen's own, and the BannerMsg it gives
// reaches the screen.
func TestSwitcher_InitStartsTheBackgroundCommand(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{}
	first.initFn = func() tea.Cmd { return func() tea.Msg { return firstInitMsg{} } }
	banner := BannerMsg{Banner: Line{Plain("nyx v1.1.0 is installed")}}
	sw := NewSwitcher(first, func() (Screen, error) { return &fakeScreen{}, nil }, func() tea.Msg { return banner })
	msgs := msgsOf(sw.Init())
	if got := banners(msgs); len(got) != 1 || !reflect.DeepEqual(got[0], banner) {
		t.Errorf("Init's command gives %#v, want the background's BannerMsg", msgs)
	}
	var own bool
	for _, m := range msgs {
		if _, ok := m.(firstInitMsg); ok {
			own = true
		}
	}
	if !own {
		t.Errorf("Init's command gives %#v, want the first screen's own Init message too", msgs)
	}
	for _, m := range msgs {
		sw.Update(m)
	}
	if got := banners(first.got()); len(got) != 1 {
		t.Errorf("the first screen got %#v, want the BannerMsg once", first.got())
	}
}

// A screen opened after a BannerMsg arrived is given the last one, after its Init and the
// window's size, and nothing else is replayed to it.
func TestSwitcher_GivesTheLastBannerToAScreenOpenedLater(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{}
	second := &fakeScreen{}
	updatesAtInit := -1
	second.initFn = func() tea.Cmd { updatesAtInit = len(second.got()); return nil }
	sw := NewSwitcher(first, func() (Screen, error) { return second, nil }, nil)
	size := tea.WindowSizeMsg{Width: 90, Height: 30}
	older := BannerMsg{Banner: Line{Plain("older")}}
	last := BannerMsg{Banner: Line{Plain("nyx v1.1.0 is installed")}}
	sw.Update(size)
	sw.Update(older)
	sw.Update(ownMsg{})
	sw.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	sw.Update(last)
	if got := banners(first.got()); !reflect.DeepEqual(got, []BannerMsg{older, last}) {
		t.Errorf("the screen shown got banners %#v, want both as they came", got)
	}

	sw.Update(SwitchMsg{})
	if updatesAtInit != 0 {
		t.Errorf("the opened screen had %d messages before its Init, want none", updatesAtInit)
	}
	if got, want := withoutFocus(second.got()), []tea.Msg{size, last}; !reflect.DeepEqual(got, want) {
		t.Errorf("the opened screen got %#v (focus aside), want the window's size, then the last banner", got)
	}

	first.reset()
	second.reset()
	sw.Update(SwitchMsg{})
	sw.Update(SwitchMsg{})
	if got := append(banners(first.got()), banners(second.got())...); len(got) != 0 {
		t.Errorf("switching between open screens gave them banners again: %#v", got)
	}
}

// A BannerMsg that arrives with both screens open reaches both.
func TestSwitcher_ABannerReachesEveryOpenScreen(t *testing.T) {
	t.Parallel()
	first := &fakeScreen{}
	second := &fakeScreen{}
	sw := NewSwitcher(first, func() (Screen, error) { return second, nil }, nil)
	sw.Update(SwitchMsg{})
	first.reset()
	second.reset()
	banner := BannerMsg{Banner: Line{Plain("nyx v1.1.0 is installed")}}
	sw.Update(banner)
	for name, f := range map[string]*fakeScreen{"shown": second, "hidden": first} {
		if got := f.got(); !reflect.DeepEqual(got, []tea.Msg{banner}) {
			t.Errorf("the %s screen got %#v, want the BannerMsg", name, got)
		}
	}
}

// A screen opened with no banner yet is given none.
func TestSwitcher_GivesNoBannerBeforeOneArrives(t *testing.T) {
	t.Parallel()
	second := &fakeScreen{}
	sw := NewSwitcher(&fakeScreen{}, func() (Screen, error) { return second, nil }, nil)
	sw.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	sw.Update(SwitchMsg{})
	if got := banners(second.got()); len(got) != 0 {
		t.Errorf("the opened screen got %#v before any banner arrived", got)
	}
}
