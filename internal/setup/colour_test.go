package setup

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

func inColour(o *Options) { o.Depth = palette.TrueColor }

// paint styles expected setup text at 24-bit depth.
func paint(role, s string) string { return palette.TrueColor.Text(palette.Setup, role, s) }

// rowOf is the frame line holding sub.
func rowOf(t *testing.T, frame, sub string) string {
	t.Helper()
	for l := range strings.SplitSeq(frame, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	t.Fatalf("no line holds %q:\n%s", sub, frame)
	return ""
}

func TestColour_TheSelectedRowIsBrightAndTheOthersDim(t *testing.T) {
	t.Parallel()
	b := newFake()
	withKey(b, "shodan", "abcdefghijklmnop")
	h := newTH(t, b, inColour)
	f := h.view()
	sel := rowOf(t, f, "securitytrails")
	screentest.MustHave(t, sel, paint(screen.RolePointer, ">"), paint(screen.RoleName, "securitytrails"), paint(screen.RoleFaint, "not set"))
	other := rowOf(t, f, "shodan")
	screentest.MustHave(t, other, paint(screen.RoleNameDim, "shodan"), paint(screen.RoleValueDim, "••••mnop"))
	h.press("down")
	screentest.MustHave(t, rowOf(t, h.view(), "shodan"), paint(screen.RolePointer, ">"), paint(screen.RoleName, "shodan"), paint(screen.RoleValue, "••••mnop"))
	screentest.MustHave(t, h.view(), paint(screen.RoleHelp, "subdomains and DNS history"))
}

func TestColour_ATestResultIsGreenWhenAcceptedAndRedWhenRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		res        TestResult
		role, text string
	}{
		{TestResult{Status: TestAccepted}, screen.RoleGood, "accepted"},
		{TestResult{Status: TestRejected}, screen.RoleBad, "rejected"},
		{TestResult{Status: TestUnknown, Reason: "rate limited"}, screen.RoleCaution, "could not check: rate limited"},
	} {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()
			b := newFake()
			withKey(b, "shodan", "abcdefghijklmnop")
			b.testFn = func(context.Context, string, config.Secret) TestResult { return tc.res }
			h := newTH(t, b, inColour)
			h.goTo(0, 1)
			h.run(h.press("t"))
			screentest.MustHave(t, rowOf(t, h.view(), "shodan"), paint(tc.role, tc.text))
		})
	}
}

func TestColour_AKeyTestUnderWayIsCyan(t *testing.T) {
	t.Parallel()
	b := newFake()
	withKey(b, "shodan", "abcdefghijklmnop")
	b.testFn = func(context.Context, string, config.Secret) TestResult { return TestResult{Status: TestAccepted} }
	h := newTH(t, b, inColour)
	h.goTo(0, 1)
	h.press("t")
	screentest.MustHave(t, rowOf(t, h.view(), "shodan"), paint(screen.RoleName, screen.Spinner(h.m.now())+" testing…"))
}

func TestColour_TheFooterKeysAreAmberAndTheirDescriptionsMuted(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake(), inColour)
	f := h.view()
	for _, k := range []string{"↑", "↓", "←", "→", "q", "esc", "enter", "t", "x", "ctrl", "s"} {
		screentest.MustHave(t, f, paint(screen.RoleKey, k))
	}
	for _, d := range []string{"Move", "Switch tab", "Quit", "Edit", "Test", "Clear", "Save", "/", "+"} {
		screentest.MustHave(t, f, paint(screen.RoleHelp, d))
	}
}

func TestColour_ASkippedProcedureIsFaintAndARunningOneIsNot(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.snap.Skip = []string{"ports"}
	h := newTH(t, b, inColour)
	h.press("tab", "tab", "down", "down")
	f := h.view()
	screentest.MustHave(t, rowOf(t, f, "ports"), paint(screen.RoleFaint, "[ ]"), paint(screen.RoleFaint, "ports"), paint(screen.RoleFaint, "checks open TCP ports"))
	screentest.MustHave(t, rowOf(t, f, "dns"), paint(screen.RoleNameDim, "[x]"), paint(screen.RoleNameDim, "dns"), paint(screen.RoleHelp, "resolves hostnames"))
	screentest.MustHave(t, rowOf(t, f, "web"), paint(screen.RoleName, "[x]"), paint(screen.RoleName, "web"))
	h.press("up")
	screentest.MustHave(t, rowOf(t, h.view(), "ports"), paint(screen.RoleHelp, "[ ]"), paint(screen.RoleHelp, "ports"))
}

// No frame, coloured and cut to the smallest window, splits an escape sequence or passes the width.
func TestColour_EveryColouredFrameFitsAndKeepsItsEscapesWhole(t *testing.T) {
	t.Parallel()
	b := newFake()
	b.info.Procedures[0].Does = strings.Repeat("a long description ", 10)
	b.snap.Settings["wordlist"] = Value{Text: "x", Set: true, Default: "d", Problem: "wordlist: cannot read " + strings.Repeat("/long", 30)}
	h := newTH(t, b, inColour, atSize(60, 16))
	h.press("down", "tab", "down", "tab", "up", "left", "left", "enter")
	h.typ(strings.Repeat("k", 80))
	h.press("esc")
	whole := regexp.MustCompile(`^\x1b\[[0-9;]*m`)
	for _, f := range h.frames {
		if maxWidth(f) > 60 || lineCount(f) > 16 {
			t.Fatalf("frame is %dx%d:\n%s", maxWidth(f), lineCount(f), f)
		}
		for i := strings.Index(f, "\x1b"); i >= 0; i = strings.Index(f, "\x1b") {
			if whole.FindString(f[i:]) == "" {
				t.Fatalf("a cut escape at %q", f[i:min(len(f), i+12)])
			}
			f = f[i+1:]
		}
	}
}

func TestView_TheArrowKeysSwitchTabsAndARuleSitsUnderThem(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake())
	lines := strings.Split(h.view(), "\n")
	if lines[2] != strings.Repeat("─", 80) {
		t.Errorf("line 3 is %q, want the rule", lines[2])
	}
	h.press("right")
	screentest.MustHave(t, h.view(), "[Settings]")
	h.press("right", "right", "right")
	screentest.MustHave(t, h.view(), "[Keys]")
	h.press("left")
	screentest.MustHave(t, h.view(), "[Threat data]")
	h.press("tab")
	screentest.MustHave(t, h.view(), "[Keys]")
	screentest.MustNotHave(t, h.view(), "tab Switch")
}

func TestColour_AWhitespaceKeyIsFaintLikeAnEmptyOne(t *testing.T) {
	t.Parallel()
	b := newFake()
	withKey(b, "shodan", "   ")
	h := newTH(t, b, inColour)
	screentest.MustHave(t, rowOf(t, h.view(), "shodan"), paint(screen.RoleFaint, "not set"))
}
