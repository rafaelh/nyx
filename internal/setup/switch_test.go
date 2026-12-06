package setup

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

func besideView(o *Options) { o.Switch = true }

// isSwitch reports whether cmd asks the Switcher to show the other screen.
func isSwitch(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(screen.SwitchMsg)
	return ok
}

func TestSwitch_VAndTheButtonShowNyxView(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake(), besideView)
	tabs := strings.Split(h.view(), "\n")[1]
	if !strings.HasSuffix(tabs, "V View") {
		t.Errorf("the tab row does not end with the button: %q", tabs)
	}
	if !isSwitch(h.press("V")) {
		t.Error("V did not ask for nyx view")
	}
	if !isSwitch(h.m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: 79, Y: 1})) {
		t.Error("a click on the button did not ask for nyx view")
	}
	if h.m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: 2, Y: 1}) != nil || h.m.tab != tabKeys {
		t.Error("a click on a tab asked for nyx view")
	}
	h.press("enter") // edit a key: V is then typed
	if isSwitch(h.press("V")) {
		t.Error("V typed into a field asked for nyx view")
	}
}

func TestSwitch_WithoutNyxViewThereIsNoButtonAndVDoesNothing(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake())
	screentest.MustNotHave(t, strings.Split(h.view(), "\n")[1], "View")
	if h.press("V") != nil {
		t.Error("V returned a command")
	}
}

func TestSwitch_QuittingNyxViewAsksAboutUnsavedChanges(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake(), besideView)
	if h.m.Unsaved() {
		t.Fatal("unsaved changes before any edit")
	}
	h.press("tab", "tab", "enter")
	if !h.m.Unsaved() {
		t.Fatal("a toggled procedure is not an unsaved change")
	}
	h.m.Update(screen.QuitMsg{})
	screentest.MustHave(t, h.view(), "s Save", "d Discard")
}

func TestSwitch_NyxViewThatCannotOpenIsANotice(t *testing.T) {
	t.Parallel()
	h := newTH(t, newFake(), besideView)
	h.m.Update(screen.SwitchFailedMsg{Err: errors.New("no nyx recon results in /tmp/x")})
	screentest.MustHave(t, h.view(), "Can't open nyx view: no nyx recon results in /tmp/x")
}
