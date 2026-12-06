package viewer

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func besideSetup(c *vtConfig) { c.o.Switch = true }

// asks reports whether cmd sends a message of msg's type.
func asks(cmd tea.Cmd, msg tea.Msg) bool {
	return slices.ContainsFunc(collect(cmd), func(m tea.Msg) bool { return m == msg })
}

func TestSwitch_SAndTheButtonShowNyxSetup(t *testing.T) {
	t.Parallel()
	h := open(t, namedScope("a.example.com"), besideSetup)
	if !strings.HasSuffix(h.tabRow(), "S Setup") {
		t.Errorf("the tab row does not end with the button: %q", h.tabRow())
	}
	if !asks(h.press("S"), screen.SwitchMsg{}) {
		t.Error("S did not ask for nyx setup")
	}
	if !asks(h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: h.w - 1, Y: 1}), screen.SwitchMsg{}) {
		t.Error("a click on the button did not ask for nyx setup")
	}
	h.press("/")
	if asks(h.press("S"), screen.SwitchMsg{}) {
		t.Error("S typed into the filter asked for nyx setup")
	}
}

func TestSwitch_TheChooserHasTheButtonToo(t *testing.T) {
	t.Parallel()
	h := choose(t, []string{"alpha", "bravo"}, map[string]results.Results{"alpha": namedScope("a.example.com"), "bravo": namedScope("b.example.com")}, besideSetup)
	if !strings.HasSuffix(h.tabRow(), "S Setup") {
		t.Errorf("the chooser's tab row is %q", h.tabRow())
	}
	if !asks(h.press("S"), screen.SwitchMsg{}) {
		t.Error("S in the chooser did not ask for nyx setup")
	}
}

func TestSwitch_WithoutNyxSetupThereIsNoButton(t *testing.T) {
	t.Parallel()
	h := open(t, namedScope("a.example.com"))
	if strings.Contains(h.tabRow(), "Setup") {
		t.Errorf("tab row %q", h.tabRow())
	}
	if h.press("S") != nil {
		t.Error("S returned a command")
	}
}

func TestSwitch_QuittingBesideNyxSetupAsksTheSwitcher(t *testing.T) {
	t.Parallel()
	h := open(t, namedScope("a.example.com"), besideSetup)
	cmd := h.press("q")
	if quits(cmd) || !asks(cmd, screen.QuitMsg{}) {
		t.Error("q beside nyx setup did not leave quitting to the Switcher")
	}
}

func TestSwitch_NyxSetupThatCannotOpenIsANotice(t *testing.T) {
	t.Parallel()
	h := open(t, namedScope("a.example.com"), besideSetup)
	h.send(screen.SwitchFailedMsg{Err: errors.New("cannot edit /x/config.yaml: bad")})
	if got := h.notice(); !strings.Contains(got, "Can't open nyx setup: cannot edit /x/config.yaml: bad") {
		t.Errorf("notice %q", got)
	}
}
