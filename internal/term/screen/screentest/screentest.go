// Package screentest holds the helpers that the tests of nyx's Bubble Tea screens (setup and the
// viewer) share: key presses by name and checks on a drawn frame.
package screentest

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// keys maps each named key to the message Bubble Tea sends for it.
var keys = map[string]tea.KeyPressMsg{
	"up":        {Code: tea.KeyUp},
	"down":      {Code: tea.KeyDown},
	"left":      {Code: tea.KeyLeft},
	"right":     {Code: tea.KeyRight},
	"tab":       {Code: tea.KeyTab},
	"shift+tab": {Code: tea.KeyTab, Mod: tea.ModShift},
	"pgup":      {Code: tea.KeyPgUp},
	"pgdown":    {Code: tea.KeyPgDown},
	"home":      {Code: tea.KeyHome},
	"end":       {Code: tea.KeyEnd},
	"enter":     {Code: tea.KeyEnter},
	"esc":       {Code: tea.KeyEscape},
	"backspace": {Code: tea.KeyBackspace},
	"delete":    {Code: tea.KeyDelete},
	"space":     {Code: tea.KeySpace, Text: " "},
	"ctrl+a":    {Code: 'a', Mod: tea.ModCtrl},
	"ctrl+c":    {Code: 'c', Mod: tea.ModCtrl},
	"ctrl+e":    {Code: 'e', Mod: tea.ModCtrl},
	"ctrl+s":    {Code: 's', Mod: tea.ModCtrl},
	"ctrl+u":    {Code: 'u', Mod: tea.ModCtrl},
}

// Key turns a key name into the message Bubble Tea sends for it: a name above, or a single rune,
// which is typed. It panics on any other name.
func Key(name string) tea.KeyPressMsg {
	if k, ok := keys[name]; ok {
		return k
	}
	r := []rune(name)
	if len(r) != 1 {
		panic("screentest.Key: unknown key " + name)
	}
	return tea.KeyPressMsg{Code: r[0], Text: name}
}

// MustHave fails the test for each of subs that frame lacks.
func MustHave(t *testing.T, frame string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(frame, s) {
			t.Errorf("missing %q in:\n%s", s, frame)
		}
	}
}

// MustNotHave fails the test for each of subs that frame contains. An empty sub is skipped, as
// every frame contains it.
func MustNotHave(t *testing.T, frame string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if s != "" && strings.Contains(frame, s) {
			t.Errorf("unexpected %q in:\n%s", s, frame)
		}
	}
}
