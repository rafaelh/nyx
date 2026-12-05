package viewer

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/viewer/results"
)

// copied is what cmd sets the clipboard to, failing the test unless it sets it.
func copied(t *testing.T, cmd tea.Cmd) string {
	t.Helper()
	if cmd == nil {
		t.Fatal("y gave no command")
	}
	msg := cmd()
	if got := fmt.Sprintf("%T", msg); got != "tea.setClipboardMsg" {
		t.Fatalf("y gave %s, want tea.SetClipboard's message", got)
	}
	return reflect.ValueOf(msg).String()
}

// y copies what the selected line stands for: a file's path, a row's values without the run
// columns, a detail line's whole column, and a TXT line. The notice row says so until the next
// key.
func TestCopy_CopiesTheSelectedLine(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{
		"Scope": {scopeRows(2)},
		"Hosts": {results.NewTXT("subdomains.txt", "a.example.com")},
	}), atSize(80, 30))
	if got, want := copied(t, h.press("y")), testDir+"/candidates.csv"; got != want {
		t.Errorf("y on the file heading copied %q, want %q", got, want)
	}
	h.press("down")
	if got, want := copied(t, h.press("y")), "hostname\th1.example.com\tcrt\t1\tlow"; got != want {
		t.Errorf("y on a row copied %q, want %q", got, want)
	}
	if got := strings.TrimSpace(h.notice()); !strings.HasPrefix(got, "Copied hostname h1.example.com crt 1 low") {
		t.Errorf("notice row = %q, want it to say what was copied", got)
	}
	h.press("enter", "down")
	if _, l := h.selected(); !strings.Contains(l, "first_seen:") {
		t.Fatalf("selected %q, want the first_seen detail line", l)
	}
	if got := strings.TrimSpace(h.notice()); strings.HasPrefix(got, "Copied") {
		t.Errorf("notice row = %q after another key, want the copy's notice gone", got)
	}
	if got := copied(t, h.press("y")); got != "2026-10-01" {
		t.Errorf("y on a detail line copied %q, want the column's value", got)
	}
	h.toTab("Hosts")
	h.press("down")
	if got := copied(t, h.press("y")); got != "a.example.com" {
		t.Errorf("y on a TXT line copied %q", got)
	}
}

// y on a group heading copies the group's value.
func TestCopy_AGroupHeadingCopiesItsValue(t *testing.T) {
	t.Parallel()
	h := grpOpen(t, build(tabs{"Findings": {grpEmail()}}))
	h.press("down")
	if got := grpSel(h); !strings.Contains(got, "high") {
		t.Fatalf("selected %q, want the high group heading", got)
	}
	if got := copied(t, h.press("y")); got != "high" {
		t.Errorf("y on a group heading copied %q, want high", got)
	}
}

// y does nothing, and the footer does not offer it, where nothing can be selected.
func TestCopy_NothingToCopy(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{}))
	if cmd := h.press("y"); cmd != nil {
		t.Error("y in an empty tab gave a command")
	}
	if got := strings.TrimSpace(h.notice()); strings.HasPrefix(got, "Copied") {
		t.Errorf("notice row = %q with nothing copied", got)
	}
	if _, l2 := h.footer(); strings.Contains(l2, "Copy") {
		t.Errorf("footer line 2 = %q offers a copy with nothing to copy", l2)
	}
}

// While the notice row says what was copied, the viewer asks for every mouse movement, and the
// next one, with no button held, clears the notice and stops asking.
func TestCopy_AMouseMoveClearsTheNotice(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(1)}}), atSize(80, 30))
	if h.m.Status().Motion {
		t.Error("Status asks for mouse movement before a copy")
	}
	copied(t, h.press("y"))
	if !h.m.Status().Motion {
		t.Error("Status does not ask for mouse movement while the copy's notice shows")
	}
	h.send(tea.MouseMotionMsg{X: 5, Y: 10})
	if got := strings.TrimSpace(h.notice()); strings.HasPrefix(got, "Copied") {
		t.Errorf("notice row = %q after a mouse move, want the copy's notice gone", got)
	}
	if h.m.Status().Motion {
		t.Error("Status still asks for mouse movement once the notice has gone")
	}
}
