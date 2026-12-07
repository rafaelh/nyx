package viewer

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// nbDriveSwitch runs cmd and sends the model what it gives, a few rounds deep, as nbDrive does,
// and reports whether any of it asked the Switcher to quit.
func nbDriveSwitch(h *vt, cmd tea.Cmd) (asked bool) {
	for range 4 {
		var next []tea.Cmd
		for _, msg := range collect(cmd) {
			if msg == (screen.QuitMsg{}) {
				asked = true
				continue
			}
			if c := h.send(msg); c != nil {
				next = append(next, c)
			}
		}
		if len(next) == 0 {
			break
		}
		cmd = tea.Batch(next...)
	}
	return asked
}

// Beside nyx setup a quit from the sidebar asks the Switcher, which may cancel it and show the
// viewer again: by then the sidebar has closed, so the viewer is not left saving or asking with
// no key that leaves.
func TestNoteSave_AQuitBesideSetupClosesTheSidebar(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"s", "d"} {
		t.Run(answer, func(t *testing.T) {
			t.Parallel()
			d := nbDiskOf()
			h := nbOpenWWW(t, d, nil, besideSetup)
			h.typeText("draft")
			h.press("ctrl+c")
			if !nbAsks(h) {
				t.Fatalf("ctrl+c with unsaved changes did not ask:\n%s", nbFrame(h))
			}
			asked := nbDriveSwitch(h, h.press(answer))
			if !asked {
				t.Fatalf("%s at the quit question beside nyx setup did not ask the Switcher to quit", answer)
			}
			if !nbClosed(h, nbWWWLabel) {
				t.Fatalf("after %s the sidebar is still open, as the viewer would be shown again:\n%s", answer, nbFrame(h))
			}
			nbStart(t, h, nbWWWLabel)
			if nbAsks(h) || strings.Contains(nbFrame(h), "Saving") {
				t.Errorf("the note opened again still asks or saves:\n%s", nbFrame(h))
			}
		})
	}
}

// A read begun before a save that returns after it does not put back the notes from before the
// save: the saved note is still there, and saving it again expects it, so it is no conflict.
func TestNoteSave_AReadBegunBeforeASaveDoesNotUndoIt(t *testing.T) {
	t.Parallel()
	st := &wtStamps{stamp: "1"}
	d := nbDiskOf()
	h, src := rrOpen(t, nbHosts([]string{nbWWW, "other.example.com"}), atSize(200, 30), stamping(st), nbSaving(d))
	h.toTab("Hosts")
	nbSelect(t, h, nbWWW)
	nbStart(t, h, nbWWWLabel)
	h.typeText("one")

	// A change on disk starts a read, which reads the notes as they were before the save below.
	src.set(nbHosts([]string{nbWWW, "other.example.com"}), nil)
	st.set("2", nil)
	reading := h.deliver(h.send(watchTick{}))
	if n := len(h.readDirs()); n != 1 {
		t.Fatalf("the read was delivered early: %d reads", n)
	}
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	h.deliver(reading...)
	if n := len(h.readDirs()); n != 2 {
		t.Fatalf("the read begun before the save was not delivered: %d reads", n)
	}

	nbSelect(t, h, nbWWW)
	nbStart(t, h, nbWWWLabel)
	screentest.MustHave(t, nbSide(h), "one")
	h.typeText(" two")
	nbDrive(h, h.press("ctrl+s"))
	reqs := d.requests()
	if len(reqs) != 2 {
		t.Fatalf("Options.Save was called %d times, want twice", len(reqs))
	}
	if s := reqs[1].Snapshot; !s.Exists || s.Text != "one" {
		t.Errorf("the second save expects %+v, want the note the first saved", s)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the second save did not close the sidebar:\n%s", nbFrame(h))
	}
}

// A save from one tab keeps the selection of another a filter has hidden since it was last
// shown: it still moves to the nearest line shown, the one below on a tie, as it would have
// without the save, not to the file's heading.
func TestNoteSave_ASaveKeepsAnotherTabsSelection(t *testing.T) {
	t.Parallel()
	const host = "zed.example.com"
	d := nbDiskOf()
	res := build(tabs{"Scope": {nrwKeep("zed-a.example.com", "zed-b.example.com", "drop.example.com", "zed-c.example.com", "zed-d.example.com")}, "Hosts": {results.NewTXT("subdomains.txt", host)}})
	h := open(t, res, atSize(120, 30), nbSaving(d))
	h.toTab("Scope")
	grpSelect(t, h, "drop.example.com")
	h.toTab("Hosts")
	nrwFilter(h, "zed")
	nbSelect(t, h, host)
	nbStart(t, h, "hostname "+host)
	h.typeText("note")
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t); got.Value != (notes.Value{Kind: notes.Hostname, Text: host}) {
		t.Fatalf("the save was of %+v", got.Value)
	}
	h.toTab("Scope")
	if got, want := grpSel(h), "zed-c.example.com"; !strings.HasPrefix(got, want) {
		t.Errorf("after a save on Hosts, Scope's selection is %q, want the nearest line shown, %q:\n%s", got, want, h.bodyText())
	}
}
