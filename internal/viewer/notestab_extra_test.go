package viewer

import (
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A save from another tab moves the Notes tab's selection to the saved note, though the note is
// not where the selection was.
func TestNotesTab_ASaveFromAnotherTabSelectsTheSavedNote(t *testing.T) {
	t.Parallel()
	// Changed after any save, so it stays first and the saved note comes second.
	later := nbEntry(nbHost("later.example.com"), "later note", nbChanged.AddDate(50, 0, 0))
	d := nbDiskOf(later)
	h := nbOpenWWW(t, d, []notes.Entry{later}, atSize(nmWidth, nmHeight))
	h.typeText("Owned by marketing.")
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	if l, w := h.find("later.example.com"), h.find(nmHost); l < 0 || w < 0 || l > w {
		t.Fatalf("the Notes tab doesn't list later.example.com, then %s:\n%s", nmHost, nlBodyText(h))
	}
	if _, l := h.selected(); !strings.Contains(l, nmHost) {
		t.Errorf("the Notes tab's selection is %q, want the row of the note saved on %s:\n%s", l, nmHost, nlBodyText(h))
	}
}

// A read that began before a save and comes back after it holds neither the saved note nor a row
// that shows it: the Notes tab keeps the note the viewer saved, found, until a read that began after
// the save, which no longer holds it, takes it away.
func TestNotesTab_AReadBegunBeforeASaveKeepsTheSavedNote(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil, atSize(nmWidth, nmHeight))
	h.typeText("Owned by marketing.")
	nbDrive(h, h.press("ctrl+s"))
	if !nlHasTab(t, h, ntNotes) {
		return
	}

	// The read began when no note had been saved (saves 0), and so holds none.
	h.send(readDone{gen: h.m.gen, res: nbHosts([]string{nmHost}), saves: 0})
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	row := h.find(nmHost)
	if row < 0 {
		t.Fatalf("the Notes tab has lost the note saved on %s:\n%s", nmHost, nlBodyText(h))
	}
	screentest.MustHave(t, h.body()[row], "Owned by marketing.")
	screentest.MustNotHave(t, h.body()[row], "not found", "not checked")

	// A read that began after the save is the files as they are: with no note, no tab.
	h.send(readDone{gen: h.m.gen, res: nbHosts([]string{nmHost}), saves: h.m.saves})
	if got := ntTabNames(h); len(got) > 0 && got[len(got)-1] == ntNotes {
		t.Errorf("a read that began after the save and holds no note left the Notes tab: %q", h.tabRow())
	}
}

// The values of a row's own + and of the findings it lists are joined once, by key.
func TestWithFindings_AddsEachFindingOnceByKey(t *testing.T) {
	t.Parallel()
	ip := notes.Value{Kind: notes.IP, Text: "192.0.2.10"}
	eol := notes.Value{Kind: notes.Finding, Text: "eol-software 192.0.2.10:22"}
	fs := []results.Finding{{Value: eol}, {Value: eol}, {Value: ip}, {}}
	got := results.WithFindings([]notes.Value{ip}, fs)
	if len(got) != 2 || got[0] != ip || got[1] != eol {
		t.Errorf("WithFindings = %v, want the address, then the finding once", got)
	}
}

// The tab in view is found again by name, or else the nearest one before it that remains, or the
// first.
func TestKeptTab_FindsTheTabByNameOrTheNearestBefore(t *testing.T) {
	t.Parallel()
	names := func(ns ...string) []*tabView {
		var out []*tabView
		for _, n := range ns {
			out = append(out, &tabView{name: n})
		}
		return out
	}
	old := names("A", "B", "C", "D")
	for _, c := range []struct {
		new  []string
		at   int
		want int
	}{
		{[]string{"A", "B", "C", "D"}, 3, 3},
		{[]string{"A", "B", "D"}, 3, 2},
		{[]string{"A", "B", "D"}, 2, 1},
		{[]string{"A", "D"}, 2, 0},
		{[]string{"X", "D"}, 3, 1},
		{[]string{"X", "D"}, 1, 0},
		{[]string{"X"}, 1, 0},
	} {
		if got := keptTab(names(c.new...), old, c.at); got != c.want {
			t.Errorf("keptTab(%v, at %d) = %d, want %d", c.new, c.at, got, c.want)
		}
	}
}

// In a real terminal a click is followed by its release: the release keeps what the click was
// refused for, and the footer offers no "Open" on an entry that enter refuses.
func TestNotesTab_AClickOnAnUnknownEntryStaysRefusedAfterItsRelease(t *testing.T) {
	t.Parallel()
	res := nbHosts([]string{nmHost})
	res.Notes = notes.File{
		Entries: []notes.Entry{ntWWW},
		Unknown: []notes.Unknown{{Heading: "widget thing-1", Changed: nbChanged.Add(time.Hour)}},
	}
	h := open(t, res, atSize(nmWidth, nmHeight), nbSaving(nbDiskOf(ntWWW)))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	row := h.find("widget thing-1")
	if row < 0 {
		t.Fatalf("the Notes tab doesn't list the unknown entry:\n%s", nlBodyText(h))
	}
	ntClick(h, row)
	h.send(tea.MouseReleaseMsg{Button: tea.MouseLeft, X: 12, Y: screen.BodyTop + row})
	ntRefused(t, h, "a click and release on the unknown entry")
	if l1, l2 := h.footer(); strings.Contains(l1+l2, "Open") {
		t.Errorf("the footer offers Open on the unknown entry:\n%s\n%s", l1, l2)
	}

	nbSelect(t, h, nmHost)
	if l1, l2 := h.footer(); !strings.Contains(l1+l2, "Open") {
		t.Errorf("the footer doesn't offer Open on a note:\n%s\n%s", l1, l2)
	}
}

// A read begun before a save shows the save's notes, so its notice doesn't tell of a notes.md
// problem those notes don't have.
func TestNotesTab_AReadBegunBeforeASaveDoesNotShowItsNotesProblem(t *testing.T) {
	t.Parallel()
	h := nbOpenWWW(t, nbDiskOf(), nil, atSize(nmWidth, nmHeight))
	h.typeText("Owned by marketing.")
	nbDrive(h, h.press("ctrl+s"))

	res := nbHosts([]string{nmHost})
	res.NotesProblem = errors.New("notes.md line 3: stale problem")
	h.send(readDone{gen: h.m.gen, res: res, saves: 0})
	if strings.Contains(h.notice(), "stale problem") {
		t.Errorf("the notice row tells of the stale read's notes.md problem: %q", h.notice())
	}
}
