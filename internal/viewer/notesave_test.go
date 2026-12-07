package viewer

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// nbWWW is the hostname the saving tests write notes on, and nbWWWLabel its label.
const (
	nbWWW      = "www.example.com"
	nbWWWLabel = "hostname " + nbWWW
)

// nbClosed reports whether the sidebar has closed: no note's label shows at the right, and the
// footer is the tabs' again.
func nbClosed(h *vt, label string) bool {
	l1, _ := h.footer()
	return nbSideLine(h, label) == "" && strings.Contains(l1, "? Keys")
}

// nbAsks reports whether the frame asks about unsaved changes: save, discard or stay.
func nbAsks(h *vt) bool { return strings.Contains(strings.ToLower(nbFrame(h)), "discard") }

// nbOpenWWW opens subdomains.txt with www.example.com, holding the notes entries, at 80×16
// unless opts say otherwise, saving to d, and starts a note on www.example.com.
func nbOpenWWW(t *testing.T, d *nbDisk, entries []notes.Entry, opts ...vtOpt) *vt {
	t.Helper()
	return nbOpenLine(t, nbHosts([]string{nbWWW, "other.example.com"}, entries...), nbWWW, 80, 16,
		append([]vtOpt{nbSaving(d)}, opts...)...)
}

// ctrl+s shows Saving… while Options.Save runs, then closes. The save is of the value, its
// directory, the text typed, the note as it was when the sidebar opened (none here), and now.
func TestNoteSave_CtrlSSavesAndCloses(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("hello")
	cmd := h.press("ctrl+s")
	screentest.MustHave(t, nbFrame(h), "Saving")
	if quits := nbDrive(h, cmd); quits {
		t.Fatal("ctrl+s quit")
	}
	reqs := d.requests()
	if len(reqs) != 1 {
		t.Fatalf("ctrl+s called Options.Save %d times, want once", len(reqs))
	}
	r := reqs[0]
	if r.Dir != testDir || r.Value != nbHost(nbWWW) || r.Text != "hello" || r.Overwrite {
		t.Errorf("ctrl+s saved %+v, want hello on %s in %s, not overwriting", r, nbWWWLabel, testDir)
	}
	if r.Snapshot.Exists {
		t.Errorf("the note had no entry when the sidebar opened, and the save expects %+v", r.Snapshot)
	}
	if !r.Now.Equal(readAt) {
		t.Errorf("the save is stamped %s, want Options.Now's %s", r.Now, readAt)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
}

// Keys typed while a save is under way change nothing.
func TestNoteSave_KeysTypedWhileSavingAreIgnored(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	d.failWith(errors.New("read-only file system"))
	h := nbOpenWWW(t, d, nil)
	h.typeText("hello")
	cmd := h.press("ctrl+s")
	h.typeText("xy")
	h.press("enter", "backspace", "backspace")
	nbDrive(h, cmd)
	d.failWith(nil)
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t).Text; got != "hello" {
		t.Errorf("the note saved after keys were typed during a save is %q, want hello", got)
	}
}

// Saving text unchanged since the sidebar opened closes it without calling Options.Save.
func TestNoteSave_UnchangedTextClosesWithoutSaving(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what    string
		entries []notes.Entry
	}{
		{"no note", nil},
		{"a note", []notes.Entry{nbEntry(nbHost(nbWWW), "seen before", nbChanged)}},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			d := nbDiskOf(c.entries...)
			h := nbOpenWWW(t, d, c.entries)
			nbDrive(h, h.press("ctrl+s"))
			if n := len(d.requests()); n != 0 {
				t.Errorf("saving unchanged text called Options.Save %d times", n)
			}
			if !nbClosed(h, nbWWWLabel) {
				t.Errorf("saving unchanged text left the sidebar open:\n%s", nbFrame(h))
			}
		})
	}
}

// Saving a note emptied to whitespace is a save, which deletes it.
func TestNoteSave_EmptyTextDeletesTheNote(t *testing.T) {
	t.Parallel()
	e := nbEntry(nbHost(nbWWW), "remove me", nbChanged)
	d := nbDiskOf(e)
	h := nbOpenWWW(t, d, []notes.Entry{e})
	h.repeat("backspace", len("remove me"))
	h.typeText("  ")
	nbDrive(h, h.press("ctrl+s"))
	r := d.last(t)
	if strings.TrimSpace(r.Text) != "" {
		t.Errorf("the note saved is %q, want it empty", r.Text)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	nbStart(t, h, nbWWWLabel)
	screentest.MustNotHave(t, nbSide(h), "remove me")
}

// Without unsaved changes esc closes the sidebar and ctrl+c quits, asking nothing.
func TestNoteSave_EscAndCtrlCWithoutChangesAskNothing(t *testing.T) {
	t.Parallel()
	e := nbEntry(nbHost(nbWWW), "seen before", nbChanged)
	h := nbOpenWWW(t, nbDiskOf(e), []notes.Entry{e})
	if quits(h.press("esc")) {
		t.Fatal("esc in the sidebar quit")
	}
	if nbAsks(h) || !nbClosed(h, nbWWWLabel) {
		t.Errorf("esc without changes did not close the sidebar at once:\n%s", nbFrame(h))
	}
	nbStart(t, h, nbWWWLabel)
	if !quits(h.press("ctrl+c")) {
		t.Errorf("ctrl+c without changes did not quit:\n%s", nbFrame(h))
	}
}

// With unsaved changes esc asks first: esc there stays with the text, and d closes without
// saving, so the note opens again as it was.
func TestNoteSave_EscWithChangesAsks(t *testing.T) {
	t.Parallel()
	e := nbEntry(nbHost(nbWWW), "seen before", nbChanged)
	d := nbDiskOf(e)
	h := nbOpenWWW(t, d, []notes.Entry{e})
	if nbAsks(h) {
		t.Fatalf("the sidebar asks about unsaved changes before any:\n%s", nbFrame(h))
	}
	h.typeText(" and again")
	if quits(h.press("esc")) {
		t.Fatal("esc with unsaved changes quit")
	}
	if !nbAsks(h) {
		t.Fatalf("esc with unsaved changes did not ask:\n%s", nbFrame(h))
	}
	h.press("esc")
	if nbAsks(h) || nbClosed(h, nbWWWLabel) {
		t.Fatalf("esc at the question did not go back to the note:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, nbSide(h), "seen before and again")
	h.press("esc")
	if !nbAsks(h) {
		t.Fatalf("esc with unsaved changes did not ask the second time:\n%s", nbFrame(h))
	}
	if quits(h.press("d")) {
		t.Fatal("d at the question from esc quit")
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("d did not close the sidebar:\n%s", nbFrame(h))
	}
	if n := len(d.requests()); n != 0 {
		t.Errorf("d called Options.Save %d times", n)
	}
	nbStart(t, h, nbWWWLabel)
	screentest.MustHave(t, nbSide(h), "seen before")
	screentest.MustNotHave(t, nbSide(h), "and again")
}

// With unsaved changes ctrl+c asks first, and d quits without saving.
func TestNoteSave_CtrlCWithChangesAsks(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	if quits(h.press("ctrl+c")) {
		t.Fatal("ctrl+c with unsaved changes quit without asking")
	}
	if !nbAsks(h) {
		t.Fatalf("ctrl+c with unsaved changes did not ask:\n%s", nbFrame(h))
	}
	if !quits(h.press("d")) {
		t.Error("d at the question from ctrl+c did not quit")
	}
	if n := len(d.requests()); n != 0 {
		t.Errorf("d called Options.Save %d times", n)
	}
}

// s at the question saves: from esc it then closes, and from ctrl+c it then quits.
func TestNoteSave_SAtTheQuestionSaves(t *testing.T) {
	t.Parallel()
	t.Run("esc", func(t *testing.T) {
		t.Parallel()
		d := nbDiskOf()
		h := nbOpenWWW(t, d, nil)
		h.typeText("draft")
		h.press("esc")
		if !nbAsks(h) {
			t.Fatalf("esc with unsaved changes did not ask:\n%s", nbFrame(h))
		}
		if nbDrive(h, h.press("s")) {
			t.Error("s at the question from esc quit")
		}
		if got := d.last(t).Text; got != "draft" {
			t.Errorf("s saved %q, want draft", got)
		}
		if !nbClosed(h, nbWWWLabel) {
			t.Errorf("the sidebar is still open after s saved:\n%s", nbFrame(h))
		}
	})
	t.Run("ctrl+c", func(t *testing.T) {
		t.Parallel()
		d := nbDiskOf()
		h := nbOpenWWW(t, d, nil)
		h.typeText("draft")
		h.press("ctrl+c")
		if !nbAsks(h) {
			t.Fatalf("ctrl+c with unsaved changes did not ask:\n%s", nbFrame(h))
		}
		if !nbDrive(h, h.press("s")) {
			t.Error("s at the question from ctrl+c did not quit once saved")
		}
		if got := d.last(t).Text; got != "draft" {
			t.Errorf("s saved %q, want draft", got)
		}
	})
}

// When the save that s at the quit question starts fails, nyx stays open with the note's text
// and shows why.
func TestNoteSave_AFailedSaveAtTheQuitQuestionStaysOpen(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	d.failWith(errors.New("read-only file system"))
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	h.press("ctrl+c")
	if !nbAsks(h) {
		t.Fatalf("ctrl+c with unsaved changes did not ask:\n%s", nbFrame(h))
	}
	if nbDrive(h, h.press("s")) {
		t.Fatal("nyx quit although the save failed")
	}
	if len(d.requests()) != 1 {
		t.Errorf("s called Options.Save %d times, want once", len(d.requests()))
	}
	screentest.MustHave(t, nbFrame(h), "read-only file system")
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "draft")
}

// A failing Options.Save shows its error and keeps the sidebar open with its text.
func TestNoteSave_AFailedSaveShowsTheErrorAndKeepsTheText(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	d.failWith(errors.New("read-only file system"))
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	nbDrive(h, h.press("ctrl+s"))
	if len(d.requests()) != 1 {
		t.Fatalf("ctrl+s called Options.Save %d times, want once", len(d.requests()))
	}
	screentest.MustHave(t, nbFrame(h), "read-only file system")
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "draft")
	d.failWith(nil)
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t).Text; got != "draft" {
		t.Errorf("the save after a failed one is of %q, want draft", got)
	}
}

// After a save the viewer's notes are those the save returned, at once: the same note reopened
// holds the saved text, and saving it again expects that text, so it is no conflict.
func TestNoteSave_SavingAgainBeforeAReadIsNoConflict(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("one")
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("the sidebar is still open after the first save:\n%s", nbFrame(h))
	}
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
	if strings.Contains(strings.ToLower(nbFrame(h)), "overwrite") || !nbClosed(h, nbWWWLabel) {
		t.Errorf("the second save did not close the sidebar:\n%s", nbFrame(h))
	}
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the saves read the files %d times in all, want only the first read", n)
	}
}

// After a save, the list marks the value as having a note before any read.
func TestNoteSave_TheListMarksASavedNoteAtOnce(t *testing.T) {
	t.Parallel()
	ips := nbSchemaCSV(t, "ips.csv", map[string]string{"ip": "192.0.2.10", "hostnames": "www.example.com;mail.example.com"})
	d := nbDiskOf()
	h := nbPicker(t, build(tabs{"Hosts": {ips}}), "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16, nbSaving(d))
	mail, www := nbPickerLine(t, h, "hostname mail.example.com"), nbPickerLine(t, h, "hostname www.example.com")
	h.press("end", "enter")
	h.typeText("the mail relay")
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, "hostname mail.example.com") {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	h.press("+")
	if got := nbPickerLine(t, h, "hostname mail.example.com"); got == mail {
		t.Errorf("after its note was saved mail.example.com is listed as before, %q", got)
	}
	if got := nbPickerLine(t, h, "hostname www.example.com"); got != www {
		t.Errorf("www.example.com, which has no note, is listed as %q, was %q", got, www)
	}
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the save read the files: %d reads in all, want 1", n)
	}
}

// nbConflict starts a note on www.example.com from the note "old", which another viewer then
// changes on disk to "theirs", edits it to "old mine" and saves: the sidebar shows the note on
// disk and asks whether to overwrite it.
func nbConflict(t *testing.T) (*vt, *nbDisk, notes.Entry) {
	t.Helper()
	old := nbEntry(nbHost(nbWWW), "old", nbChanged)
	theirs := nbEntry(nbHost(nbWWW), "theirs", nbChanged.Add(time.Hour))
	d := nbDiskOf(old)
	h := nbOpenWWW(t, d, []notes.Entry{old})
	h.typeText(" mine")
	d.set(theirs)
	nbDrive(h, h.press("ctrl+s"))
	if len(d.requests()) != 1 {
		t.Fatalf("ctrl+s called Options.Save %d times, want once", len(d.requests()))
	}
	if !strings.Contains(strings.ToLower(nbFrame(h)), "overwrite") {
		t.Fatalf("a conflict does not ask whether to overwrite:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "theirs")
	screentest.MustHave(t, strings.ToLower(nbFrame(h)), "go back")
	return h, d, theirs
}

// o at a conflict saves the edited text over the note on disk, and closes.
func TestNoteSave_AConflictOverwrites(t *testing.T) {
	t.Parallel()
	h, d, _ := nbConflict(t)
	nbDrive(h, h.press("o"))
	reqs := d.requests()
	if len(reqs) != 2 {
		t.Fatalf("o called Options.Save %d times in all, want 2", len(reqs))
	}
	if r := reqs[1]; !r.Overwrite || r.Text != "old mine" || r.Value != nbHost(nbWWW) {
		t.Errorf("o saved %+v, want old mine over the note on disk", r)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the sidebar is still open after overwriting:\n%s", nbFrame(h))
	}
}

// esc at a conflict goes back to editing the text, now expecting the note on disk, so the same
// change isn't asked about again.
func TestNoteSave_AConflictGoesBack(t *testing.T) {
	t.Parallel()
	h, d, theirs := nbConflict(t)
	if quits(h.press("esc")) {
		t.Fatal("esc at a conflict quit")
	}
	if strings.Contains(strings.ToLower(nbFrame(h)), "overwrite") || nbClosed(h, nbWWWLabel) {
		t.Fatalf("esc at a conflict did not go back to editing:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, nbSide(h), "old mine")
	nbDrive(h, h.press("ctrl+s"))
	reqs := d.requests()
	if len(reqs) != 2 {
		t.Fatalf("Options.Save was called %d times in all, want 2", len(reqs))
	}
	want := notes.Snapshot{Exists: true, Text: theirs.Text, Changed: theirs.Changed}
	if r := reqs[1]; r.Overwrite || r.Text != "old mine" || !nbSameSnapshot(r.Snapshot, want) {
		t.Errorf("the save after going back is %+v, want old mine expecting %+v", r, want)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
}

// A notes.md problem shows in the notice row after a read, and a save refused for it shows its
// message and keeps the text.
func TestNoteSave_ANotesProblemIsShownAndRefusesTheSave(t *testing.T) {
	t.Parallel()
	problem := errors.New("line 7: duplicate note")
	res := nbHosts([]string{nbWWW})
	res.NotesProblem = problem
	d := nbDiskOf()
	d.failWith(problem)
	h := open(t, res, nbSaving(d))
	screentest.MustHave(t, h.notice(), "line 7: duplicate note")
	h.toTab("Hosts")
	nbSelect(t, h, nbWWW)
	nbStart(t, h, nbWWWLabel)
	h.typeText("draft")
	nbDrive(h, h.press("ctrl+s"))
	screentest.MustHave(t, nbFrame(h), "line 7: duplicate note")
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "draft")
}

// A re-read from a change on disk while the sidebar is open keeps its text, its header and the
// note it expects on disk, even when the line it was started from has gone.
func TestNoteSave_AReReadKeepsTheSidebar(t *testing.T) {
	t.Parallel()
	old := nbEntry(nbHost(nbWWW), "old", nbChanged)
	st := &wtStamps{stamp: "1"}
	d := nbDiskOf(old)
	h, src := rrOpen(t, nbHosts([]string{nbWWW, "other.example.com"}, old), atSize(200, 30), stamping(st), nbSaving(d))
	h.toTab("Hosts")
	nbSelect(t, h, nbWWW)
	nbStart(t, h, nbWWWLabel)
	h.typeText(" edit")

	src.set(nbHosts([]string{"other.example.com"}, nbEntry(nbHost(nbWWW), "theirs", nbChanged.Add(time.Hour))), nil)
	st.set("2", nil)
	h.tick()
	if n := len(h.readDirs()); n != 2 {
		t.Fatalf("a changed stamp with the sidebar open made %d reads in all, want 2", n)
	}
	screentest.MustNotHave(t, strings.Join(nbLeft(h), "\n"), nbWWW)
	side := nbSide(h)
	screentest.MustHave(t, side, nbWWWLabel, "from subdomains.txt: "+nbWWW, "old edit")
	screentest.MustNotHave(t, side, "theirs")

	nbDrive(h, h.press("ctrl+s"))
	r := d.last(t)
	want := notes.Snapshot{Exists: true, Text: "old", Changed: nbChanged}
	if r.Text != "old edit" || !nbSameSnapshot(r.Snapshot, want) {
		t.Errorf("the save after the re-read is %+v, want old edit expecting %+v", r, want)
	}
}

// Shrinking the window below the smallest the viewer draws in and back keeps the unsaved text.
func TestNoteSave_ResizingKeepsTheText(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("keep me")
	h.resize(60, 10)
	screentest.MustHave(t, h.raw(), sizeMessage)
	h.resize(80, 16)
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "keep me")
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t).Text; got != "keep me" {
		t.Errorf("the note saved after resizing is %q, want keep me", got)
	}
}
