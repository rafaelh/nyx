package viewer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The terminal cursor sits in the text area, after what was typed, only while the note is being
// edited.
func TestNoteBarExtra_TheCursorSitsAfterTheTypedText(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	bw := nbBodyWidth(h.w)
	_, cur := h.m.View()
	if cur == nil {
		t.Fatal("the frame has no cursor while a note is edited")
	}
	if want := (tea.Position{X: bw + 2, Y: screen.BodyTop + 2}); cur.Position != want {
		t.Errorf("the cursor of an empty note is at %v, want %v", cur.Position, want)
	}
	h.typeText("ab")
	h.press("enter")
	h.typeText("c")
	_, cur = h.m.View()
	if want := (tea.Position{X: bw + 3, Y: screen.BodyTop + 3}); cur == nil || cur.Position != want {
		t.Errorf("the cursor after typing is %v, want %v", cur, want)
	}
	cmd := h.press("ctrl+s")
	if _, cur = h.m.View(); cur != nil {
		t.Errorf("the cursor is at %v while saving, want none", cur.Position)
	}
	nbDrive(h, cmd)
	if _, cur = h.m.View(); cur != nil {
		t.Errorf("the cursor is at %v with the sidebar closed, want none", cur.Position)
	}
}

// A click on a value of the list chooses it, the wheel scrolls it, and ctrl+c quits from it.
func TestNoteBarExtra_ThePickerTakesClicksTheWheelAndQuit(t *testing.T) {
	t.Parallel()
	res := nbManyHosts(t, 30)
	h := nbPicker(t, res, "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	before := h.bodyText()
	h.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 5, Y: screen.BodyTop + 3})
	if h.bodyText() == before {
		t.Errorf("the wheel did not scroll the list:\n%s", h.bodyText())
	}
	h.send(tea.MouseWheelMsg{Button: tea.MouseWheelUp, X: 5, Y: screen.BodyTop + 3})
	h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: 5, Y: screen.BodyTop + 2})
	if nbSideLine(h, "hostname "+hostN(1)) == "" {
		t.Errorf("a click on the second value did not start a note on %s:\n%s", hostN(1), nbFrame(h))
	}

	h = nbPicker(t, res, "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	if !quits(h.press("ctrl+c")) {
		t.Error("ctrl+c in the list did not quit")
	}
}

// While the list is open the files are not read again, as for the sort list; the sidebar doesn't
// stop them.
func TestNoteBarExtra_PollingPausesForTheListOnly(t *testing.T) {
	t.Parallel()
	st := &wtStamps{stamp: "1"}
	h, _ := rrOpen(t, nbManyHosts(t, 2), atSize(80, 30), stamping(st))
	h.toTab("Hosts")
	nbSelect(t, h, "192.0.2.10")
	h.press("+")
	st.set("2", nil)
	h.tick()
	if n := len(h.readDirs()); n != 1 {
		t.Fatalf("the files were read %d times in all with the list open, want 1", n)
	}
	h.press("esc")
	h.tick()
	if n := len(h.readDirs()); n != 2 {
		t.Errorf("the files were read %d times in all after the list closed, want 2", n)
	}
}

// A read that arrives while the list is open closes it, as it does the sort list.
func TestNoteBarExtra_AReadClosesTheList(t *testing.T) {
	t.Parallel()
	res := nbManyHosts(t, 2)
	h := nbPicker(t, res, "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	h.send(readDone{gen: h.m.gen, res: res})
	if strings.Contains(h.bodyText(), "Write a note about") {
		t.Errorf("the list is still open after a read:\n%s", h.bodyText())
	}
}

// A note deleted on disk since the sidebar opened is a conflict too: it says so, and going back
// expects no note on disk.
func TestNoteBarExtra_ADeletedNoteIsAConflict(t *testing.T) {
	t.Parallel()
	old := nbEntry(nbHost(nbWWW), "old", nbChanged)
	d := nbDiskOf(old)
	h := nbOpenWWW(t, d, []notes.Entry{old})
	h.typeText(" mine")
	d.set()
	nbDrive(h, h.press("ctrl+s"))
	screentest.MustHave(t, strings.ToLower(nbFrame(h)), "deleted", "overwrite", "go back")
	h.press("esc")
	nbDrive(h, h.press("ctrl+s"))
	reqs := d.requests()
	if len(reqs) != 2 || reqs[1].Snapshot.Exists || reqs[1].Overwrite || reqs[1].Text != "old mine" {
		t.Errorf("the save after going back is %+v, want old mine expecting no note", reqs)
	}
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
}

// Overwriting a conflict that came from the quit question goes on to quit, once it has saved.
func TestNoteBarExtra_OverwritingFromTheQuitQuestionQuits(t *testing.T) {
	t.Parallel()
	old := nbEntry(nbHost(nbWWW), "old", nbChanged)
	d := nbDiskOf(old)
	h := nbOpenWWW(t, d, []notes.Entry{old})
	h.typeText(" mine")
	d.set(nbEntry(nbHost(nbWWW), "theirs", nbChanged.Add(time.Hour)))
	h.press("ctrl+c")
	if nbDrive(h, h.press("s")) {
		t.Fatal("nyx quit at a conflict")
	}
	if !nbDrive(h, h.press("o")) {
		t.Errorf("overwriting did not quit:\n%s", nbFrame(h))
	}
}

// The note on disk, shown at a conflict, scrolls with the wheel over the sidebar.
func TestNoteBarExtra_TheNoteOnDiskScrollsAtAConflict(t *testing.T) {
	t.Parallel()
	var lines []string
	for i := range 30 {
		lines = append(lines, "disk"+string(rune('a'+i/10))+string(rune('0'+i%10)))
	}
	old := nbEntry(nbHost(nbWWW), "old", nbChanged)
	d := nbDiskOf(old)
	h := nbOpenWWW(t, d, []notes.Entry{old})
	h.typeText(" mine")
	d.set(nbEntry(nbHost(nbWWW), strings.Join(lines, "\n"), nbChanged.Add(time.Hour)))
	nbDrive(h, h.press("ctrl+s"))
	screentest.MustHave(t, nbSide(h), lines[0])
	screentest.MustNotHave(t, nbSide(h), lines[29])
	for range 12 {
		h.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: nbBodyWidth(h.w) + 5, Y: screen.BodyTop + 4})
	}
	screentest.MustHave(t, nbSide(h), lines[29])
}

// A long error is cut to a few lines of the sidebar, which still shows the note's header and text,
// and no line passes the window.
func TestNoteBarExtra_ALongErrorIsCut(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	d.failWith(errors.New(strings.Repeat("the folder cannot be written to ", 20)))
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	nbDrive(h, h.press("ctrl+s"))
	screentest.MustHave(t, nbSide(h), nbWWWLabel, "draft", "the folder cannot", "…")
	for i, l := range h.lines() {
		if lw := layout.Measure(l); lw > h.w {
			t.Errorf("frame line %d is %d cells: %q", i, lw, l)
		}
	}
	if len(h.lines()) != h.h {
		t.Errorf("the frame has %d lines, want %d", len(h.lines()), h.h)
	}
}

// At the question only s, d and esc act: other keys, ctrl+c included, and a paste change nothing.
func TestNoteBarExtra_OnlyTheAnswersActAtTheQuestion(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	h.press("ctrl+c")
	if !nbAsks(h) {
		t.Fatalf("ctrl+c with unsaved changes did not ask:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, nbFrame(h), "quitting")
	if quits(h.press("ctrl+c")) {
		t.Error("ctrl+c at the question quit")
	}
	h.press("x", "enter", "backspace")
	h.paste("zzz")
	h.press("esc")
	if got := h.m.bar.area.Text(); got != "draft" {
		t.Errorf("the note is %q after keys and a paste at the question, want draft", got)
	}
	h.press("esc")
	screentest.MustHave(t, nbFrame(h), "closing")
}

// A paste while a save is under way changes nothing.
func TestNoteBarExtra_APasteWhileSavingIsIgnored(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	d.failWith(errors.New("read-only file system"))
	h := nbOpenWWW(t, d, nil)
	h.typeText("draft")
	cmd := h.press("ctrl+s")
	h.paste("zzz")
	nbDrive(h, cmd)
	d.failWith(nil)
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t).Text; got != "draft" {
		t.Errorf("the note saved after a paste during a save is %q, want draft", got)
	}
}

// With no Options.Save the viewer saves with notes.Save: the note lands in notes.md in the results
// directory, and shows on the row at once.
func TestNoteBarExtra_SavesToTheNotesFileByDefault(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	res := nbHosts([]string{nbWWW})
	h := newVT(t, results.Found{Parent: dir, Dir: dir}, func(string) results.Results { return res })
	h.run(h.m.Init())
	h.toTab("Hosts")
	nbSelect(t, h, nbWWW)
	nbStart(t, h, nbWWWLabel)
	h.typeText("checked by hand")
	nbDrive(h, h.press("ctrl+s"))
	data, err := os.ReadFile(filepath.Join(dir, notes.FileName))
	if err != nil {
		t.Fatalf("the save wrote no notes file: %v", err)
	}
	screentest.MustHave(t, string(data), "## hostname "+nbWWW, "checked by hand")
	if !nbClosed(h, nbWWWLabel) {
		t.Errorf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	if h.find("✎") < 0 && h.find("*") < 0 {
		t.Errorf("the row shows no note marker after the save:\n%s", h.bodyText())
	}
}

// A technology with no version says so under the header, and the list says so too.
func TestNoteBarExtra_TheLabelOfATechnologyShowsItsVersion(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		value notes.Value
		want  string
	}{
		{notes.Value{Kind: notes.Technology, Text: "nginx:1.18.0"}, "technology nginx 1.18.0"},
		{notes.Value{Kind: notes.Technology, Text: "nginx"}, "technology nginx"},
		{notes.Value{Kind: notes.IPPort, Text: "[2001:db8::1]:443"}, "IP:port [2001:db8::1]:443"},
		{notes.Value{Kind: notes.Technology, Text: "ng\x1b[2Jinx:1\x07"}, "technology nginx 1"},
	} {
		if got := noteLabel(c.value); got != c.want {
			t.Errorf("the label of %+v is %q, want %q", c.value, got, c.want)
		}
	}
}
