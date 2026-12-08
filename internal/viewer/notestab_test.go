package viewer

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The tests of the Notes tab, which lists every note after the results' tabs.

// ntNotes is the Notes tab's name.
const ntNotes = "Notes"

// ntWWW is a note on www.example.com, and ntWWWLabel the sidebar's label for its value.
var ntWWW = nbEntry(nbHost(nmHost), "Owned by marketing.", nbChanged)

const ntWWWLabel = "hostname " + nmHost

// ntOther is an Other tab's file.
func ntOther() results.Section {
	return results.NewCSV("extra.csv", []string{"host", "url"}, []string{"extra.example.com", "https://extra.example.com"})
}

// ntTabNames are the names on the tab row, in order, without brackets or marks.
func ntTabNames(h *vt) []string {
	row := strings.NewReplacer("[", " ", "]", " ", "∅", " ").Replace(h.tabRow())
	var out []string
	for _, name := range append(slices.Clone(tabOrder), ntNotes) {
		if strings.Contains(row, name) {
			out = append(out, name)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return strings.Index(row, a) - strings.Index(row, b) })
	return out
}

// ntSelected is the name of the selected tab on the tab row, "" when none is in brackets.
func ntSelected(h *vt) string {
	_, rest, ok := strings.Cut(h.tabRow(), "[")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "]")
	return name
}

// ntClick clicks body line i.
func ntClick(h *vt, i int) {
	h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: 12, Y: screen.BodyTop + i})
}

// ntHeader is the sidebar's header: its first lines up to the note's text, each from just after
// the border and trimmed.
func ntHeader(h *vt) []string {
	var out []string
	for _, l := range nbRight(h) {
		out = append(out, strings.TrimSpace(from(l, 1)))
	}
	return out
}

// ntFromNotes checks that the sidebar is open on the note labelled label, with "from Notes" as
// its header's second line, and holds text.
func ntFromNotes(t *testing.T, h *vt, how, label, text string) {
	t.Helper()
	head := ntHeader(h)
	at := slices.IndexFunc(head, func(l string) bool { return strings.Contains(l, label) })
	if at < 0 {
		t.Errorf("%s opened no note on %s at the right of the body:\n%s", how, label, nbFrame(h))
		return
	}
	if at+1 >= len(head) || head[at+1] != "from Notes" {
		t.Errorf("%s: the sidebar's header's second line is not \"from Notes\":\n%s", how, nbSide(h))
	}
	screentest.MustHave(t, nbSide(h), text)
}

// The Notes tab is the last tab, after Other, while notes.md holds an entry; without one there is
// no Notes tab.
func TestNotesTab_IsTheLastTab(t *testing.T) {
	t.Parallel()
	h := open(t, nbWith(build(tabs{"Other": {ntOther()}}), ntWWW), atSize(nmWidth, nmHeight))
	want := append(slices.Clone(tabOrder), ntNotes)
	if got := ntTabNames(h); !slices.Equal(got, want) {
		t.Errorf("the tab row %q names the tabs %q, want %q", h.tabRow(), got, want)
	}
	h = open(t, nbWith(build(tabs{}), ntWWW), atSize(nmWidth, nmHeight))
	want = append(slices.DeleteFunc(slices.Clone(tabOrder), func(n string) bool { return n == "Other" }), ntNotes)
	if got := ntTabNames(h); !slices.Equal(got, want) {
		t.Errorf("without Other the tab row %q names the tabs %q, want %q", h.tabRow(), got, want)
	}
	for _, f := range []notes.File{{}, notes.Parse([]byte("# Notes\n\nWritten by nyx view.\n"))} {
		res := build(tabs{"Other": {ntOther()}})
		res.Notes = f
		h := open(t, res, atSize(nmWidth, nmHeight))
		if slices.Contains(ntTabNames(h), ntNotes) {
			t.Errorf("notes.md with no entry gives a Notes tab: %q", h.tabRow())
		}
	}
}

// enter and a left click on a note's row of the Notes tab open the sidebar on its note, whose
// header says it was opened from Notes, and + offers the note's value. The tab's rows have no note
// marker.
func TestNotesTab_EnterAndAClickOpenTheNote(t *testing.T) {
	t.Parallel()
	ip := nbEntry(notes.Value{Kind: notes.IP, Text: nlIP}, "Shared CDN edge.", nbChanged.Add(time.Hour))
	h := open(t, nbWith(nbHosts([]string{nmHost}), ntWWW, ip), atSize(nmWidth, nmHeight))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	for _, l := range h.body() {
		if strings.Contains(l, noteMark) {
			t.Errorf("a line of the Notes tab has the note marker: %q", l)
		}
	}

	nbSelect(t, h, nmHost)
	h.press("enter")
	ntFromNotes(t, h, "enter on the row of "+nmHost, ntWWWLabel, ntWWW.Text)
	h.press("esc")
	if !nbClosed(h, ntWWWLabel) {
		t.Fatalf("esc did not close the sidebar:\n%s", nbFrame(h))
	}

	row := h.find(nlIP)
	if row < 0 {
		t.Fatalf("the Notes tab doesn't list the note on %s:\n%s", nlIP, nlBodyText(h))
	}
	ntClick(h, row)
	ntFromNotes(t, h, "a click on the row of "+nlIP, "IP "+nlIP, ip.Text)
	h.press("esc")
	if !nbClosed(h, "IP "+nlIP) {
		t.Fatalf("esc did not close the sidebar:\n%s", nbFrame(h))
	}

	nbSelect(t, h, nmHost)
	h.press("+")
	if nbSideLine(h, ntWWWLabel) == "" {
		t.Errorf("+ on the Notes tab's row of %s did not open its note:\n%s", nmHost, nbFrame(h))
	}
}

// A save shows in the Notes tab at once, with no read: the first note brings the tab, and is found
// on the line it was written from.
func TestNotesTab_TheFirstSaveBringsTheTab(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := nbOpenWWW(t, d, nil, atSize(nmWidth, nmHeight))
	if slices.Contains(ntTabNames(h), ntNotes) {
		t.Errorf("there is a Notes tab before any note: %q", h.tabRow())
	}
	h.typeText("Owned by marketing.")
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, nbWWWLabel) {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	screentest.MustHave(t, nlBodyText(h), "status")
	row := h.find(nmHost)
	if row < 0 {
		t.Fatalf("the Notes tab doesn't list the note saved on %s:\n%s", nmHost, nlBodyText(h))
	}
	screentest.MustHave(t, h.body()[row], "hostname", "Owned by marketing.")
	screentest.MustNotHave(t, h.body()[row], "not found", "not checked")
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the save read the files again: %d reads in all, want 1", n)
	}
}

// After a save from the Notes tab the tab shows the note as saved, newest first, with the
// selection still on it; when the selected note is deleted, the selection moves to the nearest
// row. Neither save reads the files.
func TestNotesTab_TheSelectionStaysOnTheSavedNote(t *testing.T) {
	t.Parallel()
	a := nbEntry(nbHost("a.example.com"), "alpha note", nbChanged.Add(2*time.Hour))
	b := nbEntry(nbHost("b.example.com"), "bravo note", nbChanged.Add(time.Hour))
	c := nbEntry(nbHost("c.example.com"), "charlie note", nbChanged)
	d := nbDiskOf(a, b, c)
	h := open(t, nbWith(nbHosts([]string{nmHost}), a, b, c), atSize(nmWidth, nmHeight), nbSaving(d))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	order := func() []int {
		return []int{h.find("a.example.com"), h.find("b.example.com"), h.find("c.example.com")}
	}
	if o := order(); slices.Contains(o, -1) || o[0] > o[1] || o[1] > o[2] {
		t.Fatalf("the Notes tab doesn't list a, b and c, newest first:\n%s", nlBodyText(h))
	}

	nbSelect(t, h, "c.example.com")
	h.press("enter")
	nlReplace(h, c.Text, "charlie edited")
	nbDrive(h, h.press("ctrl+s"))
	if !nbClosed(h, "hostname c.example.com") {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, nlBodyText(h), "charlie edited")
	screentest.MustNotHave(t, nlBodyText(h), "charlie note")
	if o := order(); slices.Contains(o, -1) || o[2] > o[0] {
		t.Errorf("the note just saved is not listed first:\n%s", nlBodyText(h))
	}
	if _, l := h.selected(); !strings.Contains(l, "c.example.com") {
		t.Errorf("after the save the selection is %q, want the saved note's row:\n%s", l, nlBodyText(h))
	}
	// No line shows c, and a save from the Notes tab is from no line, so c is still not found.
	if row := h.find("c.example.com"); row >= 0 {
		screentest.MustHave(t, h.body()[row], results.StatusNotFound)
	}

	// b is now the last row; deleting it leaves the selection on the row above.
	nbSelect(t, h, "b.example.com")
	h.press("enter")
	nlReplace(h, b.Text, "")
	nbDrive(h, h.press("ctrl+s"))
	screentest.MustNotHave(t, nlBodyText(h), "b.example.com")
	if _, l := h.selected(); !strings.Contains(l, "a.example.com") {
		t.Errorf("after deleting the selected note the selection is %q, want the nearest row, a's:\n%s", l, nlBodyText(h))
	}
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the saves read the files again: %d reads in all, want 1", n)
	}
}

// Deleting the last note from the Notes tab takes the tab away, with no read, and shows the tab
// that was on its left.
func TestNotesTab_DeletingTheLastNoteTakesTheTabAway(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what string
		res  results.Results
		left string
	}{
		{"without Other", build(tabs{}), "Changes"},
		{"with Other", build(tabs{"Other": {ntOther()}}), "Other"},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			d := nbDiskOf(ntWWW)
			h := open(t, nbWith(c.res, ntWWW), atSize(nmWidth, nmHeight), nbSaving(d))
			if !nlHasTab(t, h, ntNotes) {
				return
			}
			nbSelect(t, h, nmHost)
			h.press("enter")
			nlReplace(h, ntWWW.Text, "")
			nbDrive(h, h.press("ctrl+s"))
			if r := d.last(t); strings.TrimSpace(r.Text) != "" {
				t.Fatalf("the save is of %q, want the note deleted", r.Text)
			}
			if slices.Contains(ntTabNames(h), ntNotes) {
				t.Errorf("the Notes tab is still there once its last note is deleted: %q", h.tabRow())
			}
			if got := ntSelected(h); got != c.left {
				t.Errorf("once the Notes tab has gone the tab in view is %q, want %q, on its left: %q", got, c.left, h.tabRow())
			}
			if n := len(h.readDirs()); n != 1 {
				t.Errorf("the save read the files again: %d reads in all, want 1", n)
			}
		})
	}
}

// ntRefused checks that, after how, no sidebar is open, and that the notice row says the line can
// be edited only in notes.md.
func ntRefused(t *testing.T, h *vt, how string) {
	t.Helper()
	if l1, _ := h.footer(); !strings.Contains(l1, "? Keys") || strings.Contains(nbSide(h), "from Notes") {
		t.Errorf("%s opened the sidebar:\n%s", how, nbFrame(h))
	}
	if n := strings.ToLower(h.notice()); !strings.Contains(n, "notes.md") || !strings.Contains(n, "edit") {
		t.Errorf("%s: the notice row is %q, want it to say the line can be edited only in notes.md", how, h.notice())
	}
}

// An entry of a kind this nyx doesn't know is listed as unknown, and can't be opened: enter, a
// click and + on it open no sidebar, so nothing can be saved over it, and enter and a click say
// that it can be edited only in notes.md. A note listed beside it opens.
func TestNotesTab_AnUnknownEntryIsNotOpened(t *testing.T) {
	t.Parallel()
	d := nbDiskOf(ntWWW)
	res := nbHosts([]string{nmHost})
	res.Notes = notes.File{
		Entries: []notes.Entry{ntWWW},
		Unknown: []notes.Unknown{{Heading: "widget thing-1", Changed: nbChanged.Add(time.Hour)}},
	}
	h := open(t, res, atSize(nmWidth, nmHeight), nbSaving(d))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	row := h.find("widget thing-1")
	if row < 0 {
		t.Fatalf("the Notes tab doesn't list the unknown entry:\n%s", nlBodyText(h))
	}
	screentest.MustHave(t, h.body()[row], "unknown")

	nbSelect(t, h, "widget thing-1")
	h.press("enter")
	ntRefused(t, h, "enter on the unknown entry")
	h.typeText("overwritten")
	nbDrive(h, h.press("ctrl+s"))

	ntClick(h, h.find("widget thing-1"))
	ntRefused(t, h, "a click on the unknown entry")
	h.typeText("overwritten")
	nbDrive(h, h.press("ctrl+s"))

	nbSelect(t, h, "widget thing-1")
	h.press("+")
	if l1, _ := h.footer(); !strings.Contains(l1, "? Keys") || strings.Contains(nbSide(h), "widget") {
		t.Errorf("+ on the unknown entry opened something to write a note in:\n%s", nbFrame(h))
	}
	h.typeText("overwritten")
	nbDrive(h, h.press("ctrl+s"))

	if reqs := d.requests(); len(reqs) != 0 {
		t.Errorf("the unknown entry's row started %d saves: %+v", len(reqs), reqs)
	}

	h.press("esc")
	nbSelect(t, h, nmHost)
	h.press("enter")
	ntFromNotes(t, h, "enter on the note beside the unknown entry", ntWWWLabel, ntWWW.Text)
}

// A problem reading notes.md is shown in the Notes tab with its line, before the notes that could
// be read; a line of it can't be opened, and says it can be edited only in notes.md. A notes.md
// that can't be read at all gives the tab, showing the error.
func TestNotesTab_ANotesProblemIsShownInTheTab(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte(strings.Join([]string{
		"# Notes",
		"",
		"## IP 999.1.1.1",
		"",
		"bad value",
		"",
		"## hostname " + nmHost,
		"",
		"Owned by marketing.",
		"",
	}, "\n")))
	if len(f.Problems) != 1 || len(f.Entries) != 1 {
		t.Fatalf("the fixture parses to %+v, want one problem and one note", f)
	}
	p := f.Problems[0]
	res := nbHosts([]string{nmHost})
	res.Notes, res.NotesProblem = f, p
	d := nbDiskOf(f.Entries...)
	h := open(t, res, atSize(nmWidth, nmHeight), nbSaving(d))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	at := h.find(p.Text)
	if at < 0 {
		t.Fatalf("the Notes tab doesn't show the problem %q:\n%s", p.Text, nlBodyText(h))
	}
	if l := h.body()[at]; !strings.Contains(l, "line 3") && !slices.Contains(strings.Fields(l), "3") {
		t.Errorf("the problem is shown as %q, without its line 3", l)
	}
	if note := h.find("Owned by marketing."); note < 0 || note < at {
		t.Errorf("the note that could be read isn't listed after the problem:\n%s", nlBodyText(h))
	}

	ntClick(h, at)
	ntRefused(t, h, "a click on the problem")
	h.press("home")
	for range 20 {
		if _, l := h.selected(); strings.Contains(l, p.Text) {
			h.press("enter")
			ntRefused(t, h, "enter on the problem")
			break
		}
		h.press("down")
	}
	if reqs := d.requests(); len(reqs) != 0 {
		t.Errorf("the problem's line started %d saves", len(reqs))
	}

	res = nbHosts([]string{nmHost})
	res.NotesProblem = errors.New("open notes.md: permission denied")
	h = open(t, res, atSize(nmWidth, nmHeight))
	if nlHasTab(t, h, ntNotes) {
		screentest.MustHave(t, nlBodyText(h), "permission denied")
	}
}

// The tab in view is kept by its name through a re-read: Notes stays in view when Other appears
// before it, and when Other goes while it is in view, the tab on its left is shown.
func TestNotesTab_AReReadKeepsTheTabInViewByName(t *testing.T) {
	t.Parallel()
	without := nbWith(build(tabs{}), ntWWW)
	with := nbWith(build(tabs{"Other": {ntOther()}}), ntWWW)

	h, src := rrOpen(t, without, atSize(nmWidth, 30))
	if !nlHasTab(t, h, ntNotes) {
		return
	}
	src.set(with, nil)
	rrReread(h)
	if !slices.Contains(ntTabNames(h), "Other") {
		t.Fatalf("the re-read brought no Other tab: %q", h.tabRow())
	}
	if got := ntSelected(h); got != ntNotes {
		t.Errorf("once Other appeared the tab in view is %q, want Notes still: %q", got, h.tabRow())
	}

	h, src = rrOpen(t, with, atSize(nmWidth, 30))
	h.toTab("Other")
	src.set(without, nil)
	rrReread(h)
	if got, names := ntSelected(h), ntTabNames(h); got != "Changes" || slices.Contains(names, "Other") {
		t.Errorf("once Other went while in view the tab in view is %q, want Changes, on its left: %q", got, h.tabRow())
	}
}

// In the smallest window the viewer draws in, every tab, Other and Notes included, is drawn
// whole on the tab row and is shown by a click on its name.
func TestNotesTab_EveryTabCanBeReachedAtTheSmallestWindow(t *testing.T) {
	t.Parallel()
	h := open(t, nbWith(build(tabs{"Other": {ntOther()}}), ntWWW), atSize(minWidth, minHeight))
	want := append(slices.Clone(tabOrder), ntNotes)
	if got := ntTabNames(h); !slices.Equal(got, want) || strings.Contains(h.tabRow(), "…") {
		t.Errorf("at %d×%d the tab row %q names %q, want every tab whole: %q", minWidth, minHeight, h.tabRow(), got, want)
	}
	for _, name := range slices.Backward(want) {
		col := colOf(h.tabRow(), name)
		if col < 0 {
			t.Errorf("no %s on the tab row %q", name, h.tabRow())
			continue
		}
		h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: col + 1, Y: 1})
		if got := ntSelected(h); got != name {
			t.Errorf("a click on %s at column %d shows %q: %q", name, col+1, got, h.tabRow())
		}
	}
}
