package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The tests of notes shown beyond the lines that offer their value: on the URLs and ports of a
// noted host or address, under the findings a row's detail lists, and found by the filter.

// nlPick selects the value labelled label in the open + list and presses enter on it.
func nlPick(t *testing.T, h *vt, label string) {
	t.Helper()
	h.press("home")
	for range 50 {
		if _, l := h.selected(); strings.Contains(l, label) {
			h.press("enter")
			return
		}
		h.press("down")
	}
	t.Fatalf("the + list has no %q:\n%s", label, h.bodyText())
}

// nlFilter opens the filter field, types query and closes the field, keeping the filter.
func nlFilter(h *vt, query string) {
	h.t.Helper()
	h.press("/")
	h.typeText(query)
	h.press("enter")
}

// nlReplace replaces the text of the note open in the sidebar, which holds was, with text.
func nlReplace(h *vt, was, text string) {
	h.t.Helper()
	h.press("end")
	h.repeat("backspace", len([]rune(was)))
	h.typeText(text)
}

// nlHasTab shows the tab called name, reporting whether there is one, and failing the test but
// going on when there isn't.
func nlHasTab(t *testing.T, h *vt, name string) bool {
	t.Helper()
	for range len(tabOrder) + 2 {
		if strings.Contains(h.tabRow(), "["+name+"]") {
			return true
		}
		h.press("right")
	}
	t.Errorf("no tab %q in the tab row %q", name, h.tabRow())
	return false
}

// nlBodyText is the body without its trailing blank lines, for a failure message.
func nlBodyText(h *vt) string { return strings.TrimRight(h.bodyText(), " \n") }

// nlShows checks that the body holds every one of shown and none of hidden.
func nlShows(t *testing.T, h *vt, step string, shown, hidden []string) {
	t.Helper()
	body := h.bodyText()
	for _, s := range shown {
		if !strings.Contains(body, s) {
			t.Errorf("%s: %q is not shown:\n%s", step, s, nlBodyText(h))
		}
	}
	for _, s := range hidden {
		if strings.Contains(body, s) {
			t.Errorf("%s: %q is shown:\n%s", step, s, nlBodyText(h))
		}
	}
}

// The goal's address, a second address beside it, and the text of the note on the first.
const (
	nlIP      = "192.0.2.10"
	nlOtherIP = "192.0.2.20"
	nlIPText  = "Jump host for the payroll team."
	nlIPWord  = "payroll"
)

// nlGoal are the results of the goal: www.example.com resolves to nlIP and mail.example.com to
// nlOtherIP, each with open ports, URLs on the address or the name, and findings about them.
func nlGoal(t *testing.T) results.Results {
	t.Helper()
	return build(tabs{
		"Hosts": {nmResolutions(nmHost, nlIP, "mail.example.com", nlOtherIP)},
		"Services": {nbSchemaCSV(t, "open-ports.csv",
			map[string]string{"ip": nlIP, "port": "22", "banner": "SSH-2.0-OpenSSH_9.6"},
			map[string]string{"ip": nlIP, "port": "443", "banner": "HTTP/1.1 301 Moved"},
			map[string]string{"ip": nlOtherIP, "port": "25", "banner": "220 mail ESMTP"})},
		"Web": {nbSchemaCSV(t, "urls.csv",
			map[string]string{"url": "https://" + nlIP + "/login", "host": nlIP, "status": "200"},
			map[string]string{"url": "https://mail.example.com/owa", "host": "mail.example.com", "status": "200"})},
		"Findings": {
			nbSchemaCSV(t, "risk-web-posture.csv",
				map[string]string{"severity": "medium", "url": "https://" + nlIP, "type": "missing-hsts", "detail": "no HSTS header"},
				map[string]string{"severity": "medium", "url": "https://mail.example.com", "type": "missing-csp", "detail": "no CSP header"}),
			nbSchemaCSV(t, "risk-ports.csv",
				map[string]string{"severity": "high", "ip": nlIP, "port": "3389", "banner": "rdp-banner-one"},
				map[string]string{"severity": "low", "ip": nlIP, "port": "22", "banner": "ssh-banner-two"},
				map[string]string{"severity": "low", "ip": nlOtherIP, "port": "25", "banner": "smtp-banner-three"}),
		},
	})
}

// The goal: a note on an IP, started from a resolutions.csv row, shows on that IP's
// open-ports.csv rows, on its urls.csv rows, on a risk-web-posture row for a URL on that IP, on the
// risk-ports rows about it and in the Notes tab, all as soon as it is saved; and / with a word from
// its text finds every one of those rows and no other.
func TestNoteLinks_AnIPNoteShowsWhereverTheIPDoes(t *testing.T) {
	t.Parallel()
	d := nbDiskOf()
	h := open(t, nlGoal(t), atSize(nmWidth, nmHeight), nbSaving(d))
	h.toTab("Hosts")
	nbSelect(t, h, nlIP)
	h.press("+")
	nlPick(t, h, "IP "+nlIP)
	if nbSideLine(h, "IP "+nlIP) == "" {
		t.Fatalf("choosing IP %s did not open its note:\n%s", nlIP, nbFrame(h))
	}
	h.typeText(nlIPText)
	nbDrive(h, h.press("ctrl+s"))
	if r := d.last(t); r.Value != (notes.Value{Kind: notes.IP, Text: nlIP}) || r.Text != nlIPText {
		t.Fatalf("the save is %+v, want the note on IP %s", r, nlIP)
	}
	if !nbClosed(h, "IP "+nlIP) {
		t.Fatalf("the sidebar is still open after the save:\n%s", nbFrame(h))
	}

	plain := nlGoal(t)
	for _, c := range []struct {
		tab    string
		places []nmPlace
	}{
		{"Hosts", []nmPlace{
			{"the resolutions.csv row of " + nlIP, nmHas(nlIP), nmGroupedGutter, nmGroupedText, nlIP},
		}},
		{"Services", []nmPlace{
			{"the open-ports.csv group of " + nlIP, nmGroupOf(nlIP), nmHeadingGutter, nmHeadingText, ""},
			{"the open-ports.csv row of port 22", nmHas("SSH-2.0-OpenSSH_9.6"), nmGroupedGutter, nmGroupedText, ""},
			{"the open-ports.csv row of port 443", nmHas("HTTP/1.1 301 Moved"), nmGroupedGutter, nmGroupedText, ""},
		}},
		{"Web", []nmPlace{
			{"the urls.csv group of " + nlIP, nmGroupOf(nlIP), nmHeadingGutter, nmHeadingText, ""},
			{"the urls.csv row of a URL on " + nlIP, nmHas("https://" + nlIP + "/login"), nmGroupedGutter, nmGroupedText, ""},
		}},
		{"Findings", []nmPlace{
			{"the risk-web-posture.csv row of a URL on " + nlIP, nmHas("missing-hsts"), nmGroupedGutter, nmGroupedText, ""},
			{"the risk-ports.csv row of port 3389", nmHas("rdp-banner-one"), nmGroupedGutter, nmGroupedText, nlIP},
			{"the risk-ports.csv row of port 22", nmHas("ssh-banner-two"), nmGroupedGutter, nmGroupedText, nlIP},
		}},
	} {
		h.toTab(c.tab)
		nmCompare(t, c.tab, nmBody(t, plain, c.tab), h.body(), c.places)
	}

	if nlHasTab(t, h, "Notes") {
		if row := h.find(nlIP); row < 0 {
			t.Errorf("the Notes tab doesn't list the note on %s:\n%s", nlIP, nlBodyText(h))
		} else {
			screentest.MustHave(t, h.body()[row], "IP", nlIP, "Jump host")
			screentest.MustNotHave(t, h.body()[row], "not found", "not checked")
		}
	}
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the save read the files again: %d reads in all, want 1", n)
	}

	nlFilter(h, nlIPWord)
	for _, c := range []struct {
		tab           string
		shown, hidden []string
	}{
		{"Hosts", []string{nlIP}, []string{nlOtherIP, "mail.example.com"}},
		{"Services", []string{"SSH-2.0-OpenSSH_9.6", "HTTP/1.1 301 Moved"}, []string{nlOtherIP, "220 mail ESMTP"}},
		{"Web", []string{"https://" + nlIP + "/login"}, []string{"mail.example.com"}},
		{"Findings", []string{"missing-hsts", "rdp-banner-one", "ssh-banner-two"}, []string{"missing-csp", "smtp-banner-three"}},
		{"Notes", []string{nlIP}, nil},
	} {
		if nlHasTab(t, h, c.tab) {
			nlShows(t, h, c.tab+" filtered by "+nlIPWord, c.shown, c.hidden)
		}
	}
}

// nlPorts are an open-ports.csv row whose detail lists two findings of one category and asset,
// the end-of-life OpenSSH and OpenSSL on 192.0.2.10:22, and a ports finding about it, and a row of
// port 443 that lists none.
func nlPorts(t *testing.T) results.Results {
	t.Helper()
	return build(tabs{
		"Services": {nbSchemaCSV(t, "open-ports.csv",
			map[string]string{"ip": nlIP, "port": "22", "banner": "SSH-2.0-OpenSSH_7.4"},
			map[string]string{"ip": nlIP, "port": "443", "banner": "HTTP/1.1 301 Moved"})},
		"Findings": {
			nbSchemaCSV(t, "risk-eol-software.csv",
				map[string]string{"severity": "high", "target": nlIP + ":22", "type": "eol", "product": "OpenSSH", "version": "7.4"},
				map[string]string{"severity": "medium", "target": nlIP + ":22", "type": "eol-approaching", "product": "OpenSSL", "version": "1.1.1"}),
			nbSchemaCSV(t, "risk-ports.csv",
				map[string]string{"severity": "low", "ip": nlIP, "port": "22", "banner": "SSH-2.0-OpenSSH_7.4"}),
		},
	})
}

// The finding the tests note, its label, and its note's text.
const (
	nlEOL      = "eol-software " + nlIP + ":22"
	nlEOLLabel = "finding " + nlEOL
	nlEOLText  = "Patched in change 4411."
)

// A note on a finding shows in the detail of an open-ports.csv row that lists the finding: under
// the first of the two findings of its category and asset, in a box that names the finding, and
// nowhere else in the detail, not under the second and not in a notes part. The row is marked,
// and so is each listed finding of that category and asset. + on the listed finding offers that finding, and the
// row's own + offers the findings its detail lists, or opens the note on the one that has a note.
func TestNoteLinks_AFindingNoteShowsUnderTheFindingInARowsDetail(t *testing.T) {
	t.Parallel()
	noted := nmNoted(nlPorts(t), nmNote(notes.Finding, nlEOL, nlEOLText))
	nmCompare(t, "Services", nmBody(t, nlPorts(t), "Services"), nmBody(t, noted, "Services"), []nmPlace{
		{"the open-ports.csv row of port 22", nmHas("SSH-2.0-OpenSSH_7.4"), nmGroupedGutter, nmGroupedText, ""},
	})

	h := open(t, noted, atSize(nmWidth, nmHeight))
	row := openDetail(t, h, "Services", "SSH-2.0-OpenSSH_7.4", groupedDetailAt)
	lines := detail(h, row, groupedDetailAt)
	got := strings.Join(lines, "\n")
	screentest.MustHave(t, got, "high eol-software eol", "medium eol-software eol-approaching", "low ports")
	first := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "high eol-software eol") })
	second := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "medium eol-software eol-approaching") })
	note := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, nlEOLText) })
	switch n := strings.Count(got, nlEOLText); {
	case n != 1:
		t.Errorf("the detail shows the finding's note %d times, want once:\n%s", n, got)
	case first < 0 || second < 0 || note < first || note > second:
		t.Errorf("the note is not under the first eol-software finding, before the second:\n%s", got)
	case !slices.ContainsFunc(lines[first+1:note], func(l string) bool {
		return strings.Contains(l, "╭─ "+nlEOLLabel+" ─")
	}):
		t.Errorf("the note under the finding is not in a box that names the finding:\n%s", got)
	}
	if slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, notesName+":") }) {
		t.Errorf("the detail has a notes part as well as the note under the finding:\n%s", got)
	}

	// + on the listed finding offers it, on its head and on the note's line under it.
	for _, sub := range []string{"high eol-software eol", nlEOLText} {
		if !strings.Contains(h.bodyText(), sub) {
			continue // its absence is reported above
		}
		nbSelect(t, h, sub)
		h.press("+")
		if nbSideLine(h, nlEOLLabel) == "" {
			t.Errorf("+ on the detail line %q did not open a note on %s:\n%s", sub, nlEOLLabel, nbFrame(h))
		}
		h.press("esc")
		if !nbClosed(h, nlEOLLabel) {
			t.Fatalf("esc did not close the sidebar:\n%s", nbFrame(h))
		}
	}

	// The row's own + offers the findings its detail lists, with its own values, and once one has
	// a note, opens it.
	h = nbPicker(t, nlPorts(t), "Services", "SSH-2.0-OpenSSH_7.4", "IP "+nlIP, nmWidth, nmHeight)
	screentest.MustHave(t, h.bodyText(), "IP:port "+nlIP+":22", nlEOLLabel, "finding ports "+nlIP+":22")
	h = open(t, noted, atSize(nmWidth, nmHeight))
	h.toTab("Services")
	nbSelect(t, h, "SSH-2.0-OpenSSH_7.4")
	nbStart(t, h, nlEOLLabel)
	screentest.MustHave(t, nbSide(h), nlEOLText)
}

// nlURL is a URL on nlIP.
const nlURL = "https://" + nlIP + "/login"

// nlFiltered are results whose rows show the notes nlFilterNotes holds in three ways: a candidate
// that offers a noted hostname, a web-posture finding on a URL of that host, and an open port
// whose detail lists a noted finding; each beside a row that shows no note holding the word. A URL
// on the open port's address shows no note.
func nlFiltered(t *testing.T) results.Results {
	t.Helper()
	return build(tabs{
		"Scope": {candidates(nmHost, nmOther)},
		"Services": {nbSchemaCSV(t, "open-ports.csv",
			map[string]string{"ip": nlIP, "port": "22", "banner": "SSH-2.0-OpenSSH_7.4"},
			map[string]string{"ip": nlOtherIP, "port": "25", "banner": "220 mail ESMTP"})},
		"Web": {nbSchemaCSV(t, "urls.csv", map[string]string{"url": nlURL, "host": nlIP, "status": "200"})},
		"Findings": {
			nbSchemaCSV(t, "risk-web-posture.csv",
				map[string]string{"severity": "medium", "url": "https://" + nmHost, "type": "missing-hsts", "detail": "no HSTS header"},
				map[string]string{"severity": "medium", "url": "https://" + nmOther, "type": "missing-csp", "detail": "no CSP header"}),
			nbSchemaCSV(t, "risk-eol-software.csv",
				map[string]string{"severity": "high", "target": nlIP + ":22", "type": "eol", "product": "OpenSSH", "version": "7.4"}),
		},
	})
}

// The notes of the filter tests: two hold the word zebra, the third yak.
var (
	nlWWWNote   = nbEntry(nbHost(nmHost), "Owned by the zebra team.", nbChanged)
	nlEOLNote   = nbEntry(notes.Value{Kind: notes.Finding, Text: nlEOL}, "Second line follows.\nzebra patch window", nbChanged)
	nlOtherNote = nbEntry(nbHost(nmOther), "Owned by the yak team.", nbChanged)
)

func nlFilterNotes() []notes.Entry { return []notes.Entry{nlWWWNote, nlEOLNote, nlOtherNote} }

// The filter matches a row by the text of a note it shows alone: a note on its own value, on the
// host of its URL, and on a finding its detail lists. Other rows, and the notes that don't hold
// the text, are hidden; the Notes tab is filtered by the notes' text too.
func TestNoteLinks_TheFilterMatchesTheNotesARowShows(t *testing.T) {
	t.Parallel()
	h := open(t, nbWith(nlFiltered(t), nlFilterNotes()...), atSize(nmWidth, nmHeight))
	nlFilter(h, "Zebra")
	for _, c := range []struct {
		tab           string
		shown, hidden []string
	}{
		{"Scope", []string{nmHost}, []string{nmOther}},
		{"Services", []string{"SSH-2.0-OpenSSH_7.4"}, []string{nlOtherIP, "220 mail ESMTP"}},
		{"Web", nil, []string{nlURL}},
		{"Findings", []string{"https://" + nmHost, "missing-hsts", "OpenSSH"}, []string{nmOther, "missing-csp"}},
		{"Notes", []string{nmHost, nlEOL}, []string{nmOther, "yak"}},
	} {
		if nlHasTab(t, h, c.tab) {
			nlShows(t, h, c.tab+" filtered by zebra", c.shown, c.hidden)
		}
	}
}

// A save that changes a note's text changes which rows the filter in force matches, at once and
// with no read: a row that shows a new note holding the word is shown, and one whose note no
// longer holds it is hidden, in the Notes tab too.
func TestNoteLinks_ASaveChangesWhatTheFilterMatches(t *testing.T) {
	t.Parallel()
	d := nbDiskOf(nlFilterNotes()...)
	h := open(t, nbWith(nlFiltered(t), nlFilterNotes()...), atSize(nmWidth, nmHeight), nbSaving(d))
	nlFilter(h, "zebra")
	h.toTab("Web")
	nlShows(t, h, "Web filtered by zebra", nil, []string{nlURL})

	// A new note on the address, from the heading of the open port that the filter shows through
	// its finding, shows the URL on that address.
	h.toTab("Services")
	nbSelect(t, h, "▾ "+nlIP)
	nbStart(t, h, "IP "+nlIP)
	h.typeText("A zebra crossing.")
	nbDrive(h, h.press("ctrl+s"))
	if r := d.last(t); r.Text != "A zebra crossing." {
		t.Fatalf("the save is of %q, want the new note", r.Text)
	}
	h.toTab("Web")
	nlShows(t, h, "Web filtered by zebra once the address has a note that says zebra", []string{nlURL}, nil)

	// A note changed to no longer hold the word hides the rows that show it.
	h.toTab("Scope")
	nlShows(t, h, "Scope filtered by zebra", []string{nmHost}, []string{nmOther})
	nbSelect(t, h, nmHost)
	nbStart(t, h, "hostname "+nmHost)
	nlReplace(h, nlWWWNote.Text, "Owned by the yak team.")
	nbDrive(h, h.press("ctrl+s"))
	if r := d.last(t); r.Text != "Owned by the yak team." {
		t.Fatalf("the save is of %q, want the new text", r.Text)
	}
	nlShows(t, h, "Scope filtered by zebra once the note says yak", nil, []string{nmHost, nmOther})
	h.toTab("Findings")
	nlShows(t, h, "Findings filtered by zebra once the note says yak", []string{"OpenSSH"}, []string{"https://" + nmHost, "missing-hsts"})
	if nlHasTab(t, h, "Notes") {
		nlShows(t, h, "Notes filtered by zebra once the note says yak", []string{nlEOL, nlIP}, []string{nmHost, nmOther})
	}
	if n := len(h.readDirs()); n != 1 {
		t.Errorf("the saves read the files again: %d reads in all, want 1", n)
	}
}
