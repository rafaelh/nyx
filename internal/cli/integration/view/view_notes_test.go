package view_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// notesFile is the name of the file in the engagement folder that holds the notes.
const notesFile = "notes.md"

// typed is text as key presses, one character to a press, as a person types it.
func typed(text string) []string {
	var keys []string
	for _, r := range text {
		keys = append(keys, string(r))
	}
	return keys
}

// waitForFile waits up to three seconds for path to exist, and reports whether it does.
func waitForFile(path string) bool {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
	}
	return false
}

// pointedLine is the index of the frame's selected line, or -1.
func pointedLine(frame []string) int {
	for i, l := range frame {
		if pointed(l) {
			return i
		}
	}
	return -1
}

// lineHolding is the first line of frame that holds text, or "" when none does.
func lineHolding(frame []string, text string) string {
	for _, l := range frame {
		if strings.Contains(l, text) {
			return l
		}
	}
	return ""
}

// noteUnderSelection fails unless the frame's selected line holds row, and a line below it holds
// the note's text: the note shown in the details of the row it was written on.
func noteUnderSelection(t *testing.T, when string, frame []string, row, text string) {
	t.Helper()
	p := pointedLine(frame)
	if p < 0 || !strings.Contains(frame[p], row) {
		t.Errorf("%s, the selected line is not the row of %s:\n%s", when, row, frameText(frame))
		return
	}
	for _, l := range frame[p+1:] {
		if strings.Contains(l, text) {
			return
		}
	}
	t.Errorf("%s, the details of the row of %s do not show the note %q:\n%s", when, row, text, frameText(frame))
}

// The help no longer says the viewer changes nothing, takes no lock or reads only CSV and text
// files; it says the one file it writes is the notes file, notes.md.
func TestView_HelpSaysItWritesOnlyTheNotesFile(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("view", "--help"); code != 0 {
		t.Fatalf("nyx view --help: exit %d, stderr %q", code, h.Stderr.String())
	}
	own := h.Stdout.String()
	flat := strings.Join(strings.Fields(own), " ")
	for _, old := range []string{"read-only viewer", "it changes nothing", "takes no lock", "only the .csv and .txt files"} {
		if strings.Contains(strings.ToLower(flat), old) {
			t.Errorf("nyx view --help still says %q", old)
		}
	}
	if !strings.Contains(flat, notesFile) {
		t.Errorf("nyx view --help does not name %s", notesFile)
	}
	// One sentence says that the notes file is the only file the viewer writes.
	writesOnly := regexp.MustCompile(`(?i)\bwrites?\b.*\b(only|nothing else|nothing but|nothing other than|no other)\b|\bonly\b.*\bwrites?\b`)
	said := false
	for s := range strings.SplitSeq(flat, ". ") {
		if strings.Contains(s, notesFile) && writesOnly.MatchString(s) {
			said = true
		}
	}
	if !said {
		t.Errorf("no sentence of nyx view --help says that %s is the only file it writes", notesFile)
	}
	if t.Failed() {
		t.Logf("nyx view --help:\n%s", own)
	}
}

// The help names the Notes tab: one sentence names tabs and notes, other than as notes.md.
func TestView_HelpNamesTheNotesTab(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("view", "--help"); code != 0 {
		t.Fatalf("nyx view --help: exit %d, stderr %q", code, h.Stderr.String())
	}
	flat := strings.Join(strings.Fields(h.Stdout.String()), " ")
	tab, notesWord := regexp.MustCompile(`(?i)\btabs?\b`), regexp.MustCompile(`(?i)\bnotes\b`)
	named := false
	for s := range strings.SplitSeq(flat, ". ") {
		if s = strings.ReplaceAll(s, notesFile, ""); tab.MatchString(s) && notesWord.MatchString(s) {
			named = true
		}
	}
	if !named {
		t.Errorf("no sentence of nyx view --help names the Notes tab:\n%s", h.Stdout.String())
	}
}

// nyx view's help is the text recorded in its golden file, in both colour environments.
func TestView_HelpMatchesItsGolden(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "help-view", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := clitest.New(t)
		tune(h)
		if code := h.Run("view", "--help"); code != 0 {
			t.Fatalf("nyx view --help: exit %d, stderr %q", code, h.Stderr.String())
		}
		return h, h.Stdout.String()
	})
}

// A note written in the viewer, with + on a row, its text typed and ctrl+s, is saved in notes.md
// in the engagement folder with its kind, value, time of change in nyx's time zone and text, with
// the results files' permissions. A re-run of nyx recon leaves the file as it is, and the note
// still shows in the row's details after r reads the rewritten files, and in a copy of the folder
// opened elsewhere once the original is gone.
func TestView_ANoteStaysThroughAReRunAndInACopy(t *testing.T) {
	t.Parallel()
	const text = "the web team owned it"
	src := clitest.NewSrc("src", clitest.Finds("k1", clitest.List(testkit.Obs("hostname", "h1.a.com"))))
	rh := clitest.New(t, src)
	if code := rh.Recon("a.com"); code != 0 {
		t.Fatalf("the first run: exit %d, stderr %q", code, rh.Stderr.String())
	}
	dir := rh.Engagement("a.com")
	notes := filepath.Join(dir, notesFile)

	// Write the note: scope.csv's heading, then its root group's heading, then the row of a.com,
	// which names one value, so + opens the note without a list to choose from.
	h := viewHarness(t)
	h.Loc = time.FixedZone("AEDT", 11*3600) // 09:00:00 UTC is 20:00:00 here
	v := newViewSession(h)
	keys := []string{clitest.KeyDown, clitest.KeyDown, "+"}
	keys = append(keys, typed(text)...)
	keys = append(keys, clitest.KeyCtrlS, "q")
	var startedOn []string
	code := v.run([]string{dir}, keys, map[int]func(){
		0: v.shows("a.com"),
		2: func() { v.settle(); startedOn = v.frame() },
		len(keys) - 1: func() {
			waitForFile(notes)
			v.settle()
		},
	})
	opened(t, h, code)
	if p := pointedLine(startedOn); p < 0 || !strings.Contains(startedOn[p], "a.com") {
		t.Fatalf("+ was not pressed on the row of a.com:\n%s", frameText(startedOn))
	}
	saved := clitest.ReadFileOrEmpty(t, notes)
	if saved == "<absent>" {
		t.Errorf("saving the note did not write %s in the engagement folder", notesFile)
	} else {
		for what, want := range map[string]*regexp.Regexp{
			"its kind and value":                      regexp.MustCompile(`(?m)^## hostname a\.com$`),
			"when it was changed, with its time zone": regexp.MustCompile(`(?m)^changed: 2026-11-01T20:00:00\+11:00$`),
			"its text": regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(text) + `$`),
		} {
			if !want.MatchString(saved) {
				t.Errorf("%s does not record %s (%s):\n%s", notesFile, what, want, saved)
			}
		}
		heading, changed, body := strings.Index(saved, "## hostname a.com"), strings.Index(saved, "changed: "), strings.Index(saved, text)
		if heading < 0 || changed < heading || body < changed {
			t.Errorf("%s does not hold the heading, then the time of change, then the text:\n%s", notesFile, saved)
		}
		notesInfo, err1 := os.Stat(notes)
		scopeInfo, err2 := os.Stat(filepath.Join(dir, "scope.csv"))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		if notesInfo.Mode().Perm() != scopeInfo.Mode().Perm() {
			t.Errorf("%s has mode %v, want %v, the mode of the results files", notesFile, notesInfo.Mode().Perm(), scopeInfo.Mode().Perm())
		}
	}

	// Re-run nyx recon a day later while the viewer is open, then r: the run rewrites scope.csv
	// with the new last_seen, and leaves notes.md alone.
	h = viewHarness(t)
	v = newViewSession(h)
	keys = []string{"r", clitest.KeyDown, clitest.KeyDown, clitest.KeyEnter, "q"}
	var afterRun string
	var reread, rerunDetail []string
	code = v.run([]string{dir}, keys, map[int]func(){
		0: func() {
			v.shows("a.com")()
			rh.Now = rh.Now.Add(24 * time.Hour)
			if code := rh.Recon("-e", "a.com"); code != 0 {
				t.Errorf("the re-run: exit %d, stderr %q", code, rh.Stderr.String())
			}
			afterRun = clitest.ReadFileOrEmpty(t, notes)
		},
		1:             func() { reread = v.waitShows("2026-11-02") },
		len(keys) - 1: func() { rerunDetail = v.waitShows(text) },
	})
	opened(t, h, code)
	if afterRun != saved {
		t.Errorf("the re-run changed %s:\nbefore %q\nafter  %q", notesFile, saved, afterRun)
	}
	if !strings.Contains(frameText(reread), "2026-11-02") {
		t.Errorf("r never showed scope.csv as the re-run rewrote it, with last_seen 2026-11-02:\n%s", frameText(reread))
	}
	noteUnderSelection(t, "after the re-run and r", rerunDetail, "a.com", text)

	// Copy the folder elsewhere, remove the original, and open the copy on another machine, in
	// another time zone.
	copied := filepath.Join(t.TempDir(), "copied-engagement")
	if err := os.CopyFS(copied, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	h = viewHarness(t)
	h.Loc = time.FixedZone("CET", 3600)
	v = newViewSession(h)
	keys = []string{clitest.KeyDown, clitest.KeyDown, clitest.KeyEnter, "q"}
	var copyDetail []string
	code = v.run([]string{copied}, keys, map[int]func(){
		0:             v.shows("a.com"),
		len(keys) - 1: func() { copyDetail = v.waitShows(text) },
	})
	opened(t, h, code)
	noteUnderSelection(t, "in a copy of the folder", copyDetail, "a.com", text)
}

// A note written by hand in notes.md, without nyx, shows on every row and TXT line in every
// results file that names its value, compared as the file map compares hostnames (ignoring case),
// and on no other: each such line is drawn differently from how it is drawn without the note, the
// others are drawn the same, and the details of each such line show the note's text.
func TestView_ANoteWrittenByHandShowsOnEveryLineThatNamesItsValue(t *testing.T) {
	t.Parallel()
	const text = "checked by hand on the edge proxy"
	dir := t.TempDir()
	clitest.WriteResults(t, dir, map[string]string{
		"scope.csv":      clitest.ScopeCSV("www.example.com", "other.example.com"),
		"subdomains.txt": "www.example.com\nother.example.com\n",
	})

	// Without notes.md: the Scope tab, then the Hosts tab, each with its file heading selected.
	h := viewHarness(t)
	v := newViewSession(h)
	var scopePlain, hostsPlain []string
	code := v.run([]string{dir}, []string{keyRight, "q"}, map[int]func(){
		0: func() { v.shows("other.example.com")(); scopePlain = v.frame() },
		1: func() { hostsPlain = v.waitShows("subdomains.txt", "other.example.com") },
	})
	opened(t, h, code)

	clitest.WriteResults(t, dir, map[string]string{notesFile: "# Notes\n\n" +
		"## hostname WWW.Example.com\n" +
		"changed: 2026-11-01T20:00:00+11:00\n\n" +
		text + "\n"})

	// With it: the same two frames, then the details of the www.example.com row on Scope (below
	// scope.csv's heading and its hostname group's heading) and of its line on Hosts.
	h = viewHarness(t)
	v = newViewSession(h)
	keys := []string{clitest.KeyDown, clitest.KeyDown, clitest.KeyEnter, keyRight, clitest.KeyDown, clitest.KeyEnter, "q"}
	var scopeNoted, scopeDetail, hostsNoted, hostsDetail []string
	code = v.run([]string{dir}, keys, map[int]func(){
		0: func() { v.shows("other.example.com")(); scopeNoted = v.frame() },
		3: func() { scopeDetail = v.waitShows(text) },
		4: func() { hostsNoted = v.waitShows("subdomains.txt", "other.example.com") },
		6: func() { hostsDetail = v.waitShows(text) },
	})
	opened(t, h, code)

	for _, c := range []struct {
		tab          string
		plain, noted []string
	}{{"Scope", scopePlain, scopeNoted}, {"Hosts", hostsPlain, hostsNoted}} {
		if lineHolding(c.plain, "www.example.com") == "" || lineHolding(c.noted, "www.example.com") == "" {
			t.Errorf("the %s tab does not show www.example.com:\nwithout the note\n%s\nwith it\n%s", c.tab, frameText(c.plain), frameText(c.noted))
			continue
		}
		if lineHolding(c.plain, "www.example.com") == lineHolding(c.noted, "www.example.com") {
			t.Errorf("on the %s tab, the line of www.example.com is drawn the same with the note as without it: %q", c.tab, lineHolding(c.noted, "www.example.com"))
		}
		if got, want := lineHolding(c.noted, "other.example.com"), lineHolding(c.plain, "other.example.com"); got != want {
			t.Errorf("on the %s tab, the line of other.example.com, which has no note, changed:\nwithout the note %q\nwith it          %q", c.tab, want, got)
		}
	}
	noteUnderSelection(t, "on the Scope tab", scopeDetail, "www.example.com", text)
	noteUnderSelection(t, "on the Hosts tab", hostsDetail, "www.example.com", text)
}
