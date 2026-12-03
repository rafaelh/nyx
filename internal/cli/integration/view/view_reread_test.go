package view_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// frame is the screen nyx view shows now, as a terminal would, one string per line.
func (v *viewSession) frame() []string { return replay(v.screen.String(), v.h.Width, v.h.Height) }

// noticeRow is a frame's notice row, the line above the two footer lines.
func noticeRow(frame []string) string { return frame[len(frame)-3] }

// frameText is a frame as one text.
func frameText(frame []string) string { return strings.Join(frame, "\n") }

// waitFrame waits up to three seconds for cond to hold of the frame, then for the drawing to
// settle, and returns the frame then, whether or not cond held, for the test to check.
func (v *viewSession) waitFrame(cond func(frame []string) bool) []string {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond(v.frame()) {
			break
		}
	}
	v.settle()
	return v.frame()
}

// waitShows waits for the frame to show every one of texts, and returns it.
func (v *viewSession) waitShows(texts ...string) []string {
	return v.waitFrame(func(f []string) bool {
		s := frameText(f)
		for _, text := range texts {
			if !strings.Contains(s, text) {
				return false
			}
		}
		return true
	})
}

// addRow appends to the CSV at path a copy of its first data row with from replaced by to. It
// reports a problem with Errorf, as a script's hook runs it on the program's input goroutine.
func addRow(t *testing.T, path, from, to string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
		return
	}
	lines := strings.SplitAfter(string(data), "\n")
	if len(lines) < 2 || !strings.Contains(lines[1], from) {
		t.Errorf("%s has no data row holding %q", path, from)
		return
	}
	body := string(data) + strings.ReplaceAll(lines[1], from, to)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Error(err)
	}
}

// A file written into the directory is shown after r, and once it is removed, r removes its
// section; a file for the Other tab brings the tab, and takes it away again.
func TestView_RereadShowsFilesThatAppearAndGo(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := clitest.ResultsDir(t, "a.example.com")
	v := newViewSession(h)
	candidates := "type,value,source,current,first_seen,last_seen\nhostname,late-candidate.example.com,crt,true,2026-10-01,2026-10-31\n"
	var written, removed []string
	keys := []string{"r", "r", "q"}
	code := v.run([]string{dir}, keys, map[int]func(){
		0: func() {
			v.shows("a.example.com")()
			clitest.WriteResults(t, dir, map[string]string{"candidates.csv": candidates, "notes.txt": "a note written later\n"})
		},
		1: func() {
			written = v.waitShows("candidates.csv", "late-candidate.example.com", "Other")
			for _, name := range []string{"candidates.csv", "notes.txt"} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Error(err)
				}
			}
		},
		2: func() {
			removed = v.waitFrame(func(f []string) bool { return !strings.Contains(frameText(f), "candidates.csv") })
		},
	})
	opened(t, h, code)
	text := frameText(written)
	for _, want := range []string{"scope.csv", "a.example.com", "candidates.csv", "late-candidate.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("after the file was written and r pressed, the frame does not show %q:\n%s", want, text)
		}
	}
	if !strings.Contains(written[1], "Other") {
		t.Errorf("after notes.txt was written and r pressed, the tab row has no Other tab: %q", written[1])
	}
	text = frameText(removed)
	for _, want := range []string{"scope.csv", "a.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("after the file was removed and r pressed, the frame no longer shows %q:\n%s", want, text)
		}
	}
	for _, gone := range []string{"candidates.csv", "late-candidate.example.com"} {
		if strings.Contains(text, gone) {
			t.Errorf("after the file was removed and r pressed, the frame still shows %q:\n%s", gone, text)
		}
	}
	if strings.Contains(removed[1], "Other") {
		t.Errorf("after notes.txt was removed and r pressed, the tab row still has an Other tab: %q", removed[1])
	}
}

// A row added to a file is shown after r, and the file's heading counts it.
func TestView_RereadShowsARowAdded(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := clitest.ResultsDir(t, "a.example.com", "b.example.com", "c.example.com")
	v := newViewSession(h)
	var after []string
	code := v.run([]string{dir}, []string{"r", "q"}, map[int]func(){
		0: func() {
			v.shows("c.example.com")()
			addRow(t, filepath.Join(dir, "scope.csv"), "a.example.com", "late.example.com")
		},
		1: func() { after = v.waitShows("late.example.com") },
	})
	opened(t, h, code)
	text := frameText(after)
	for _, want := range []string{"a.example.com", "b.example.com", "c.example.com", "late.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("after a row was added and r pressed, the frame does not show %q:\n%s", want, text)
		}
	}
	if !regexp.MustCompile(`scope\.csv +4 rows`).MatchString(text) {
		t.Errorf("after a row was added and r pressed, scope.csv's heading does not read 4 rows:\n%s", text)
	}
}

// When r cannot read the directory, because it has gone or cannot be listed, what was last read
// stays, and the notice row names the problem until the next key.
func TestView_RereadThatCannotReadTheDirectoryKeepsTheLastRead(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		spoil  func(t *testing.T, dir string)
		reason string
	}{
		{"removed", func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		}, "no such file or directory"},
		{"unreadable", func(t *testing.T, dir string) {
			if err := os.Chmod(dir, 0); err != nil {
				t.Error(err)
			}
		}, "permission denied"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if c.name == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root reads a directory with mode 000")
			}
			h := viewHarness(t)
			h.Width = 240 // room for the directory's path and the reason after it
			dir := clitest.ResultsDir(t, "a.example.com", "b.example.com")
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			v := newViewSession(h)
			var failed, next []string
			keys := []string{"r", clitest.KeyDown, "q"}
			code := v.run([]string{dir}, keys, map[int]func(){
				0: func() {
					v.shows("b.example.com")()
					c.spoil(t, dir)
				},
				1: func() {
					failed = v.waitFrame(func(f []string) bool { return strings.Contains(noticeRow(f), "Could not read the results: ") })
				},
				2: func() {
					next = v.waitFrame(func(f []string) bool { return !strings.Contains(noticeRow(f), "Could not read") })
				},
			})
			opened(t, h, code)
			notice := noticeRow(failed)
			if !strings.HasPrefix(strings.TrimSpace(notice), "Could not read the results: ") || !strings.Contains(notice, c.reason) {
				t.Errorf("after r, the notice row is %q: want \"Could not read the results: \" and the reason, %s", notice, c.reason)
			}
			for name, f := range map[string][]string{"after r failed": failed, "after the next key": next} {
				text := frameText(f)
				for _, want := range []string{"scope.csv", "a.example.com", "b.example.com"} {
					if !strings.Contains(text, want) {
						t.Errorf("%s, the frame no longer shows %q from the last read:\n%s", name, want, text)
					}
				}
			}
			if strings.Contains(noticeRow(next), "Could not read") {
				t.Errorf("after the next key, the notice row still names the problem: %q", noticeRow(next))
			}
		})
	}
}

// A file made unparsable before r shows its problem in its section, and the other files still
// update.
func TestView_RereadShowsAFileMadeUnparsableAndUpdatesTheOthers(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := clitest.ResultsDir(t, "a.example.com")
	clitest.WriteResults(t, dir, map[string]string{
		"candidates.csv": "type,value,source,current,first_seen,last_seen\nhostname,cand-1.example.com,crt,true,2026-10-01,2026-10-31\n",
	})
	v := newViewSession(h)
	var after []string
	code := v.run([]string{dir}, []string{"r", "q"}, map[int]func(){
		0: func() {
			v.shows("cand-1.example.com")()
			clitest.WriteResults(t, dir, map[string]string{"candidates.csv": "type,value\nhostname,cand-1.example.com\nroot\n"})
			addRow(t, filepath.Join(dir, "scope.csv"), "a.example.com", "late.example.com")
		},
		1: func() { after = v.waitShows("cannot parse:", "late.example.com") },
	})
	opened(t, h, code)
	text := frameText(after)
	if want := "cannot parse: record on line 3: wrong number of fields"; !strings.Contains(text, want) {
		t.Errorf("after candidates.csv was made unparsable and r pressed, the frame does not show %q:\n%s", want, text)
	}
	if strings.Contains(text, "cand-1.example.com") {
		t.Errorf("after candidates.csv was made unparsable and r pressed, its old row is still drawn:\n%s", text)
	}
	for _, want := range []string{"candidates.csv", "scope.csv", "a.example.com", "late.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("after r, the frame does not show %q:\n%s", want, text)
		}
	}
}

// The notice row shows when the files were read, from nyx's clock in its time zone, at the
// right.
func TestView_NoticeRowShowsTheReadTime(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	h.Loc = time.FixedZone("AEDT", 11*3600) // 09:00:00 UTC is 20:00:00 here
	v := newViewSession(h)
	var shown []string
	code := v.run([]string{clitest.ResultsDir(t, "a.example.com")}, []string{"q"}, map[int]func(){
		0: func() {
			v.shows("a.example.com")()
			shown = v.waitFrame(func(f []string) bool { return strings.Contains(noticeRow(f), "read ") })
		},
	})
	opened(t, h, code)
	if notice := noticeRow(shown); !strings.HasSuffix(notice, "read 20:00:00") {
		t.Errorf("the notice row is %q: want it to end with read 20:00:00, the local time of the read", notice)
	}
}
