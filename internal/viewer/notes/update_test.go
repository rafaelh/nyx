package notes_test

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// newPreamble starts a notes.md that a save or an update creates.
const newPreamble = "# Notes\n\n`nyx view` writes this file. You can edit it by hand.\n\n"

// keptFile is a hand-written notes.md: a note on 203.0.113.7 (keptTarget) between other notes and
// entries of unknown kind, written with odd line endings and spacing.
const (
	keptBefore = "# Our notes\r\n" +
		"Hand-written preamble.\r\n" +
		"\r\n" +
		"## hostname b.example.com\n" +
		"changed: 2026-12-02T09:00:00+11:00\n" +
		"\n" +
		"b text   \n" +
		"  indented\n" +
		"\n" +
		"\n" +
		"## widget thing-1\n" +
		"changed: 2026-12-03T09:00:00+11:00\n" +
		"\n" +
		"Kept   as is.  \n" +
		"\n"
	keptTarget = "## IP 203.0.113.7\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"line one   \n" +
		"line two\n" +
		"\n"
	keptAfter = "## finding quantum www.example.com\n" +
		"\n" +
		"Future   category.\t\n" +
		"## hostname e.example.com\n" +
		"\n" +
		"e added by hand\n"
	keptFile = keptBefore + keptTarget + keptAfter

	// keptText is the target's text, and keptChanged its changed: time.
	keptText = "line one   \nline two"
)

var keptChanged = time.Date(2026, 12, 1, 9, 0, 0, 0, time.FixedZone("", 11*3600))

func ipValue(addr string) notes.Value { return notes.Value{Kind: notes.IP, Text: addr} }

// target is the value of the note in keptTarget.
var target = ipValue("203.0.113.7")

// update makes one update, failing the test on an error.
func update(t *testing.T, r notes.UpdateRequest) (notes.Entry, notes.Outcome) {
	t.Helper()
	ent, out, err := notes.Update(t.Context(), r)
	if err != nil {
		t.Fatalf("Update op %d of %s: %v", int(r.Op), label(r.Value), err)
	}
	return ent, out
}

// checkEntry checks the entry Update returned.
func checkEntry(t *testing.T, what string, got notes.Entry, val notes.Value, changed time.Time, text string) {
	t.Helper()
	if got.Value != val || got.Text != text || !got.Changed.Equal(changed) {
		t.Errorf("%s returned the entry %s changed %v text %q; want %s changed %v text %q",
			what, label(got.Value), got.Changed, got.Text, label(val), changed, text)
	}
}

// stamped is now as notes.md keeps it, to the second.
var stamped = now.Truncate(time.Second)

// fileState is notes.md's bytes and its file information, to check that nothing was written.
type fileState struct {
	data string
	info os.FileInfo
}

// unwritten sets notes.md's modification time in the past and returns its state.
func unwritten(t *testing.T, dir string) fileState {
	t.Helper()
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(notesPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	return fileState{readNotes(t, dir), info}
}

// checkUnwritten checks that notes.md is as it was in before: the same file, bytes and
// modification time, and that nothing else is in dir.
func checkUnwritten(t *testing.T, what, dir string, before fileState) {
	t.Helper()
	after, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before.info, after) || !after.ModTime().Equal(before.info.ModTime()) || readNotes(t, dir) != before.data {
		t.Errorf("%s rewrote notes.md:\n%q", what, readNotes(t, dir))
	}
	if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
		t.Errorf("%s left %q, want only notes.md", what, got)
	}
}

// Appending or replacing with no notes.md creates it with the preamble and the entry, and returns
// the new note with its time to the second in its zone.
func TestUpdate_CreatesInANewFile(t *testing.T) {
	t.Parallel()
	for _, op := range []notes.Op{notes.Append, notes.Replace} {
		dir := t.TempDir()
		what := fmt.Sprintf("op %d with no notes.md", int(op))
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: op, Text: "Login page.\nCheck it.", Now: now})
		if out != notes.Created {
			t.Errorf("%s gave outcome %d, want Created (%d)", what, int(out), int(notes.Created))
		}
		checkEntry(t, what, ent, target, stamped, "Login page.\nCheck it.")
		if _, off := ent.Changed.Zone(); off != 11*3600 {
			t.Errorf("%s returned a time with offset %d, want the zone it was given", what, off)
		}
		want := newPreamble + "## IP 203.0.113.7\n" + nowLine + "\n\nLogin page.\nCheck it.\n\n"
		if got := readNotes(t, dir); got != want {
			t.Errorf("%s wrote\n%q\nwant\n%q", what, got, want)
		}
		if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
			t.Errorf("%s left %q, want only notes.md", what, got)
		}
	}
}

// Appending to a note puts the new text after its text and a blank line, leaving its text as it
// was, and updates its changed: time.
func TestUpdate_Append(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, keptFile)
	ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: notes.Append, Text: "more\nand more", Now: now})
	if out != notes.Appended {
		t.Errorf("appending gave outcome %d, want Appended (%d)", int(out), int(notes.Appended))
	}
	checkEntry(t, "appending", ent, target, stamped, keptText+"\n\nmore\nand more")
	f := notes.Parse([]byte(readNotes(t, dir)))
	if got, ok := f.Lookup(target); !ok || got.Text != keptText+"\n\nmore\nand more" || !got.Changed.Equal(stamped) {
		t.Errorf("after appending, notes.md holds the note %q changed %v, %v; want the old text, a blank line and the new, changed %v",
			got.Text, got.Changed, ok, stamped)
	}
}

// Appending matches a value that differs in case and form, and keeps the value as written on disk.
func TestUpdate_AppendMatchesCase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, "# Notes\n\n## hostname WWW.Example.com\nchanged: 2026-12-01T09:00:00+11:00\n\nold\n")
	ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: host("www.EXAMPLE.com."), Op: notes.Append, Text: "new", Now: now})
	if out != notes.Appended {
		t.Errorf("appending gave outcome %d, want Appended (%d)", int(out), int(notes.Appended))
	}
	checkEntry(t, "appending", ent, host("WWW.Example.com"), stamped, "old\n\nnew")
	want := "# Notes\n\n## hostname WWW.Example.com\n" + nowLine + "\n\nold\n\nnew\n\n"
	if got := readNotes(t, dir); got != want {
		t.Errorf("appending by another case wrote\n%q\nwant the note on disk appended to, its heading kept:\n%q", got, want)
	}
}

// Appending to an entry with no text gives the new text alone, with no blank lines before it.
func TestUpdate_AppendToEmptyText(t *testing.T) {
	t.Parallel()
	for _, entry := range []string{
		"## hostname www.example.com\n",
		"## hostname www.example.com\nchanged: 2026-12-01T09:00:00+11:00\n\n\n",
	} {
		dir := t.TempDir()
		writeNotes(t, dir, "# Notes\n\n"+entry)
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: host("www.example.com"), Op: notes.Append, Text: "new", Now: now})
		what := fmt.Sprintf("appending to %q", entry)
		if out != notes.Appended {
			t.Errorf("%s gave outcome %d, want Appended (%d)", what, int(out), int(notes.Appended))
		}
		checkEntry(t, what, ent, host("www.example.com"), stamped, "new")
		want := "# Notes\n\n## hostname www.example.com\n" + nowLine + "\n\nnew\n\n"
		if got := readNotes(t, dir); got != want {
			t.Errorf("%s wrote\n%q\nwant\n%q", what, got, want)
		}
	}
}

// Replacing a note replaces its text and updates its time, and replacing it with the text it has
// writes nothing.
func TestUpdate_Replace(t *testing.T) {
	t.Parallel()
	t.Run("new text", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: notes.Replace, Text: "new", Now: now})
		if out != notes.Replaced {
			t.Errorf("replacing gave outcome %d, want Replaced (%d)", int(out), int(notes.Replaced))
		}
		checkEntry(t, "replacing", ent, target, stamped, "new")
		if got, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(target); !ok || got.Text != "new" || !got.Changed.Equal(stamped) {
			t.Errorf("after replacing, notes.md holds the note %q changed %v, %v; want new changed %v", got.Text, got.Changed, ok, stamped)
		}
	})

	t.Run("the same text", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		before := unwritten(t, dir)
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: notes.Replace, Text: keptText, Now: now})
		if out != notes.Unchanged {
			t.Errorf("replacing with the same text gave outcome %d, want Unchanged (%d)", int(out), int(notes.Unchanged))
		}
		checkEntry(t, "replacing with the same text", ent, target, keptChanged, keptText)
		checkUnwritten(t, "replacing with the same text", dir, before)
	})
}

// Deleting a note removes its entry, and deleting a value with no note writes nothing and says
// there was none.
func TestUpdate_Delete(t *testing.T) {
	t.Parallel()
	t.Run("a note", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: ipValue("::ffff:203.0.113.7"), Op: notes.Delete, Now: now})
		if out != notes.Deleted {
			t.Errorf("deleting gave outcome %d, want Deleted (%d)", int(out), int(notes.Deleted))
		}
		checkEntry(t, "deleting", ent, target, time.Time{}, "")
		if _, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(target); ok {
			t.Errorf("after deleting, notes.md still holds the note:\n%q", readNotes(t, dir))
		}
	})

	t.Run("no note", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		before := unwritten(t, dir)
		ent, out := update(t, notes.UpdateRequest{Dir: dir, Value: hostD, Op: notes.Delete, Now: now})
		if out != notes.Absent {
			t.Errorf("deleting a value with no note gave outcome %d, want Absent (%d)", int(out), int(notes.Absent))
		}
		checkEntry(t, "deleting a value with no note", ent, hostD, time.Time{}, "")
		checkUnwritten(t, "deleting a value with no note", dir, before)
	})

	t.Run("no notes.md", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		_, out := update(t, notes.UpdateRequest{Dir: dir, Value: hostD, Op: notes.Delete, Now: now})
		if out != notes.Absent {
			t.Errorf("deleting with no notes.md gave outcome %d, want Absent (%d)", int(out), int(notes.Absent))
		}
		if got := listDir(t, dir); len(got) != 0 {
			t.Errorf("deleting with no notes.md wrote %q", got)
		}
	})
}

// Every other note and every entry of unknown kind keeps its bytes, whatever is done to the note.
func TestUpdate_KeepsOtherEntries(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		op   notes.Op
		text string
		want string // the note's entry after the update
	}{
		{"append", notes.Append, "more", "## IP 203.0.113.7\n" + nowLine + "\n\nline one   \nline two\n\nmore\n\n"},
		{"replace", notes.Replace, "new", "## IP 203.0.113.7\n" + nowLine + "\n\nnew\n\n"},
		{"delete", notes.Delete, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeNotes(t, dir, keptFile)
			update(t, notes.UpdateRequest{Dir: dir, Value: target, Op: c.op, Text: c.text, Now: now})
			if got, want := readNotes(t, dir), keptBefore+c.want+keptAfter; got != want {
				t.Errorf("after %s, notes.md is\n%q\nwant only the note's entry changed:\n%q", c.name, got, want)
			}
		})
	}

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		update(t, notes.UpdateRequest{Dir: dir, Value: hostD, Op: notes.Append, Text: "d text", Now: now})
		got := readNotes(t, dir)
		if !strings.HasPrefix(got, keptFile) {
			t.Fatalf("creating a note changed the others:\n%q\nwant it to start\n%q", got, keptFile)
		}
		if ent, ok := notes.Parse([]byte(got)).Lookup(hostD); !ok || ent.Text != "d text" {
			t.Errorf("the created note reads %q, %v; want d text", ent.Text, ok)
		}
	})
}

// Text that is empty or only white space is refused for appending and replacing, and nothing is
// written.
func TestUpdate_EmptyTextRefused(t *testing.T) {
	t.Parallel()
	for _, op := range []notes.Op{notes.Append, notes.Replace} {
		for _, blank := range []string{"", "  \n\t\n "} {
			what := fmt.Sprintf("op %d with the text %q", int(op), blank)
			dir := t.TempDir()
			writeNotes(t, dir, keptFile)
			before := unwritten(t, dir)
			if _, _, err := notes.Update(t.Context(), notes.UpdateRequest{Dir: dir, Value: target, Op: op, Text: blank, Now: now}); err == nil {
				t.Errorf("%s succeeded, want it refused", what)
			}
			checkUnwritten(t, what, dir, before)

			empty := t.TempDir()
			if _, _, err := notes.Update(t.Context(), notes.UpdateRequest{Dir: empty, Value: target, Op: op, Text: blank, Now: now}); err == nil {
				t.Errorf("%s and no notes.md succeeded, want it refused", what)
			}
			if got := listDir(t, empty); len(got) != 0 {
				t.Errorf("%s and no notes.md wrote %q", what, got)
			}
		}
	}
}

// A notes.md with a problem is refused for every update, naming the problem's line, and is left
// as it was.
func TestUpdate_ProblemRefused(t *testing.T) {
	t.Parallel()
	bad := "# Notes\n\n## hostname www.example.com\n\nfine\n\n## IP 999.1.1.1\n\nbad\n"
	for _, op := range []notes.Op{notes.Append, notes.Replace, notes.Delete} {
		what := fmt.Sprintf("op %d over a file with a problem", int(op))
		dir := t.TempDir()
		writeNotes(t, dir, bad)
		before := unwritten(t, dir)
		_, _, err := notes.Update(t.Context(), notes.UpdateRequest{Dir: dir, Value: host("www.example.com"), Op: op, Text: "new", Now: now})
		p, ok := errors.AsType[notes.Problem](err)
		if !ok {
			t.Errorf("%s: %v, want the notes.Problem", what, err)
		} else if p.Line != 7 {
			t.Errorf("%s: the problem %v is on line %d, want 7", what, p, p.Line)
		}
		checkUnwritten(t, what, dir, before)
	}
}

// Eight updates appending to the same note at once each keep their text, the first creating the
// note and the rest appending to it.
func TestUpdate_ConcurrentAppends(t *testing.T) {
	t.Parallel()
	const writers = 8
	dir := t.TempDir()
	var all []string
	for round := range 3 {
		start := make(chan struct{})
		var wg sync.WaitGroup
		outs := make([]notes.Outcome, writers)
		errs := make([]error, writers)
		for i := range writers {
			wg.Go(func() {
				<-start
				_, outs[i], errs[i] = notes.Update(t.Context(), notes.UpdateRequest{
					Dir: dir, Value: target, Op: notes.Append, Text: fmt.Sprintf("round %d writer %d", round, i), Now: now,
				})
			})
			all = append(all, fmt.Sprintf("round %d writer %d", round, i))
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d: writer %d: %v", round, i, err)
			}
		}
		created, appended := 0, 0
		for _, o := range outs {
			if o == notes.Created {
				created++
			}
			if o == notes.Appended {
				appended++
			}
		}
		wantCreated := 0
		if round == 0 {
			wantCreated = 1
		}
		if created != wantCreated || created+appended != writers {
			t.Errorf("round %d: %d created and %d appended, want %d created and the rest appended", round, created, appended, wantCreated)
		}
		ent, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(target)
		if !ok {
			t.Fatalf("round %d: after %d appends at once there is no note:\n%s", round, writers, readNotes(t, dir))
		}
		got := strings.Split(ent.Text, "\n\n")
		for _, want := range all {
			if n := strings.Count("\n\n"+ent.Text+"\n\n", "\n\n"+want+"\n\n"); n != 1 {
				t.Errorf("round %d: the note holds %q %d times, want once", round, want, n)
			}
		}
		if len(got) != len(all) {
			t.Errorf("round %d: the note has %d parts, want %d: %q", round, len(got), len(all), got)
		}
	}
}

// An update whose rename fails leaves the old notes.md and no temporary file, and trying again
// gives the file and result an update that never failed gives.
func TestUpdate_FailedRename(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		val  notes.Value
		op   notes.Op
		text string
	}{
		{"append", target, notes.Append, "more"},
		{"create", hostD, notes.Append, "d text"},
		{"replace", target, notes.Replace, "new"},
		{"delete", target, notes.Delete, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := notes.UpdateRequest{Value: c.val, Op: c.op, Text: c.text, Now: now}

			failed := t.TempDir()
			writeNotes(t, failed, keptFile)
			bad := r
			bad.Dir = failed
			bad.Rename = func(string, string) error { return errors.New("rename failed") }
			if _, _, err := notes.Update(t.Context(), bad); err == nil {
				t.Fatal("an update whose rename failed succeeded")
			}
			if got := readNotes(t, failed); got != keptFile {
				t.Errorf("a failed update changed notes.md:\n%q", got)
			}
			if got := listDir(t, failed); !slices.Equal(got, []string{"notes.md"}) {
				t.Errorf("a failed update left %q, want only notes.md", got)
			}

			r.Dir = failed
			retryEnt, retryOut := update(t, r)
			clean := t.TempDir()
			writeNotes(t, clean, keptFile)
			r.Dir = clean
			ent, out := update(t, r)
			if retryOut != out {
				t.Errorf("the retry gave outcome %d, want %d as an update that never failed", int(retryOut), int(out))
			}
			checkEntry(t, "the retry", retryEnt, ent.Value, ent.Changed, ent.Text)
			if got, want := readNotes(t, failed), readNotes(t, clean); got != want {
				t.Errorf("after the retry notes.md is\n%q\nwant as after an update that never failed:\n%q", got, want)
			}
		})
	}
}

// An update asked not to create the note refuses, writing nothing, when there is none, and
// appends or replaces when there is one: here a URL that doesn't normalise.
func TestUpdate_MustExist(t *testing.T) {
	t.Parallel()
	url := notes.Value{Kind: notes.URL, Text: "www.example.com/login"}
	for _, op := range []notes.Op{notes.Append, notes.Replace} {
		what := fmt.Sprintf("op %d on a URL with no note", int(op))
		empty := t.TempDir()
		_, _, err := notes.Update(t.Context(), notes.UpdateRequest{Dir: empty, Value: url, Op: op, Text: "x", Now: now, MustExist: true})
		if !errors.Is(err, notes.ErrNoNote) {
			t.Errorf("%s and no notes.md: %v, want ErrNoNote", what, err)
		}
		if got := listDir(t, empty); len(got) != 0 {
			t.Errorf("%s and no notes.md wrote %q", what, got)
		}

		dir := t.TempDir()
		writeNotes(t, dir, keptFile)
		before := unwritten(t, dir)
		_, _, err = notes.Update(t.Context(), notes.UpdateRequest{Dir: dir, Value: url, Op: op, Text: "x", Now: now, MustExist: true})
		if !errors.Is(err, notes.ErrNoNote) {
			t.Errorf("%s: %v, want ErrNoNote", what, err)
		}
		checkUnwritten(t, what, dir, before)
	}

	existing := keptFile + "\n## URL www.example.com/login\nchanged: 2026-12-01T09:00:00+11:00\n\nold\n"
	for _, c := range []struct {
		op   notes.Op
		out  notes.Outcome
		text string
	}{
		{notes.Append, notes.Appended, "old\n\nx"},
		{notes.Replace, notes.Replaced, "x"},
	} {
		what := fmt.Sprintf("op %d on a URL with a note", int(c.op))
		dir := t.TempDir()
		writeNotes(t, dir, existing)
		ent, out, err := notes.Update(t.Context(), notes.UpdateRequest{Dir: dir, Value: url, Op: c.op, Text: "x", Now: now, MustExist: true})
		if err != nil {
			t.Errorf("%s: %v, want it accepted", what, err)
			continue
		}
		if out != c.out {
			t.Errorf("%s gave outcome %d, want %d", what, int(out), int(c.out))
		}
		checkEntry(t, what, ent, url, stamped, c.text)
		if got, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(url); !ok || got.Text != c.text {
			t.Errorf("after %s, notes.md holds the note %q, %v; want %q", what, got.Text, ok, c.text)
		}
	}
}
