package notes_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/flock"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// now is the time a save stamps, with nanoseconds that notes.md doesn't keep.
var now = time.Date(2026, 12, 7, 10, 15, 0, 123456789, time.FixedZone("AEDT", 11*3600))

// nowLine is now as notes.md writes it.
const nowLine = "changed: 2026-12-07T10:15:00+11:00"

func host(name string) notes.Value { return notes.Value{Kind: notes.Hostname, Text: name} }

// save saves one note, failing the test on an error.
func save(t *testing.T, r notes.Request) notes.File {
	t.Helper()
	f, err := notes.Save(t.Context(), r)
	if err != nil {
		t.Fatalf("Save %s: %v", label(r.Value), err)
	}
	return f
}

func notesPath(dir string) string { return filepath.Join(dir, "notes.md") }

func writeNotes(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(notesPath(dir), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readNotes(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// snapshot is the entry for val in f as the sidebar would snapshot it.
func snapshot(f notes.File, val notes.Value) notes.Snapshot {
	ent, ok := f.Lookup(val)
	if !ok {
		return notes.Snapshot{}
	}
	return notes.Snapshot{Exists: true, Text: ent.Text, Changed: ent.Changed}
}

// listDir lists the names in dir.
func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// text is the text of the entry for val in f, and whether there is one.
func text(f notes.File, val notes.Value) (string, bool) {
	ent, ok := f.Lookup(val)
	return ent.Text, ok
}

// opened is notes.md when the sidebar opened. disk is notes.md at the save: b was edited by hand,
// c deleted and e added. a is the note being saved, between preDisk and postDisk.
const (
	opened = "# Notes\n" +
		"Written by nyx view; edit by hand if you like.\n" +
		"\n" +
		"## hostname b.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"b text\n" +
		"\n" +
		"## hostname a.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"a text\n" +
		"\n" +
		"## hostname c.example.com\n" +
		"\n" +
		"c text\n"

	preDisk = "# Notes\n" +
		"Written by nyx view; edit by hand if you like.\n" +
		"\n" +
		"## hostname b.example.com\n" +
		"changed: 2026-12-02T09:00:00+11:00\n" +
		"\n" +
		"b text edited   by hand\n" +
		"with  odd spacing   \n" +
		"\n" +
		"\n"
	aSpan = "## hostname a.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"a text\n" +
		"\n"
	postDisk = "## hostname e.example.com\n" +
		"\n" +
		"e added by hand\n"
	disk = preDisk + aSpan + postDisk
)

// The notes in opened and disk.
var hostA, hostB, hostC, hostD, hostE = host("a.example.com"), host("b.example.com"), host("c.example.com"), host("d.example.com"), host("e.example.com")

// atOpen is notes.md as read when the sidebar opened.
func atOpen() notes.File { return notes.Parse([]byte(opened)) }

// The first save creates notes.md with the results files' mode, writes nothing else, and returns
// the file holding the new note with its time and zone.
func TestSave_First(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := save(t, notes.Request{Dir: dir, Value: host("www.example.com"), Text: "Login page.\nCheck it.", Now: now})

	if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
		t.Errorf("the folder holds %q after the first save, want only notes.md", got)
	}
	fi, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if want := resultsMode(t); fi.Mode().Perm() != want {
		t.Errorf("notes.md mode = %v, want %v, the mode the results files get", fi.Mode().Perm(), want)
	}
	got := readNotes(t, dir)
	lines := strings.Split(got, "\n")
	if lines[0] != "# Notes" {
		t.Errorf("a new notes.md starts %q, want # Notes", lines[0])
	}
	for _, want := range []string{"## hostname www.example.com", nowLine, "Login page.", "Check it."} {
		if !slices.Contains(lines, want) {
			t.Errorf("notes.md has no line %q:\n%s", want, got)
		}
	}

	ent, ok := f.Lookup(host("www.example.com"))
	if !ok {
		t.Fatalf("the returned file has no entry for the saved note: %+v", f)
	}
	if ent.Text != "Login page.\nCheck it." || !ent.Changed.Equal(now.Truncate(time.Second)) {
		t.Errorf("the returned entry = %q changed %v, want the saved text changed %v", ent.Text, ent.Changed, now.Truncate(time.Second))
	}
	if _, off := ent.Changed.Zone(); off != 11*3600 {
		t.Errorf("the returned entry's time has offset %d, want the time zone it was saved in", off)
	}
	if len(f.Problems) != 0 {
		t.Errorf("the returned file has problems: %v", f.Problems)
	}
}

// A save changes only its own note: notes edited, added or deleted on disk since the sidebar
// opened stay byte for byte as on disk, and a deleted one isn't brought back.
func TestSave_OthersAsOnDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, disk)
	f := save(t, notes.Request{Dir: dir, Value: hostA, Text: "a new text", Snapshot: snapshot(atOpen(), hostA), Now: now})

	got := readNotes(t, dir)
	if !strings.HasPrefix(got, preDisk) || !strings.HasSuffix(got, postDisk) {
		t.Fatalf("the notes around the saved one changed:\n got %q\nwant %q + the new note + %q", got, preDisk, postDisk)
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(got, preDisk), postDisk)
	if !strings.Contains(middle, "## hostname a.example.com\n"+nowLine+"\n") || !strings.Contains(middle, "a new text") {
		t.Errorf("the saved note reads %q, want its heading, changed: line and new text", middle)
	}
	if strings.Contains(got, "c.example.com") {
		t.Error("the note deleted on disk was brought back")
	}
	for val, want := range map[notes.Value]string{hostA: "a new text", hostB: "b text edited   by hand\nwith  odd spacing", hostE: "e added by hand"} {
		if got, ok := text(f, val); !ok || got != want {
			t.Errorf("the returned file's note on %s = %q, %v; want %q", val.Text, got, ok, want)
		}
	}
	if _, ok := f.Lookup(hostC); ok {
		t.Error("the returned file holds the note deleted on disk")
	}
}

// A note that isn't in the file yet is added at its end, after every other byte.
func TestSave_Appends(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, disk)
	f := save(t, notes.Request{Dir: dir, Value: hostD, Text: "d text", Now: now})

	got := readNotes(t, dir)
	if !strings.HasPrefix(got, disk) {
		t.Fatalf("appending a note changed the others:\n got %q\nwant it to start %q", got, disk)
	}
	if !strings.Contains(strings.TrimPrefix(got, disk), "## hostname d.example.com\n") {
		t.Errorf("the new note isn't at the end: %q", got)
	}
	if got, ok := text(f, hostD); !ok || got != "d text" {
		t.Errorf("the returned file's new note = %q, %v; want d text", got, ok)
	}
}

// A value whose text isn't valid UTF-8 is refused, as its heading would make notes.md a problem
// that refuses every later save.
func TestSave_InvalidUTF8Value(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	v := notes.Value{Kind: notes.Technology, Text: "nginx\xff"}
	if _, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: v, Text: "x", Now: now}); err == nil {
		t.Fatal("Save of a value that isn't valid UTF-8 succeeded")
	}
	if _, err := os.Stat(notesPath(dir)); !os.IsNotExist(err) {
		t.Errorf("notes.md written: %v", err)
	}
}

// Saving empty or whitespace-only text deletes the note's lines and nothing else.
func TestSave_BlankDeletes(t *testing.T) {
	t.Parallel()
	for _, blank := range []string{"", "  \n\t\n "} {
		t.Run(fmt.Sprintf("%q", blank), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeNotes(t, dir, disk)
			f := save(t, notes.Request{Dir: dir, Value: hostA, Text: blank, Snapshot: snapshot(atOpen(), hostA), Now: now})

			if got := readNotes(t, dir); got != preDisk+postDisk {
				t.Errorf("saving %q left\n%q\nwant the note's lines gone and nothing else changed:\n%q", blank, got, preDisk+postDisk)
			}
			if _, ok := f.Lookup(hostA); ok {
				t.Errorf("the returned file still holds the deleted note")
			}
			if _, ok := f.Lookup(hostB); !ok {
				t.Errorf("the returned file lost another note: %+v", f)
			}
		})
	}
}

// A save of a note created, edited or deleted on disk since the sidebar opened writes nothing and
// returns the entry on disk, and saving again with overwrite replaces it.
func TestSave_Conflict(t *testing.T) {
	t.Parallel()
	for _, cc := range []struct {
		name string
		val  notes.Value
		disk notes.Snapshot
	}{
		{"created on disk", hostE, notes.Snapshot{Exists: true, Text: "e added by hand"}},
		{"edited on disk", hostB, notes.Snapshot{Exists: true, Text: "b text edited   by hand\nwith  odd spacing",
			Changed: time.Date(2026, 12, 2, 9, 0, 0, 0, time.FixedZone("", 11*3600))}},
		{"deleted on disk", hostC, notes.Snapshot{}},
	} {
		t.Run("a conflict when "+cc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeNotes(t, dir, disk)
			r := notes.Request{Dir: dir, Value: cc.val, Text: "mine", Snapshot: snapshot(atOpen(), cc.val), Now: now}
			_, err := notes.Save(t.Context(), r)
			var conflict *notes.ConflictError
			if !errors.As(err, &conflict) {
				t.Fatalf("Save over a note %s: %v, want a conflict", cc.name, err)
			}
			if conflict.Disk.Exists != cc.disk.Exists || conflict.Disk.Text != cc.disk.Text || !conflict.Disk.Changed.Equal(cc.disk.Changed) {
				t.Errorf("the conflict's disk entry = %+v, want %+v", conflict.Disk, cc.disk)
			}
			if got := readNotes(t, dir); got != disk {
				t.Errorf("a conflicting save changed notes.md:\n%q", got)
			}

			r.Overwrite = true
			f := save(t, r)
			if got, ok := text(f, cc.val); !ok || got != "mine" {
				t.Errorf("overwriting gave the note %q, %v; want mine", got, ok)
			}
			if got, ok := text(notes.Parse([]byte(readNotes(t, dir))), cc.val); !ok || got != "mine" {
				t.Errorf("after overwriting, notes.md holds %q, %v for the note; want mine", got, ok)
			}
		})
	}
}

// Saving text unchanged since the sidebar opened writes nothing, and nor does saving no text for
// a note that doesn't exist.
func TestSave_Unchanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, disk)
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(notesPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	f := save(t, notes.Request{Dir: dir, Value: hostA, Text: "a text", Snapshot: snapshot(atOpen(), hostA), Now: now})
	after, err := os.Stat(notesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !after.ModTime().Equal(old) || readNotes(t, dir) != disk {
		t.Error("saving unchanged text rewrote notes.md")
	}
	if got, ok := text(f, hostA); !ok || got != "a text" {
		t.Errorf("the returned file's note = %q, %v; want the note as on disk", got, ok)
	}

	empty := t.TempDir()
	save(t, notes.Request{Dir: empty, Value: hostA, Text: "", Now: now})
	if got := listDir(t, empty); len(got) != 0 {
		t.Errorf("saving no text for a note that doesn't exist wrote %q", got)
	}
}

// The file a save returns is the snapshot for the next save of the same note, which then raises
// no conflict.
func TestSave_AgainFromTheReturnedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := save(t, notes.Request{Dir: dir, Value: hostA, Text: "first", Now: now})
	later := now.Add(time.Hour)
	f, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: hostA, Text: "second", Snapshot: snapshot(f, hostA), Now: later})
	if err != nil {
		t.Fatalf("a second save from the returned file: %v, want no conflict", err)
	}
	if got, ok := text(f, hostA); !ok || got != "second" {
		t.Errorf("the second save gave %q, %v; want second", got, ok)
	}
	if !strings.Contains(readNotes(t, dir), "changed: 2026-12-07T11:15:00+11:00\n") {
		t.Errorf("the second save didn't stamp its time:\n%s", readNotes(t, dir))
	}
}

// resultsMode is the mode a results file gets: 0o666 less the umask.
func resultsMode(t *testing.T) os.FileMode {
	t.Helper()
	p := filepath.Join(t.TempDir(), "reference")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Two saves of different notes at the same moment both keep their note.
func TestSave_Concurrent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeNotes(t, dir, disk)
	for round := range 5 {
		x, y := host("x"+strings.Repeat("x", round)+".example.com"), host("y"+strings.Repeat("y", round)+".example.com")
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, val := range []notes.Value{x, y} {
			wg.Go(func() {
				<-start
				_, errs[i] = notes.Save(t.Context(), notes.Request{Dir: dir, Value: val, Text: "by " + val.Text, Now: now})
			})
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d: save %d: %v", round, i, err)
			}
		}
		f := notes.Parse([]byte(readNotes(t, dir)))
		for _, val := range []notes.Value{x, y} {
			if got, ok := text(f, val); !ok || got != "by "+val.Text {
				t.Fatalf("round %d: after two saves at once the note on %s is %q, %v; want both notes kept", round, val.Text, got, ok)
			}
		}
	}
}

// A save waits while another holds the folder's lock, writes nothing if its context ends first,
// and goes ahead once the lock is released.
func TestSave_WaitsForTheLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	held, err := flock.WaitDir(ctx, dir, time.Millisecond)
	if err != nil || held == nil {
		t.Fatalf("WaitDir: %v, %v", held, err)
	}

	short, cancelShort := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelShort()
	if _, err := notes.Save(short, notes.Request{Dir: dir, Value: host("www.example.com"), Text: "x", Now: now}); err == nil {
		t.Error("a save whose context ended while the lock was held succeeded")
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Errorf("a save that didn't get the lock wrote %q", got)
	}

	done := make(chan error, 1)
	go func() {
		_, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: host("www.example.com"), Text: "x", Now: now})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	if got := listDir(t, dir); len(got) != 0 {
		t.Errorf("a save wrote %q while another held the lock", got)
	}
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the save after the lock was released: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the save didn't finish after the lock was released")
	}
	if _, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(host("www.example.com")); !ok {
		t.Error("the save after the lock was released didn't write its note")
	}
}

// An interrupted save leaves the old file and no temporary file, and a temporary file a crash
// left is removed by the next save.
func TestSave_Interrupted(t *testing.T) {
	t.Parallel()
	t.Run("failed rename", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, disk)
		failed := errors.New("rename failed")
		_, err := notes.Save(t.Context(), notes.Request{
			Dir: dir, Value: host("d.example.com"), Text: "d text", Now: now,
			Rename: func(string, string) error { return failed },
		})
		if err == nil {
			t.Fatal("a save whose rename failed succeeded")
		}
		if got := readNotes(t, dir); got != disk {
			t.Errorf("a failed save changed notes.md:\n%q", got)
		}
		if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
			t.Errorf("a failed save left %q, want only notes.md", got)
		}
	})

	t.Run("stale temporary file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeNotes(t, dir, disk)
		if err := os.WriteFile(filepath.Join(dir, ".notes.md.x.tmp"), []byte("half a fi"), 0o644); err != nil {
			t.Fatal(err)
		}
		save(t, notes.Request{Dir: dir, Value: host("d.example.com"), Text: "d text", Now: now})
		if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
			t.Errorf("after a save the folder holds %q, want only notes.md", got)
		}
	})
}

// A file with a problem, a file that can't be opened and a folder that can't be written each make
// a save fail, and the file is left as it was.
func TestSave_Refused(t *testing.T) {
	t.Parallel()
	t.Run("a problem in the file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		bad := "# Notes\n\n## hostname www.example.com\n\nfine\n\n## IP 999.1.1.1\n\nbad\n"
		writeNotes(t, dir, bad)
		_, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: host("www.example.com"), Text: "new",
			Snapshot: notes.Snapshot{Exists: true, Text: "fine"}, Now: now})
		var p notes.Problem
		if !errors.As(err, &p) {
			t.Fatalf("Save over a file with a problem: %v, want the problem", err)
		}
		if p.Line != 7 {
			t.Errorf("the problem is on line %d, want 7", p.Line)
		}
		if got := readNotes(t, dir); got != bad {
			t.Errorf("a refused save changed notes.md:\n%q", got)
		}
	})

	t.Run("a file that can't be opened", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		dir := t.TempDir()
		writeNotes(t, dir, disk)
		if err := os.Chmod(notesPath(dir), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(notesPath(dir), 0o644) })
		_, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: host("d.example.com"), Text: "d text", Now: now})
		if err == nil {
			t.Error("a save over a notes.md that can't be opened succeeded")
		}
		if err := os.Chmod(notesPath(dir), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := readNotes(t, dir); got != disk {
			t.Errorf("a refused save replaced notes.md:\n%q", got)
		}
	})

	t.Run("a read-only folder", func(t *testing.T) {
		t.Parallel()
		skipAsRoot(t)
		dir := t.TempDir()
		writeNotes(t, dir, disk)
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		_, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: host("d.example.com"), Text: "d text", Now: now})
		if err == nil {
			t.Error("a save in a read-only folder succeeded")
		}
		if got := readNotes(t, dir); got != disk {
			t.Errorf("a failed save changed notes.md:\n%q", got)
		}
	})
}

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
}

// A save works while a run holds the engagement, and a run's rendering works while a save holds
// the folder, leaving notes.md alone.
func TestSave_AlongsideARun(t *testing.T) {
	t.Parallel()
	t.Run("a save while a run holds the engagement", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		marker := filepath.Join(dir, ".nyx")
		if err := os.Mkdir(marker, 0o755); err != nil {
			t.Fatal(err)
		}
		lock, err := flock.Try(filepath.Join(marker, "lock"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Release() }()
		running, err := flock.TryRun(filepath.Join(marker, "running"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = running.Release() }()

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if _, err := notes.Save(ctx, notes.Request{Dir: dir, Value: host("www.example.com"), Text: "x", Now: now}); err != nil {
			t.Fatalf("a save while a run holds the engagement: %v", err)
		}
		if _, ok := notes.Parse([]byte(readNotes(t, dir))).Lookup(host("www.example.com")); !ok {
			t.Error("the save while a run held the engagement didn't write its note")
		}
	})

	t.Run("a run's rendering while a save holds the folder", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		save(t, notes.Request{Dir: dir, Value: host("www.example.com"), Text: "x", Now: now})
		before := readNotes(t, dir)
		if err := os.MkdirAll(filepath.Join(dir, ".nyx", "tmp"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".nyx", "tmp", "subdomains.txt.stale"), nil, 0o644); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		held, err := flock.WaitDir(ctx, dir, time.Millisecond)
		if err != nil || held == nil {
			t.Fatalf("WaitDir: %v, %v", held, err)
		}
		defer func() { _ = held.Release() }()

		if err := output.Sweep(dir); err != nil {
			t.Errorf("Sweep while a save holds the folder: %v", err)
		}
		files := []output.File{{Name: "subdomains.txt", Format: output.TXT, Rows: func(output.Snapshot) []output.Row {
			return []output.Row{{Cells: []string{"www.example.com"}, Current: true}}
		}}}
		if err := output.NewWriter(dir, false).Render(files, output.Snapshot{}); err != nil {
			t.Errorf("Render while a save holds the folder: %v", err)
		}
		if got := readNotes(t, dir); got != before {
			t.Errorf("a run's rendering changed notes.md:\n%q", got)
		}
	})
}

// Saving a note that is already in the file keeps its value as written on disk, writing only its
// kind word in the usual form.
func TestSave_KeepsTheValueOnDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const before = "# Notes\n\n## HOSTNAME WWW.Example.com\nchanged: 2026-12-01T09:00:00+11:00\n\nold\n"
	writeNotes(t, dir, before)
	val := host("www.example.com")
	f := save(t, notes.Request{Dir: dir, Value: val, Text: "new", Snapshot: snapshot(notes.Parse([]byte(before)), val), Now: now})
	if got, want := readNotes(t, dir), "# Notes\n\n## hostname WWW.Example.com\n"+nowLine+"\n\nnew\n\n"; got != want {
		t.Errorf("saving the note on %s wrote\n%q\nwant its value as on disk:\n%q", val.Text, got, want)
	}
	if ent, ok := f.Lookup(val); !ok || ent.Value != host("WWW.Example.com") || ent.Text != "new" {
		t.Errorf("the returned file's note = %s %q, %v; want the value as on disk with the new text", label(ent.Value), ent.Text, ok)
	}
}
