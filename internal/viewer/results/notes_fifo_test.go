//go:build unix

package results

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A notes.md that is a named pipe is a problem and is not opened, so the read doesn't wait for a
// writer that never comes.
func TestRead_NotesFileThatIsANamedPipe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "subdomains.txt", "www.example.com\n")
	if err := syscall.Mkfifo(filepath.Join(dir, notes.FileName), 0o600); err != nil {
		t.Skipf("cannot make a named pipe: %v", err)
	}
	type read struct {
		r   Results
		err error
	}
	done := make(chan read, 1)
	go func() {
		r, err := Read(context.Background(), dir)
		done <- read{r, err}
	}()
	var r Results
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Read(%q): %v, want no error", dir, got.err)
		}
		r = got.r
	case <-time.After(10 * time.Second):
		t.Fatal("Read did not return with a named pipe for notes.md")
	}
	if r.NotesProblem == nil {
		t.Error("NotesProblem is nil, want why notes.md can't be read")
	}
	if _, ok := errors.AsType[notes.Problem](r.NotesProblem); ok {
		t.Errorf("NotesProblem = %v, a problem in the file's text; want that it isn't a regular file", r.NotesProblem)
	}
	if s := section(t, r, "subdomains.txt"); len(s.Rows) != 1 {
		t.Errorf("subdomains.txt = %+v, want one line beside the notes", s)
	}
}
