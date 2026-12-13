//go:build unix

package notes_test

import (
	"context"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// fifoDir is a folder whose notes.md is a named pipe, skipping the test when it can't be made.
func fifoDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := syscall.Mkfifo(notesPath(dir), 0o600); err != nil {
		t.Skipf("cannot make a named pipe: %v", err)
	}
	return dir
}

// returns runs call in the background and gives its error, failing the test when it doesn't
// return, as it wouldn't if it opened the pipe and waited for a writer.
func returns(t *testing.T, what string, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return with a named pipe for notes.md", what)
		return nil
	}
}

// An update or a save over a notes.md that is a named pipe is refused without opening it, so it
// doesn't wait for a writer, and the pipe is left as it was.
func TestUpdate_NamedPipe(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		call func(ctx context.Context, dir string) error
	}{
		{"Update", func(ctx context.Context, dir string) error {
			_, _, err := notes.Update(ctx, notes.UpdateRequest{Dir: dir, Value: hostA, Op: notes.Append, Text: "x", Now: now})
			return err
		}},
		{"Save", func(ctx context.Context, dir string) error {
			_, err := notes.Save(ctx, notes.Request{Dir: dir, Value: hostA, Text: "x", Now: now})
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := fifoDir(t)
			if err := returns(t, c.name, func() error { return c.call(t.Context(), dir) }); err == nil {
				t.Errorf("%s over a named pipe succeeded, want it refused", c.name)
			}
			fi, err := os.Lstat(notesPath(dir))
			if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
				t.Errorf("after a refused %s notes.md is %v, %v; want the named pipe left as it was", c.name, fi, err)
			}
			if got := listDir(t, dir); !slices.Equal(got, []string{"notes.md"}) {
				t.Errorf("a refused %s left %q, want only notes.md", c.name, got)
			}
		})
	}
}

// Reading a notes.md that is a named pipe gives the error that it isn't a regular file, without
// opening it.
func TestRead_NamedPipe(t *testing.T) {
	t.Parallel()
	dir := fifoDir(t)
	var f notes.File
	err := returns(t, "Read", func() error {
		var err error
		f, err = notes.Read(dir)
		return err
	})
	if err == nil || err.Error() != "cannot read notes.md: not a regular file" {
		t.Errorf("Read of a named pipe: %v, want cannot read notes.md: not a regular file", err)
	}
	if len(f.Entries) != 0 || len(f.Problems) != 0 {
		t.Errorf("Read of a named pipe gave %+v, want no notes", f)
	}
}
