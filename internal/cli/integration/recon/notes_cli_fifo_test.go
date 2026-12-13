//go:build unix

package recon_test

import (
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notes list on a notes.md that is a named pipe exits 1 without opening it, so it never waits for
// a writer.
func TestNotesCLI_ListNotesFileThatIsANamedPipe(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	if err := syscall.Mkfifo(notesCPath(h), 0o600); err != nil {
		t.Skipf("cannot make a named pipe: %v", err)
	}
	for _, jsonMode := range clitest.Modes {
		done := make(chan int, 1)
		go func() { done <- notesCRun(h, jsonMode, "list", "-e", notesCEng) }()
		var code int
		select {
		case code = <-done:
		case <-time.After(5 * time.Second):
			// Open the pipe for writing, so that a read waiting for a writer ends.
			if w, err := os.OpenFile(notesCPath(h), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				w.Close()
			}
			<-done
			t.Fatal("notes list still waited on the named pipe after 5s")
		}
		f := h.Failed(code, 1, jsonMode)
		if f.Code != "UNEXPECTED_ERROR" {
			t.Errorf("json=%v: code %s, want UNEXPECTED_ERROR", jsonMode, f.Code)
		}
	}
}
