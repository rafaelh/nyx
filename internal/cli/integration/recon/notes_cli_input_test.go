package recon_test

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notesCMiB is the most text a write reads from stdin (D7).
const notesCMiB = 1 << 20

// notesCReadSpy is a stdin that fails the test when it is read.
type notesCReadSpy struct{ t *testing.T }

func (r notesCReadSpy) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// notesCFailed checks a failed call's exit, empty stdout and one error, and that the output
// directory is as it was before.
func notesCFailed(t *testing.T, h *clitest.Harness, before map[string]string, code, want int, jsonMode bool) clitest.Failure {
	t.Helper()
	f := h.Failed(code, want, jsonMode)
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("the failed call changed the output directory: %v -> %v",
			slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
	return f
}

// notesCSays fails unless the error's message or hint holds each of want.
func notesCSays(t *testing.T, what string, f clitest.Failure, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(f.Message+"\n"+f.Hint, w) {
			t.Errorf("%s: error %+v does not say %q", what, f, w)
		}
	}
}

// add and replace read the text from stdin when no text argument is given; the note is the text
// without the line break that ends it.
func TestNotesCLI_TextFromStdin(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	for _, c := range []struct{ verb, stdin, text, action string }{
		{"add", "from stdin\nsecond line\n", "from stdin\nsecond line", "created"},
		{"replace", "replaced from stdin\r\n", "replaced from stdin", "replaced"},
	} {
		h.Stdin = strings.NewReader(c.stdin)
		notesCOK(t, h, notesCRun(h, true, c.verb, "-e", notesCEng, "IP", notesCIP), c.verb+" from stdin")
		w := notesCWrite(t, h)
		if w.Action != c.action {
			t.Errorf("%s from stdin: action = %q, want %q", c.verb, w.Action, c.action)
		}
		notesCWantNote(t, c.verb+" from stdin", w.Note, "IP", notesCIP, c.text, h.Now)
	}
	// A text argument is used, and stdin is not read.
	h.Stdin = notesCReadSpy{t}
	notesCOK(t, h, notesCRun(h, true, "replace", "-e", notesCEng, "IP", notesCIP, "from the argument"), "replace with an argument")
	notesCWantNote(t, "replace with an argument", notesCWrite(t, h).Note, "IP", notesCIP, "from the argument", h.Now)
}

// A stdin that is a terminal is refused rather than waited on.
func TestNotesCLI_TerminalStdinRefused(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	h.StdinTTY = true
	h.Stdin = notesCReadSpy{t}
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, verb := range []string{"add", "replace"} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, verb, "-e", notesCEng, "IP", notesCIP), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", verb, jsonMode, f.Code)
			}
			notesCSays(t, verb, f, "give the text as an argument or on stdin")
		}
	}
}

// A pipe left open is abandoned when the context is cancelled: the command ends as interrupted,
// promptly, and writes nothing.
func TestNotesCLI_OpenStdinAbandonedOnCancel(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := notesCWorld(t)
			before := clitest.SnapshotDir(t, h.OutputDir)
			r, w := io.Pipe()
			t.Cleanup(func() { w.Close() })
			h.Stdin = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan int, 1)
			go func() { done <- h.RunContext(ctx, notesCArgs(h, jsonMode, "add", "-e", notesCEng, "IP", notesCIP)...) }()
			time.Sleep(200 * time.Millisecond)
			start := time.Now()
			cancel()
			var code int
			select {
			case code = <-done:
			case <-time.After(5 * time.Second):
				w.Close() // let a read that ignores the context end, so the test can
				<-done
				t.Fatal("the command still waited on stdin 5s after the context was cancelled")
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Errorf("the command took %v to end after the cancel", el)
			}
			f := notesCFailed(t, h, before, code, 130, jsonMode)
			if f.Code != "INTERRUPTED" {
				t.Errorf("code %s, want INTERRUPTED", f.Code)
			}
		})
	}
}

// Stdin holding more than 1 MiB is refused; exactly 1 MiB is accepted.
func TestNotesCLI_StdinOverOneMiBRefused(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, jsonMode := range clitest.Modes {
		h.Stdin = strings.NewReader(strings.Repeat("a", notesCMiB+1))
		f := notesCFailed(t, h, before, notesCRun(h, jsonMode, "add", "-e", notesCEng, "IP", notesCIP), 2, jsonMode)
		if f.Code != "INVALID_INPUT" {
			t.Errorf("json=%v: code %s, want INVALID_INPUT", jsonMode, f.Code)
		}
	}
	h.Stdin = strings.NewReader(strings.Repeat("a", notesCMiB))
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP), "add of exactly 1 MiB")
	if w := notesCWrite(t, h); w.Note == nil || len(w.Note.Text) != notesCMiB {
		t.Errorf("add of exactly 1 MiB: the note does not hold the 1 MiB of text")
	}
}

// More than one text argument is refused, with the advice to quote the text as one argument.
func TestNotesCLI_MoreThanOneTextArgument(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, verb := range []string{"add", "replace"} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, verb, "-e", notesCEng, "IP", notesCIP, "port", "open"), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", verb, jsonMode, f.Code)
			}
			notesCSays(t, verb, f, "quote the text as one argument")
		}
	}
}

// Text that starts with "-" is read as flags, and the error says to put -- before it or pipe it on
// stdin; after --, it is the text.
func TestNotesCLI_TextStartingWithADash(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	text := "- port 22 open"
	for _, verb := range []string{"add", "replace"} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, verb, "-e", notesCEng, "IP", notesCIP, text), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", verb, jsonMode, f.Code)
			}
			if !strings.Contains(f.Hint, "put -- before the text, or pipe it on stdin") {
				t.Errorf("%s json=%v: hint %q lacks the -- advice", verb, jsonMode, f.Hint)
			}
		}
	}
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP, "--", text), "add after --")
	notesCWantNote(t, "add after --", notesCWrite(t, h).Note, "IP", notesCIP, text, h.Now)
}

// An unknown engagement exits 3 and a folder that is not an engagement exits 2, for every verb,
// changing nothing.
func TestNotesCLI_UnknownEngagement(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	if err := os.Mkdir(filepath.Join(h.OutputDir, "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	clitest.WriteFile(t, filepath.Join(h.OutputDir, "other"), "mine.txt", "mine\n")
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, c := range []struct {
		name, code string
		exit       int
	}{{"nope", "NOT_FOUND", 3}, {"other", "INVALID_INPUT", 2}} {
		for _, args := range [][]string{
			{"list", "-e", c.name},
			{"list", "-e", c.name, "IP", notesCIP},
			{"add", "-e", c.name, "IP", notesCIP, "text"},
			{"replace", "-e", c.name, "IP", notesCIP, "text"},
			{"delete", "-e", c.name, "IP", notesCIP},
		} {
			for _, jsonMode := range clitest.Modes {
				what := strings.Join(args, " ")
				f := notesCFailed(t, h, before, notesCRun(h, jsonMode, args[0], args[1:]...), c.exit, jsonMode)
				if f.Code != c.code {
					t.Errorf("%s json=%v: code %s, want %s", what, jsonMode, f.Code, c.code)
				}
			}
		}
	}
}

// A bad kind or a bad value exits 2, reported together with the other problems of the same call.
func TestNotesCLI_BadKindAndValueReportedTogether(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, c := range []struct {
		what string
		args []string
		says []string
	}{
		{"a bad kind", []string{"add", "-e", notesCEng, "colour", "blue", "text"}, []string{"colour"}},
		{"unknown is no kind", []string{"add", "-e", notesCEng, "unknown", "blue", "text"}, []string{"unknown"}},
		{"a bad value", []string{"add", "-e", notesCEng, "IP", "999.1.1.1", "text"}, []string{"999.1.1.1"}},
		{"a URL with no scheme", []string{"add", "-e", notesCEng, "URL", "www.a.com/login", "text"}, []string{"www.a.com/login"}},
		{"a bad kind in list", []string{"list", "-e", notesCEng, "colour", "blue"}, []string{"colour"}},
		{"a bad value in delete", []string{"delete", "-e", notesCEng, "IP:port", "198.51.100.5"}, []string{"198.51.100.5"}},
		// Two problems in one call are both reported.
		{"a bad kind and too many text arguments", []string{"add", "-e", notesCEng, "colour", "blue", "one", "two"},
			[]string{"colour", "quote the text as one argument"}},
		{"a bad value and too many text arguments", []string{"replace", "-e", notesCEng, "IP", "999.1.1.1", "one", "two"},
			[]string{"999.1.1.1", "quote the text as one argument"}},
	} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, c.args[0], c.args[1:]...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", c.what, jsonMode, f.Code)
			}
			notesCSays(t, c.what, f, c.says...)
		}
	}
}

// A bare `nyx recon notes` and one with an unknown verb exit 2 with INVALID_INPUT and the hint
// `nyx recon notes --help`, rather than printing help and exiting 0.
func TestNotesCLI_GroupWithoutAVerb(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	for _, jsonMode := range clitest.Modes {
		f := h.Failed(h.Run(clitest.JSONArgs(jsonMode, "recon", "notes")...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || f.Hint != "nyx recon notes --help" {
			t.Errorf("bare json=%v: %+v, want INVALID_INPUT with the hint nyx recon notes --help", jsonMode, f)
		}
		for _, verb := range []string{"list", "add", "replace", "delete"} {
			if !strings.Contains(f.Message, verb) {
				t.Errorf("bare json=%v: message %q does not name the verb %s", jsonMode, f.Message, verb)
			}
		}
		f = h.Failed(h.Run(clitest.JSONArgs(jsonMode, "recon", "notes", "bogus")...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || f.Hint != "nyx recon notes --help" || !strings.Contains(f.Message, "bogus") {
			t.Errorf("bogus json=%v: %+v, want INVALID_INPUT naming bogus with the hint nyx recon notes --help", jsonMode, f)
		}
	}
	h.Untouched()
}

// Text that is empty, only white space, empty once cleaned, or not valid UTF-8 is refused, and
// delete takes no text.
func TestNotesCLI_TextRefused(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, c := range []struct {
		what string
		args []string
	}{
		{"empty text", []string{"add", "-e", notesCEng, "IP", notesCIP, ""}},
		{"white space", []string{"add", "-e", notesCEng, "IP", notesCIP, "  \t\r\n    "}},
		{"empty once cleaned", []string{"add", "-e", notesCEng, "IP", notesCIP, "\x1b\x07\u202e\x00"}},
		{"empty replacement", []string{"replace", "-e", notesCEng, "IP", notesCIP, " "}},
		{"invalid UTF-8", []string{"add", "-e", notesCEng, "IP", notesCIP, "bad \xff text"}},
		{"invalid UTF-8 replacement", []string{"replace", "-e", notesCEng, "IP", notesCIP, "bad \xc3 text"}},
		{"delete with text", []string{"delete", "-e", notesCEng, "IP", notesCIP, "text"}},
	} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, c.args[0], c.args[1:]...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%s json=%v: code %s, want INVALID_INPUT", c.what, jsonMode, f.Code)
			}
		}
	}
	// Stdin that is empty or only white space is refused too.
	for _, stdin := range []string{"", " \n\t\n"} {
		h.Stdin = strings.NewReader(stdin)
		f := notesCFailed(t, h, before, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP), 2, true)
		if f.Code != "INVALID_INPUT" {
			t.Errorf("stdin %q: code %s, want INVALID_INPUT", stdin, f.Code)
		}
	}
	// delete with text leaves an existing note alone.
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP, "keep me"), "add")
	before = clitest.SnapshotDir(t, h.OutputDir)
	notesCFailed(t, h, before, notesCRun(h, true, "delete", "-e", notesCEng, "IP", notesCIP, "keep me"), 2, true)
}
