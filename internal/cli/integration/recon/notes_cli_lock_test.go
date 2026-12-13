package recon_test

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/flock"
)

// A write that waits more than a few seconds for another save to finish exits 1 as LOCKED and
// writes nothing; once the other save is done, the same call works.
func TestNotesCLI_WriteWaitingOnAnotherSaveIsLocked(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	lock, err := flock.WaitDir(context.Background(), h.Engagement(notesCEng), 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = lock.Release()
		}
	}()
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, jsonMode := range clitest.Modes {
		code := notesCRun(h, jsonMode, "add", "-e", notesCEng, "IP", notesCIP, "text")
		f := notesCFailed(t, h, before, code, 1, jsonMode)
		if f.Code != "LOCKED" {
			t.Errorf("json=%v: code %s, want LOCKED", jsonMode, f.Code)
		}
		if !strings.Contains(f.Message, "notes.md") {
			t.Errorf("json=%v: message %q does not name notes.md", jsonMode, f.Message)
		}
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	released = true
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP, "text"), "add once the lock is free")
	if after := clitest.SnapshotDir(t, h.OutputDir); maps.Equal(before, after) {
		t.Error("the add after the lock was released wrote nothing")
	}
}

// A call with no verb, an unknown verb or a verb's missing arguments names what is wrong with the
// call and leaves the directory as it was; list takes a kind and a value together or neither.
func TestNotesCLI_ArgumentCounts(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, args := range [][]string{
		{"list", "-e", notesCEng, "IP"},
		{"list", "-e", notesCEng, "IP", notesCIP, "extra"},
		{"add", "-e", notesCEng},
		{"add", "-e", notesCEng, "IP"},
		{"replace", "-e", notesCEng, "IP"},
		{"delete", "-e", notesCEng, "IP"},
		{"list"},
		{"add", "IP", notesCIP, "text"},
	} {
		for _, jsonMode := range clitest.Modes {
			f := notesCFailed(t, h, before, notesCRun(h, jsonMode, args[0], args[1:]...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("%v json=%v: code %s, want INVALID_INPUT", args, jsonMode, f.Code)
			}
		}
	}
}

// A flag the verb does not have keeps the usual hint when the verb takes no free text, and gets
// the -- advice when it does.
func TestNotesCLI_UnknownFlagHint(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	before := clitest.SnapshotDir(t, h.OutputDir)
	for verb, advice := range map[string]bool{"list": false, "delete": false, "add": true, "replace": true} {
		f := notesCFailed(t, h, before, notesCRun(h, true, verb, "-e", notesCEng, "--nope"), 2, true)
		if got := strings.Contains(f.Hint, "put -- before the text"); got != advice {
			t.Errorf("%s: hint %q, want the -- advice: %v", verb, f.Hint, advice)
		}
		if !strings.Contains(f.Hint, "nyx recon notes "+verb+" --help") {
			t.Errorf("%s: hint %q does not point to the verb's help", verb, f.Hint)
		}
	}
}
