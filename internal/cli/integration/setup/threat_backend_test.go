package setup_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// Exercise threat-tab reads/updates through the real setup backend and editor.

// threatTab sends the keys to open the Threat data tab, then keys, then q, with wait run before q.
func threatTab(w *threatWorld, wait func(), keys ...string) int {
	chunks := append([]string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab}, keys...)
	chunks = append(chunks, "q")
	w.h.Stdin = &clitest.Sequence{Chunks: chunks, Before: map[int]func(){len(chunks) - 1: wait}}
	return w.h.ExecRootTimeout("setup")
}

// With nowhere to keep the data, the tab says why and u sends nothing.
func TestThreatSetup_NowhereToKeepTheDataIsSaidOnTheTab(t *testing.T) {
	t.Parallel()
	w := newThreatWorldOn(t, clitest.SetupHarness(t))
	cfg := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "")
	w.h.SetEnv("XDG_CONFIG_HOME", "")
	w.h.SetEnv("HOME", "")
	w.h.Stdin = &clitest.Sequence{Chunks: []string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, "u", "q"}}
	if code := w.h.ExecRootTimeout("setup", "--config", cfg); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %s", code, w.h.Stderr.String())
	}
	if out := w.h.Stdout.String(); !strings.Contains(out, "nowhere to keep threat data") {
		t.Errorf("the tab does not say why the data cannot be updated:\n%s", out)
	}
	if r := w.requests(); len(r) != 0 {
		t.Errorf("u sent %v, want nothing", r)
	}
}

// A source that answered within the hour is skipped by u, and its row says when it can be updated.
func TestThreatSetup_ASkippedSourceSaysWhen(t *testing.T) {
	t.Parallel()
	w := newThreatWorldOn(t, clitest.SetupHarness(t))
	w.skipped(threatdata.Spamhaus)
	wait := func() {
		if !threatfeed.Poll(10*time.Second, func() bool { return threatfixture.ReadState(t, w.dir(), threatdata.Ipapi).LastChecked != nil }) {
			t.Errorf("u did not finish: the hosts saw %v", w.requests())
		}
		time.Sleep(200 * time.Millisecond) // for the result to be drawn
	}
	if code := threatTab(w, wait, "u"); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %s", code, w.h.Stderr.String())
	}
	if n := w.sh.Count(threatfeed.PathV4); n != 0 {
		t.Errorf("Spamhaus was asked %d times, want none: it answered ten minutes ago", n)
	}
	if out := w.h.Stdout.String(); !strings.Contains(out, "can be updated after") {
		t.Errorf("the tab does not say when the skipped source can be updated:\n%s", out)
	}
}

// Unreadable downloads add notes to every affected list on the tab.
func TestThreatSetup_AnUnreadableCopyIsNoted(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	h.Width = 300 // wide enough that a long temporary path (macOS) doesn't cut the note short
	w := newThreatWorldOn(t, h)
	threatfixture.Write(t, w.dir(), threatfixture.SpamhausData, []byte("not a bundle\n"))
	if code := threatTab(w, func() { time.Sleep(200 * time.Millisecond) }); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %s", code, w.h.Stderr.String())
	}
	if out := w.h.Stdout.String(); !strings.Contains(out, "unreadable") {
		t.Errorf("the tab does not say the downloaded copy is unreadable:\n%s", out)
	}
	if b, _ := os.ReadFile(w.path(threatfixture.SpamhausData)); string(b) != "not a bundle\n" {
		t.Errorf("opening the tab changed the copy: %q", b)
	}
}
