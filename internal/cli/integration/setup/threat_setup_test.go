package setup_test

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// Threat-tab updates write data without changing config or creating an unsaved-changes prompt.
func TestThreatSetup_UpdatesFromTheTab(t *testing.T) {
	t.Parallel()
	w := newThreatWorldOn(t, clitest.SetupHarness(t))
	config := tdSnapshot(t, w.h.ConfigPath())
	keys := []string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, "u", "q"}
	w.h.Stdin = &clitest.Sequence{Chunks: keys, Before: map[int]func(){
		len(keys) - 1: func() { // before q: wait for the update to finish
			done := func() bool {
				return threatfixture.ReadState(t, w.dir(), threatdata.Spamhaus).LastChecked != nil &&
					threatfixture.ReadState(t, w.dir(), threatdata.Ipapi).LastChecked != nil
			}
			if !threatfeed.Poll(10*time.Second, done) {
				t.Errorf("u on the Threat data tab did not finish an update: the hosts saw %v", w.requests())
			}
			time.Sleep(100 * time.Millisecond) // for the result to be drawn
		},
	}}
	if code := w.h.ExecRootTimeout("setup"); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %q", code, w.h.Stderr.String())
	}
	for _, f := range []string{threatfixture.SpamhausData, threatfixture.IpapiData} {
		if !tdExists(w.path(f)) {
			t.Errorf("%s was not written", f)
		}
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
	if out := w.h.Stdout.String(); !strings.Contains(out, "Threat data") {
		t.Error("the Threat data tab was never drawn")
	}
	tdUnchanged(t, w.h.ConfigPath(), config)
	if w.h.Stderr.Len() != 0 {
		t.Errorf("stderr %q", w.h.Stderr.String())
	}
}

// An update from setup that fails for both sources leaves setup's exit code alone: quitting exits 0,
// with no error.
func TestThreatSetup_AFailedUpdateLeavesTheExitCode(t *testing.T) {
	t.Parallel()
	w := newThreatWorldOn(t, clitest.SetupHarness(t))
	w.fail(threatdata.Spamhaus, http.StatusInternalServerError)
	w.fail(threatdata.Ipapi, http.StatusInternalServerError)
	keys := []string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, "u", "q"}
	w.h.Stdin = &clitest.Sequence{Chunks: keys, Before: map[int]func(){
		len(keys) - 1: func() {
			answered := func() bool {
				return threatfixture.ReadState(t, w.dir(), threatdata.Spamhaus).LastResponse != nil &&
					threatfixture.ReadState(t, w.dir(), threatdata.Ipapi).LastResponse != nil
			}
			if !threatfeed.Poll(10*time.Second, answered) {
				t.Errorf("u on the Threat data tab sent no update: the hosts saw %v", w.requests())
			}
			time.Sleep(300 * time.Millisecond) // for the update to end and its result to be drawn
		},
	}}
	if code := w.h.ExecRootTimeout("setup"); code != 0 {
		t.Fatalf("exit %d, want 0 whatever the update's result\nstderr %q", code, w.h.Stderr.String())
	}
	if w.h.Stderr.Len() != 0 {
		t.Errorf("stderr %q", w.h.Stderr.String())
	}
	if _, err := os.Stat(w.path(threatfixture.SpamhausData)); err == nil {
		t.Error("a failed update wrote Spamhaus's data file")
	}
}

// Enter on a list updates its source alone: the other source is not asked and keeps no new state.
func TestThreatSetup_EnterUpdatesTheSelectedSourceOnly(t *testing.T) {
	t.Parallel()
	w := newThreatWorldOn(t, clitest.SetupHarness(t))
	// The fourth row is ipapi.is's networks list.
	keys := []string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, clitest.KeyDown, clitest.KeyDown, clitest.KeyDown, clitest.KeyEnter, "q"}
	w.h.Stdin = &clitest.Sequence{Chunks: keys, Before: map[int]func(){
		len(keys) - 1: func() {
			done := func() bool { return threatfixture.ReadState(t, w.dir(), threatdata.Ipapi).LastChecked != nil }
			if !threatfeed.Poll(10*time.Second, done) {
				t.Errorf("enter on an ipapi.is list did not finish an update: the hosts saw %v", w.requests())
			}
			time.Sleep(100 * time.Millisecond) // for the result to be drawn
		},
	}}
	if code := w.h.ExecRootTimeout("setup"); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %q", code, w.h.Stderr.String())
	}
	if r := w.sh.Requests(); len(r) != 0 {
		t.Errorf("Spamhaus saw %v, want nothing", r)
	}
	if n := len(w.ip.Requests()); n != 2 {
		t.Errorf("ipapi.is saw %v, want one request per list", w.ip.Requests())
	}
	if !tdExists(w.path(threatfixture.IpapiData)) || tdExists(w.path(threatfixture.SpamhausData)) {
		t.Error("enter on an ipapi.is list did not write ipapi.is's data alone")
	}
}
