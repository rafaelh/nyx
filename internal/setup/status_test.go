package setup

import (
	"context"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// The window title says when there are unsaved changes, and setup is busy, with the progress
// indicator, while a key test runs. No key reaches the title.
func TestStatus_TitleAndBusy(t *testing.T) {
	t.Parallel()
	b := newFake()
	withKey(b, "shodan", "abcdefghijklmnop")
	b.testFn = func(context.Context, string, config.Secret) TestResult { return TestResult{Status: TestAccepted} }
	h := newTH(t, b)
	if st := h.m.Status(); st.Title != "nyx setup" || st.Busy || st.Progress {
		t.Errorf("Status at the start = %+v, want the plain title and idle", st)
	}
	h.goTo(0, 1)
	cmd := h.press("t")
	if st := h.m.Status(); !st.Busy || !st.Progress {
		t.Errorf("Status during a key test = %+v, want busy with progress", st)
	}
	h.run(cmd)
	if st := h.m.Status(); st.Busy || st.Progress {
		t.Errorf("Status after the key test = %+v, want idle", st)
	}
	h.goTo(0, 3)
	h.press("enter")
	h.typ("Zq8vKpW3xRt6Lm")
	h.press("enter")
	st := h.m.Status()
	if st.Title != "nyx setup (unsaved changes)" {
		t.Errorf("Title with an unsaved key = %q", st.Title)
	}
	noKeyIn(t, "the title", st.Title, "Zq8vKpW3xRt6Lm", "abcdefghijklmnop")
}
