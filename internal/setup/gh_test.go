package setup

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

// The tests of the gh sign-in on the github row (B11, D12, D21, and the screen half of B7).

// ghRow is the github row's index in testInfo's sources.
const ghRow = 6

// ghNote is the end of the note beneath the github row, which the gh sign-in fills.
const ghNote = "code search for leaked hostnames (gh cli used when empty)"

// ghSkipped is what the row, and t on it, say while github is in the saved skip list.
const ghSkipped = "github is skipped, so gh is not used"

// newGHFake is a backend whose github source the gh sign-in fills, and whose GHSignIn answers
// state, and res when asked to test.
func newGHFake(state GHState, res *TestResult) *fakeBackend {
	b := newFake()
	for i := range b.info.Sources {
		if b.info.Sources[i].Name == "github" {
			b.info.Sources[i].GHSignIn = true
		}
	}
	b.info.Procedures = append(b.info.Procedures, Procedure{Name: "github", Does: "searches GitHub code"})
	b.ghFn = func(_ context.Context, test bool) (GHState, *TestResult) {
		if test && state.State == GHSignedIn {
			return state, res
		}
		return state, nil
	}
	return b
}

// ghTH is a model on a terminal tall enough to show every key row with its notes.
func ghTH(t *testing.T, b *fakeBackend) *th {
	t.Helper()
	return newTH(t, b, atSize(100, 40))
}

// drain runs cmd as the Program would and delivers what it sends, following batches and the
// commands that delivering a message returns.
func (h *th) drain(cmd tea.Cmd) {
	h.t.Helper()
	h.drainDepth(cmd, 0)
}

func (h *th) drainDepth(cmd tea.Cmd, depth int) {
	h.t.Helper()
	if cmd == nil {
		return
	}
	if depth > 10 {
		h.t.Fatal("commands kept returning commands")
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-done:
	case <-time.After(5 * time.Second):
		h.t.Fatal("a command did not finish")
	}
	switch msg := msg.(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range msg {
			h.drainDepth(c, depth+1)
		}
	default:
		h.drainDepth(h.send(msg), depth+1)
	}
}

// opening is what the Program sends as setup opens: the root's Init and the first window size.
// It returns their commands without running them.
func (h *th) opening() []tea.Cmd {
	h.t.Helper()
	cmds := []tea.Cmd{screen.NewRoot(h.m).Init()}
	cmds = append(cmds, h.send(windowSize(h.m.width, h.m.height)))
	return cmds
}

// open delivers the opening and runs what it starts.
func (h *th) open() {
	h.t.Helper()
	for _, c := range h.opening() {
		h.drain(c)
	}
}

// ghBlock is the github row's lines in frame: its head line and the notes beneath it.
func ghBlock(frame string) string {
	names := map[string]bool{}
	for _, s := range testInfo().Sources {
		names[s.Name] = true
	}
	lines := strings.Split(frame, "\n")
	start := -1
	for i, l := range lines {
		f := strings.Fields(strings.TrimLeft(l, ">* "))
		if len(f) == 0 {
			continue
		}
		if start < 0 && f[0] == "github" {
			start = i
			continue
		}
		if start >= 0 && names[f[0]] {
			return strings.Join(lines[start:i], "\n")
		}
	}
	if start < 0 {
		return ""
	}
	return strings.Join(lines[start:], "\n")
}

func wantCalls(t *testing.T, b *fakeBackend, want ...bool) {
	t.Helper()
	if got := b.ghCallList(); !slices.Equal(got, want) {
		t.Errorf("GHSignIn calls (their test argument) = %v, want %v", got, want)
	}
}

// With the github row blank, setup asks gh once as it opens, without a test, and the row says
// the github procedure will use gh and that gh is signed in.
func TestGHSignIn_ABlankRowShowsTheNoteAndTheSignedInState(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, nil)
	h := ghTH(t, b)
	h.open()
	wantCalls(t, b, false)
	block := ghBlock(h.view())
	screentest.MustHave(t, block, ghNote, "gh signed in to github.com")
	if n := len(b.tests); n != 0 {
		t.Errorf("a key test was sent %d times", n)
	}
}

// While the check runs, the row says so.
func TestGHSignIn_TheRowSaysItIsCheckingWhileGhRuns(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, nil)
	h := ghTH(t, b)
	cmds := h.opening()
	screentest.MustHave(t, ghBlock(h.view()), "checking gh…")
	for _, c := range cmds {
		h.drain(c)
	}
	block := ghBlock(h.view())
	screentest.MustNotHave(t, block, "checking gh")
	screentest.MustHave(t, block, "gh signed in to github.com")
}

// Through a real Program, opening with the row blank asks gh exactly once, and with no test.
func TestGHSignIn_SetupOpeningWithTheRowBlankAsksGhOnce(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, nil)
	s := startSession(t, b, func(o *Options) { o.Width, o.Height = 100, 40 })
	s.waitOut("nyx setup")
	deadline := time.Now().Add(3 * time.Second)
	for len(b.ghCallList()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // room for a second, unwanted call
	s.send("q")
	if err := s.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	wantCalls(t, b, false)
}

// Through a real Program, setup does not run gh while the row's value is set, or while github is
// in the saved skip list.
func TestGHSignIn_SetupOpeningWithAKeyOrGithubSkippedNeverAsksGh(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		mod  func(*fakeBackend)
	}{
		{"key set", func(b *fakeBackend) { withKey(b, "github", "ghp_a-personal-token-1234") }},
		{"skipped", func(b *fakeBackend) { b.snap.Skip = []string{"github"} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := newGHFake(GHState{State: GHSignedIn}, nil)
			c.mod(b)
			s := startSession(t, b, func(o *Options) { o.Width, o.Height = 100, 40 })
			s.waitOut("nyx setup")
			time.Sleep(200 * time.Millisecond)
			s.send("q")
			if err := s.result(); err != nil {
				t.Fatalf("Run: %v", err)
			}
			wantCalls(t, b)
		})
	}
}

// Each state gh can be in has its own status, and t asks again with a test, which gives no
// token result for a gh with no token, and sends no key test.
func TestGHSignIn_EachStateShowsItsStatusAndTAsksAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		state GHState
		want  string
	}{
		{GHState{State: GHMissing}, "gh not found"},
		{GHState{State: GHSignedOut}, "gh not signed in to github.com"},
		{GHState{State: GHFailed, Problem: "timed out after 15s"}, "gh failed: timed out after 15s"},
	} {
		t.Run(c.want, func(t *testing.T) {
			t.Parallel()
			b := newGHFake(c.state, nil)
			h := ghTH(t, b)
			h.open()
			block := ghBlock(h.view())
			screentest.MustHave(t, block, ghNote, c.want)
			screentest.MustNotHave(t, block, "gh signed in to github.com")
			h.goTo(0, ghRow)
			h.drain(h.press("t"))
			wantCalls(t, b, false, true)
			block = ghBlock(h.view())
			screentest.MustHave(t, block, c.want)
			screentest.MustNotHave(t, block, "gh's token")
			if n := len(b.tests); n != 0 {
				t.Errorf("t sent %d key tests: %v", n, b.tests)
			}
		})
	}
}

// t on the blank row asks gh again with a test, and the row shows the test's result. No key test
// of the row's (empty) value is sent.
func TestGHSignIn_TTestsGhsTokenAndShowsTheResult(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		res  TestResult
		want string
	}{
		{TestResult{Status: TestAccepted}, "gh's token accepted"},
		{TestResult{Status: TestRejected}, "gh's token rejected"},
		{TestResult{Status: TestUnknown, Reason: "rate limited"}, "gh's token: could not check"},
	} {
		t.Run(c.want, func(t *testing.T) {
			t.Parallel()
			b := newGHFake(GHState{State: GHSignedIn}, &c.res)
			h := ghTH(t, b)
			h.open()
			h.goTo(0, ghRow)
			screentest.MustNotHave(t, ghBlock(h.view()), "gh's token")
			h.drain(h.press("t"))
			wantCalls(t, b, false, true)
			screentest.MustHave(t, ghBlock(h.view()), c.want)
			if n := len(b.tests); n != 0 {
				t.Errorf("t sent %d key tests: %v", n, b.tests)
			}
		})
	}
}

// A value of only spaces, in the file, is blank: setup asks gh as it opens, and t tests gh's
// token rather than the spaces.
func TestGHSignIn_AWhitespaceOnlyValueIsBlank(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, &TestResult{Status: TestAccepted})
	withKey(b, "github", "   ")
	h := ghTH(t, b)
	h.open()
	wantCalls(t, b, false)
	screentest.MustHave(t, ghBlock(h.view()), ghNote, "gh signed in to github.com")
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	wantCalls(t, b, false, true)
	screentest.MustHave(t, ghBlock(h.view()), "gh's token accepted")
	if n := len(b.tests); n != 0 {
		t.Errorf("t sent %d key tests of the spaces: %v", n, b.tests)
	}
}

// Testing gh's token is not an unsaved change: the header shows none, and quitting asks nothing.
func TestGHSignIn_TestingGhsTokenIsNotAnUnsavedChange(t *testing.T) {
	t.Parallel()
	for _, res := range []TestResult{{Status: TestAccepted}, {Status: TestRejected}} {
		t.Run(res.String(), func(t *testing.T) {
			t.Parallel()
			b := newGHFake(GHState{State: GHSignedIn}, &res)
			h := ghTH(t, b)
			h.open()
			h.goTo(0, ghRow)
			h.drain(h.press("t"))
			f := h.view()
			screentest.MustHave(t, ghBlock(f), "gh's token "+res.String())
			screentest.MustHave(t, strings.SplitN(f, "\n", 2)[0], "no unsaved changes")
			screentest.MustNotHave(t, lineFor(f, "github"), "*")
			h.press("q")
			if !h.m.quitting {
				t.Errorf("quitting asked something after a test of gh's token:\n%s", h.view())
			}
			if n, o, _ := b.counts(); n != 0 || o != 0 {
				t.Errorf("quitting wrote the file: %d saves, %d overwrites", n, o)
			}
		})
	}
}

// Saving another edit after a test of gh's token saves nothing about github: no key, no clear and
// no key-test record.
func TestGHSignIn_SavingAnotherEditSavesNothingAboutGithub(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, &TestResult{Status: TestAccepted})
	h := ghTH(t, b)
	h.open()
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	screentest.MustHave(t, ghBlock(h.view()), "gh's token accepted")
	h.goTo(1, 1) // concurrency
	h.press("enter")
	h.typ("7")
	h.press("enter")
	h.press("ctrl+s")
	e := b.save(t, 0)
	if e.Set["concurrency"] != "7" {
		t.Errorf("the other edit was not saved: %+v", e)
	}
	if _, ok := e.Set[KeyPrefix+"github"]; ok || slices.Contains(e.Clear, KeyPrefix+"github") {
		t.Errorf("the save changes keys.github: %+v", e)
	}
	if rec, ok := e.Records["github"]; ok {
		t.Errorf("the save records a test of github: %+v", rec)
	}
}

// While the row's value is set, nothing runs gh, and t tests that value as a key; clearing it with
// x makes the row blank, which starts one check.
func TestGHSignIn_ClearingAKeyStartsOneCheck(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, &TestResult{Status: TestAccepted})
	withKey(b, "github", "ghp_a-personal-token-1234")
	h := ghTH(t, b)
	h.open()
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	wantCalls(t, b)
	if len(b.tests) != 1 || b.testCall(t, 0) != (testCall{"github", "ghp_a-personal-token-1234"}) {
		t.Errorf("t on a set key sent key tests %v, want one of that key", b.tests)
	}
	block := ghBlock(h.view())
	screentest.MustHave(t, block, ghNote)
	screentest.MustNotHave(t, block, "gh signed in", "gh not", "checking gh")
	h.drain(h.press("x"))
	wantCalls(t, b, false)
	screentest.MustHave(t, ghBlock(h.view()), ghNote, "gh signed in to github.com")
}

// Entering only spaces makes the row blank too, which starts one check.
func TestGHSignIn_EnteringOnlySpacesStartsOneCheck(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedOut}, nil)
	withKey(b, "github", "ghp_a-personal-token-1234")
	h := ghTH(t, b)
	h.open()
	h.goTo(0, ghRow)
	h.press("enter")
	h.typ("   ")
	h.drain(h.press("enter"))
	wantCalls(t, b, false)
	screentest.MustHave(t, ghBlock(h.view()), ghNote, "gh not signed in to github.com")
}

// Entering a key while the check runs drops its result: the row shows the key, not gh's state.
func TestGHSignIn_AnEditDropsAPendingResult(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, nil)
	h := ghTH(t, b)
	cmds := h.opening()
	h.goTo(0, ghRow)
	h.press("enter")
	h.typ("ghp_typed-while-checking-5678")
	h.press("enter")
	for _, c := range cmds {
		h.drain(c)
	}
	block := ghBlock(h.view())
	screentest.MustHave(t, block, "••••5678")
	screentest.MustNotHave(t, block, "gh signed in", "checking gh")
	// Clearing the entry makes the row blank again, which checks again.
	h.drain(h.press("x"))
	wantCalls(t, b, false, false)
	screentest.MustHave(t, ghBlock(h.view()), ghNote, "gh signed in to github.com")
}

// With github in the saved skip list the row says it is skipped and setup runs no gh; t says the
// same and sends nothing.
func TestGHSignIn_ASkippedGithubRunsNoGh(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, &TestResult{Status: TestAccepted})
	b.snap.Skip = []string{"github"}
	h := ghTH(t, b)
	h.open()
	screentest.MustHave(t, ghBlock(h.view()), ghSkipped)
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	screentest.MustHave(t, h.view(), ghSkipped)
	screentest.MustNotHave(t, ghBlock(h.view()), "gh signed in", "gh's token")
	wantCalls(t, b)
	if n := len(b.tests); n != 0 {
		t.Errorf("t sent %d key tests: %v", n, b.tests)
	}
}

// A source the gh sign-in does not fill never runs gh, blank or not.
func TestGHSignIn_OnlyTheMarkedSourceRunsGh(t *testing.T) {
	t.Parallel()
	b := newFake() // github is listed, but not marked
	b.ghFn = func(context.Context, bool) (GHState, *TestResult) { return GHState{State: GHSignedIn}, nil }
	h := ghTH(t, b)
	h.open()
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	wantCalls(t, b)
	screentest.MustNotHave(t, h.view(), ghNote, "gh signed in")
}

// The row shows the backend's own (already redacted) reason for a test it could not make, and the
// model never holds gh's token to show.
func TestGHSignIn_ShowsTheBackendsReasonForATestItCouldNotMake(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn},
		&TestResult{Status: TestUnknown, Reason: "api.github.com did not answer"})
	h := ghTH(t, b)
	h.open()
	h.goTo(0, ghRow)
	h.drain(h.press("t"))
	f := h.view()
	screentest.MustHave(t, ghBlock(f), "gh's token: could not check: api.github.com did not answer")
}
