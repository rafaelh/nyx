package setup

import (
	"fmt"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

// Saving another edit keeps what setup knows of gh: it neither asks again nor forgets the answer.
func TestGHSignIn_SavingKeepsTheAnswerAndAsksNoMore(t *testing.T) {
	t.Parallel()
	b := newGHFake(GHState{State: GHSignedIn}, nil)
	h := ghTH(t, b)
	h.open()
	h.goTo(1, 1) // concurrency
	h.press("enter")
	h.typ("7")
	h.press("enter")
	h.drain(h.press("ctrl+s"))
	b.save(t, 0)
	wantCalls(t, b, false)
	h.goTo(0, ghRow)
	screentest.MustHave(t, ghBlock(h.view()), ghNote, "gh signed in to github.com")
}

// Reloading after a conflict reads a new file, so the blank github row is checked again; a file
// that now skips github runs no gh.
func TestGHSignIn_ReloadingChecksTheRowAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		skip  []string
		calls []bool
		want  string
	}{
		{"blank", nil, []bool{false, false}, "gh signed in to github.com"},
		{"skipped", []string{"github"}, []bool{false}, ghSkipped},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := newGHFake(GHState{State: GHSignedIn}, nil)
			b.saveFn = func(Snapshot, Edits) (Snapshot, error) { return Snapshot{}, fmt.Errorf("check: %w", ErrConflict) }
			h := ghTH(t, b)
			h.open()
			h.goTo(1, 1)
			h.press("enter")
			h.typ("7")
			h.press("enter")
			h.press("ctrl+s")
			b.mu.Lock()
			b.snap.Skip = c.skip
			b.mu.Unlock()
			h.drain(h.press("r"))
			wantCalls(t, b, c.calls...)
			h.goTo(0, ghRow)
			screentest.MustHave(t, ghBlock(h.view()), c.want)
		})
	}
}
