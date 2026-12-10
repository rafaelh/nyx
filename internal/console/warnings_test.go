package console_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/console"
)

// Warnings keeps the message of each warning event in order and ignores the
// other types.
func TestWarnings_KeepsWarningsInOrder(t *testing.T) {
	t.Parallel()
	var w console.Warnings
	if got := w.List(); got == nil || len(got) != 0 {
		t.Errorf("empty list = %#v, want non-nil and empty", got)
	}
	for _, e := range []console.Event{
		{Type: "run_start", Fields: map[string]any{"message": "no"}},
		{Type: "warning", Fields: map[string]any{"message": "first"}},
		{Type: "debug", Fields: map[string]any{"message": "no"}},
		{Type: "found", Fields: map[string]any{"message": "no"}},
		{Type: "warning", Fields: map[string]any{"message": "second"}},
		{Type: "warning", Fields: map[string]any{"message": "second"}},
		{Type: "procedure", Fields: map[string]any{"message": "no"}},
	} {
		w.Emit(e)
	}
	if got, want := strings.Join(w.List(), ","), "first,second,second"; got != want {
		t.Errorf("warnings = %q, want %q", got, want)
	}
	var _ console.Emitter = &w
}

// List is a copy: changing it, or emitting more, leaves the other alone.
func TestWarnings_ListIsACopy(t *testing.T) {
	t.Parallel()
	var w console.Warnings
	w.Emit(console.Event{Type: "warning", Fields: map[string]any{"message": "a"}})
	l := w.List()
	l[0] = "changed"
	w.Emit(console.Event{Type: "warning", Fields: map[string]any{"message": "b"}})
	if got := strings.Join(w.List(), ","); got != "a,b" {
		t.Errorf("warnings = %q", got)
	}
	if len(l) != 1 {
		t.Errorf("an earlier list grew: %q", l)
	}
}

// Many goroutines may emit at once; run with -race.
func TestWarnings_Concurrent(t *testing.T) {
	t.Parallel()
	var w console.Warnings
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			w.Emit(console.Event{Type: "warning", Fields: map[string]any{"message": fmt.Sprint("m", i)}})
			_ = w.List()
		})
	}
	wg.Wait()
	got := w.List()
	seen := map[string]bool{}
	for _, m := range got {
		seen[m] = true
	}
	if len(got) != 50 || len(seen) != 50 {
		t.Errorf("%d warnings, %d distinct, want 50", len(got), len(seen))
	}
}
