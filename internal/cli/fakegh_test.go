package cli_test

import (
	"context"
	"sync"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/ghauth"
)

// fakeGH stands in for ghauth.Lookup through cli.Deps.GHToken. It records its calls and answers
// with a scripted result, or, with block set, waits until the context is done and then answers
// as a gh killed by the interrupt would.
type fakeGH struct {
	mu     sync.Mutex
	result ghauth.Result
	block  bool
	calls  int
	// onCall, when set, runs at the start of each call, before it answers.
	onCall func()
}

func (g *fakeGH) lookup(ctx context.Context, _ config.Env) ghauth.Result {
	g.mu.Lock()
	g.calls++
	onCall, block, res := g.onCall, g.block, g.result
	g.mu.Unlock()
	if onCall != nil {
		onCall()
	}
	if block {
		<-ctx.Done()
		return ghauth.Result{State: ghauth.Failed, Problem: "cancelled"}
	}
	return res
}

// count is how many times the fake was called.
func (g *fakeGH) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

// useGH gives the run a fake gh that answers res, and returns it so a test can read its calls.
func (h *harness) useGH(res ghauth.Result) *fakeGH {
	h.t.Helper()
	h.gh = &fakeGH{result: res}
	return h.gh
}
