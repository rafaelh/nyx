package clitest

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/ghauth"
)

// FakeGH stands in for ghauth.Lookup through cli.Deps.GHToken. It records its calls and answers
// with a scripted result, or, with Block set, waits until the context is done and then answers
// as a gh killed by the interrupt would.
type FakeGH struct {
	Mu     sync.Mutex
	result ghauth.Result
	Block  bool
	calls  int
	// OnCall, when set, runs at the start of each call, before it answers.
	OnCall func()
}

func (g *FakeGH) lookup(ctx context.Context, _ config.Env) ghauth.Result {
	g.Mu.Lock()
	g.calls++
	onCall, block, res := g.OnCall, g.Block, g.result
	g.Mu.Unlock()
	if onCall != nil {
		onCall()
	}
	if block {
		<-ctx.Done()
		return ghauth.Result{State: ghauth.Failed, Problem: "cancelled"}
	}
	return res
}

// Count is how many times the fake was called.
func (g *FakeGH) Count() int {
	g.Mu.Lock()
	defer g.Mu.Unlock()
	return g.calls
}

// UseGH gives the run a fake gh that answers res, and returns it so a test can read its calls.
func (h *Harness) UseGH(res ghauth.Result) *FakeGH {
	h.T.Helper()
	h.GH = &FakeGH{result: res}
	return h.GH
}

// FakeGHToken is the token the fake gh hands over. It is not githubKey, the PAT.
const FakeGHToken = "gho_SIGNIN_fakeToken_4471"

// The console lines of D8 and D20.
const (
	GhUsingNote = "github: using the gh sign-in for github.com"
	GhHintNote  = "github: set keys.github, or run gh auth login to use gh's sign-in"
	GhWaitLine  = "asking gh for its github.com token…"
)

func GHSignedIn(token string) ghauth.Result {
	return ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(token)}
}

// GHNotConfigured matches the github procedure's console line when it has no key.
var GHNotConfigured = regexp.MustCompile(`^github\s+not-configured \(no key\)$`)

// StartIndex is the position of the run_start line ("nyx <engagement> ..."), -1 if none.
func StartIndex(h *Harness) int {
	return slices.IndexFunc(h.LogLines(), func(l LogLine) bool { return l.Level == "INFO" && strings.HasPrefix(l.Message, "nyx ") })
}

// EventText is every event the last call recorded, as the JSON lines cli.Deps.Events received.
func (h *Harness) EventText() string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	return strings.Join(h.rec.lines, "\n")
}

// --- B7: gh's token is redacted like a key ---

// LeakToken is distinctive and lower case, so that it is the same in a hostname.
const LeakToken = "gholeakcanary7319zq"

// FilesHolding lists every file under dir whose bytes contain s, and every path it could not
// read, so a missing or unreadable tree cannot hide a leak.
func FilesHolding(dir, s string) []string {
	var hits []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			hits = append(hits, p+" (unreadable: "+err.Error()+")")
			return nil //nolint:nilerr // the error is a hit; walking on finds the rest
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			hits = append(hits, p+" (unreadable: "+err.Error()+")")
		} else if strings.Contains(string(b), s) {
			hits = append(hits, p)
		}
		return nil
	})
	return hits
}

// GitHub tests run the real procedure against a loopback search endpoint with realistic text-match
// responses.

const GitHubKey = "gh-token-SECRET-0017"
