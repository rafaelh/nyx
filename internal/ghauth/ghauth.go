// Package ghauth asks the gh CLI for the token it already holds for github.com. It is the only
// first-party package that runs another program.
package ghauth

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/config"
)

// State is what gh answered.
type State int

// The ways gh can answer.
const (
	// Missing means no gh was found on the PATH.
	Missing State = iota
	// SignedIn means gh handed over a token.
	SignedIn
	// SignedOut means gh has no token for github.com.
	SignedOut
	// Failed means gh was found but did not give a usable answer.
	Failed
)

// Result is the outcome of a lookup.
type Result struct {
	State State
	// Token is set only when State is SignedIn.
	Token config.Secret
	// Problem is a fixed nyx phrase, set only when State is Failed. It holds nothing gh wrote.
	Problem string
}

// lookupBudget is the one time limit that covers every attempt to run gh.
const lookupBudget = 15 * time.Second

// Lookup asks gh for its github.com token.
func Lookup(ctx context.Context, env config.Env) Result { return lookup(ctx, env, lookupBudget) }

const (
	// waitDelay stops a grandchild that holds gh's pipes open from keeping lookup waiting once gh
	// has exited or been killed.
	waitDelay = time.Second
	// captureCap is how much of each of gh's output streams is kept.
	captureCap = 64 << 10
	// maxToken is the longest token nyx accepts.
	maxToken = 1024

	noRefreshFlag    = "--no-refresh"
	unknownNoRefresh = "unknown flag: " + noRefreshFlag
	signedOutText    = "no oauth token found for github.com"
	// exitAuthRequired is gh's exit code for "authentication required".
	exitAuthRequired = 4

	problemNotToken  = "printed something other than a single token"
	problemSignal    = "was stopped by a signal"
	problemNoStart   = "could not be started"
	problemCancelled = "cancelled"
	problemTimedOut  = "timed out"
)

// quietEnv keeps gh from checking for updates, prompting or sending telemetry. It is appended
// after the caller's environment so it wins.
var quietEnv = []string{
	"GH_NO_UPDATE_NOTIFIER=1",
	"GH_NO_EXTENSION_UPDATE_NOTIFIER=1",
	"GH_PROMPT_DISABLED=1",
	"GH_TELEMETRY=off",
}

// lookup runs gh, giving it and its retry one budget between them.
func lookup(ctx context.Context, env config.Env, budget time.Duration) Result {
	path, ok := findGH(env.Get("PATH"))
	if !ok {
		return Result{State: Missing}
	}
	tctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	args := []string{"auth", "token", "--hostname", "github.com", noRefreshFlag}
	a := runGH(tctx, path, args, env)
	// A gh older than the flag rejects it; ask again without it, and that answer is final.
	if a.exited() && a.code != 0 && strings.Contains(a.stderr, unknownNoRefresh) {
		a = runGH(tctx, path, args[:len(args)-1], env)
	}

	// A caller's deadline (setup's key-test limit) is a time-out too; only a cancel is an interrupt.
	if errors.Is(ctx.Err(), context.Canceled) {
		return failed(problemCancelled)
	}
	if ctx.Err() != nil { // the caller's own limit, not budget, ran out
		return failed(problemTimedOut)
	}
	if tctx.Err() != nil {
		return failed("timed out after " + budget.String())
	}
	switch {
	case !a.started:
		return failed(problemNoStart)
	case !a.exited():
		return failed(problemSignal)
	case a.code == 0:
		if tok, ok := parseToken(a.stdout); ok {
			return Result{State: SignedIn, Token: config.Secret(tok)}
		}
		return failed(problemNotToken)
	case a.code == exitAuthRequired || strings.Contains(a.stderr, signedOutText):
		return Result{State: SignedOut}
	default:
		return failed("exited with status " + strconv.Itoa(a.code))
	}
}

func failed(problem string) Result { return Result{State: Failed, Problem: problem} }

// findGH searches the PATH for the first absolute entry holding a regular, executable file named
// gh. Empty and relative entries are skipped, so a gh in the working directory is never run.
func findGH(pathVar string) (string, bool) {
	for _, dir := range filepath.SplitList(pathVar) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, "gh")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}

// attempt is what one run of gh gave. Neither stream is ever shown.
type attempt struct {
	started bool // gh was started
	code    int  // gh's exit code, or -1 when a signal ended it
	stdout  string
	stderr  string
}

// exited reports whether gh ended by exiting, as opposed to a signal or never starting.
func (a attempt) exited() bool { return a.started && a.code >= 0 }

// runGH runs gh once and reports what it gave.
func runGH(ctx context.Context, path string, args []string, env config.Env) attempt {
	var stdout, stderr capped
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(slices.Clone(env), quietEnv...)
	cmd.Stdin = nil // the null device, so gh reads end-of-file
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Cancel = func() error { return cmd.Process.Kill() }
	cmd.WaitDelay = waitDelay
	if err := cmd.Start(); err != nil {
		return attempt{}
	}
	err := cmd.Wait()
	a := attempt{started: true, stdout: stdout.buf.String(), stderr: stderr.buf.String()}
	if cmd.ProcessState == nil {
		a.code = -1
		return a
	}
	a.code = cmd.ProcessState.ExitCode()
	// A grandchild still holding the pipes after gh exited is not a failure of gh.
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) && a.code == 0 {
		a.code = -1
	}
	return a
}

// capped keeps the first captureCap bytes written to it and discards the rest, so a runaway gh
// can't fill memory while its pipe keeps draining.
type capped struct{ buf bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := captureCap - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// parseToken accepts 1 to maxToken bytes of printable ASCII without spaces, after removing one trailing
// \n or \r\n.
func parseToken(out string) (string, bool) {
	tok, ok := strings.CutSuffix(out, "\r\n")
	if !ok {
		tok = strings.TrimSuffix(out, "\n")
	}
	if tok == "" || len(tok) > maxToken {
		return "", false
	}
	for i := range len(tok) {
		if tok[i] <= ' ' || tok[i] > '~' {
			return "", false
		}
	}
	return tok, true
}
