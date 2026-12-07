package process_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/flock"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A run holds its engagement's run lock, .nyx/running, as a POSIX record lock, and a query tests
// it with F_GETLK. POSIX locks belong to the process: F_GETLK never reports the caller's own
// locks, and closing any descriptor for the file drops them. So in these tests the run lock is
// always held, or tested, in a child process of its own.

const (
	// runLockHoldEnv makes the test binary a holder: "engagement:<dir>" opens the engagement
	// with engagement.Open, and "file:<path>" takes flock.TryRun on path. It prints
	// runLockHeld once it holds the lock and releases it when its stdin closes.
	runLockHoldEnv = "NYX_TEST_RUNLOCK_HOLD"
	// runLockQueryEnv makes the test binary a query loop over the engagement directory it
	// names: see runLockQueryMain.
	runLockQueryEnv = "NYX_TEST_RUNLOCK_QUERY"

	runLockHeld  = "held"
	runLockReady = "ready"
)

func init() {
	if v := os.Getenv(runLockHoldEnv); v != "" { //nolint:forbidigo // set only by startRunLockChild, for its child process
		os.Exit(runLockHoldMain(v))
	}
	if v := os.Getenv(runLockQueryEnv); v != "" { //nolint:forbidigo // as above
		os.Exit(runLockQueryMain(v))
	}
}

// runLockHoldMain takes the run lock that spec names and holds it until stdin closes.
func runLockHoldMain(spec string) int {
	kind, path, _ := strings.Cut(spec, ":")
	var release func() error
	switch kind {
	case "engagement":
		eng, err := engagement.Open(path, engagement.Options{})
		if err != nil {
			fmt.Fprintln(os.Stdout, "error:", err)
			return 1
		}
		release = eng.Close
	case "file":
		l, err := flock.TryRun(path)
		if err != nil {
			fmt.Fprintln(os.Stdout, "error:", err)
			return 1
		}
		if l == nil {
			fmt.Fprintln(os.Stdout, "error: TryRun returned no lock and no error")
			return 1
		}
		release = l.Release
	default:
		fmt.Fprintln(os.Stdout, "error: unknown lock kind", kind)
		return 1
	}
	fmt.Fprintln(os.Stdout, runLockHeld)
	_, _ = io.Copy(io.Discard, os.Stdin)
	if err := release(); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		return 1
	}
	return 0
}

// runLockReport is what a query loop saw.
type runLockReport struct {
	Held   int `json:"held"` // engagement.Running's answers
	Free   int `json:"free"`
	Errors int `json:"errors"`
	// Queries counts the nyx recon list calls, and Failed those that did not exit 0.
	Queries    int    `json:"queries"`
	Failed     int    `json:"failed"`
	FirstError string `json:"first_error"`
}

// runLockQueryMain asks, until stdin closes, whether a run holds the engagement in dir, as
// queries do, and runs nyx recon list over its output directory between the questions. It then
// prints a runLockReport as JSON.
func runLockQueryMain(dir string) int {
	var stop atomic.Bool
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		stop.Store(true)
	}()
	var r runLockReport
	note := func(s string) {
		if r.FirstError == "" {
			r.FirstError = s
		}
	}
	fmt.Fprintln(os.Stdout, runLockReady)
	for !stop.Load() {
		for range 50 {
			switch running, err := engagement.Running(dir); {
			case err != nil:
				r.Errors++
				note(err.Error())
			case running:
				r.Held++
			default:
				r.Free++
			}
		}
		var stderr bytes.Buffer
		d := cli.DefaultDeps()
		d.Stdout, d.Stderr = io.Discard, &stderr
		d.Stdin, d.StdinIsTTY = strings.NewReader(""), func() bool { return false }
		d.StdoutIsTTY, d.StderrIsTTY = func() bool { return false }, func() bool { return false }
		d.NoFsync = true
		r.Queries++
		if code := cli.Execute(context.Background(), []string{"recon", "list", "--output-dir", filepath.Dir(dir), "--json"}, d); code != 0 {
			r.Failed++
			note(fmt.Sprintf("nyx recon list exited %d: %s", code, stderr.String()))
		}
	}
	b, _ := json.Marshal(r)
	fmt.Fprintln(os.Stdout, string(b))
	return 0
}

// runLockChild is a holder or query loop in a child process.
type runLockChild struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	stderr *bytes.Buffer
}

// startRunLockChild starts the test binary with env set to value, and waits for its first line,
// which must be want.
func startRunLockChild(t *testing.T, env, value, want string) *runLockChild {
	t.Helper()
	c := &runLockChild{t: t, lines: make(chan string, 16), stderr: &bytes.Buffer{}}
	c.cmd = exec.Command(os.Args[0], "-test.run=NoSuchTestEver")
	// The developer's NYX_* settings must not reach the child.
	environ := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "NYX_") }) //nolint:forbidigo // the child inherits the process environment, without the developer's NYX_* settings
	environ = append(environ, env+"="+value, "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
	c.cmd.Env = environ
	c.cmd.Stderr = c.stderr
	var err error
	if c.stdin, err = c.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.stdin.Close(); _ = c.cmd.Process.Kill(); _ = c.cmd.Wait() })
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			c.lines <- sc.Text()
		}
		close(c.lines)
	}()
	if got := c.next(); got != want {
		t.Fatalf("the child said %q, want %q\n%s", got, want, c.stderr.String())
	}
	return c
}

// next is the child's next line of output, or "" once it has none.
func (c *runLockChild) next() string {
	c.t.Helper()
	select {
	case l := <-c.lines:
		return l
	case <-time.After(30 * time.Second):
		c.t.Fatalf("the child printed nothing for 30s\n%s", c.stderr.String())
		return ""
	}
}

// stop closes the child's stdin and waits for it to exit 0, returning its last line.
func (c *runLockChild) stop() string {
	c.t.Helper()
	c.stdin.Close()
	var last string
	for l := range c.lines {
		last = l
	}
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			c.t.Fatalf("the child: %v\n%s", err, c.stderr.String())
		}
	case <-time.After(30 * time.Second):
		c.t.Fatal("the child did not exit")
	}
	return last
}

// holdRunLock holds the run lock of the engagement in dir in a child process, as a run does.
func holdRunLock(t *testing.T, dir string) *runLockChild {
	t.Helper()
	return startRunLockChild(t, runLockHoldEnv, "engagement:"+dir, runLockHeld)
}

func TestRunLock(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		test func(*testing.T)
	}{
		{"FlockHeldByAnotherProcess", testRunLockFlockHeldByAnotherProcess},
		{"QueriesReportARunInProgress", testRunLockQueriesReportARunInProgress},
		{"ListReportsInProgress", testRunLockListReportsInProgress},
		{"QueriesNeverBlockARun", testRunLockQueriesNeverBlockARun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.test(t)
		})
	}
}

// RunHeld reports a run lock another process holds, and reports it free once that process
// releases it.
func testRunLockFlockHeldByAnotherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "running")
	holder := startRunLockChild(t, runLockHoldEnv, "file:"+path, runLockHeld)
	if held, err := flock.RunHeld(path); err != nil || !held {
		t.Errorf("RunHeld while another process holds the lock = %v, %v; want true", held, err)
	}
	holder.stop()
	if held, err := flock.RunHeld(path); err != nil || held {
		t.Errorf("RunHeld after the holder released the lock = %v, %v; want false", held, err)
	}
}

// runLockSeeded is an engagement a.com that one completed run recorded, with the hostname
// www.a.com.
func runLockSeeded(t *testing.T) *clitest.Harness {
	t.Helper()
	h := clitest.New(t, testkit.Finder("finder", testkit.Obs("hostname", "www.a.com")))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("seeding run: exit %d\n%s", code, h.Stderr.String())
	}
	return h
}

// runLockQuery runs a query command over h's output directory and returns its stdout, failing
// unless it exits 0.
func runLockQuery(t *testing.T, h *clitest.Harness, args ...string) string {
	t.Helper()
	full := append([]string{"recon", args[0], "--output-dir", h.OutputDir}, args[1:]...)
	if code := h.Run(full...); code != 0 {
		t.Errorf("nyx %s: exit %d, want 0\n%s", strings.Join(full, " "), code, h.Stderr.String())
	}
	return h.Stdout.String()
}

// runLockStatus is meta.run.status of a query's JSON envelope.
func runLockStatus(t *testing.T, out string) string {
	t.Helper()
	var env struct {
		Meta struct {
			Run struct {
				Status string `json:"status"`
			} `json:"run"`
		} `json:"meta"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Errorf("stdout is not one JSON object: %v\n%s", err, out)
	}
	return env.Meta.Run.Status
}

// runLockQueries are the queries that take an engagement, each naming a recorded asset.
var runLockQueries = [][]string{
	{"scope", "-e", "a.com", "www.a.com"},
	{"asset", "-e", "a.com", "www.a.com"},
	{"findings", "-e", "a.com"},
}

// While another process holds the run lock, as a run does, engagement.Running reports it, each
// query succeeds and says a run is in progress (the status "in-progress" in JSON), and a second
// run still exits LOCKED. Once the lock is released none of them says so.
func testRunLockQueriesReportARunInProgress(t *testing.T) {
	h := runLockSeeded(t)
	dir := h.Engagement("a.com")
	if running, err := engagement.Running(dir); err != nil || running {
		t.Fatalf("Running before any holder = %v, %v; want false", running, err)
	}

	holder := holdRunLock(t, dir)
	if running, err := engagement.Running(dir); err != nil || !running {
		t.Errorf("Running while another process holds the engagement = %v, %v; want true", running, err)
	}
	for _, q := range runLockQueries {
		if out := runLockQuery(t, h, q...); !strings.Contains(out, "in progress") {
			t.Errorf("nyx recon %s during a run does not say a run is in progress:\n%s", strings.Join(q, " "), out)
		}
		if got := runLockStatus(t, runLockQuery(t, h, append(q, "--json")...)); got != "in-progress" {
			t.Errorf("nyx recon %s --json during a run: meta.run.status = %q, want in-progress", strings.Join(q, " "), got)
		}
	}

	f := h.Failed(h.Recon("-e", "a.com", "--json"), 1, true)
	if f.Code != "LOCKED" {
		t.Errorf("a second run during a run: %+v, want LOCKED", f)
	}
	if running, err := engagement.Running(dir); err != nil || !running {
		t.Errorf("Running after the refused second run = %v, %v; want true", running, err)
	}

	holder.stop()
	if running, err := engagement.Running(dir); err != nil || running {
		t.Errorf("Running after the holder released the engagement = %v, %v; want false", running, err)
	}
	for _, q := range runLockQueries {
		if out := runLockQuery(t, h, q...); strings.Contains(out, "in progress") {
			t.Errorf("nyx recon %s with no run says a run is in progress:\n%s", strings.Join(q, " "), out)
		}
		if got := runLockStatus(t, runLockQuery(t, h, append(q, "--json")...)); got == "in-progress" || got == "" {
			t.Errorf("nyx recon %s --json with no run: meta.run.status = %q, want the last run's status", strings.Join(q, " "), got)
		}
	}
}

// runLockListStatus is the run status nyx recon list --json gives the engagement name.
func runLockListStatus(t *testing.T, out, name string) string {
	t.Helper()
	var env struct {
		Data []struct {
			Name string `json:"name"`
			Run  struct {
				Status string `json:"status"`
			} `json:"run"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Errorf("stdout is not one JSON object: %v\n%s", err, out)
	}
	for _, e := range env.Data {
		if e.Name == name {
			return e.Run.Status
		}
	}
	t.Errorf("nyx recon list --json does not list %s:\n%s", name, out)
	return ""
}

// nyx recon list reports an engagement's last run as in progress while another process holds its
// run lock, and as completed once that process releases it without starting a run.
func testRunLockListReportsInProgress(t *testing.T) {
	h := runLockSeeded(t)
	holder := holdRunLock(t, h.Engagement("a.com"))
	if out := runLockQuery(t, h, "list"); !strings.Contains(out, "in progress") {
		t.Errorf("nyx recon list during a run does not say it is in progress:\n%s", out)
	}
	if got := runLockListStatus(t, runLockQuery(t, h, "list", "--json"), "a.com"); got != "in-progress" {
		t.Errorf("nyx recon list --json during a run: status %q, want in-progress", got)
	}

	holder.stop()
	if out := runLockQuery(t, h, "list"); strings.Contains(out, "in progress") {
		t.Errorf("nyx recon list with no run says one is in progress:\n%s", out)
	}
	if got := runLockListStatus(t, runLockQuery(t, h, "list", "--json"), "a.com"); got != "completed" {
		t.Errorf("nyx recon list --json after the holder released the lock: status %q, want completed", got)
	}
}

// A run can always start while queries test its lock: with another process asking
// engagement.Running and running nyx recon list continuously, engagement.Open never fails, LOCKED
// or otherwise, and the queries see the run in progress and never fail either.
func testRunLockQueriesNeverBlockARun(t *testing.T) {
	h := runLockSeeded(t)
	dir := h.Engagement("a.com")
	queries := startRunLockChild(t, runLockQueryEnv, dir, runLockReady)

	opens := 0
	for deadline := time.Now().Add(2 * time.Second); opens < 100 || time.Now().Before(deadline); opens++ {
		eng, err := engagement.Open(dir, engagement.Options{})
		if _, locked := errors.AsType[*engagement.LockedError](err); locked {
			t.Fatalf("Open %d while queries run: LOCKED: %v", opens, err)
		}
		if err != nil {
			t.Fatalf("Open %d while queries run: %v", opens, err)
		}
		time.Sleep(5 * time.Millisecond)
		if err := eng.Close(); err != nil {
			t.Fatalf("Close %d: %v", opens, err)
		}
	}

	last := queries.stop()
	var r runLockReport
	if err := json.Unmarshal([]byte(last), &r); err != nil {
		t.Fatalf("the query loop's report %q: %v", last, err)
	}
	t.Logf("%d opens; query loop: %+v", opens, r)
	if r.Errors != 0 || r.Failed != 0 {
		t.Errorf("queries failed while runs started: %+v", r)
	}
	if r.Queries == 0 || r.Held+r.Free == 0 {
		t.Errorf("the query loop asked nothing: %+v", r)
	}
	if r.Held == 0 {
		t.Errorf("the query loop never saw a run in progress across %d opens: %+v", opens, r)
	}
}
