package store_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// crashChildDB names, to the child process of the interrupted-transaction test, the database it
// writes.
const crashChildDB = "NYX_STORE_TEST_CRASH_DB"

// A process killed inside a job's transaction leaves neither the job's attempt nor its
// observations: they roll back together, and what was committed before stays.
func TestComplete_InterruptedTransactionLeavesNeitherAttemptNorObservations(t *testing.T) {
	t.Parallel()
	if p := os.Getenv(crashChildDB); p != "" { //nolint:forbidigo // set only by this test, for its child process
		crashChild(t, p)
		return
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "state.db")
	c := newClock()
	s, err := store.Open(p, store.Options{Clock: c.now})
	if err != nil {
		t.Fatal(err)
	}
	r1 := request("r1", 1)
	s.Complete("st", "j1", []store.Obs{{Kind: "x", Key: "a"}}, r1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	ff := filepath.Join(dir, "fault")
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "NYX_") }) //nolint:forbidigo // the child inherits the process environment, without the developer's NYX_* settings
	env = append(env, crashChildDB+"="+p, "NYX_FAULT=in-job-tx", "NYX_FAULT_FILE="+ff)
	cmd.Env = env
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.After(30 * time.Second)
wait:
	for {
		if _, err := os.Stat(ff); err == nil {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("the child exited (%v) without reaching the fault point:\n%s", err, out)
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Logf("the child ended: %v", <-exited)
			t.Fatalf("the child did not reach the fault point:\n%s", out)
		case <-time.After(10 * time.Millisecond):
			continue wait
		}
	}
	_ = cmd.Process.Kill()
	t.Logf("the child ended: %v", <-exited)

	if got := attemptCount(t, p); got != "1" {
		t.Errorf("attempts = %s, want only the committed job's", got)
	}
	if got := dbStrings(t, p, "SELECT kind||'/'||key||'|'||producer||'|'||job_key FROM observations"); !slices.Equal(got, []string{"x/a|st|j1"}) {
		t.Errorf("observations = %q, want only the committed job's", got)
	}
	if got := jobRows(t, p); !slices.Equal(got, []string{"st|j1"}) {
		t.Errorf("jobs = %q, want only the committed job", got)
	}
	reqs, _ := references(t, p, store.Ref{Kind: "x", Key: "a"})
	wantRequests(t, "the committed job's record", reqs, r1)
}

// crashChild completes a job with requests on the database at p and waits for it to commit,
// which the fault point stops it doing.
func crashChild(t *testing.T, p string) {
	t.Helper()
	s, err := store.Open(p, store.Options{Clock: newClock().now})
	if err != nil {
		t.Fatal(err)
	}
	s.Complete("st", "j2", []store.Obs{{Kind: "x", Key: "b"}, {Kind: "x", Key: "c"}}, request("r2", 2), request("r3", 3))
	_ = s.Flush()
	t.Fatal("the job's transaction committed without stopping at the fault point")
}
