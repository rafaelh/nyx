package procedures_test

import (
	"testing"
)

// Timer cancellation keeps rate-limit waits from failing early as they would under a context
// deadline.
func TestTimeout_JobWaitingOnTheLimiterIsNotAFailure(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"a.example": {"www.a.example"}}, nil)
	code := w.run("--rate-per-source", "1", "--concurrency", "6", "--timeout", "4s", "--passive",
		"a.example", "b.example", "c.example", "d.example", "e.example", "f.example")
	if code != 7 {
		t.Fatalf("exit %d\n%s", code, w.h.Stderr.String())
	}
	env := w.h.Envelope()
	if env.Meta.JobsCancelled == 0 {
		t.Fatalf("no job was waiting when the timer fired: %+v", env.Meta)
	}
	if got := w.h.FailedJobs(""); len(got) != 0 {
		t.Errorf("jobs waiting on the limiter were recorded as failed: %v", got)
	}
}
