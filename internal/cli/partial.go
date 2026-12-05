package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// procedureCounts writes counts as "procedure n, procedure n".
func procedureCounts(counts []report.ProcedureCount) string {
	parts := make([]string, len(counts))
	for i, c := range counts {
		parts[i] = fmt.Sprintf("%s %d", c.Procedure, c.N)
	}
	return strings.Join(parts, ", ")
}

func sumCounts(counts []report.ProcedureCount) int {
	n := 0
	for _, c := range counts {
		n += c.N
	}
	return n
}

// reconStop says why a run stopped before it did all its work, other than a signal.
type reconStop struct {
	deadline bool
	// relayDown is the error that made the SOCKS5 relay unusable, or nil.
	relayDown error
	// relay is the relay the run used, as host:port, or "" without one.
	relay string
}

// newReconStop says why a run that ended with runErr stopped, given the relay it used and the
// error that made the relay unusable, if any. A relay that went down after another cause (the
// deadline, a signal) stopped the run did not stop it, so it is left out and the partial error
// names that cause rather than the relay.
func newReconStop(runErr error, relay string, down error) reconStop {
	if down != nil && runErr != nil && !errors.Is(runErr, down) {
		down = nil
	}
	return reconStop{deadline: errors.Is(runErr, errDeadline), relay: relay, relayDown: down}
}

// partialError reports deadline-limited or failed work after results are written, or nil for a
// complete run. Its retry hint preserves the original invocation without --redo. If a deadline
// allowed no successes, the hint asks for a longer timeout and the error is non-transient.
// Failures caused solely by rejected keys are also non-transient. An unusable relay stops the run
// with the work kept, and jobs left for a relay without IPv6 make the run partial too.
func partialError(args []string, timeout string, stop reconStop, res run.Result) *clierr.Error {
	failed := sumCounts(res.Summary.FailedJobs)
	e := &clierr.Error{Code: clierr.Partial, Hint: invocationHint(args)}
	if stop.relayDown != nil {
		e.Message = stop.relayDown.Error() + "; the remaining work is kept for the next run"
		e.Transient = true
		return e
	}
	if !stop.deadline && failed == 0 && res.RelayPending == 0 {
		return nil
	}
	if !stop.deadline {
		if failed > 0 {
			e.Message = fmt.Sprintf("%d jobs failed: %s", failed, procedureCounts(res.Summary.FailedJobs))
			e.Transient = failed > res.KeyRejected
		}
		e.Message = withRelayPending(e.Message, stop.relay, res.RelayPending)
		e.Transient = e.Transient || res.RelayPending > 0
		return e
	}
	cancelled := sumCounts(res.Cancelled)
	e.Message = fmt.Sprintf("the deadline (--timeout %s) stopped the run: %d jobs completed, %d cancelled", timeout, res.Completed, cancelled)
	if cancelled > 0 {
		e.Message += " (" + procedureCounts(res.Cancelled) + ")"
	}
	if failed > 0 {
		e.Message += "; failed jobs: " + procedureCounts(res.Summary.FailedJobs)
	}
	e.Message = withRelayPending(e.Message, stop.relay, res.RelayPending)
	e.Transient = res.Succeeded > 0
	if !e.Transient {
		e.Hint = fmt.Sprintf("raise --timeout: no job succeeded within %s", timeout)
	}
	return e
}

// withRelayPending adds the IPv6 jobs a relay without IPv6 left for the next run to a message.
func withRelayPending(msg, relay string, pending int) string {
	if pending == 0 {
		return msg
	}
	text := fmt.Sprintf("the SOCKS5 relay %s doesn't support IPv6; %d IPv6 jobs are kept for the next run", relay, pending)
	if msg == "" {
		return text
	}
	return msg + "; " + text
}
