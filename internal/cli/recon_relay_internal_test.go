package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// A run stopped by an unusable relay says so and keeps the work, whatever else it held, and a
// run that left IPv6 jobs for a relay without IPv6 is partial and transient even with no failure.
func TestPartialError_Relay(t *testing.T) {
	t.Parallel()
	failed := []report.ProcedureCount{{Procedure: "ports", N: 2}}
	const relay = "127.0.0.1:1080"
	down := errors.New("the SOCKS5 relay " + relay + " is unusable: it closed the connection")
	for _, c := range []struct {
		name      string
		stop      reconStop
		res       run.Result
		want      string
		transient bool
	}{
		{"unusable", reconStop{relayDown: down, relay: relay}, run.Result{Summary: report.Summary{FailedJobs: failed}},
			down.Error() + "; the remaining work is kept for the next run", true},
		{"pending only", reconStop{relay: relay}, run.Result{RelayPending: 3},
			"the SOCKS5 relay 127.0.0.1:1080 doesn't support IPv6; 3 IPv6 jobs are kept for the next run", true},
		{"failed and pending", reconStop{relay: relay}, run.Result{RelayPending: 1, KeyRejected: 2, Summary: report.Summary{FailedJobs: failed}},
			"2 jobs failed: ports 2; the SOCKS5 relay 127.0.0.1:1080 doesn't support IPv6; 1 IPv6 jobs are kept for the next run", true},
		{"deadline and pending", reconStop{deadline: true, relay: relay}, run.Result{Completed: 4, Succeeded: 4, RelayPending: 2},
			"the deadline (--timeout 1m) stopped the run: 4 jobs completed, 0 cancelled; the SOCKS5 relay 127.0.0.1:1080 doesn't support IPv6; 2 IPv6 jobs are kept for the next run", true},
	} {
		e := partialError([]string{"recon", "a.com"}, "1m", c.stop, c.res)
		if e == nil || e.Code != clierr.Partial || e.Message != c.want || e.Transient != c.transient {
			t.Errorf("%s: error = %+v, want PARTIAL %q (transient %v)", c.name, e, c.want, c.transient)
		}
	}
	if e := partialError(nil, "", reconStop{relay: relay}, run.Result{}); e != nil {
		t.Errorf("a complete run with a relay gave %v, want nil", e)
	}
}

// A --socks5 value that might hold credentials is left out of its problem's input and message,
// while one without an @ is quoted.
func TestEffectiveRelay_InvalidValueWithAtIsNotQuoted(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		raw    string
		quoted bool
	}{
		{"alice:hunter2pass@relay.example.com:1080", false},
		{"relay.example.com:1080", true},
	} {
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		socks5Flag(fs)
		if err := fs.Parse([]string{"--socks5", c.raw}); err != nil {
			t.Fatal(err)
		}
		var probs clierr.Problems
		if r := effectiveRelay(fs, config.Relay{}, &probs); r.Set() {
			t.Errorf("%q: relay %v is set despite its invalid value", c.raw, r)
		}
		e := probs.Usage("nyx --help")
		if e == nil || e.Code != clierr.InvalidInput {
			t.Fatalf("%q: error %+v, want INVALID_INPUT", c.raw, e)
		}
		input, _ := e.Input.(map[string][]string)
		if _, ok := input["socks5"]; !ok {
			t.Errorf("%q: input %v has no socks5 entry", c.raw, e.Input)
		}
		got := e.Message + " " + strings.Join(input["socks5"], " ")
		if has := strings.Contains(got, "relay.example.com"); has != c.quoted {
			t.Errorf("%q: message and input %q quote the value = %v, want %v", c.raw, got, has, c.quoted)
		}
		if strings.Contains(got, "hunter2pass") || strings.Contains(got, "alice") {
			t.Errorf("%q: message and input %q hold the credentials", c.raw, got)
		}
	}
}

// A failure to close the engagement is reported even when the run was stopped by a relay that
// rejected the credentials.
func TestReconFailure_CloseErrorBeatsRelayAuth(t *testing.T) {
	t.Parallel()
	closeErr := errors.New("cannot save the state")
	auth := &egress.RelayError{Kind: egress.ErrRelayAuth}
	stop := reconStop{relayDown: auth, relay: "127.0.0.1:1080"}
	if got := reconFailure(context.Background(), &invocation{}, nil, closeErr, stop); !errors.Is(got, closeErr) {
		t.Errorf("reconFailure = %v, want the close error", got)
	}
	got := reconFailure(context.Background(), &invocation{}, nil, nil, stop)
	if e, ok := errors.AsType[*clierr.Error](got); !ok || e.Code != clierr.AuthFailed {
		t.Errorf("without a close error: reconFailure = %v, want AUTH_FAILED", got)
	}
}

// A run error the relay going down did not cause still fails the run, rather than being taken
// for a relay stop and followed by an empty summary.
func TestReconFailure_UnrelatedRunErrorBeatsRelayDown(t *testing.T) {
	t.Parallel()
	runErr := errors.New("cannot flush the state")
	auth := &egress.RelayError{Kind: egress.ErrRelayAuth}
	stop := reconStop{relayDown: auth, relay: "127.0.0.1:1080"}
	if got := reconFailure(context.Background(), &invocation{}, runErr, nil, stop); !errors.Is(got, runErr) {
		t.Errorf("reconFailure = %v, want the run error", got)
	}
	got := reconFailure(context.Background(), &invocation{}, auth, nil, stop)
	if e, ok := errors.AsType[*clierr.Error](got); !ok || e.Code != clierr.AuthFailed {
		t.Errorf("relay error as the run's cause: reconFailure = %v, want AUTH_FAILED", got)
	}
}

// A relay that went down after the deadline stopped the run did not stop it: the partial error
// names the deadline, and a relay that rejected the credentials then is not AUTH_FAILED. A relay
// whose error is the run's cause, or that went down in a run that ended cleanly, still stopped it.
func TestNewReconStop_RelayDownAfterDeadline(t *testing.T) {
	t.Parallel()
	const relay = "127.0.0.1:1080"
	auth := &egress.RelayError{Kind: egress.ErrRelayAuth}
	deadlineErr := fmt.Errorf("run interrupted: %w", errDeadline)
	stop := newReconStop(deadlineErr, relay, auth)
	if !stop.deadline || stop.relayDown != nil {
		t.Fatalf("deadline then relay down: stop = %+v, want the deadline without the relay", stop)
	}
	if got := reconFailure(context.Background(), &invocation{}, deadlineErr, nil, stop); got != nil {
		t.Errorf("deadline then relay down: reconFailure = %v, want nil so the summary is written", got)
	}
	e := partialError([]string{"recon", "a.com"}, "1m", stop, run.Result{Completed: 1, Succeeded: 1})
	if e == nil || !strings.HasPrefix(e.Message, "the deadline (--timeout 1m) stopped the run") {
		t.Errorf("deadline then relay down: partial error = %+v, want the deadline named", e)
	}
	for _, runErr := range []error{nil, fmt.Errorf("run interrupted: %w", auth)} {
		if s := newReconStop(runErr, relay, auth); s.relayDown == nil {
			t.Errorf("run error %v: stop = %+v, want the relay kept", runErr, s)
		}
	}
}

// A relay error that names the credentials but that RelayFailure does not map is returned as it
// is, never as a nil *clierr.Error held in a non-nil error.
func TestReconFailure_UnmappedRelayAuthIsNotNilError(t *testing.T) {
	t.Parallel()
	bare := fmt.Errorf("relay said no: %w", egress.ErrRelayAuth)
	got := reconFailure(context.Background(), &invocation{}, nil, nil, reconStop{relayDown: bare})
	if !errors.Is(got, bare) {
		t.Errorf("reconFailure = %#v, want the relay error", got)
	}
}
