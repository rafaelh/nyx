package procedures_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// The relay failure tests: what a relay that refuses, fails, breaks or lacks IPv6 does to a recon
// run. None of it may become a port state or a negative answer.

// reconIPv6Message is the PARTIAL error of a run that kept IPv6 jobs for the next run.
var reconIPv6Message = regexp.MustCompile(`^the SOCKS5 relay (\S+) doesn't support IPv6; (\d+) IPv6 jobs are kept for the next run$`)

// reconPoll polls cond until it holds or the time runs out, reporting whether it held.
func reconPoll(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// An interrupt while the relay holds the handshake is an interrupt, not an unusable relay, and
// shows no credential.
func TestRelayRecon_InterruptDuringTheHandshake(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.h.Egress.ConnectTimeout = 10 * time.Second // the relay's stall outlasts the test
			rd.relay.SetHandshake(egresstest.HandshakeStall)
			rd.h.Relay(rd.relay.Addr, reconRelayUser, reconRelayPass)
			rd.h.Signals = make(chan os.Signal, 2)
			done := make(chan struct{})
			go func() {
				if reconPoll(5*time.Second, func() bool {
					select {
					case <-done:
						return true
					default:
					}
					return slices.ContainsFunc(rd.relay.Sessions(), func(s egresstest.Session) bool { return s.Methods != nil })
				}) {
					rd.h.Signals <- os.Interrupt
				}
			}()
			start := time.Now()
			code := rd.run(jsonMode, "--debug")
			close(done)
			if code != 130 {
				t.Fatalf("exit %d, want 130\nstderr %s", code, rd.h.Stderr.String())
			}
			f := rd.h.TheError(jsonMode)
			if f.Code != "INTERRUPTED" || strings.Contains(f.Message, "unusable") {
				t.Errorf("error = %s %q, want INTERRUPTED and not an unusable relay", f.Code, f.Message)
			}
			if strings.Contains(rd.h.Stderr.String()+rd.h.EventText(), "unusable") {
				t.Error("the interrupted run reports the relay as unusable")
			}
			if l := reconLeaks(rd.h); len(l) > 0 {
				t.Errorf("a credential leaked: %v", l)
			}
			if el := time.Since(start); el > 5*time.Second {
				t.Errorf("the interrupt took %v to end the run", el)
			}
		})
	}
}

// unresolvedKeys are the names the engagement holds a negative answer (kind unresolved) for.
func unresolvedKeys(h *clitest.Harness) []string {
	return clitest.QueryStrings(h.T, h.OpenDB(clitest.Engagement), "SELECT DISTINCT key FROM observations WHERE kind='unresolved'")
}

// --- DNS through the relay ---

// When the relay refuses every resolver, the run says so once, naming the resolvers and the
// relay, stops as for an unusable relay, and the next run resumes.
func TestRelayRecon_ResolversRefusedStopsTheRun(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 3)
	for _, r := range rd.resolvers {
		rd.relay.Script(r, egresstest.Action{Rep: egresstest.RepNotAllowed})
	}
	f := rd.h.Partial(rd.run(false), false)
	for _, want := range append([]string{"refuses connections to the resolvers", rd.relay.Addr}, rd.resolvers...) {
		if !strings.Contains(f.Message, want) {
			t.Errorf("error = %q, want it to name %q", f.Message, want)
		}
	}
	if !f.Transient {
		t.Error("the error is not transient; the remaining work is kept for the next run")
	}
	if n := strings.Count(rd.h.Stdout.String()+rd.h.Stderr.String(), "refuses connections to the resolvers"); n != 1 {
		t.Errorf("the refusal is reported %d times, want once:\n%s", n, rd.h.Stderr.String())
	}
	if rd.resolved() {
		t.Error("the lookup of example.com was recorded as complete")
	}
	if got := unresolvedKeys(rd.h); len(got) != 0 {
		t.Errorf("negative answers were recorded for %v", got)
	}

	for _, r := range rd.resolvers {
		rd.relay.Script(r, egresstest.Action{})
	}
	if code := rd.run(true); code != 0 {
		t.Fatalf("the next run: exit %d\n%s", code, rd.h.Stderr.String())
	}
	if !rd.resolved() {
		t.Error("the next run did not resolve example.com")
	}
	if rd.aroundRelay() != 0 {
		t.Error("a lookup went around the relay")
	}
}

// When the relay fails the connection to every resolver, the lookup fails transiently: the job is
// retried, and no negative answer is recorded.
func TestRelayRecon_EveryResolverFailingIsTransient(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 3)
	for _, r := range rd.resolvers {
		rd.relay.Script(r, egresstest.Action{Rep: egresstest.RepGeneralFailure})
	}
	code := rd.run(true, "--debug")
	partialFailed(rd.h, code, "resolve", 1)
	if fails := rd.h.FailedJobs("resolve"); len(fails) != 1 || fails[0].Key != "example.com" {
		t.Errorf("failed resolve jobs = %+v, want example.com", fails)
	}
	if rd.resolved() {
		t.Error("the lookup of example.com was recorded as complete")
	}
	if got := unresolvedKeys(rd.h); len(got) != 0 {
		t.Errorf("negative answers were recorded for %v", got)
	}
	dests := rd.relay.Dests()
	for _, r := range rd.resolvers {
		if !slices.Contains(dests, r) {
			t.Errorf("the resolver %s was never tried through the relay; it saw %v", r, dests)
		}
	}

	for _, r := range rd.resolvers {
		rd.relay.Script(r, egresstest.Action{})
	}
	if code := rd.run(true); code != 0 {
		t.Fatalf("the next run: exit %d\n%s", code, rd.h.Stderr.String())
	}
	if !rd.resolved() {
		t.Error("the failed lookup was not retried on the next run")
	}
}

// --- Target connections the relay refuses or fails ---

// A port check the relay refuses (0x02) fails, naming the relay, address and port, and is retried.
func TestRelayRecon_RefusedPortCheckFails(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.sweepList = []int{8080, 9090}
	rw.serve("203.0.113.250", 8080, hello)
	rw.serve("203.0.113.250", 9090, hello)
	const dest = "203.0.113.250:8080"
	rw.relay.Script(dest, egresstest.Action{Rep: egresstest.RepNotAllowed})
	rw.setRelay(rw.relay)
	partialFailed(rw.h, rw.run(true, "--debug", "--crawl-pages", "0"), "ports", 1)
	fails := rw.h.FailedJobs("ports")
	if len(fails) != 1 || fails[0].Key != dest {
		t.Fatalf("failed port jobs = %+v, want %s", fails, dest)
	}
	for _, want := range []string{rw.relay.Addr, dest, "refused"} {
		if !strings.Contains(fails[0].Err, want) {
			t.Errorf("the failure %q does not name %q", fails[0].Err, want)
		}
	}
	if !slices.ContainsFunc(rw.h.DebugLines(), func(l string) bool { return strings.Contains(l, dest) && strings.Contains(l, rw.relay.Addr) }) {
		t.Errorf("no --debug line names the relay and %s:\n%s", dest, rw.h.Stderr.String())
	}
	if got := rw.checked(); slices.Contains(got, dest) || !slices.Contains(got, "203.0.113.250:9090") {
		t.Errorf("completed port checks = %v, want 203.0.113.250:9090 and not %s", got, dest)
	}
	if got := rw.openPortKeys(); !slices.Equal(got, []string{"203.0.113.250:9090"}) {
		t.Errorf("open ports = %v, want only 203.0.113.250:9090", got)
	}

	rw.relay.Script(dest, egresstest.Action{})
	rw.mustRun(true, "--crawl-pages", "0")
	if got := rw.openPortKeys(); !slices.Contains(got, dest) {
		t.Errorf("the next run's open ports = %v, want %s checked again", got, dest)
	}
}

// A procedure that ignores a failed request (the probe's favicon fetch) still doesn't complete its
// job when the relay refused that request.
func TestRelayRecon_IgnoredRelayFailureLeavesTheJobIncomplete(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	var connects atomic.Int32
	rw.relay.Decide(func(c egresstest.Connect) (egresstest.Action, bool) {
		if c.Dest() == "203.0.113.250:80" && connects.Add(1) > 1 {
			return egresstest.Action{Rep: egresstest.RepNotAllowed}, true // the page is fetched, the favicon refused
		}
		return egresstest.Action{}, false
	})
	rw.setRelay(rw.relay)
	rw.h.Partial(rw.run(true, "--debug", "--crawl-pages", "0"), true)
	if connects.Load() < 2 {
		t.Fatalf("the relay saw %d connections to 203.0.113.250:80, want the page and then the favicon", connects.Load())
	}
	if slices.Contains(rw.completedKeys("httpprobe"), "example.com:80") {
		t.Error("the probe of example.com:80 was completed though the relay refused its favicon request")
	}
	if !slices.ContainsFunc(rw.h.FailedJobs("httpprobe"), func(f clitest.JobFailure) bool { return f.Key == "example.com:80" }) {
		t.Errorf("failed probe jobs = %+v, want example.com:80", rw.h.FailedJobs("httpprobe"))
	}

	rw.relay.Decide(func(egresstest.Connect) (egresstest.Action, bool) { return egresstest.Action{}, false })
	rw.mustRun(true, "--crawl-pages", "0")
	if !slices.Contains(rw.completedKeys("httpprobe"), "example.com:80") {
		t.Error("the next run did not complete the probe of example.com:80")
	}
	rw.wantServices("http://example.com")
}

// Other relay failures to a target connection fail only that job, which the next run retries.
func TestRelayRecon_RelayFailureFailsOnlyThatJob(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		action egresstest.Action
	}{
		{"general failure", egresstest.Action{Rep: egresstest.RepGeneralFailure}},
		{"command not supported", egresstest.Action{Rep: egresstest.RepCmdNotSupported}},
		{"unknown reply", egresstest.Action{Rep: 0x09}},
		{"closed after the request", egresstest.Action{Close: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rw := newReconRelayWorld(t)
			rw.sweepList = []int{8080, 9090}
			rw.serve("203.0.113.250", 9090, hello)
			const dest = "203.0.113.250:8080"
			rw.relay.Script(dest, c.action)
			rw.setRelay(rw.relay)
			partialFailed(rw.h, rw.run(true, "--debug", "--crawl-pages", "0"), "ports", 1)
			fails := rw.h.FailedJobs("ports")
			if len(fails) != 1 || fails[0].Key != dest || !strings.Contains(fails[0].Err, rw.relay.Addr) {
				t.Errorf("failed port jobs = %+v, want %s, naming the relay %s", fails, dest, rw.relay.Addr)
			}
			if got := rw.checked(); slices.Contains(got, dest) || !slices.Contains(got, "203.0.113.250:9090") {
				t.Errorf("completed port checks = %v, want 203.0.113.250:9090 and not %s", got, dest)
			}
			if got := rw.openPortKeys(); !slices.Equal(got, []string{"203.0.113.250:9090"}) {
				t.Errorf("open ports = %v, want only 203.0.113.250:9090", got)
			}

			rw.relay.Script(dest, egresstest.Action{})
			rw.mustRun(true, "--crawl-pages", "0")
			if !slices.Contains(rw.checked(), dest) {
				t.Errorf("the next run did not check %s again", dest)
			}
		})
	}
}

// --- An unusable relay ---

// A relay that can't be reached, stalls or fails the handshake stops the run once: exit 7, the
// summary written, and a working relay does the remaining work on the next run.
func TestRelayRecon_UnusableRelayStopsTheRun(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		breakRelay func(*egresstest.SOCKS5)
	}{
		{"closed", func(s *egresstest.SOCKS5) { s.Close() }},
		{"stalls", func(s *egresstest.SOCKS5) { s.SetHandshake(egresstest.HandshakeStall) }},
		{"bad version", func(s *egresstest.SOCKS5) { s.SetHandshake(egresstest.HandshakeBadVersion) }},
	} {
		for _, jsonMode := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				rd := newReconRelayDNS(t, 1)
				c.breakRelay(rd.relay)
				wantStoppedThenResumed(t, rd, jsonMode)
			})
		}
	}
}

// wantStoppedThenResumed checks a run through an unusable relay stops once with the summary written,
// and that a run through a working relay then does all the remaining work.
func wantStoppedThenResumed(t *testing.T, rd *reconRelayDNS, jsonMode bool) {
	t.Helper()
	f := rd.h.Partial(rd.run(jsonMode), jsonMode) // the summary is on stdout
	wantReconUnusable(t, f, rd.relay.Addr)
	if n := strings.Count(rd.h.Stdout.String()+rd.h.Stderr.String(), "is unusable"); n != 1 {
		t.Errorf("the problem is reported %d times, want once:\n%s\n%s", n, rd.h.Stdout.String(), rd.h.Stderr.String())
	}
	if rd.resolved() {
		t.Error("the lookup of example.com was recorded as complete")
	}
	first := reconStoredJobs(rd.h, clitest.Engagement)

	working := rd.newRelay()
	rd.h.Relay(working.Addr)
	if code := rd.run(true); code != 0 {
		t.Fatalf("the next run: exit %d\n%s", code, rd.h.Stderr.String())
	}
	if !rd.resolved() {
		t.Error("the next run did not resolve example.com")
	}
	if second := reconJobsCompleted(rd.h); reconStoredJobs(rd.h, clitest.Engagement) != first+second || second == 0 {
		t.Errorf("the next run completed %d jobs; %d were stored before it and %d after", second, first, reconStoredJobs(rd.h, clitest.Engagement))
	}
	if code := rd.run(true, "--resume"); code != 0 || reconJobsCompleted(rd.h) != 0 {
		t.Errorf("a third run: exit %d, %d jobs completed; want 0 and none left", code, reconJobsCompleted(rd.h))
	}
	if rd.aroundRelay() != 0 {
		t.Error("a lookup went around the relay")
	}
}

// When the relay is lost mid-run, the jobs in flight are not recorded, and the next run with a
// working relay does them.
func TestRelayRecon_RelayLostMidRunKeepsJobsInFlight(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	var closed atomic.Bool
	lost := rw.relay
	lost.Decide(func(c egresstest.Connect) (egresstest.Action, bool) {
		if c.Dest() == "203.0.113.250:80" && closed.CompareAndSwap(false, true) {
			lost.Close() // this connection is carried; every later one is refused
		}
		return egresstest.Action{}, false
	})
	rw.setRelay(lost)
	f := rw.h.Partial(rw.run(true, "--crawl-pages", "0"), true)
	wantReconUnusable(t, f, lost.Addr)
	if !closed.Load() {
		t.Fatal("the run never asked the relay for 203.0.113.250:80")
	}
	if slices.Contains(rw.completedKeys("httpprobe"), "example.com:80") {
		t.Error("the probe of example.com:80, in flight when the relay was lost, was recorded")
	}
	first := reconJobsCompleted(rw.h)
	if stored := reconStoredJobs(rw.h, clitest.Engagement); stored != first {
		t.Errorf("%d jobs are stored, but the run reports %d completed", stored, first)
	}

	working := rw.newRelay()
	rw.setRelay(working)
	rw.mustRun(true, "--resume", "--crawl-pages", "0")
	second := reconJobsCompleted(rw.h)
	if !slices.Contains(rw.completedKeys("httpprobe"), "example.com:80") {
		t.Error("the next run did not complete the probe of example.com:80")
	}
	rw.wantServices("http://example.com")
	if stored := reconStoredJobs(rw.h, clitest.Engagement); stored != first+second {
		t.Errorf("%d jobs are stored after the runs completed %d and %d", stored, first, second)
	}
	rw.mustRun(true, "--resume", "--crawl-pages", "0")
	if n := reconJobsCompleted(rw.h); n != 0 {
		t.Errorf("a third run completed %d jobs, want none left", n)
	}
	if rw.aroundRelay() != 0 {
		t.Error("a connection went around the relay")
	}
}

// A relay that rejects the credentials ends the run with AUTH_FAILED and no summary.
func TestRelayRecon_RejectedCredentialsAreAuthFailed(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.relay.RequireAuth(reconRelayUser, "a-different-password")
			rd.h.Relay(rd.relay.Addr, reconRelayUser, reconRelayPass)
			f := rd.h.Failed(rd.run(jsonMode), 1, jsonMode) // no summary on stdout
			if f.Code != "AUTH_FAILED" || f.Transient {
				t.Errorf("error = %s %q (transient %v), want AUTH_FAILED, not transient", f.Code, f.Message, f.Transient)
			}
			if !strings.Contains(f.Message, rd.relay.Addr) {
				t.Errorf("error = %q, want it to name the relay %s", f.Message, rd.relay.Addr)
			}
			if rd.resolved() {
				t.Error("the lookup of example.com was recorded as complete")
			}
		})
	}
}

// --- A relay without IPv6 ---

// After the relay refuses an IPv6 address type, no more IPv6 target connections are sent; that
// work is kept, not failed, and done by the next run through a relay that has IPv6.
func TestRelayRecon_RelayWithoutIPv6KeepsIPv6Work(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.sweepList = []int{8080, 9090}
	rw.names("v6.example.com")
	rw.host("v6.example.com", "2001:db8:1::5")
	rw.serve("203.0.113.250", 9090, hello)
	rw.relay.Decide(func(c egresstest.Connect) (egresstest.Action, bool) {
		if c.Atyp == egresstest.AtypIPv6 {
			return egresstest.Action{Rep: egresstest.RepAddrNotSupported}, true
		}
		return egresstest.Action{}, false
	})
	rw.setRelay(rw.relay)
	args := []string{"--crawl-pages", "0", "--cidr", "2001:db8:1::/64", "--concurrency", "1", "--port-concurrency", "1"}
	f := rw.h.Partial(rw.run(true, args...), true)
	m := reconIPv6Message.FindStringSubmatch(f.Message)
	if m == nil || m[1] != rw.relay.Addr {
		t.Fatalf("error = %q, want \"the SOCKS5 relay %s doesn't support IPv6; N IPv6 jobs are kept for the next run\"", f.Message, rw.relay.Addr)
	}
	kept, _ := strconv.Atoi(m[2])
	warning := "the SOCKS5 relay " + rw.relay.Addr + " doesn't support IPv6; IPv6 target work is kept for the next run"
	if n := len(slices.DeleteFunc(rw.h.Messages("warning", ""), func(w string) bool { return w != warning })); n != 1 {
		t.Errorf("%d warnings %q, want 1", n, warning)
	}
	if failed, _ := rw.h.SummaryEvent()["failed"].(map[string]any); len(failed) != 0 {
		t.Errorf("failed_jobs = %v, want none: kept IPv6 work has not failed", failed)
	}
	v6 := func() int {
		return len(slices.DeleteFunc(rw.relay.Connects(), func(c egresstest.Connect) bool { return c.Atyp != egresstest.AtypIPv6 }))
	}
	if n := v6(); n != 1 {
		t.Errorf("the relay was asked for %d IPv6 connections, want 1: none after it refused the address type", n)
	}
	if got, want := rw.checked(), portKeys([]string{"203.0.113.250"}, rw.sweepList); !slices.Equal(got, want) {
		t.Errorf("completed port checks = %v, want the IPv4 ones %v", got, want)
	}
	if got := rw.openPortKeys(); !slices.Equal(got, []string{"203.0.113.250:9090"}) {
		t.Errorf("open ports = %v, want 203.0.113.250:9090", got)
	}
	if probes := rw.completedKeys("httpprobe"); !slices.Contains(probes, "example.com:80") ||
		slices.ContainsFunc(probes, func(k string) bool { return strings.HasPrefix(k, "v6.example.com:") }) {
		t.Errorf("completed probes = %v, want example.com's and none of v6.example.com's", probes)
	}

	rw.relay.Decide(func(egresstest.Connect) (egresstest.Action, bool) { return egresstest.Action{}, false })
	before := v6()
	rw.mustRun(true, slices.Concat(args, []string{"--resume"})...)
	if n := reconJobsCompleted(rw.h); n != kept || kept == 0 {
		t.Errorf("the next run completed %d jobs, want the %d IPv6 jobs kept", n, kept)
	}
	if got, want := rw.checked(), portKeys([]string{"203.0.113.250", "2001:db8:1::5"}, rw.sweepList); !slices.Equal(got, want) {
		t.Errorf("completed port checks = %v, want %v", got, want)
	}
	if v6() == before {
		t.Error("the next run sent no IPv6 connection through a relay that has IPv6")
	}
}
