package iplookup

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/batch"
)

var testRelay = netip.MustParseAddrPort("127.0.0.1:1080")

// While a relay is set, a single-label name is invalid with or without --active, and the hint says
// a relay is set. Other inputs classify as without a relay.
func TestParseInputsViaRelay(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		p := ParseInputs([]string{"intranet", "example.com", "8.8.4.4"}, active, RelayNoLocal, "")
		in := p.Inputs[0]
		if in.Class != ClassInvalid || in.Err.Code != clierr.InvalidInput || in.Err.Hint != RelayNoLocal || strings.Contains(in.Err.Hint, "--active") {
			t.Errorf("active=%v: single label %+v", active, in)
		}
		if p.Inputs[1].Class != ClassHostname || p.Inputs[2].Class != ClassAddress {
			t.Errorf("active=%v: %+v, %+v", active, p.Inputs[1], p.Inputs[2])
		}
	}
	// Without a relay, --active still accepts the single label.
	if in := ParseInputs([]string{"intranet"}, true, "", "").Inputs[0]; in.Class != ClassHostname || !in.SingleLabel {
		t.Errorf("without a relay: %+v", in)
	}
}

// A relay that stopped the call fails the address even where a local list answered, with the
// relay's message alone and its hint; another failure keeps the record, as before.
func TestOutcome_ARelayThatIsDownFailsTheAddress(t *testing.T) {
	t.Parallel()
	e, _ := batch.RelayFailure(&egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayUnusable})
	down := relayFailure(SourceCymru, e)
	rd := AddressResult{Record: pub("8.8.4.4", down, relayFailure(SourceRDAP, e)), Asked: twoSources, Answered: true}
	records, metaErrs, err := Outcome([]InputResult{given("8.8.4.4", "8.8.4.4")}, []AddressResult{rd}, cmd)
	if len(records) != 0 || err == nil || err.Code != clierr.NetworkError || !err.Transient || len(metaErrs) != 1 {
		t.Fatalf("records %v, error %+v, meta %v", records, err, metaErrs)
	}
	if got := metaErrs[0].Message; got != down.Message || strings.Contains(got, ";") {
		t.Errorf("message %q, want the relay's alone: %q", got, down.Message)
	}
	other := AddressResult{Record: pub("8.8.4.4", fail(SourceCymru, clierr.NetworkError, true)), Asked: twoSources, Answered: true}
	if records, _, _ := Outcome([]InputResult{given("8.8.4.4", "8.8.4.4")}, []AddressResult{other}, cmd); len(records) != 1 {
		t.Errorf("another failure dropped the record: %v", records)
	}
}

// A relay failure is a failure of its kind in every place a source fails, and a deadline is still a
// timeout.
func TestFailures_RelayErrors(t *testing.T) {
	t.Parallel()
	unusable := &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayUnusable}
	rejected := &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayAuth}
	ctx := context.Background()
	s := &state{cfg: Config{}}
	for _, c := range []struct {
		err  error
		code clierr.Code
		tr   bool
	}{{unusable, clierr.NetworkError, true}, {rejected, clierr.AuthFailed, false}} {
		wrapped := fmt.Errorf("Get %q: %w", "http://x/y", c.err)
		for name, f := range map[string]Failure{
			"dns":  dnsFailure(ctx, SourceCymru, c.err),
			"http": s.httpFailure(ctx, SourceRDAP, &transportError{wrapped}),
		} {
			if f.Code != c.code || f.Transient != c.tr || f.relayErr == nil || f.Message != c.err.Error() {
				t.Errorf("%s: %+v, want %s transient=%v, message %q", name, f, c.code, c.tr, c.err.Error())
			}
		}
		if e := resolverFailure(ctx, "a.example.com", c.err); e.Code != c.code || e.Transient != c.tr || e.Message != c.err.Error() {
			t.Errorf("resolve: %+v", e)
		}
	}
	// A relay error that came after the deadline is the deadline's.
	dead, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	<-dead.Done()
	if f := dnsFailure(dead, SourceCymru, unusable); f.Code != clierr.Timeout || f.relayErr != nil {
		t.Errorf("after the deadline: %+v", f)
	}
	// One connection that the relay failed is only a network failure of that source.
	one := &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayFailed, HasReply: true, Reply: 1}
	if f := dnsFailure(ctx, SourceCymru, one); f.relayErr != nil || f.Code != clierr.NetworkError || !f.Transient {
		t.Errorf("one connection: %+v", f)
	}
}

// A probe that the relay can't carry to an IPv6 address fails the address once, and warns once per
// message; a relay that is unusable is its own failure.
func TestRunProbe_RelayFailures(t *testing.T) {
	t.Parallel()
	noV6 := &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayNoIPv6, HasReply: true, Reply: 8, Dest: "[2001:db8::1]:22"}
	tcp := &fakeTCP{fn: func(context.Context, int) (egress.TCPResult, error) { return nil, noV6 }}
	var mu sync.Mutex
	var warned []string
	warn := func(m string) { mu.Lock(); warned = append(warned, m); mu.Unlock() }
	o := runProbe(context.Background(), egress.Probe{TCP: tcp},
		probeJob{Addr: netip.MustParseAddr("2001:db8::1"), Ports: []int{21, 22}, Warn: warn})
	f := o.Failure
	if f == nil || f.Code != clierr.NetworkError || !f.Transient || f.relayErr != nil || !strings.Contains(f.Message, "doesn't support IPv6") {
		t.Fatalf("failure %+v", f)
	}
	for _, p := range o.Ports {
		if p.State != PortNotProbed {
			t.Errorf("port %d is %s", p.Port, p.State)
		}
	}
	if len(warned) == 0 || !strings.Contains(warned[0], "IPv6") || !strings.Contains(warned[0], testRelay.String()) || strings.Contains(warned[0], "2001") {
		t.Errorf("warnings %q, want one naming the relay and IPv6, with no address", warned)
	}

	down := &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayUnusable}
	tcp = &fakeTCP{fn: func(context.Context, int) (egress.TCPResult, error) { return nil, down }}
	o = runProbe(context.Background(), egress.Probe{TCP: tcp}, probeJob{Addr: netip.MustParseAddr("8.8.4.4"), Ports: []int{22}})
	if f := o.Failure; f == nil || f.relayErr == nil || f.Code != clierr.NetworkError {
		t.Errorf("unusable relay: %+v", f)
	}
}

// With no local resolver (a relay is set), a non-public address's PTR is not looked up under
// --active, and nothing fails.
func TestNonPublicSources_NoLocalResolverNoPTR(t *testing.T) {
	t.Parallel()
	s := newState(Config{Fields: AllFields(true, false)})
	rec := Record{Address: "10.0.0.5"}
	runs := &sourceRuns{}
	s.nonPublicSources(context.Background(), &rec, netip.MustParseAddr("10.0.0.5"), runs)
	if rec.PTR == nil || len(rec.PTR) != 0 || len(rec.Failures) != 0 {
		t.Errorf("ptr %v, failures %v", rec.PTR, rec.Failures)
	}
}
