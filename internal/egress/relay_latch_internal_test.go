package egress

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/config"
)

// slowEgress is an Egress through a relay whose limiters hold no token for a long time.
func slowEgress(t *testing.T, addr netip.Addr) (*Egress, *Relay) {
	t.Helper()
	rl := NewRelay(config.Relay{Addr: netip.MustParseAddrPort("127.0.0.1:1")}, nil)
	e := New(Options{Relay: rl, RatePerHost: 0.001, RatePerSource: 0.001, RateDNS: 0.001,
		ResolverAddrs: []string{"192.0.2.53:53"}, ConnectTimeout: time.Second})
	e.SetPolicy(ProbePolicy(addr, nil, []int{80, 443}))
	e.hostLimiter(addr).Allow() // spend the one token
	e.sourceLimiter("api.source.test").Allow()
	e.dnsLim.Allow()
	return e, rl
}

// promptly runs call and fails the test if it hasn't returned by the time a token would be due
// in any limiter, which is the wait a latched send must not make.
func promptly(t *testing.T, what string, call func(ctx context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- call(ctx) }()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatalf("%s waited for a rate limiter's token though the relay's latch had already said no", what)
		return nil
	}
}

// Once the relay is down, every client returns the relay's error without waiting for a rate
// limiter's token.
func TestRelayDownSkipsTheLimiters(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.0.2.7")
	e, rl := slowEgress(t, addr)
	down := &RelayError{Relay: rl.Addr(), Kind: ErrRelayUnusable}
	_ = rl.setDown(down)
	clients := e.Clients(false, []string{"api.source.test"})
	probe := Probe{TCP: &targetTCP{e: e}, TLS: &targetTLS{e: e}}
	for _, c := range []struct {
		name string
		call func(context.Context) error
	}{
		{"target TCP", func(ctx context.Context) error { _, err := probe.TCP.Connect(ctx, addr, 80); return err }},
		{"target TLS", func(ctx context.Context) error { _, err := probe.TLS.Handshake(ctx, addr, 443, "a.test"); return err }},
		{"third party", func(ctx context.Context) error {
			_, err := clients.ThirdParty.Do(ctx, ThirdPartyRequest{Method: "GET", URL: "https://api.source.test/x"})
			return err
		}},
		{"DNS", func(ctx context.Context) error { _, err := clients.DNS.Query(ctx, "a.test", dns.TypeA); return err }},
	} {
		err := promptly(t, c.name, c.call)
		if !errors.Is(err, ErrRelayUnusable) || !IsRelayError(err) {
			t.Errorf("%s: error %v, want the relay's", c.name, err)
		}
	}
}

// A relay that has no IPv6 stops an IPv6 target at once, and only an IPv6 one.
func TestRelayNoIPv6SkipsTheLimiters(t *testing.T) {
	t.Parallel()
	v6 := netip.MustParseAddr("2001:db8::7")
	e, rl := slowEgress(t, v6)
	rl.setNoIPv6()
	tcp := &targetTCP{e: e}
	err := promptly(t, "an IPv6 target", func(ctx context.Context) error { _, err := tcp.Connect(ctx, v6, 80); return err })
	if !errors.Is(err, ErrRelayNoIPv6) {
		t.Errorf("an IPv6 target: error %v, want one wrapping ErrRelayNoIPv6", err)
	}
	if err := e.relayLatched(targetDest(netip.MustParseAddr("192.0.2.1"), 80)); err != nil {
		t.Errorf("an IPv4 target is latched too: %v", err)
	}
	if err := e.relayLatched(socksDest{host: "api.source.test", port: 443}); err != nil {
		t.Errorf("a source is latched by the IPv6 latch: %v", err)
	}
}

// Without a relay nothing is latched.
func TestRelayLatchedWithoutARelay(t *testing.T) {
	t.Parallel()
	if err := New(Options{}).relayLatched(targetDest(netip.MustParseAddr("2001:db8::1"), 80)); err != nil {
		t.Errorf("no relay, got %v", err)
	}
}

// A dial error that dialTCP has already been through localRoute doesn't ask the kernel again.
func TestNoRouteLeavesTheErrorAlone(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("192.0.2.1")
	got, err := classifyDial(syscall.EHOSTUNREACH, a, noRoute)
	if _, ok := got.(Filtered); !ok || err != nil {
		t.Errorf("an unreachable host with no local route gave %v, %v; want Filtered", got, err)
	}
}

func TestIsRelayError(t *testing.T) {
	t.Parallel()
	re := &RelayError{Kind: ErrRelayFailed}
	if !IsRelayError(re) || !IsRelayError(errors.Join(errors.New("x"), re)) || IsRelayError(errors.New("x")) || IsRelayError(nil) {
		t.Error("IsRelayError is wrong")
	}
	var nilRelay *Relay
	nilRelay.Close()
	if nilRelay.Down() != nil || nilRelay.String() != "" {
		t.Error("a nil relay isn't quiet")
	}
}

// A third-party request's scrubbed error still is the relay's *RelayError, with its message
// redacted and without the words of the request.
func TestScrubKeepsTheRelayError(t *testing.T) {
	t.Parallel()
	const secret = "hunter2-hunter2"
	tp := &thirdParty{e: New(Options{Redactor: config.NewRedactor(secret)})}
	re := &RelayError{Relay: netip.MustParseAddrPort("127.0.0.1:1080"), Kind: ErrRelayAuth, Err: errors.New("it said " + secret)}
	err := tp.scrub(fmt.Errorf("Get %q: %w", "https://api.source.test/x?key="+secret, re))
	got, ok := errors.AsType[*RelayError](err)
	if !ok || !errors.Is(err, ErrRelayAuth) || !errors.Is(err, ErrRelayUnusable) {
		t.Fatalf("scrubbed error %v lost the relay's error", err)
	}
	if strings.Contains(got.Error(), secret) || strings.Contains(err.Error(), secret) || strings.Contains(got.Error(), "api.source.test") {
		t.Errorf("relay error %q, whole error %q: want the secret and the request's words gone from the relay's message", got.Error(), err.Error())
	}
}
