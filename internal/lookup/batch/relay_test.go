package batch

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
)

func TestRelayFailure(t *testing.T) {
	t.Parallel()
	relay := netip.MustParseAddrPort("127.0.0.1:1080")
	unusable := &egress.RelayError{Relay: relay, Kind: egress.ErrRelayUnusable}
	rejected := &egress.RelayError{Relay: relay, Kind: egress.ErrRelayAuth}
	for _, c := range []struct {
		name      string
		err       error
		ok        bool
		code      clierr.Code
		transient bool
		message   string
	}{
		{"unusable", unusable, true, clierr.NetworkError, true, unusable.Error()},
		{"rejected credentials", rejected, true, clierr.AuthFailed, false, rejected.Error()},
		{"after the request's own words", fmt.Errorf("Get %q: %w", "https://example.org/x", unusable), true, clierr.NetworkError, true, unusable.Error()},
		{"one connection failed", &egress.RelayError{Relay: relay, Kind: egress.ErrRelayFailed}, false, "", false, ""},
		{"one connection refused", &egress.RelayError{Relay: relay, Kind: egress.ErrRelayRefused}, false, "", false, ""},
		{"another error", context.Canceled, false, "", false, ""},
		{"no error", nil, false, "", false, ""},
	} {
		e, ok := RelayFailure(c.err)
		if ok != c.ok {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if e.Code != c.code || e.Transient != c.transient || e.Message != c.message || e.Hint == "" {
			t.Errorf("%s: %+v, want code %s, transient %v, message %q and a hint", c.name, e, c.code, c.transient, c.message)
		}
	}
}

func TestOutcome_RelayDownKeepsTheRelayAdvice(t *testing.T) {
	t.Parallel()
	down, _ := RelayFailure(&egress.RelayError{Relay: netip.MustParseAddrPort("127.0.0.1:1080"), Kind: egress.ErrRelayUnusable})
	cfg := Config{Noun: "inputs", Key: "input", Command: func(retry []string) string { return "nyx ip " + strings.Join(retry, " ") }}
	failures := []Failure{{Name: "8.8.4.4", Retry: "8.8.4.4", Err: down}, {Name: "1.1.1.1", Retry: "1.1.1.1", Err: down}}
	want := "check that the SOCKS5 relay is running and reachable, then run: nyx ip 8.8.4.4 1.1.1.1"
	if _, err := Outcome(cfg, 2, 0, failures); err == nil || err.Code != clierr.NetworkError || err.Hint != want {
		t.Errorf("all failed: %+v; want NETWORK_ERROR with hint %q", err, want)
	}
	if _, err := Outcome(cfg, 3, 1, failures); err == nil || err.Code != clierr.Partial || err.Hint != want {
		t.Errorf("some returned: %+v; want PARTIAL with hint %q", err, want)
	}
}
