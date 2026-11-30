package batch

import (
	"context"
	"fmt"
	"net/netip"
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
