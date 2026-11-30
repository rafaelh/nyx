package run

import (
	"errors"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// A job that returned no error, or an error of its own, still fails with the relay problem
// recorded for it, while one that already carries a relay error keeps its own.
func TestWithRelayError(t *testing.T) {
	t.Parallel()
	relayErr := &egress.RelayError{Kind: egress.ErrRelayRefused, Dest: "192.0.2.1:80"}
	own := errors.New("page not found")
	if got := withRelayError(nil, relayErr); !errors.Is(got, error(relayErr)) {
		t.Errorf("no error: got %v, want the relay's", got)
	}
	got := withRelayError(own, relayErr)
	if !errors.Is(got, own) || !errors.Is(got, egress.ErrRelayRefused) {
		t.Errorf("own error: got %v, want both errors in it", got)
	}
	carrying := &egress.RelayError{Kind: egress.ErrRelayFailed}
	if got := withRelayError(carrying, relayErr); !errors.Is(got, error(carrying)) {
		t.Errorf("an error with a relay failure: got %v, want it unchanged", got)
	}
}
