package batch

import (
	"errors"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
)

// Hints of a SOCKS5 relay that has stopped the work.
const (
	relayDownCheck = "check that the SOCKS5 relay is running and reachable"
	hintRelayDown  = relayDownCheck + ", then retry"
	hintRelayAuth  = "check egress.socks5_username and egress.socks5_password in the config file"
)

// RelayFailure maps an error that says the SOCKS5 relay is unusable to the failure each remaining
// item gets: a transient NETWORK_ERROR, or AUTH_FAILED, which is not transient, when the relay
// rejected the credentials. The message is the relay's own, which names it and never holds the
// credentials, without the words of the request it failed. ok is false for any other error,
// including a failure of one connection to the relay, which is only that item's. It is the one
// place the relay's errors become command errors.
func RelayFailure(err error) (e *clierr.Error, ok bool) {
	re, found := errors.AsType[*egress.RelayError](err)
	switch {
	case !found:
		return nil, false
	case errors.Is(re, egress.ErrRelayAuth):
		return &clierr.Error{Code: clierr.AuthFailed, Message: re.Error(), Hint: hintRelayAuth}, true
	case errors.Is(re, egress.ErrRelayUnusable):
		return &clierr.Error{Code: clierr.NetworkError, Message: re.Error(), Hint: hintRelayDown, Transient: true}, true
	}
	return nil, false
}
