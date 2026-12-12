package egress

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

// The parts of a URL that are not a listed parameter's value or a password are kept as given,
// including a fragment, a parameter with no value and a name written with escapes.
func TestMaskURLEdges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ raw, want string }{
		{"https://h.example/p?token=a#frag", "https://h.example/p?token=****#frag"},
		{"https://h.example/p#a?token=b", "https://h.example/p#a?token=b"},
		{"https://h.example/p?token&x=1", "https://h.example/p?token&x=1"},
		{"https://h.example/p?to%6Ben=a&x=1", "https://h.example/p?to%6Ben=****&x=1"},
		{"https://h.example/p?token=a=b&x=1", "https://h.example/p?token=****&x=1"},
		{"https://u:p@ss@h.example/p", "https://u:****@h.example/p"},
		{"https://u:pw@h.example", "https://u:****@h.example"},
		{"https://h.example/a@b:c", "https://h.example/a@b:c"},
		{"not a url", "not a url"},
		{"", ""},
	} {
		if got := maskURL(c.raw); got != c.want {
			t.Errorf("maskURL(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

// Each failure to connect has the outcome the platform's relay or network would give it.
func TestConnectOutcome(t *testing.T) {
	t.Parallel()
	relay := netip.MustParseAddrPort("127.0.0.1:1080")
	reply := func(rep byte) error {
		return &RelayError{Relay: relay, Kind: ErrRelayFailed, Reply: rep, HasReply: true}
	}
	opErr := func(err error) error { return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", err)} }
	for _, c := range []struct {
		what string
		err  error
		want string
	}{
		{"refused", opErr(syscall.ECONNREFUSED), reqRefused},
		{"network unreachable", opErr(syscall.ENETUNREACH), reqUnreachable},
		{"host unreachable", opErr(syscall.EHOSTUNREACH), reqUnreachable},
		{"timed out", &net.DNSError{IsTimeout: true}, reqTimeout},
		{"reset", opErr(syscall.ECONNRESET), reqFailed},
		{"local route", fmt.Errorf("%w: %w", errLocalRoute, opErr(syscall.ENETUNREACH)), reqUnreachable},
		{"relay verdict refused", &relayVerdict{outcome: outcomeRefused}, reqRefused},
		{"relay verdict timeout", &relayVerdict{outcome: outcomeTimeout}, reqTimeout},
		{"relay verdict unreachable", &relayVerdict{outcome: outcomeUnreachable}, reqUnreachable},
		{"relay 0x05 for a resolver", reply(repRefused), reqRefused},
		{"relay 0x06 for a resolver", reply(repTTLExpired), reqTimeout},
		{"relay 0x03 for a resolver", reply(repNetUnreachable), reqUnreachable},
		{"relay 0x04 for a resolver", reply(repHostUnreachable), reqUnreachable},
		{"relay 0x01", reply(repGeneralFailure), reqFailed},
		{"relay 0x02", reply(repNotAllowed), reqFailed},
		{"relay 0x07", reply(repCmdNotSupported), reqFailed},
		{"relay 0x08", reply(repAddrNotSupported), reqFailed},
		{"relay no reply in time", &RelayError{Relay: relay, Kind: ErrRelayFailed, Err: &connectFailure{timedOut: true}}, reqTimeout},
		{"relay closed without a reply", &RelayError{Relay: relay, Kind: ErrRelayFailed, Err: &connectFailure{}}, reqFailed},
		{"relay unusable", &RelayError{Relay: relay, Kind: ErrRelayUnusable}, reqFailed},
	} {
		if got := connectOutcome(c.err); got != c.want {
			t.Errorf("%s: connectOutcome = %q, want %q", c.what, got, c.want)
		}
	}
}

// A request that was sent and failed has no answer when none came in time or the connection
// closed without one, is refused when the destination refused it, and has failed otherwise.
func TestSentOutcome(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what string
		err  error
		want string
	}{
		{"timeout", &net.DNSError{IsTimeout: true}, reqNoAnswer},
		{"end of file", io.EOF, reqNoAnswer},
		{"cut short", fmt.Errorf("read: %w", io.ErrUnexpectedEOF), reqNoAnswer},
		{"http timeout", ErrHTTPTimeout, reqNoAnswer},
		{"refused", syscall.ECONNREFUSED, reqRefused},
		{"reset", syscall.ECONNRESET, reqFailed},
		{"malformed", errors.New("malformed HTTP response"), reqFailed},
	} {
		if got := sentOutcome(c.err); got != c.want {
			t.Errorf("%s: sentOutcome = %q, want %q", c.what, got, c.want)
		}
	}
}

// Every request ID is 128 random bits as 32 hexadecimal digits, and none repeats.
func TestNewRecordID(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 100 {
		id := newRecordID()
		if len(id) != 32 || seen[id] {
			t.Fatalf("newRecordID() = %q, want 32 hex digits not seen before", id)
		}
		seen[id] = true
	}
}
