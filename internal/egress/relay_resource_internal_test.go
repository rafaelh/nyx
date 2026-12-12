package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
)

// A dial that fails because this machine ran short of descriptors, buffers, memory or local ports
// is a resource failure, wrapped or not; a refused connection is not.
func TestResourceFailure(t *testing.T) {
	t.Parallel()
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EADDRNOTAVAIL, syscall.EADDRINUSE} {
		wrapped := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", e)}
		if !resourceFailure(e) || !resourceFailure(wrapped) {
			t.Errorf("%v is not a resource failure", e)
		}
	}
	for _, e := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, context.DeadlineExceeded, errors.New("x")} {
		if resourceFailure(e) {
			t.Errorf("%v is a resource failure", e)
		}
	}
}

// A dial to the relay that fails for lack of a resource on this machine is returned as it is and
// doesn't latch the relay down, while a relay that can't be reached does.
func TestRelayDialResourceFailureDoesNotLatch(t *testing.T) {
	t.Parallel()
	dest := socksDest{host: "api.source.test", port: 443}
	cfg := config.Relay{Addr: netip.MustParseAddrPort("127.0.0.1:1080")}
	failWith := func(err error) relayDialer {
		return func(context.Context, netip.AddrPort, time.Duration) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)}
		}
	}
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EADDRNOTAVAIL, syscall.EADDRINUSE} {
		rl := NewRelay(cfg, nil)
		rl.dialTCP = failWith(e)
		_, err := rl.dial(context.Background(), time.Second, dest, nil)
		if !errors.Is(err, e) || IsRelayError(err) {
			t.Errorf("%v: error %v, want it returned as it is, not as a relay error", e, err)
		}
		if down := rl.Down(); down != nil {
			t.Errorf("%v: the relay was latched down: %v", e, down)
		}
	}
	rl := NewRelay(cfg, nil)
	rl.dialTCP = failWith(syscall.ECONNREFUSED)
	_, err := rl.dial(context.Background(), time.Second, dest, nil)
	if !errors.Is(err, ErrRelayUnusable) || rl.Down() == nil {
		t.Errorf("a refused dial to the relay: error %v, down %v; want the relay latched unusable", err, rl.Down())
	}
}
