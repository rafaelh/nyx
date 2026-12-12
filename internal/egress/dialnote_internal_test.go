package egress

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A plain dial whose lookup fails tried no connection, so the request log records no request to
// the source; one that reaches the network and is refused did try one.
func TestDialPlainTriesOnlyAfterALookup(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		hostport string
		tried    bool
	}{
		// A name with a NUL byte fails in either of the standard library's resolvers without a
		// query being sent.
		"lookup failed": {"bad\x00name.test:443", false},
		"refused":       {egresstest.ClosedAddr(t), true},
	} {
		var n connNote
		conn, err := dialPlain(context.Background(), "tcp", c.hostport, &n)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("%s: dial succeeded, want an error", name)
		}
		if _, isLookup := errors.AsType[*net.DNSError](err); isLookup == c.tried {
			t.Fatalf("%s: dial error %v is a lookup error = %v, want %v", name, err, isLookup, !c.tried)
		}
		if n.tried != c.tried {
			t.Errorf("%s: tried = %v, want %v", name, n.tried, c.tried)
		}
	}
}

// When the context ends a connection attempt to a source's later address, that attempt is noted
// alongside the earlier refused one, each with the time it started. The context is cancelled
// rather than given a deadline: a deadline would also end the connect itself, which may return
// before the context reports it has ended.
func TestDialSourceResolvedNotesTheAttemptTheContextEnded(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("relies on Linux dropping a SYN to a listener whose accept queue is full")
	}
	port := hangingAndClosedPort(t)

	d := egresstest.NewDNS(t)
	d.A("api.source.test", "127.0.0.1", "127.0.0.2")
	e := New(Options{
		ResolverAddrs:       []string{d.Addr},
		ConfiguredResolvers: true,
		DNSTimeout:          time.Second,
		RateDNS:             1000,
		ConnectTimeout:      10 * time.Second,
	})
	t.Cleanup(e.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(500*time.Millisecond, cancel)
	var n connNote
	conn, err := e.dialSourceResolved(ctx, "tcp", net.JoinHostPort("api.source.test", strconv.Itoa(port)), &n)
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial succeeded, want the cancelled context to end it")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error = %v, want the context's cancellation", err)
	}
	if !n.tried {
		t.Error("tried = false, want true")
	}
	if len(n.failed) != 2 {
		t.Fatalf("noted %d failed attempts, want 2 (the refused one and the one the context ended): %+v", len(n.failed), n.failed)
	}
	if got := connectOutcome(n.failed[0].err); got != reqRefused {
		t.Errorf("first attempt's outcome = %q (%v), want %q", got, n.failed[0].err, reqRefused)
	}
	if !errors.Is(n.failed[1].err, context.Canceled) {
		t.Errorf("second attempt's error = %v, want the context's cancellation", n.failed[1].err)
	}
	if n.failed[1].start.Before(n.failed[0].start) {
		t.Errorf("second attempt started at %v, before the first at %v", n.failed[1].start, n.failed[0].start)
	}
}

// hangingPort listens on a loopback address with an accept queue that one unaccepted connection
// fills, so that Linux drops any later SYN and a connection attempt waits until its deadline. It
// returns the port.
func hangingPort(t *testing.T, addr [4]byte) int {
	t.Helper()
	fd := boundSocket(t, addr, 0)
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	in4, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		t.Fatalf("the listener's address is %T, want IPv4", sa)
	}
	ip := net.IP(addr[:]).String()
	filler, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(in4.Port)), time.Second)
	if err != nil {
		t.Fatalf("filling the accept queue: %v", err)
	}
	t.Cleanup(func() { _ = filler.Close() })
	return in4.Port
}

// hangingAndClosedPort returns a port where 127.0.0.2 hangs (see hangingPort) and 127.0.0.1
// refuses, held by a socket that never listens for the rest of the test. Another test may already
// use the port on 127.0.0.1, so it tries fresh ports until one is free there.
func hangingAndClosedPort(t *testing.T) int {
	t.Helper()
	for range 20 {
		port := hangingPort(t, [4]byte{127, 0, 0, 2})
		if holdClosed(t, [4]byte{127, 0, 0, 1}, port) {
			return port
		}
	}
	t.Fatal("no port free on both 127.0.0.1 and 127.0.0.2")
	return 0
}

// holdClosed binds a socket that never listens to addr and port for the rest of the test, so that a
// connection there is refused and no other test can listen there. It reports false when the
// address is already in use.
func holdClosed(t *testing.T, addr [4]byte, port int) bool {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.CloseOnExec(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: addr, Port: port}); err != nil {
		_ = syscall.Close(fd)
		if errors.Is(err, syscall.EADDRINUSE) {
			return false
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	return true
}

// boundSocket is a TCP socket bound to addr and port, closed when the test ends.
func boundSocket(t *testing.T, addr [4]byte, port int) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.CloseOnExec(fd)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: addr, Port: port}); err != nil {
		t.Fatal(err)
	}
	return fd
}
