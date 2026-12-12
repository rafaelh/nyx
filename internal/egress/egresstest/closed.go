package egresstest

import (
	"net"
	"runtime"
	"strconv"
	"syscall"
	"testing"
)

// ClosedAddr returns a loopback host:port whose connections are refused at once. On Linux it holds
// the port for the rest of the test with a bound TCP socket that never listens: no listener of
// another test can take the port, and the system cannot pick it as the local port of a
// connection, which would then connect to itself. A port freed by closing a listener gives
// neither guarantee once tests run in parallel. macOS drops a SYN to such a socket instead of
// refusing it, so there it frees a port a listener had: macOS picks ephemeral ports at random,
// so another test taking the same one meanwhile is unlikely.
func ClosedAddr(tb testing.TB) string {
	tb.Helper()
	if runtime.GOOS == "darwin" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tb.Fatal(err)
		}
		addr := l.Addr().String()
		if err := l.Close(); err != nil {
			tb.Fatal(err)
		}
		return addr
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		tb.Fatal(err)
	}
	syscall.CloseOnExec(fd) // a child process must not keep the port bound after the test
	tb.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		tb.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		tb.Fatal(err)
	}
	in4, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		tb.Fatalf("the bound socket's address is %T, want IPv4", sa)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(in4.Port))
}
