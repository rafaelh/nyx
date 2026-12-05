package egresstest

import (
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

// CountingResolver is a resolver address on loopback that listens on one port for UDP and TCP
// and counts both. With an upstream, each TCP connection is carried to the upstream's TCP port,
// and UDP datagrams are counted and never answered, so only a query over TCP gets an answer.
// Without one, every TCP connection is closed at once.
type CountingResolver struct {
	Addr     string
	UDP, TCP atomic.Int32
}

func NewCountingResolver(t *testing.T, upstream string) *CountingResolver {
	t.Helper()
	pc, ln := ListenPair(t)
	var live liveConns
	t.Cleanup(live.closeAll) // after the listeners close, so no connection is accepted later
	t.Cleanup(func() { pc.Close(); ln.Close() })
	r := &CountingResolver{Addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			r.UDP.Add(1)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.TCP.Add(1)
			if upstream == "" {
				c.Close()
				continue
			}
			if live.add(c) {
				go dnsReconPipe(c, upstream)
			}
		}
	}()
	return r
}

// dnsReconPipe carries c to upstream over TCP until either side closes.
func dnsReconPipe(c net.Conn, upstream string) {
	defer c.Close()
	u, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer u.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(u, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, u); done <- struct{}{} }()
	<-done
}

// liveConns holds a fake's accepted connections so that the test's cleanup can close those still
// open, ending the goroutines that serve them.
type liveConns struct {
	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

// add holds c for closeAll. Once closeAll has run, it closes c and reports false.
func (l *liveConns) add(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		_ = c.Close()
		return false
	}
	l.conns = append(l.conns, c)
	return true
}

// closeAll closes every connection held, and any added later.
func (l *liveConns) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, c := range l.conns {
		_ = c.Close()
	}
	l.conns = nil
}

// Hits is every datagram and connection the resolver received.
func (r *CountingResolver) Hits() int { return int(r.UDP.Load() + r.TCP.Load()) }

// HostURL is base with its host replaced by host, keeping the port: a source base URL
// that only a resolver that answers host can reach.
func HostURL(t *testing.T, base, host string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort(host, u.Port())
	return u.String()
}
