package egresstest

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// Canaries count unexpected requests to a test's default resolver and endpoints.
type Canaries struct {
	Resolver               string
	UDP, DNSTCP, HTTP, TCP atomic.Int32
}

func NewCanaries(t *testing.T) *Canaries {
	t.Helper()
	c := &Canaries{}
	c.Resolver = CountDNS(t, &c.UDP, &c.DNSTCP)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { c.HTTP.Add(1) }))
	t.Cleanup(srv.Close)
	CountTCP(t, &c.TCP)
	return c
}

func (c *Canaries) Hits() int32 { return c.UDP.Load() + c.DNSTCP.Load() + c.HTTP.Load() + c.TCP.Load() }

// CountTCP listens on loopback and counts accepted connections until cleanup.
func CountTCP(t *testing.T, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go countConnections(ln, hits)
	return ln.Addr().String()
}

// CountDNS counts datagrams and connections on the same loopback port.
func CountDNS(t *testing.T, udp, tcp *atomic.Int32) string {
	t.Helper()
	pc, ln := ListenPair(t)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go countConnections(ln, tcp)
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			udp.Add(1)
		}
	}()
	return pc.LocalAddr().String()
}
func countConnections(ln net.Listener, hits *atomic.Int32) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		hits.Add(1)
		c.Close()
	}
}
