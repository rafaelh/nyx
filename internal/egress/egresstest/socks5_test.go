package egresstest_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// dialRelay connects to the relay with a deadline, so a hung relay fails the test rather than
// blocking it.
func dialRelay(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

// A Decide callback may call back into the relay without deadlocking the session.
func TestSOCKS5_DecideMayCallTheRelay(t *testing.T) {
	t.Parallel()
	s := egresstest.NewSOCKS5(t)
	s.Decide(func(egresstest.Connect) (egresstest.Action, bool) {
		return egresstest.Action{Rep: egresstest.RepNotAllowed}, len(s.Dests()) > 0
	})
	c := dialRelay(t, s.Addr)
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(c, method[:]); err != nil || method != [2]byte{0x05, 0x00} {
		t.Fatalf("greeting reply %v, %v", method, err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00, egresstest.AtypIPv4, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("no CONNECT reply: %v", err)
	}
	if rep[1] != egresstest.RepNotAllowed {
		t.Errorf("CONNECT reply %#x, want the decided %#x", rep[1], egresstest.RepNotAllowed)
	}
}

// When the test ends, the relay closes the sessions still open, not just its listener.
func TestSOCKS5_TheTestsEndClosesOpenSessions(t *testing.T) {
	t.Parallel()
	var c net.Conn
	t.Run("relay", func(t *testing.T) {
		s := egresstest.NewSOCKS5(t)
		s.SetHandshake(egresstest.HandshakeStall)
		var err error
		if c, err = net.DialTimeout("tcp", s.Addr, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); len(s.Sessions()) == 0 || s.Sessions()[0].Methods == nil; {
			if time.Now().After(deadline) {
				t.Fatal("the relay never read the greeting")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the stalled session is still open after the test: read %v, want EOF", err)
	}
}

// When the test ends, the counting resolver closes the connections it is still carrying.
func TestCountingResolver_TheTestsEndClosesOpenConnections(t *testing.T) {
	t.Parallel()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 1)
	defer func() {
		upstream.Close()
		if u, ok := <-held; ok {
			u.Close()
		}
	}()
	go func() {
		// Hold the connection open without answering until the test ends.
		defer close(held)
		if u, err := upstream.Accept(); err == nil {
			held <- u
		}
	}()
	var c net.Conn
	t.Run("resolver", func(t *testing.T) {
		r := egresstest.NewCountingResolver(t, upstream.Addr().String())
		if c, err = net.DialTimeout("tcp", r.Addr, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); r.TCP.Load() == 0; {
			if time.Now().After(deadline) {
				t.Fatal("the resolver never accepted the connection")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the carried connection is still open after the test: read %v, want EOF", err)
	}
}
