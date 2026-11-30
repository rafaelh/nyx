package egress

import (
	"context"
	"net"
	"testing"
)

// localDial dials through the Dial of the resolver localNet gives for o, asking for network and a
// server the resolver would have picked, and returns the connection's network and remote address.
func localDial(t *testing.T, o Options, network string) (gotNet, gotAddr string) {
	t.Helper()
	r := New(o).localNet()
	if r == net.DefaultResolver || !r.PreferGo || r.Dial == nil {
		t.Fatalf("localNet with LocalResolverAddr %q: PreferGo %v, Dial set %v; want Go's resolver dialling it",
			o.LocalResolverAddr, r.PreferGo, r.Dial != nil)
	}
	conn, err := r.Dial(context.Background(), network, "192.0.2.53:53")
	if err != nil {
		t.Fatalf("Dial(%s): %v", network, err)
	}
	defer conn.Close()
	return conn.RemoteAddr().Network(), conn.RemoteAddr().String()
}

// tcpResolverAddr is a loopback TCP listener's address that accepts and holds connections.
func tcpResolverAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String()
}

// With dns.local_resolver, the local lookups use Go's resolver (which reads the hosts file and
// the search domains), dialling the configured address whatever server it would have picked.
// Under dns.tcp_only it dials over TCP whatever network it is asked for.
func TestLocalNetDialsTheConfiguredResolver(t *testing.T) {
	t.Parallel()
	addr := tcpResolverAddr(t)
	for _, c := range []struct {
		tcpOnly bool
		network string
		want    string
	}{
		{false, "udp", "udp"},
		{false, "tcp", "tcp"},
		{true, "udp", "tcp"},
		{true, "tcp", "tcp"},
	} {
		gotNet, gotAddr := localDial(t, Options{LocalResolverAddr: addr, DNSTCPOnly: c.tcpOnly}, c.network)
		if gotNet != c.want || gotAddr != addr {
			t.Errorf("tcp_only %v, Dial(%s): dialled %s %s, want %s %s", c.tcpOnly, c.network, gotNet, gotAddr, c.want, addr)
		}
	}
}

// Without dns.local_resolver, the local lookups use this machine's resolver.
func TestLocalNetWithoutAnAddressIsTheMachinesResolver(t *testing.T) {
	t.Parallel()
	for _, tcpOnly := range []bool{false, true} {
		if r := New(Options{DNSTCPOnly: tcpOnly}).localNet(); r != net.DefaultResolver {
			t.Errorf("tcp_only %v: localNet is not this machine's resolver", tcpOnly)
		}
	}
}
