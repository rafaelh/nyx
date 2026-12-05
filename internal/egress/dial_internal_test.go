package egress

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

func TestHostPortDest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in      string
		want    socksDest
		wantErr bool
	}{
		{in: "api.source.test:443", want: socksDest{host: "api.source.test", port: 443}},
		{in: "127.0.0.1:53", want: socksDest{addr: netip.MustParseAddrPort("127.0.0.1:53")}},
		{in: "[2001:db8::1]:53", want: socksDest{addr: netip.MustParseAddrPort("[2001:db8::1]:53")}},
		{in: "no-port", wantErr: true},
		{in: "host:70000", wantErr: true},
		{in: "host:http", wantErr: true},
		{in: strings.Repeat("a", 255) + ":443", want: socksDest{host: strings.Repeat("a", 255), port: 443}},
		// SOCKS5 carries the length in one byte: 256 would wrap to 0.
		{in: strings.Repeat("a", 256) + ":443", wantErr: true},
	} {
		got, err := hostPortDest(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("hostPortDest(%q) = %+v, %v; want %+v (error %v)", c.in, got, err, c.want, c.wantErr)
		}
		if err == nil && got.target {
			t.Errorf("hostPortDest(%q) is a target", c.in)
		}
	}
}

// socksRequest refuses a hostname whose length doesn't fit SOCKS5's one-byte field, sending
// nothing, rather than letting the length wrap and the name's tail be read as the port.
func TestSocksRequestRefusesALongHostname(t *testing.T) {
	t.Parallel()
	client, relay := net.Pipe()
	defer func() { _ = client.Close(); _ = relay.Close() }()
	err := socksRequest(client, socksDest{host: strings.Repeat("a", 256), port: 443})
	if cf, ok := errors.AsType[*connectFailure](err); !ok || cf.hasRep || cf.err != nil {
		t.Errorf("socksRequest with a 256-byte hostname = %v, want a connectFailure before any write", err)
	}
}

// Addr, like String, Down and Close, works without a relay.
func TestRelayAddrWithoutARelay(t *testing.T) {
	t.Parallel()
	var r *Relay
	if a := r.Addr(); a.IsValid() {
		t.Errorf("no relay's Addr = %v, want the zero AddrPort", a)
	}
}

func TestTargetDestIsATarget(t *testing.T) {
	t.Parallel()
	d := targetDest(netip.MustParseAddr("2001:db8::1"), 443)
	if !d.target || !d.ipv6() || d.String() != "[2001:db8::1]:443" {
		t.Errorf("targetDest = %+v (%s), want an IPv6 target at [2001:db8::1]:443", d, d)
	}
	if targetDest(netip.MustParseAddr("::ffff:192.0.2.1"), 80).ipv6() {
		t.Error("an IPv4-mapped address is IPv6")
	}
}

// A local route error is marked once, however many classifiers look at it.
func TestLocalRouteMarksOnce(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("192.0.2.1")
	base := syscall.EHOSTUNREACH
	route := func(netip.Addr) error { return base }
	once := localRoute(base, a, route)
	if !errors.Is(once, errLocalRoute) {
		t.Fatalf("a routing error the lookup reproduces wasn't marked local: %v", once)
	}
	if again := localRoute(once, a, route); again.Error() != once.Error() {
		t.Errorf("a marked error was marked again: %v", again)
	}
}
