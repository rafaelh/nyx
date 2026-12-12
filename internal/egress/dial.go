package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// dialTCP opens a TCP connection to d. It is the one place egress dials for target TCP, the TLS
// probe, HTTP, DNS over a relay and, under a relay, third-party calls.
//
// Without a relay it dials as ever: Options.DialMap names where an address is really dialled,
// and a routing failure that this machine's own routing table reproduces is marked as local.
// With a relay it dials only the relay, which is sent the real destination; DialMap, the local
// resolver and the route lookup play no part.
//
// It tells n, if it is not nil, whether it tried a connection and, under a relay, from which of
// nyx's addresses.
func (e *Egress) dialTCP(ctx context.Context, d socksDest, n *connNote) (net.Conn, error) {
	if r := e.opts.Relay; r != nil {
		return r.dial(ctx, e.opts.ConnectTimeout, d, n)
	}
	n.setTried()
	nd := net.Dialer{Timeout: e.opts.ConnectTimeout}
	if !d.addr.IsValid() {
		return nd.DialContext(ctx, "tcp", d.String())
	}
	a := d.addr.Addr()
	conn, err := nd.DialContext(ctx, "tcp", e.dialAddr(a, int(d.addr.Port())))
	if err != nil {
		return nil, localRoute(err, a, udpRoute)
	}
	return conn, nil
}

// dialDirect connects to hostport over network with this machine's own connection, whatever the
// destination: no relay, no DialMap and no route check. Only nyx's own DNS (the direct TCP-only
// pool) and the third-party transport's resolved dial use it, whose addresses get no guard.
func (e *Egress) dialDirect(ctx context.Context, network, hostport string) (net.Conn, error) {
	d := net.Dialer{Timeout: e.opts.ConnectTimeout}
	return d.DialContext(ctx, network, hostport)
}

// dialPlain connects to hostport as the standard library does without a dial function, which
// is with this machine's own resolver and no timeout, keep-alive aside. The third-party transport
// uses it when nothing else says how to dial, and so can log its connections. A dial whose
// lookup failed tried no connection.
func dialPlain(ctx context.Context, network, hostport string, n *connNote) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, hostport)
	if _, lookupFailed := errors.AsType[*net.DNSError](err); !lookupFailed {
		n.setTried()
	}
	return conn, err
}

// relayLatched is the error that says a send to d would go nowhere through the relay (see
// Relay.latched), or nil: without a relay, or while d can be tried. A client checks it before
// waiting on a rate limiter, so a latched send returns at once rather than after a token.
func (e *Egress) relayLatched(d socksDest) error {
	if r := e.opts.Relay; r != nil {
		return r.latched(d)
	}
	return nil
}

// targetDest is the destination of a connection to a target at a on port.
func targetDest(a netip.Addr, port int) socksDest {
	return socksDest{addr: netip.AddrPortFrom(a, uint16(port)), target: true} //nolint:gosec // callers hold a port of 1-65535
}

// hostPortDest is the destination hostport names: an address when its host is an IP literal,
// otherwise a hostname.
func hostPortDest(hostport string) (socksDest, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return socksDest{}, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil {
		return socksDest{}, &net.AddrError{Err: "invalid port", Addr: hostport}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return socksDest{addr: netip.AddrPortFrom(a, uint16(port))}, nil
	}
	if len(host) > 255 {
		// SOCKS5 sends a hostname's length in one byte; refuse before contacting the relay.
		return socksDest{}, &net.AddrError{Err: "hostname longer than 255 bytes", Addr: hostport}
	}
	return socksDest{host: host, port: uint16(port)}, nil
}

// dialRelay opens the TCP connection to the relay itself.
func dialRelay(ctx context.Context, relay netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", relay.String())
}

// routeOverride holds test overrides of the route lookup (udpRoute) by address: a netip.Addr
// key's error value is the lookup's result for that address instead of the kernel's.
var routeOverride sync.Map

// udpRoute queries kernel routing through a UDP connect without sending a datagram.
func udpRoute(addr netip.Addr) error {
	if v, ok := routeOverride.Load(addr); ok {
		err, _ := v.(error)
		return err
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 9)))
	if err != nil {
		return err
	}
	return c.Close()
}
