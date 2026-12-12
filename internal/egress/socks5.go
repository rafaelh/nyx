package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/rafaelh/nyx/internal/config"
)

// SOCKS5 protocol bytes (RFC 1928, RFC 1929).
const (
	socksVersion    = 0x05
	socksNoAuth     = 0x00
	socksUserPass   = 0x02
	socksNoMethod   = 0xFF
	socksConnectCmd = 0x01
	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04
	userPassVersion = 0x01

	repSuccess          = 0x00
	repGeneralFailure   = 0x01
	repNotAllowed       = 0x02
	repNetUnreachable   = 0x03
	repHostUnreachable  = 0x04
	repRefused          = 0x05
	repTTLExpired       = 0x06
	repCmdNotSupported  = 0x07
	repAddrNotSupported = 0x08
)

// replyText names a CONNECT reply code for messages.
func replyText(rep byte) string {
	var what string
	switch rep {
	case repSuccess:
		what = "succeeded"
	case repGeneralFailure:
		what = "general failure"
	case repNotAllowed:
		what = "not allowed by ruleset"
	case repNetUnreachable:
		what = "network unreachable"
	case repHostUnreachable:
		what = "host unreachable"
	case repRefused:
		what = "connection refused"
	case repTTLExpired:
		what = "TTL expired"
	case repCmdNotSupported:
		what = "command not supported"
	case repAddrNotSupported:
		what = "address type not supported"
	default:
		what = "unknown reply"
	}
	return fmt.Sprintf("0x%02x (%s)", rep, what)
}

// socksDest is a CONNECT destination: an address, or a hostname with a port.
type socksDest struct {
	addr netip.AddrPort // valid for an address destination
	host string         // a hostname destination, sent as atyp 03
	port uint16
	// target marks a connection to a target, whose CONNECT replies say something about the
	// target. A resolver or a source is not one: any reply but success fails that connection.
	target bool
}

func (d socksDest) String() string {
	if d.addr.IsValid() {
		return d.addr.String()
	}
	return net.JoinHostPort(d.host, strconv.Itoa(int(d.port)))
}

// ipv6 reports whether the destination is an IPv6 address.
func (d socksDest) ipv6() bool { return d.addr.IsValid() && d.addr.Addr().Unmap().Is6() }

// connectFailure is a CONNECT request that the relay answered with something other than
// success, or didn't answer: hasRep when the relay replied rep, timedOut when no reply came
// within the connect timeout, and neither when the relay closed the connection first or its
// reply wasn't a SOCKS5 reply. Relay.dial decides what it means for the destination.
type connectFailure struct {
	rep      byte
	hasRep   bool
	timedOut bool
	why      string
	err      error
}

func (c *connectFailure) Error() string {
	switch {
	case c.hasRep:
		return "the relay replied " + replyText(c.rep)
	case c.timedOut:
		return "no reply to the CONNECT request within the connect timeout"
	case c.why != "":
		return c.why
	}
	return "the relay closed the connection without replying to the CONNECT request"
}

func (c *connectFailure) Unwrap() error { return c.err }

// relayDialer opens the TCP connection to the relay itself: dialRelay, except in tests.
type relayDialer func(ctx context.Context, relay netip.AddrPort, timeout time.Duration) (net.Conn, error)

// socksOpen opens a connection to d through the relay. The relay phase (the TCP connect, the
// greeting and authentication) and the CONNECT phase each get timeout. A failure in the relay
// phase is a *RelayError wrapping ErrRelayUnusable (ErrRelayAuth for rejected credentials); a
// CONNECT that doesn't succeed is a *connectFailure. Cancellation gives ctx.Err(). The username
// and password are written only to the relay's socket. n, if not nil, learns the address of nyx's
// socket to the relay.
func socksOpen(ctx context.Context, relay config.Relay, d socksDest, timeout time.Duration, dial relayDialer, n *connNote) (net.Conn, error) {
	phaseEnd := time.Now().Add(timeout)
	unusable := func(why string, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &RelayError{Relay: relay.Addr, Kind: ErrRelayUnusable, Err: because(why, err)}
	}
	conn, err := dial(ctx, relay.Addr, timeout)
	if err != nil {
		if resourceFailure(err) {
			return nil, err // this machine ran short, not the relay: only this connection fails
		}
		return nil, unusable("it can't be reached", err)
	}
	n.setLocal(conn.LocalAddr())
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (net.Conn, error) {
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := conn.SetDeadline(phaseEnd); err != nil {
		return fail(unusable("the connection failed", err))
	}
	if err := socksHandshake(conn, relay, unusable); err != nil {
		return fail(err)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fail(unusable("the connection failed", err))
	}
	if err := socksRequest(conn, d); err != nil {
		return fail(err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail(unusable("the connection failed", err))
	}
	if !stop() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	return conn, nil
}

// resourceFailure reports whether a dial failed because this machine ran out of descriptors,
// buffers, memory or local ports. localFailure treats it as retryable, as for a direct dial.
func resourceFailure(err error) bool {
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EADDRNOTAVAIL, syscall.EADDRINUSE} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// socksHandshake sends the greeting and, when the relay selects it, the username and password.
func socksHandshake(conn net.Conn, relay config.Relay, unusable func(why string, err error) error) error {
	creds := relay.Username != "" || relay.Password.Reveal() != ""
	greeting := []byte{socksVersion, 1, socksNoAuth}
	if creds {
		greeting = []byte{socksVersion, 2, socksNoAuth, socksUserPass}
	}
	if _, err := conn.Write(greeting); err != nil {
		return unusable("it didn't accept the connection", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return unusable(noReply(err, "greeting"), err)
	}
	if sel[0] != socksVersion {
		return unusable(fmt.Sprintf("it answered the greeting with version %d, not a SOCKS5 reply", sel[0]), nil)
	}
	switch sel[1] {
	case socksNoAuth:
		return nil
	case socksUserPass:
		if !creds {
			return unusable("it demands a username and password, and none are set", nil)
		}
	case socksNoMethod:
		if !creds {
			return unusable("it accepts no offered authentication method; it may need a username and password", nil)
		}
		return unusable("it accepts no offered authentication method", nil)
	default:
		return unusable(fmt.Sprintf("it selected authentication method 0x%02x, which nyx didn't offer", sel[1]), nil)
	}
	user, pass := relay.Username, relay.Password.Reveal()
	msg := make([]byte, 0, 3+len(user)+len(pass))
	msg = append(msg, userPassVersion, byte(len(user)))
	msg = append(msg, user...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, pass...)
	if _, err := conn.Write(msg); err != nil {
		return unusable("the connection failed during authentication", err)
	}
	var st [2]byte
	if _, err := io.ReadFull(conn, st[:]); err != nil {
		return unusable(noReply(err, "authentication"), err)
	}
	if st[1] != 0x00 {
		return &RelayError{Relay: relay.Addr, Kind: ErrRelayAuth, Err: errors.New("it rejected the username and password")}
	}
	return nil
}

// because joins why with the underlying error, which may be nil.
func because(why string, err error) error {
	if err == nil {
		return errors.New(why)
	}
	return fmt.Errorf("%s: %w", why, err)
}

// noReply describes a read that got no answer.
func noReply(err error, what string) string {
	if timedOut(err) {
		return "no reply to the " + what + " within the connect timeout"
	}
	return "it closed the connection during the " + what
}

// socksRequest sends the CONNECT request and reads the reply, including its bound address.
func socksRequest(conn net.Conn, dest socksDest) error {
	req := []byte{socksVersion, socksConnectCmd, 0x00}
	port := dest.port
	switch {
	case dest.addr.IsValid() && dest.addr.Addr().Unmap().Is4():
		a := dest.addr.Addr().Unmap().As4()
		req = append(append(req, socksAtypIPv4), a[:]...)
	case dest.addr.IsValid():
		a := dest.addr.Addr().As16()
		req = append(append(req, socksAtypIPv6), a[:]...)
	default:
		if len(dest.host) > 255 {
			// The length is one byte: a longer name would be cut and the rest read as the port.
			return &connectFailure{why: fmt.Sprintf("the hostname is %d bytes, longer than SOCKS5's 255", len(dest.host))}
		}
		req = append(append(req, socksAtypDomain, byte(len(dest.host))), dest.host...)
	}
	if dest.addr.IsValid() {
		port = dest.addr.Port()
	}
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		return &connectFailure{err: err}
	}
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return &connectFailure{timedOut: timedOut(err), err: err}
	}
	if h[0] != socksVersion {
		return &connectFailure{why: fmt.Sprintf("the relay answered the CONNECT request with version %d, not a SOCKS5 reply", h[0])}
	}
	if h[1] != repSuccess {
		return &connectFailure{rep: h[1], hasRep: true}
	}
	return readBound(conn, h[3])
}

// boundCut describes a success reply that ended before its bound address did.
const boundCut = "the relay's reply was cut short"

// readBound consumes a successful reply's BND.ADDR and BND.PORT.
func readBound(conn net.Conn, atyp byte) error {
	var n int
	switch atyp {
	case socksAtypIPv4:
		n = 4
	case socksAtypIPv6:
		n = 16
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return &connectFailure{why: boundCut, err: err}
		}
		n = int(l[0])
	default:
		return &connectFailure{why: fmt.Sprintf("the relay's reply had address type 0x%02x, which SOCKS5 doesn't define", atyp)}
	}
	if _, err := io.ReadFull(conn, make([]byte, n+2)); err != nil {
		return &connectFailure{why: boundCut, err: err}
	}
	return nil
}
