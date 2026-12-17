package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// TCPResult is the outcome of a TCP connect. No connection is ever returned.
type TCPResult interface{ tcpResult() }

// Open means the handshake completed; Banner is whatever the service sent unprompted.
type Open struct{ Banner []byte }

// Closed means the port actively refused the connection.
type Closed struct{}

// Filtered means there was no answer (timeout or unreachable).
type Filtered struct{}

// Refused means policy refused the request; nothing was sent. It is a
// completed job, not a failure.
type Refused struct{ Reason string }

func (Open) tcpResult()     {}
func (Closed) tcpResult()   {}
func (Filtered) tcpResult() {}
func (Refused) tcpResult()  {}

// TargetTCP completes TCP handshakes to target-owned addresses and reads the banner.
type TargetTCP interface {
	Connect(ctx context.Context, addr netip.Addr, port int) (TCPResult, error)
	// Intercepted reports whether a handshake on port completes at ControlAddr, where nothing
	// should answer. Then something between nyx and the internet, such as a transparent DNS
	// proxy, takes every connection to that port for itself, and a target's port that opens
	// says nothing about the target. A dial that fails is no answer. It sends nothing while
	// target contact is refused.
	Intercepted(ctx context.Context, port int) (bool, error)
}

// ControlAddr is the address the interception check dials: in TEST-NET-1 (RFC 5737), which is
// never assigned to a host, so nothing on the internet answers it.
var ControlAddr = netip.MustParseAddr("192.0.2.1")

type targetTCP struct{ e *Egress }

func (t *targetTCP) Connect(ctx context.Context, addr netip.Addr, port int) (res TCPResult, err error) {
	defer func() { noteRelay(ctx, err) }()
	addr, refusal, err := t.e.admitTarget(ctx, addr, port)
	if refusal != nil {
		return *refusal, nil
	}
	if err != nil {
		return nil, err
	}
	return t.e.dialAndRead(ctx, addr, port)
}

// Intercepted dials ControlAddr on port, through the relay when there is one, since its network
// is the one that carries the checks. The control address is no target: scope, the configured
// ports, the host rate and the request log play no part, and a relay error is not the job's.
func (t *targetTCP) Intercepted(ctx context.Context, port int) (bool, error) {
	if _, refused := t.e.policy().targetRefusal(); refused {
		return false, nil
	}
	var conn net.Conn
	var err error
	if hp := t.e.opts.ControlDial; hp != nil {
		conn, err = t.e.dialDirect(ctx, "tcp", hp(port))
	} else {
		conn, err = t.e.dialTCP(ctx, targetDest(ControlAddr, port), nil)
	}
	if err != nil {
		return false, ctx.Err()
	}
	_ = conn.Close()
	return true, nil
}

// admitTarget applies the checks every target TCP connection (a banner read or a TLS handshake)
// passes before it is dialled: the policy's target refusal, the configured ports, port
// eligibility, a latched relay and the address's rate. It returns the unmapped address to dial,
// or the refusal or error to return instead.
func (e *Egress) admitTarget(ctx context.Context, addr netip.Addr, port int) (netip.Addr, *Refused, error) {
	p := e.policy()
	if r, ok := p.targetRefusal(); ok {
		return addr, &r, nil
	}
	if !p.portAllowed(port, false) {
		return addr, &Refused{"port " + strconv.Itoa(port) + " not in the configured list"}, nil
	}
	addr = addr.Unmap()
	if r, refused := p.portIneligible(addr); refused {
		return addr, &r, nil
	}
	if err := e.relayLatched(targetDest(addr, port)); err != nil {
		return addr, nil, err
	}
	if err := wait(ctx, e.hostLimiter(addr)); err != nil {
		return addr, nil, err
	}
	return addr, nil, nil
}

func (e *Egress) dialAddr(addr netip.Addr, port int) string {
	hp := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	if m, ok := e.opts.DialMap[hp]; ok {
		return m
	}
	return hp
}

// MaxBanner is the most of a banner that is read: a banner of this length may have been cut.
const MaxBanner = 1024

func (e *Egress) dialAndRead(ctx context.Context, addr netip.Addr, port int) (TCPResult, error) {
	var note connNote
	start := e.opts.Now()
	conn, err := e.dialTCP(ctx, targetDest(addr, port), &note)
	e.recordPortCheck(ctx, addr, port, start, conn, err, &note)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return classifyDial(err, addr, noRoute) // dialTCP has marked a local routing failure already
	}
	defer conn.Close()
	buf := make([]byte, MaxBanner)
	deadline := time.Now().Add(e.opts.BannerWait)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return Open{}, nil // the port is open; without a deadline the read could block forever
	}
	// Cancelling ctx closes the connection, which ends the read at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	n := readBanner(conn, buf, deadline, e.opts.BannerGap)
	stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return Open{Banner: append([]byte(nil), buf[:n]...)}, nil
}

// readBanner reads what the service sends into buf until buf is full, the service closes the
// connection, it has sent nothing for gap since its last bytes, or deadline passes, and gives the
// number of bytes read. A banner sent in several TCP segments is so read whole.
func readBanner(conn net.Conn, buf []byte, deadline time.Time, gap time.Duration) int {
	n := 0
	for n < len(buf) {
		k, err := conn.Read(buf[n:])
		n += k
		if err != nil { // closed, silent until a deadline, or cancelled
			break
		}
		if k == 0 {
			continue
		}
		next := time.Now().Add(gap)
		if next.After(deadline) {
			next = deadline
		}
		if conn.SetReadDeadline(next) != nil {
			break
		}
	}
	return n
}

// classifyDial maps refusals to Closed and unanswered dials to Filtered. Local failures remain
// retryable errors, including routing errors reproduced by a local route lookup. What a relay
// answered decides first: its replies describe the target, and its own failures are errors.
func classifyDial(err error, addr netip.Addr, route func(netip.Addr) error) (TCPResult, error) {
	if o, ok := relayOutcome(err); ok {
		if o == outcomeRefused {
			return Closed{}, nil
		}
		return Filtered{}, nil
	}
	if f := relayFault(err); f != nil {
		return nil, f
	}
	err = localRoute(err, addr, route)
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Closed{}, nil
	case localFailure(err):
		return nil, err
	}
	return Filtered{}, nil
}

// noRoute is the route lookup of a caller whose dial error has been through localRoute: it
// finds no failure, so localRoute doesn't ask the kernel a second time.
func noRoute(netip.Addr) error { return nil }

// errLocalRoute marks a dial error that this machine's routing table produced.
var errLocalRoute = errors.New("no route on this machine")

// routeErrnos can originate locally or from a remote router: ENETUNREACH, EHOSTUNREACH and
// EACCES. A route lookup distinguishes local route failures from ICMP responses.
var routeErrnos = []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EACCES}

// localRoute marks a routing error local only when a lookup for the same address reproduces its
// errno. Otherwise it remains a network response.
func localRoute(err error, addr netip.Addr, route func(netip.Addr) error) error {
	if errors.Is(err, errLocalRoute) {
		return err
	}
	for _, e := range routeErrnos {
		if errors.Is(err, e) {
			if errors.Is(route(addr), e) {
				return fmt.Errorf("%w: %w", errLocalRoute, err)
			}
			return err
		}
	}
	return err
}

// localFailure identifies host-side resource, network, firewall or routing errors. These are
// retryable failures rather than evidence about a target port.
func localFailure(err error) bool {
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EADDRNOTAVAIL, syscall.EADDRINUSE, syscall.ENETDOWN, syscall.EPERM, errLocalRoute} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
